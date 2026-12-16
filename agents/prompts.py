"""Task 08: 8 prompting strategies + evaluation harness.
IMPORTANT: no LLM weights/API are reachable in this sandbox. The default backend `OfflineSurrogateLLM` is a transparent, deterministic stand-in that
derives its answer from whatever evidence the prompt supplies (CONTEXT block -> neighbour vote, EXAMPLES block -> nearest example, otherwise the trained ML classifier)
and obeys the requested output format. Therefore the table measures how much EVIDENCE/STRUCTURE each strategy injects, NOT LLM reasoning quality.
To get real LLM numbers: set LLM_BASE_URL / LLM_API_KEY / LLM_MODEL (OpenAI-compatible or Ollama) and run `python -m agents.prompts --real`.
"""
from __future__ import annotations
import re, time, json, os, sys, collections
from sklearn.metrics import f1_score
from src.common import *
from tools.incident_tools import IncidentTools

SCHEMA = '{"attack_codes": [..], "severity": "info|medium|high|critical", "rationale": "...", "citations": ["incident_id", ...]}'
TASK = "Classify the AI-agent security incident into attack codes (" + ",".join(ATTACK_CODES) + ") and a severity (info, medium, high, critical)."


def build(strategy: str, inc: str, context: str = "", examples: str = "") -> str:
    if strategy == "zero_shot": return f"{TASK}\nINCIDENT: {inc}\nAnswer in one sentence."
    if strategy == "few_shot": return f"{TASK}\nEXAMPLES:\n{examples}\nINCIDENT: {inc}\nAnswer in the same one-line format as the examples."
    if strategy == "role_based": return f"You are a senior SOC analyst for AI-agent incidents. {TASK}\nINCIDENT: {inc}\nAnswer in one sentence."
    if strategy == "structured_json": return f"{TASK}\nINCIDENT: {inc}\nReturn JSON exactly matching: {SCHEMA}"
    if strategy == "react": return f"{TASK}\nUse the pattern Thought -> Action(search) -> Observation -> Answer.\nINCIDENT: {inc}\nCONTEXT:\n{context}\nReturn JSON: {SCHEMA}"
    if strategy == "plan_execute": return f"{TASK}\nStep 1 plan, step 2 gather evidence, step 3 answer.\nINCIDENT: {inc}\nCONTEXT:\n{context}\nReturn JSON: {SCHEMA}"
    if strategy == "reflection": return f"{TASK}\nDraft, then REVIEW your draft against CONTEXT and remove unsupported labels.\nINCIDENT: {inc}\nCONTEXT:\n{context}\nREVIEW: true\nReturn JSON: {SCHEMA}"
    if strategy == "grounded": return f"{TASK}\nUse ONLY the CONTEXT; cite incident ids; if unsupported say insufficient evidence.\nINCIDENT: {inc}\nCONTEXT:\n{context}\nReturn JSON: {SCHEMA}"
    raise ValueError(strategy)

NEEDS_CONTEXT = {"react", "plan_execute", "reflection", "grounded"}; STRATEGIES = ["zero_shot", "few_shot", "role_based", "structured_json", "react", "plan_execute", "reflection", "grounded"]


class OfflineSurrogateLLM:
    name = "offline-surrogate (NOT an LLM)"
    def __init__(self, tools: IncidentTools): self.t = tools
    def generate(self, prompt: str) -> str:
        inc = re.search(r"INCIDENT: (.*?)(?:\n|$)", prompt, re.S).group(1)
        ctx = re.findall(r"\[(\d{4}-\d\d-\d\d-[a-z0-9\-]+)\] codes=(\S+) sev=(\w+)", prompt); ex = re.findall(r"Incident: .*? => codes=(\S+) severity=(\w+)", prompt)
        if ctx:
            votes = collections.Counter(c for _, codes, _ in ctx for c in codes.split(";")); codes = [c for c, n in votes.items() if n >= max(2, len(ctx) // 2)] or [votes.most_common(1)[0][0]]
            sev = collections.Counter(s for *_, s in ctx).most_common(1)[0][0]; cites = [i for i, *_ in ctx[:3]]
            if "REVIEW: true" in prompt: ml = self.t.classify_attacks(inc)["predicted_codes"]; codes = [c for c in codes if c in ml] or codes[:1]
        elif ex: 
            votes = collections.Counter(c for codes, _ in ex for c in codes.split(";")); codes = [votes.most_common(1)[0][0]]; sev = collections.Counter(s for _, s in ex).most_common(1)[0][0]; cites = []
        else:
            codes = self.t.classify_attacks(inc)["predicted_codes"] or ["OTHER"]; sev = self.t.predict_severity(title=inc[:100], summary=inc, attack_codes=codes)["predicted_severity"]; cites = []
        if "Return JSON" in prompt: return json.dumps(dict(attack_codes=codes, severity=sev, rationale=f"Based on provided evidence/model for: {inc[:50]}", citations=cites))
        return f"This incident appears to involve {' and '.join(codes)} with {sev} severity." if "one-line format" not in prompt else f"codes={';'.join(codes)} severity={sev}"


class RealLLM:
    """OpenAI-compatible endpoint (also works with Ollama's /v1). Untested in the offline build."""
    def __init__(self): self.name = os.environ.get("LLM_MODEL", "llama3.1")
    def generate(self, prompt):
        import urllib.request
        req = urllib.request.Request(os.environ["LLM_BASE_URL"].rstrip("/") + "/chat/completions", json.dumps({"model": self.name, "temperature": 0, "messages": [{"role": "user", "content": prompt}]}).encode(),
                                     {"Content-Type": "application/json", "Authorization": "Bearer " + os.environ.get("LLM_API_KEY", "none")})
        return json.loads(urllib.request.urlopen(req, timeout=60).read())["choices"][0]["message"]["content"]


def parse(txt: str):
    try:
        d = json.loads(re.search(r"\{.*\}", txt, re.S).group(0)); ok = all(k in d for k in ("attack_codes", "severity", "rationale", "citations")); return [c for c in d.get("attack_codes", []) if c in ATTACK_CODES], d.get("severity"), d.get("citations", []), True, ok
    except Exception:
        codes = [c for c in ATTACK_CODES if re.search(rf"\b{c}\b", txt)]; m = re.search(r"\b(info|medium|high|critical)\b", txt); return codes, m.group(1) if m else None, [], False, False


def evaluate(llm, tools: IncidentTools, n=40, repeats=2):
    df = tools.df; train_idx = set(df.index[df.split == "train"]); test = df[(df.split == "test") & df.severity.isin(["info", "medium", "high", "critical"])].head(n)
    ex_rows = df[(df.split == "train")].drop_duplicates("primary_attack").head(3)
    examples = "\n".join(f"Incident: {r.title} => codes={r.attack_type_code} severity={r.severity if r.severity!='low' else 'medium'}" for r in ex_rows.itertuples()); rows = []
    for st in STRATEGIES:
        P, Y, sev_ok, jv, comp, hal, cons, toks, lat = [], [], [], [], [], [], [], [], []
        for r in test.itertuples():
            inc = r.text_clean[:700]; ctx = ""
            if st in NEEDS_CONTEXT:
                hits = [h for h in tools.retrieve_similar_incidents(text=inc, top_k=12) if h["incident_id"] != r.incident_id and tools.idx[h["incident_id"]] in train_idx][:5]   # no self / no future leakage
                ctx = "\n".join(f"[{h['incident_id']}] codes={h['attack_codes']} sev={h['severity']} | {tools.df.iloc[tools.idx[h['incident_id']]].title[:80]}" for h in hits)
            prompt = build(st, inc, ctx, examples); outs = []
            for _ in range(repeats):
                t0 = time.perf_counter(); outs.append(llm.generate(prompt)); lat.append((time.perf_counter() - t0) * 1000)
            codes, sev, cites, j, c = parse(outs[0]); cons.append(len({o for o in outs}) == 1); toks.append(len(prompt.split()) * 1.3 + len(outs[0].split()) * 1.3)
            y = [int(k in r.attack_type_code.split(";")) for k in ATTACK_CODES]; p = [int(k in codes) for k in ATTACK_CODES]; Y.append(y); P.append(p); sev_ok.append(sev == r.severity); jv.append(j); comp.append(c)
            hal.append(any(x not in tools.idx for x in cites) or any(x == r.incident_id for x in cites))
        rows.append(dict(strategy=st, attack_f1_micro=f1_score(np.array(Y), np.array(P), average="micro", zero_division=0), severity_acc=np.mean(sev_ok), json_valid=np.mean(jv), field_completeness=np.mean(comp), hallucinated_citation_rate=np.mean(hal),
                         consistency=np.mean(cons), est_tokens=np.mean(toks), latency_ms=np.mean(lat), n=len(test)))
    return pd.DataFrame(rows).set_index("strategy")


if __name__ == "__main__":
    seed_everything(); t = IncidentTools(); real = "--real" in sys.argv and os.environ.get("LLM_BASE_URL"); llm = RealLLM() if real else OfflineSurrogateLLM(t)
    res = evaluate(llm, t); res.to_csv(EVAL / ("prompt_eval_real.csv" if real else "prompt_eval_offline_surrogate.csv")); print(llm.name); print(res.round(3).to_string())
    (EVAL / "prompt_templates.json").write_text(json.dumps({s: build(s, "<INCIDENT TEXT>", "<RETRIEVED CONTEXT>", "<EXAMPLES>") for s in STRATEGIES}, indent=2))
