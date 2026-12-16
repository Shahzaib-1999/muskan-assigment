"""Task 09: single tool-using security analyst agent (validation, error handling, structured responses, JSONL logging)."""
from __future__ import annotations
import time, uuid
from src.common import *
from tools.incident_tools import IncidentTools, ToolError, TOOL_SCHEMAS
from agents.planner import RulePlanner, validate_call, ToolCall

LOG = LOGS / "agent_trace.jsonl"


def log_event(ev: dict, path=LOG):
    path.parent.mkdir(exist_ok=True)
    with open(path, "a", encoding="utf-8") as f: f.write(json.dumps({"ts": time.time(), **ev}, default=str) + "\n")


def summarise(tool: str, res) -> str:
    """Deterministic formatter of tool results (no free-form generation => no hallucination from this step)."""
    if tool == "calculate_statistics":
        c = res["counts"]; top = ", ".join(f"{k}: {v}" for k, v in sorted(c.items(), key=lambda kv: -kv[1])[:12])
        return f"Counts by {res['group_by']} (n={res['total_records']}, filters={ {k: v for k, v in res['filters'].items() if v} }): {top}. {res['note']}"
    if tool == "filter_incidents":
        L = "; ".join(f"{i['incident_id']} ({i['attack_codes']}, {i['severity']})" for i in res["incidents"][:8]); return f"{res['count']} matching incidents; showing {min(8, res['returned'])}: {L}"
    if tool in ("search_incidents", "retrieve_similar_incidents"):
        L = "; ".join(f"{i['incident_id']} [{i['attack_codes']}/{i['severity']}]" for i in res[:5]); return f"Top matches: {L}"
    if tool == "recommend_mitigation":
        return " | ".join(f"{c}: " + "; ".join(v["prevention"][:2] + v["mitigation"][:1]) for c, v in res["recommendations"].items())
    if tool == "predict_severity": return f"Predicted severity {res['predicted_severity']} (p={res['confidence']}, entropy={res['normalized_entropy']}, uncertain={res['uncertain']}). {res['caveat']}"
    if tool == "predict_harm": return f"P(real harm confirmed)={res['p_harm_confirmed']} (uncertain={res['uncertain']}). {res['caveat']}"
    if tool == "classify_attacks": return f"Predicted attack labels: {res['predicted_codes'] or ['OTHER']}"
    if tool == "risk_assessment": r = res["risk"]; return f"Risk R={r['R']} ({r['band']}) [S={r['S']}, H={r['H']}, E={r['E']}, A={r['A']}] - heuristic, not a validated standard. Severity {res['severity']['predicted_severity']}, P(harm)={res['harm']['p_harm_confirmed']}."
    if tool == "generate_report": return f"Report {res['report_id']} generated (status {res['approval_status']}); citations verified: {res['citations_all_verified']}."
    if tool == "get_incident": return f"{res['incident_id']}: {res['title']} [{res['attack_codes']}/{res['severity']}]"
    return str(res)[:300]


class SecurityAnalystAgent:
    def __init__(self, tools: IncidentTools | None = None, planner=None, log_path=LOG):
        self.tools = tools or IncidentTools(); self.planner = planner or RulePlanner(); self.log_path = log_path

    def call(self, tc: ToolCall, trace: list):
        t0 = time.perf_counter()
        try:
            validate_call(tc); res = getattr(self.tools, tc.tool)(**tc.args); ok, err = True, None
        except (ToolError, ValueError, TypeError) as e:
            res, ok, err = None, False, f"{type(e).__name__}: {e}"
        trace.append(dict(tool=tc.tool, args=tc.args, why=tc.why, ok=ok, error=err, ms=round((time.perf_counter() - t0) * 1000, 2)))
        return res, ok

    def run(self, query: str, memory_ctx: dict | None = None) -> dict:
        rid = uuid.uuid4().hex[:8]; t0 = time.perf_counter(); trace, results, parts = [], {}, []
        plan = self.planner.plan(query, memory_ctx)
        if "unsupported_action" in plan.intents:
            out = dict(request_id=rid, query=query, intents=plan.intents, answer=plan.clarification, needs_clarification=False, tool_calls=[], evidence=[], confidence="n/a", caveats=[], latency_ms=0, errors=[], refused=True)
            log_event(dict(kind="single_agent", **out), self.log_path); return out
        if plan.ambiguous:
            out = dict(request_id=rid, query=query, answer=plan.clarification, needs_clarification=True, tool_calls=[], evidence=[], confidence="n/a", caveats=[], latency_ms=0)
            log_event(dict(kind="single_agent", **out), self.log_path); return out
        for tc in plan.steps:
            res, ok = self.call(tc, trace)
            if ok:
                results[tc.tool] = res
                if tc.tool == "search_incidents" and not self.tools.search_supported(tc.args["query"], res):
                    parts.append("Insufficient evidence: no sufficiently relevant incidents were found in the archive (query may be out of scope)."); results.pop(tc.tool); continue
                parts.append(summarise(tc.tool, res))
                if tc.tool == "get_incident" and plan.intents == ["mitigation"]:        # dependent step: resolve codes then recommend
                    res2, ok2 = self.call(ToolCall("recommend_mitigation", {"attack_codes": res["attack_codes_list"]}, "controls for resolved codes"), trace)
                    if ok2: results["recommend_mitigation"] = res2; parts.append(summarise("recommend_mitigation", res2))
            else: parts.append(f"[{tc.tool} failed: {trace[-1]['error']}]")
        ev = []
        for r in results.values():
            rows = r if isinstance(r, list) else r.get("incidents", []) if isinstance(r, dict) else []
            ev += [dict(incident_id=x["incident_id"], url=x["url"]) for x in rows if isinstance(x, dict) and "incident_id" in x][:6]
            if isinstance(r, dict) and "citations" in r: ev += r["citations"][:6]
        caveats = ["Counts reflect recorded archive items, not global prevalence."] if "calculate_statistics" in results else []
        for k in ("predict_severity", "predict_harm", "risk_assessment"):
            if k in results: caveats.append("Model outputs are decision support only; small training set; human review required.")
        failed = [t for t in trace if not t["ok"]]
        out = dict(request_id=rid, query=query, intents=plan.intents, answer="\n".join(parts) or "No result.", tool_calls=trace, tool_results=results, evidence=ev[:10],
                   confidence="low" if failed else "medium" if any(k in results for k in ("predict_severity", "risk_assessment")) else "high", caveats=sorted(set(caveats)),
                   needs_clarification=False, errors=[t["error"] for t in failed], latency_ms=round((time.perf_counter() - t0) * 1000, 2))
        log_event({k: v for k, v in out.items() if k != "tool_results"} | dict(kind="single_agent"), self.log_path)
        return out


if __name__ == "__main__":
    ag = SecurityAnalystAgent(); demo = ["How many incidents are there per attack category?", "Show critical incidents by year", "Which incidents have multiple attack labels?",
        "Recommend defences against credential theft", "How many incidents had confirmed harm?", "Find incidents similar to 2025-09-25-postmark-mcp-npm",
        "Assess this new incident: An AI coding agent read a poisoned README and sent AWS credentials to an external server through an MCP tool."]
    for q in demo:
        r = ag.run(q); print("\nQ:", q, "\nTOOLS:", [(t['tool'], t['args']) for t in r['tool_calls']], "\nA:", r["answer"][:420])
