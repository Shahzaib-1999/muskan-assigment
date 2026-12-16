"""Shared, READ-ONLY tool layer used by the single agent, multi-agent system, RAG and the MCP server.
All eight required tools + helpers. No network, no file writes (except via the reporting layer), no code execution.
"""
from __future__ import annotations
import re, time, joblib
import numpy as np, pandas as pd
from sklearn.metrics.pairwise import cosine_similarity
from src.common import *
from src import risk
from src.embeddings import Embedder

CAT_DEFAULTS = dict(incident_kind="incident", ai_involvement="confirmed", confidence_level="b", primary_region="GLOBAL")


class ToolError(Exception):
    pass


class IncidentTools:
    def __init__(self):
        self.df = load_processed().reset_index(drop=True)
        self.kb = json.loads(KB_JSON.read_text(encoding="utf-8"))
        self.emb = Embedder().fit(self.df.text_clean)
        self.E = self.emb.transform(self.df.text_clean)
        self.tfidf_cache = None
        self._models = {}
        self.idx = {r: i for i, r in enumerate(self.df.incident_id)}

    # ----------------------------------------------------------------------------------------- helpers
    def model(self, name):
        if name not in self._models: self._models[name] = joblib.load(MODELS / f"{name}_model.joblib")
        return self._models[name]

    def _row(self, i):
        r = self.df.iloc[i]
        return dict(incident_id=r.incident_id, title=r.title, date=str(r.date.date()), attack_codes=r.attack_type_code, severity=r.severity,
                    incident_kind=r.incident_kind, harm_confirmed=bool(r.real_harm_confirmed), confidence=r.confidence_level, region=r.region, url=r.primary_source_url)

    def feature_row(self, title="", summary="", attack_codes=None, **meta) -> pd.DataFrame:
        text = clean_text(f"{title}. {summary}"); low = text.lower()
        codes = [c.upper() for c in (attack_codes or [])] or self.classify_attacks(text)["predicted_codes"] or ["OTHER"]
        cv = re.findall(r"CVSS\s*(?:v\d(?:\.\d)?\s*)?(\d{1,2}(?:\.\d)?)", summary or "")
        row = dict(text_clean=text, **{**CAT_DEFAULTS, **meta}, n_attack_labels=len(codes), word_count=len(text.split()),
                   n_cve=len(re.findall(r"CVE-\d{4}-\d{4,7}", summary or "")), has_cvss=int(bool(cv)), mentions_mcp=int(bool(re.search(r"\bmcp\b|model context protocol", low))),
                   **{f"atk_{c}": int(c in codes) for c in ATTACK_CODES})
        row["_codes"] = codes; row["_max_cvss"] = max(map(float, cv)) if cv else None; row["_mentions_agent"] = int("agent" in low)
        return pd.DataFrame([row])

    # ----------------------------------------------------------------------------------------- 1 search
    def search_incidents(self, query: str, top_k: int = 5) -> list[dict]:
        if not query or not query.strip(): raise ToolError("query must be non-empty")
        top_k = int(min(max(top_k, 1), 20))
        sc = cosine_similarity(self.emb.transform([clean_text(query)]), self.E).ravel()
        q = set(re.findall(r"[a-z0-9\-]{3,}", query.lower())); kw = np.array([len(q & set(re.findall(r"[a-z0-9\-]{3,}", t))) / max(len(q), 1) for t in self.df.text_lower])
        s = 0.7 * sc + 0.3 * kw
        return [dict(self._row(i), score=round(float(s[i]), 4)) for i in s.argsort()[::-1][:top_k]]

    @staticmethod
    def _toks(t): 
        stop = set("the a an of to in and or for on with by from at as is are was were be this that it what who how why when which do does did can should tell me about you we i there their".split())
        return {w for w in re.findall(r"[a-z0-9][a-z0-9\-]{1,}", t.lower()) if w not in stop}

    def search_supported(self, query: str, rows: list) -> bool:
        """Lexical-support gate: >=2 content words of the query must occur in the best hit (else out-of-scope / insufficient evidence)."""
        if not rows: return False
        r = self.df.iloc[self.idx[rows[0]["incident_id"]]] if rows[0]["incident_id"] in self.idx else None
        return r is not None and len(self._toks(query) & self._toks(r.title + " " + r.text_clean)) >= 2

    # ----------------------------------------------------------------------------------------- 2 filter
    def filter_incidents(self, attack: str | None = None, severity: str | None = None, year: int | None = None, harm_confirmed: bool | None = None,
                         kind: str | None = None, region: str | None = None, multi_label_only: bool = False, limit: int = 20) -> dict:
        m = pd.Series(True, index=self.df.index)
        if attack:
            a = attack.upper()
            if a not in ATTACK_CODES: raise ToolError(f"unknown attack code {a}; valid: {ATTACK_CODES}")
            m &= self.df[f"atk_{a}"] == 1
        if severity:
            if severity.lower() not in SEVERITY_ORDER: raise ToolError(f"unknown severity; valid: {SEVERITY_ORDER}")
            m &= self.df.severity == severity.lower()
        if year: m &= self.df.year == int(year)
        if harm_confirmed is not None: m &= self.df.real_harm_confirmed == int(bool(harm_confirmed))
        if kind: m &= self.df.incident_kind == kind.lower()
        if region: m &= self.df.region.str.contains(region.upper())
        if multi_label_only: m &= self.df.is_multilabel == 1
        sub = self.df[m].sort_values("date", ascending=False)
        return dict(count=int(len(sub)), returned=int(min(len(sub), limit)), incidents=[self._row(i) for i in sub.index[:int(min(limit, 100))]])

    # ----------------------------------------------------------------------------------------- 3 statistics
    def calculate_statistics(self, group_by: str = "attack", severity: str | None = None, year: int | None = None, kind: str | None = None) -> dict:
        d = self.df
        if severity: d = d[d.severity == severity.lower()]
        if year: d = d[d.year == int(year)]
        if kind: d = d[d.incident_kind == kind.lower()]
        g = group_by.lower()
        if g in ("attack", "attack_type", "category"): res = {c: int(d[f"atk_{c}"].sum()) for c in ATTACK_CODES}
        elif g in ("severity", "year", "incident_kind", "kind", "region", "confidence_level", "month", "year_month", "ai_involvement", "quarter", "year_quarter"):
            col = {"kind": "incident_kind", "month": "year_month", "quarter": "year_quarter"}.get(g, g); res = d[col].value_counts().sort_index().to_dict()
        elif g == "harm": res = d.real_harm_confirmed.map({1: "confirmed", 0: "not_confirmed"}).value_counts().to_dict()
        elif g == "multilabel": res = {"multi_label": int(d.is_multilabel.sum()), "single_label": int((1 - d.is_multilabel).sum())}
        else: raise ToolError(f"unsupported group_by '{group_by}'")
        res = {str(k): int(v) for k, v in res.items()}
        return dict(group_by=g, total_records=int(len(d)), filters=dict(severity=severity, year=year, kind=kind), counts=res,
                    note="Counts are RECORDED archive items, not global attack prevalence." + (" Attack counts are multi-label (sum > records)." if g in ('attack', 'attack_type', 'category') else ""))

    # ----------------------------------------------------------------------------------------- 4/5 predictions
    def classify_attacks(self, text: str) -> dict:
        m = self.model("multilabel")["model"]; t = clean_text(text)
        try: P = m.predict_proba(pd.Series([t]))
        except Exception: P = None
        pred = np.asarray(m.predict(pd.Series([t]))).astype(int)[0]
        codes = [c for c, p in zip(ATTACK_CODES, pred) if p]
        probs = {c: round(float(p), 3) for c, p in zip(ATTACK_CODES, (np.asarray(P)[0] if P is not None and np.asarray(P).ndim == 2 else pred))}
        return dict(predicted_codes=codes, label_probabilities=probs)

    def _predict(self, name, title, summary, attack_codes, meta):
        X = self.feature_row(title, summary, attack_codes, **meta); bundle = self.model(name)
        p = bundle["model"].predict_proba(X.drop(columns=[c for c in X if c.startswith("_")]))[0]
        return X, p

    def predict_severity(self, title: str = "", summary: str = "", attack_codes: list[str] | None = None, **meta) -> dict:
        if not (title or summary): raise ToolError("title or summary required")
        X, p = self._predict("severity", title, summary, attack_codes, meta); cls = self.model("severity")["classes"]
        probs = {c: round(float(v), 3) for c, v in zip(cls, p)}; ent = float(-(p * np.log(p + 1e-12)).sum() / np.log(len(p)))
        top = max(probs, key=probs.get)
        return dict(predicted_severity=top, probabilities=probs, confidence=probs[top], normalized_entropy=round(ent, 3), uncertain=bool(probs[top] < 0.5),
                    attack_codes_used=X._codes.iat[0], model=self.model("severity")["name"],
                    caveat="'low' severity is not modelled (n=9). Small training set; treat as decision support only.")

    def predict_harm(self, title: str = "", summary: str = "", attack_codes: list[str] | None = None, **meta) -> dict:
        if not (title or summary): raise ToolError("title or summary required")
        X, p = self._predict("harm", title, summary, attack_codes, meta)
        return dict(p_harm_confirmed=round(float(p[1]), 3), predicted=bool(p[1] >= 0.5), uncertain=bool(0.35 < p[1] < 0.65), attack_codes_used=X._codes.iat[0], model=self.model("harm")["name"],
                    caveat="'Not confirmed' does not prove that no harm occurred.")

    # ----------------------------------------------------------------------------------------- 6 similar
    def retrieve_similar_incidents(self, incident_id: str | None = None, text: str | None = None, top_k: int = 5) -> list[dict]:
        top_k = int(min(max(top_k, 1), 20))
        if incident_id:
            if incident_id not in self.idx: raise ToolError(f"unknown incident_id {incident_id}")
            i = self.idx[incident_id]; sc = cosine_similarity(self.E[i:i + 1], self.E).ravel(); sc[i] = -1
        elif text: sc = cosine_similarity(self.emb.transform([clean_text(text)]), self.E).ravel()
        else: raise ToolError("provide incident_id or text")
        return [dict(self._row(j), similarity=round(float(sc[j]), 4)) for j in sc.argsort()[::-1][:top_k]]

    # ----------------------------------------------------------------------------------------- 7 mitigation
    def recommend_mitigation(self, attack_codes: list[str]) -> dict:
        out = {}
        for c in attack_codes:
            c = c.upper()
            if c not in self.kb: raise ToolError(f"unknown attack code {c}")
            k = self.kb[c]; out[c] = dict(name=k["name"], prevention=k["prevention"], detection=k["detection"], corrective=k["corrective"], mitigation=k["mitigation"],
                                          frameworks=k["frameworks"], reference_incidents=[e["incident_id"] for e in k["example_incidents"][:3]])
        return dict(recommendations=out, note="Defensive recommendations only. Nothing is applied to production systems; human approval required.")

    # ----------------------------------------------------------------------------------------- 8 report
    def generate_report(self, incident_id: str | None = None, title: str = "", summary: str = "", approval_status: str = "PENDING_HUMAN_REVIEW") -> dict:
        from src.reporting import build_report
        return build_report(self, incident_id=incident_id, title=title, summary=summary, approval_status=approval_status)

    def risk_assessment(self, title="", summary="", attack_codes=None, severity=None, **meta) -> dict:
        sv = self.predict_severity(title, summary, attack_codes, **meta); hm = self.predict_harm(title, summary, attack_codes, **meta)
        X = self.feature_row(title, summary, attack_codes, **meta)
        return dict(risk=risk.assess(X._codes.iat[0], sev_probs=None if severity else sv["probabilities"], severity=severity, p_harm=hm["p_harm_confirmed"], max_cvss=X._max_cvss.iat[0],
                                     mentions_agent=X._mentions_agent.iat[0]), severity=sv, harm=hm)

    def get_incident(self, incident_id: str) -> dict:
        if incident_id not in self.idx: raise ToolError(f"unknown incident_id {incident_id}")
        r = self.df.iloc[self.idx[incident_id]]; return dict(self._row(self.idx[incident_id]), summary=strip_leak(r.summary), attack_codes_list=r.attack_type_code.split(";"))


TOOL_SCHEMAS = {
    "search_incidents": {"description": "Hybrid semantic+keyword search over archived incidents.", "read_only": True, "risk": "low",
                         "parameters": {"query": {"type": "string", "required": True}, "top_k": {"type": "integer", "default": 5, "max": 20}}},
    "filter_incidents": {"description": "Filter incidents by attack code, severity, year, harm, kind, region.", "read_only": True, "risk": "low",
                         "parameters": {"attack": {"type": "string", "enum": ATTACK_CODES}, "severity": {"type": "string", "enum": SEVERITY_ORDER}, "year": {"type": "integer"},
                                        "harm_confirmed": {"type": "boolean"}, "kind": {"type": "string"}, "region": {"type": "string"}, "multi_label_only": {"type": "boolean"}, "limit": {"type": "integer", "max": 100}}},
    "calculate_statistics": {"description": "Counts grouped by attack/severity/year/kind/region/harm/month/multilabel.", "read_only": True, "risk": "low",
                             "parameters": {"group_by": {"type": "string", "required": True}, "severity": {"type": "string"}, "year": {"type": "integer"}, "kind": {"type": "string"}}},
    "predict_severity": {"description": "Predict severity class (info/medium/high/critical) with probabilities for a described incident.", "read_only": True, "risk": "medium",
                         "parameters": {"title": {"type": "string"}, "summary": {"type": "string"}, "attack_codes": {"type": "array"}}},
    "predict_harm": {"description": "Probability that real harm would be confirmed.", "read_only": True, "risk": "medium",
                     "parameters": {"title": {"type": "string"}, "summary": {"type": "string"}, "attack_codes": {"type": "array"}}},
    "retrieve_similar_incidents": {"description": "Nearest incidents by embedding similarity (by id or free text).", "read_only": True, "risk": "low",
                                   "parameters": {"incident_id": {"type": "string"}, "text": {"type": "string"}, "top_k": {"type": "integer", "max": 20}}},
    "recommend_mitigation": {"description": "Defensive controls from the taxonomy KB for given attack codes (advice only).", "read_only": True, "risk": "low",
                             "parameters": {"attack_codes": {"type": "array", "required": True}}},
    "generate_report": {"description": "Incident report with citations; pending human approval; never modifies systems.", "read_only": True, "risk": "medium",
                        "parameters": {"incident_id": {"type": "string"}, "title": {"type": "string"}, "summary": {"type": "string"}}},
    "classify_attacks": {"description": "Multi-label attack classification of free text.", "read_only": True, "risk": "low", "parameters": {"text": {"type": "string", "required": True}}},
    "risk_assessment": {"description": "Heuristic risk score R=0.4S+0.3H+0.2E+0.1A with components.", "read_only": True, "risk": "medium",
                        "parameters": {"title": {"type": "string"}, "summary": {"type": "string"}, "attack_codes": {"type": "array"}}},
    "get_incident": {"description": "Fetch one incident record by ID.", "read_only": True, "risk": "low", "parameters": {"incident_id": {"type": "string", "required": True}}},
}
