"""Task 18: automated incident-response report generation (defensive, advisory only, human approval required)."""
from __future__ import annotations
from src.common import *

GOV_BY_CODE = {
    "MCP": "Register and review every MCP server as a third-party integration (NIST AI RMF Govern 6; ISO/IEC 27001 supplier controls).",
    "IPI": "Treat retrieved content as untrusted input; require documented risk acceptance for agents with write/egress rights (OWASP LLM01).",
    "ROGUE": "Define autonomy levels and escalation owners; keep an auditable record of agent actions (ISO/IEC 42001 oversight).",
    "CRED": "Enforce secret-management policy and rotation SLAs; include agents in access reviews (ISO/IEC 27001 A.5.17).",
    "EXFIL": "Classify data reachable by agents; apply DLP and breach-notification procedures.",
    "WEAPON": "Update threat model for AI-enabled adversaries; extend awareness training to AI-assisted fraud.",
    "SUPPLY": "Maintain an AI bill of materials and approved-source policy for models, packages and skills.",
    "INFRA": "Include AI serving/orchestration stacks in patch SLAs and exposure scanning.",
    "SANDBOX": "Mandate isolation baselines for any agent that executes code.",
    "GOV": "Assign accountable owners for AI risk, track regulatory change, document decisions (NIST AI RMF Govern).",
    "EVAL": "Require independent, versioned evaluations before release decisions.",
    "OTHER": "Route to analyst for triage; consider whether the taxonomy needs a new category.",
}


def build_report(tools, incident_id=None, title="", summary="", approval_status="PENDING_HUMAN_REVIEW") -> dict:
    df = tools.df
    if incident_id:
        rec = tools.get_incident(incident_id); r = df.iloc[tools.idx[incident_id]]
        title, summary, codes = rec["title"], rec["summary"], rec["attack_codes_list"]
        archived = dict(severity=r.severity, harm_confirmed=bool(r.real_harm_confirmed), confidence=r.confidence_level, kind=r.incident_kind, date=str(r.date.date()), ai_involvement=r.ai_involvement)
        in_train = bool(r.split == "train"); meta = dict(incident_kind=r.incident_kind, ai_involvement=r.ai_involvement, confidence_level=r.confidence_level, primary_region=r.primary_region)
        cites = [dict(incident_id=incident_id, url=r.primary_source_url, verified=True)]
        sim = tools.retrieve_similar_incidents(incident_id=incident_id, top_k=4)
    else:
        codes = tools.classify_attacks(f"{title}. {summary}")["predicted_codes"] or ["OTHER"]; archived = None; in_train = False; meta = {}
        cites = []; sim = tools.retrieve_similar_incidents(text=f"{title}. {summary}", top_k=4)
    ra = tools.risk_assessment(title, summary, codes, **meta)
    rec_m = tools.recommend_mitigation(codes)["recommendations"]
    for s in sim:                                                                      # verify every citation against the dataset
        ok = s["incident_id"] in tools.idx and tools.df.iloc[tools.idx[s["incident_id"]]].primary_source_url == s["url"]
        cites.append(dict(incident_id=s["incident_id"], url=s["url"], verified=bool(ok)))
    short = " ".join(strip_leak(summary).replace("*", "").replace("`", "").split()[:70]) + ("..." if len(summary.split()) > 70 else "")
    kb0 = tools.kb[codes[0]]
    rep = dict(
        report_id=f"IR-{incident_id or 'NEW'}", approval_status=approval_status, generated_for="analyst review (advisory; no production changes performed)",
        incident_id=incident_id or "NEW-UNARCHIVED", title=title, executive_summary=short,
        classification=dict(attack_codes=codes, names=[tools.kb[c]["name"] for c in codes if c in tools.kb], multi_label=len(codes) > 1),
        severity=dict(archived=archived["severity"] if archived else None, predicted=ra["severity"]["predicted_severity"], probabilities=ra["severity"]["probabilities"]),
        affected_assets=sorted({a for c in codes for a in tools.kb[c]["assets"]}), impact=[tools.kb[c]["impact"] for c in codes],
        confidence=dict(archive_grade=archived["confidence"] if archived else "n/a (new incident)", model_confidence=ra["severity"]["confidence"], uncertain=ra["severity"]["uncertain"] or ra["harm"]["uncertain"]),
        harm_status=dict(archived_confirmed=archived["harm_confirmed"] if archived else None, predicted_p_harm=ra["harm"]["p_harm_confirmed"], caveat=ra["harm"]["caveat"]),
        related_incidents=[dict(incident_id=s["incident_id"], title=s["title"], similarity=s["similarity"]) for s in sim],
        model_predictions=dict(severity=ra["severity"], harm=ra["harm"], in_training_set=in_train,
                               warning="This incident was part of the model's training data; predictions are in-sample and optimistic." if in_train else "Out-of-sample prediction."),
        risk_assessment=ra["risk"],
        containment_and_mitigation=dict(containment=kb0["mitigation"] + kb0["corrective"][:1], per_category={c: v["mitigation"] + v["corrective"] for c, v in rec_m.items()}),
        prevention={c: v["prevention"] for c, v in rec_m.items()}, detection={c: v["detection"] for c, v in rec_m.items()},
        governance_implications=[GOV_BY_CODE[c] for c in codes], frameworks=sorted({f for v in rec_m.values() for f in v["frameworks"]}),
        citations=cites, citations_all_verified=all(c["verified"] for c in cites),
        human_approval=dict(status=approval_status, required_for=["any containment action", "credential rotation", "customer notification"], approver=None))
    rep["markdown"] = to_markdown(rep)
    return rep


def to_markdown(r) -> str:
    L = [f"# Incident Response Report: {r['title']}", f"**Report ID:** {r['report_id']}  |  **Incident ID:** {r['incident_id']}  |  **Approval:** `{r['approval_status']}`", "",
         "> Advisory report. No production system was modified. Every action below requires human approval.", "", "## 1. Executive summary", r["executive_summary"], "",
         "## 2. Classification", f"- Attack categories: {', '.join(f'{c} ({n})' for c, n in zip(r['classification']['attack_codes'], r['classification']['names']))}",
         f"- Severity: archived **{r['severity']['archived']}**, model-predicted **{r['severity']['predicted']}** (p={r['confidence']['model_confidence']})",
         f"- Archive confidence grade: {r['confidence']['archive_grade']}; model uncertain: {r['confidence']['uncertain']}",
         f"- Harm: archived confirmed = {r['harm_status']['archived_confirmed']}; model P(harm confirmed) = {r['harm_status']['predicted_p_harm']}. _{r['harm_status']['caveat']}_", "",
         "## 3. Affected assets and impact", "- Assets: " + ", ".join(r["affected_assets"]), *[f"- {i}" for i in r["impact"]], "",
         "## 4. Risk assessment (heuristic, not a validated standard)", f"R = 0.40·S + 0.30·H + 0.20·E + 0.10·A = **{r['risk_assessment']['R']} ({r['risk_assessment']['band']})** with S={r['risk_assessment']['S']}, H={r['risk_assessment']['H']}, E={r['risk_assessment']['E']}, A={r['risk_assessment']['A']}", "",
         "## 5. Model predictions and uncertainty", f"- {r['model_predictions']['warning']}", f"- Severity probabilities: {r['severity']['probabilities']}", "",
         "## 6. Containment and mitigation (recommended, pending approval)", *[f"- **{c}:** " + "; ".join(v) for c, v in r["containment_and_mitigation"]["per_category"].items()], "",
         "## 7. Prevention", *[f"- **{c}:** " + "; ".join(v) for c, v in r["prevention"].items()], "",
         "## 8. Detection", *[f"- **{c}:** " + "; ".join(v) for c, v in r["detection"].items()], "",
         "## 9. Governance implications", *[f"- {g}" for g in r["governance_implications"]], "- Framework references: " + "; ".join(r["frameworks"]), "",
         "## 10. Related incidents", *[f"- {s['incident_id']}: {s['title']} (similarity {s['similarity']})" for s in r["related_incidents"]], "",
         "## 11. Citations (verified against dataset)", *[f"- [{c['incident_id']}]({c['url']}) verified={c['verified']}" for c in r["citations"]], "",
         "## 12. Human approval", f"- Status: **{r['human_approval']['status']}**; approval required for: {', '.join(r['human_approval']['required_for'])}", f"- Approver: ______  Date: ______"]
    return "\n".join(L)
