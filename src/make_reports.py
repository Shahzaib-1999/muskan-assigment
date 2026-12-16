"""Task 18: generate 5 incident reports (one per distinct attack family) into reports/. Run: python -m src.make_reports"""
from __future__ import annotations
from src.common import *
from tools.incident_tools import IncidentTools

PICKS = ["2025-09-25-postmark-mcp-npm", "2025-06-11-echoleak", "2025-07-18-replit-agent-deletes-prod-db", "2026-03-01-metr-api-key", "2026-07-22-sharedroot-claude-cowork-linux"]

def main():
    t = IncidentTools(); REPORTS.mkdir(exist_ok=True); idx = []
    for iid in PICKS:
        r = t.generate_report(incident_id=iid); (REPORTS / f"report_{iid}.md").write_text(r["markdown"], encoding="utf-8"); save_json({k: v for k, v in r.items() if k != "markdown"}, REPORTS / f"report_{iid}.json")
        idx.append(dict(incident_id=iid, title=r["title"], codes=",".join(r["classification"]["attack_codes"]), archived_severity=r["severity"]["archived"], predicted_severity=r["severity"]["predicted"], R=r["risk_assessment"]["R"], band=r["risk_assessment"]["band"], citations_verified=r["citations_all_verified"], in_training_set=r["model_predictions"]["in_training_set"]))
    # one report for a NEW (unarchived) incident to show the out-of-sample path
    new = t.generate_report(title="Coding agent exfiltrates AWS keys after reading poisoned README", summary="A coding agent read a poisoned README in a cloned repository and sent AWS credentials to an external server through an MCP tool call.")
    (REPORTS / "report_NEW_synthetic_example.md").write_text(new["markdown"], encoding="utf-8")
    idx.append(dict(incident_id="NEW (synthetic)", title=new["title"], codes=",".join(new["classification"]["attack_codes"]), archived_severity=None, predicted_severity=new["severity"]["predicted"], R=new["risk_assessment"]["R"], band=new["risk_assessment"]["band"], citations_verified=new["citations_all_verified"], in_training_set=False))
    pd.DataFrame(idx).to_csv(REPORTS / "reports_index.csv", index=False); print(pd.DataFrame(idx).to_string())

if __name__ == "__main__":
    main()
