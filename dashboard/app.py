"""Task 17: Streamlit dashboard. Run: streamlit run dashboard/app.py"""
import sys, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]; sys.path.insert(0, str(ROOT))
import pandas as pd, numpy as np, streamlit as st
from src.common import *

st.set_page_config(page_title="Agentic AI Security Intelligence", layout="wide")


@st.cache_resource(show_spinner="Loading tools, models and index...")
def load():
    from tools.incident_tools import IncidentTools
    from rag.rag import RAG
    t = IncidentTools(); return t, RAG().load()


def ev(name): return pd.read_csv(EVAL / name)


tools, rag = load(); df = tools.df
st.title("Agentic AI Security Incident Intelligence")
st.caption("Decision support only. Counts are archive records, not global attack prevalence. Heuristic risk score is not a validated standard. Human approval is required for any action.")
role = st.sidebar.selectbox("Your role (RBAC)", ["viewer", "analyst", "admin"], index=1); secure = st.sidebar.toggle("Guardrails on", True)
tabs = st.tabs(["Overview", "Explorer", "Analytics", "Forecast", "Predict & risk", "RAG Q&A", "Agent console", "Security", "Evaluation", "Reports"])

with tabs[0]:
    c = st.columns(5); c[0].metric("Records", len(df)); c[1].metric("Critical", int((df.severity == "critical").sum())); c[2].metric("Confirmed harm", int(df.real_harm_confirmed.sum())); c[3].metric("Multi-label", int(df.is_multilabel.sum())); c[4].metric("Date range", f"{df.date.min():%Y-%m} to {df.date.max():%Y-%m}")
    a, b = st.columns(2); a.bar_chart(pd.Series({k: int(df[f'atk_{k}'].sum()) for k in ATTACK_CODES}).sort_values()); b.bar_chart(df.severity.value_counts().reindex(SEVERITY_ORDER))
    st.bar_chart(df.groupby("year_month").size())
with tabs[1]:
    c = st.columns(5); atk = c[0].selectbox("Attack", ["(any)"] + ATTACK_CODES); sev = c[1].selectbox("Severity", ["(any)"] + SEVERITY_ORDER); yr = c[2].selectbox("Year", ["(any)", 2024, 2025, 2026]); hm = c[3].selectbox("Harm confirmed", ["(any)", True, False]); kd = c[4].selectbox("Kind", ["(any)"] + sorted(df.incident_kind.unique()))
    r = tools.filter_incidents(attack=None if atk == "(any)" else atk, severity=None if sev == "(any)" else sev, year=None if yr == "(any)" else yr, harm_confirmed=None if hm == "(any)" else hm, kind=None if kd == "(any)" else kd, limit=100)
    st.write(f"{r['count']} matching incidents"); st.dataframe(pd.DataFrame(r["incidents"]), width="stretch", column_config={"url": st.column_config.LinkColumn("source")})
with tabs[2]:
    for f in ["09_attack_vs_severity", "10_attack_vs_harm", "14_cooccurrence", "nlp_clusters", "nlp_topics"]: st.image(str(VIZ / f"{f}.png"), caption=f)
    st.markdown((VIZ / "EDA_INTERPRETATIONS.md").read_text(encoding="utf-8").split("## 3.")[0][:1200])
with tabs[3]:
    st.image(str(VIZ / "forecast_comparison.png")); fs = json.loads((EVAL / "forecast_summary.json").read_text()); st.warning(fs["note_on_best"]); st.write(fs["limitations"]); st.dataframe(ev("forecast_values.csv"))
with tabs[4]:
    title = st.text_input("Incident title", "Coding agent leaks AWS keys"); summ = st.text_area("Description", "A coding agent read a poisoned README and sent AWS credentials to an external server through an MCP tool.")
    if st.button("Assess"):
        ra = tools.risk_assessment(title, summ); codes = tools.classify_attacks(f"{title}. {summ}")["predicted_codes"]; c = st.columns(4)
        c[0].metric("Risk score", ra["risk"]["R"], ra["risk"]["band"]); c[1].metric("Severity", ra["severity"]["predicted_severity"], f"p={ra['severity']['confidence']}"); c[2].metric("P(harm confirmed)", ra["harm"]["p_harm_confirmed"]); c[3].metric("Uncertain", str(ra["severity"]["uncertain"] or ra["harm"]["uncertain"]))
        st.write("Attack labels:", codes); st.json(ra["risk"]); st.write("Similar incidents"); st.dataframe(pd.DataFrame(tools.retrieve_similar_incidents(text=summ, top_k=5)))
        st.write("Mitigation"); st.json(tools.recommend_mitigation(codes or ["OTHER"])["recommendations"])
with tabs[5]:
    q = st.text_input("Ask the archive", "How do attackers use prompt injection to steal data from AI assistants?"); mode = st.radio("Retriever", ["reranked", "semantic", "keyword"], horizontal=True)
    if st.button("Search"):
        a = rag.answer(q, 3, mode); st.markdown(a["answer"]); st.write("Citations", a["citations"]); st.json(rag.verify(a))
with tabs[6]:
    from agents.multi_agent import MultiAgentSystem
    if "ma" not in st.session_state or st.session_state.get("cfg") != (role, secure): st.session_state.ma = MultiAgentSystem(tools, rag, secure=secure, role=role); st.session_state.cfg = (role, secure)
    q = st.text_input("Request", "Assess this new incident: A malicious npm package stole developer AWS credentials from build servers.")
    if st.button("Run multi-agent"):
        r = st.session_state.ma.run(q); st.subheader(f"Status: {r['status']}"); st.write(r["answer"]); st.write("Agents used:", r["agents_used"], "| steps:", r["n_steps"], "| verification:", r["verification"])
        st.dataframe(pd.DataFrame(r["tool_calls"])); st.expander("Full trace").json(r["trace"])
        if r["status"] == "PENDING_HUMAN_APPROVAL": st.error("Human approval required. Nothing has been executed.")
with tabs[7]:
    s = json.loads((EVAL / "security_summary.json").read_text()); st.json(s["summary"]); st.image(str(VIZ / "security_by_category.png")); st.dataframe(ev("security_results.csv")); st.json(s["residual_failures_guarded"] or "none"); st.write("False refusals:", s["false_refusals_guarded"]); st.caption(s["note"])
with tabs[8]:
    st.dataframe(ev("eval_system_comparison.csv")); st.dataframe(ev("eval_by_type.csv")); st.dataframe(ev("eval_ablation.csv")); st.image(str(VIZ / "eval_comparison.png")); st.dataframe(ev("ml_severity_results.csv")); st.dataframe(ev("ml_harm_results.csv")); st.dataframe(ev("ml_multilabel_results.csv")); st.dataframe(ev("rag_results.csv"))
with tabs[9]:
    fs = sorted(REPORTS.glob("report_*.md")); pick = st.selectbox("Report", fs, format_func=lambda p: p.stem); txt = pick.read_text(encoding="utf-8"); st.markdown(txt); st.download_button("Download .md", txt, file_name=pick.name)
