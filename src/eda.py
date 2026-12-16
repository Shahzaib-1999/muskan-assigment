"""Task 03: >=15 EDA charts, each with data-driven interpretation, cyber implication, action.
Run: python -m src.eda
"""
from __future__ import annotations
import itertools
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt, seaborn as sns
from wordcloud import WordCloud, STOPWORDS
from src.common import *

sns.set_theme(style="whitegrid", context="notebook")
PAL = sns.color_palette("deep")
SEV_COL = {"info": "#8da0cb", "low": "#66c2a5", "medium": "#ffd92f", "high": "#fc8d62", "critical": "#d73027"}
RECORDS: list[dict] = []


def _save(fig, name, title, interp, impl, action):
    p = VIZ / f"{name}.png"; fig.tight_layout(); fig.savefig(p, dpi=140); plt.close(fig)
    RECORDS.append(dict(id=len(RECORDS) + 1, file=f"visualizations/{p.name}", title=title,
                        interpretation=interp, cyber_implication=impl, actionable_insight=action))


def pct(x, n): return f"{100 * x / n:.1f}%"


def run():
    seed_everything(); VIZ.mkdir(exist_ok=True)
    df = load_processed(); N = len(df)
    # 1 attack-category counts (multi-label aware)
    cnt = pd.Series({c: int(df[f"atk_{c}"].sum()) for c in ATTACK_CODES}).sort_values()
    fig, ax = plt.subplots(figsize=(8, 5)); ax.barh(cnt.index, cnt.values, color=PAL[0])
    for i, v in enumerate(cnt.values): ax.text(v + 0.5, i, v, va="center")
    ax.set(title="Incidents per attack category (multi-label counts)", xlabel="records")
    top = cnt.index[-1];
    _save(fig, "01_attack_types", "Attack categories",
          f"{top} is the most frequent label ({cnt.iloc[-1]} of {N} records, {pct(cnt.iloc[-1], N)}); the 12 labels sum to {cnt.sum()} because {int(df.is_multilabel.sum())} records carry 2-3 labels. GOV is largely policy/news items, not attacks.",
          "Policy/governance items inflate counts relative to technical attack classes; real attack surface is CRED, WEAPON, IPI, INFRA and SUPPLY.",
          "Prioritise controls for CRED/IPI/SUPPLY/INFRA first; report GOV separately so attack statistics are not diluted.")
    # 2 severity
    sv = df.severity.value_counts().reindex(SEVERITY_ORDER)
    fig, ax = plt.subplots(figsize=(7, 4.5)); ax.bar(sv.index, sv.values, color=[SEV_COL[s] for s in sv.index])
    for i, v in enumerate(sv.values): ax.text(i, v + 2, v, ha="center")
    ax.set(title="Severity distribution", ylabel="records")
    _save(fig, "02_severity", "Severity distribution",
          f"High dominates ({sv['high']}, {pct(sv['high'], N)}); critical {sv['critical']}; low only {sv['low']} ({pct(sv['low'], N)}). 'info' ({sv['info']}) are non-incident items.",
          "Severe skew toward high/critical means most archived events are serious, but 'low' is almost absent: severity models cannot learn it.",
          "Exclude 'low' from supervised severity modelling (n=9) and treat it with rules; use class-weighting for the rest.")
    # 3 harm
    hm = df.real_harm_confirmed.value_counts().rename({0: "not confirmed", 1: "confirmed"})
    fig, ax = plt.subplots(figsize=(5.5, 4.5)); ax.pie(hm.values, labels=hm.index, autopct="%1.1f%%", colors=[PAL[2], PAL[3]], startangle=90)
    ax.set_title("Real harm confirmed?")
    _save(fig, "03_harm", "Confirmed harm",
          f"{hm['confirmed']} records ({pct(hm['confirmed'], N)}) have confirmed real-world harm; {hm['not confirmed']} do not.",
          "'Not confirmed' does NOT mean 'no harm': research/policy items could never carry confirmed harm, so labels are biased by record type.",
          "Report harm as 'confirmed vs unconfirmed' and never as a safety guarantee; model harm only with this caveat.")
    # 4 monthly trend
    m = df.groupby("year_month").size(); last = m.index[-1]
    fig, ax = plt.subplots(figsize=(10, 4.5)); ax.plot(m.index, m.values, marker="o", color=PAL[0])
    ax.scatter([last], [m.iloc[-1]], color="red", zorder=5, label=f"{last} partial (to 9 Oct)")
    ax.axvline("2026-09", ls="--", color="grey"); ax.legend(); ax.tick_params(axis="x", rotation=70)
    ax.set(title="Monthly recorded items", ylabel="records")
    pk = m.idxmax()
    _save(fig, "04_monthly_trend", "Monthly trend",
          f"Counts rise from ~{int(m.iloc[1:7].mean())}/month in early 2025 to ~{int(m.loc['2026-04':'2026-08'].mean())}/month in Apr-Aug 2026, with a sharp spike in {pk} ({m.max()}). {last} is partial.",
          "Growth may reflect archive coverage and curation batches, not just more attacks; the Sept-2026 spike is likely an ingestion batch.",
          "Do not quote this as attack-rate growth; use it only as 'recorded items' and drop the partial month when forecasting.")
    # 5 yearly + quarterly
    y = df.groupby("year").size(); q = df.groupby("year_quarter").size()
    fig, ax = plt.subplots(1, 2, figsize=(11, 4.2)); ax[0].bar(y.index.astype(str), y.values, color=PAL[1]); ax[0].set(title="Records per year")
    ax[1].bar(q.index, q.values, color=PAL[4]); ax[1].tick_params(axis="x", rotation=60); ax[1].set(title="Records per quarter")
    for a, s in zip(ax, [y, q]):
        for i, v in enumerate(s.values): a.text(i, v + 1, v, ha="center", fontsize=8)
    _save(fig, "05_yearly_quarterly", "Yearly and quarterly counts",
          f"2024: {y.get(2024, 0)}, 2025: {y.get(2025, 0)}, 2026 (to Oct): {y.get(2026, 0)}. 2026 already holds {pct(y.get(2026, 0), N)} of all records; 2026Q3 is the peak ({q.get('2026Q3')}).",
          "Uneven coverage windows (1 month in 2024, 10 in 2026) make year-on-year comparison unreliable.",
          "Compare rates per month rather than raw yearly totals; document the coverage window in every report.")
    # 6 regions
    reg = df.region_list.str.split(";").explode().value_counts() if df.region_list.dtype == object else df.region.str.split(";").explode().value_counts()
    fig, ax = plt.subplots(figsize=(8, 4.8)); sns.barplot(x=reg.values, y=reg.index, ax=ax, color=PAL[5]); ax.set(title="Region mentions", xlabel="records")
    _save(fig, "06_regions", "Regions",
          f"GLOBAL accounts for {reg.get('GLOBAL', 0)} region tags ({pct(reg.get('GLOBAL', 0), reg.sum())}); the next largest is {reg.index[1]} ({reg.iloc[1]}).",
          "Most items are not geographically attributable, so region is a weak predictor and cannot support regional risk claims.",
          "Avoid region-specific conclusions; use region only as a context filter.")
    # 7 AI involvement
    ai = df.ai_involvement.value_counts()
    fig, ax = plt.subplots(figsize=(6.5, 4.2)); ax.bar(ai.index, ai.values, color=PAL[6]); ax.set_yscale("log"); ax.set(title="AI involvement (log scale)")
    for i, v in enumerate(ai.values): ax.text(i, v * 1.1, v, ha="center")
    _save(fig, "07_ai_involvement", "AI involvement",
          f"{ai.get('confirmed', 0)} records ({pct(ai.get('confirmed', 0), N)}) have confirmed AI involvement; only {ai.drop('confirmed').sum()} are disputed/unverified/not-applicable.",
          "Near-constant field: it carries little predictive signal but flags the few disputed items that need analyst review.",
          "Route disputed/unverified records to human review; ignore the field for modelling.")
    # 8 incident kind
    ik = df.incident_kind.value_counts()
    fig, ax = plt.subplots(figsize=(7, 4.2)); ax.bar(ik.index, ik.values, color=PAL[7]); ax.set(title="Record kind")
    for i, v in enumerate(ik.values): ax.text(i, v + 2, v, ha="center")
    _save(fig, "08_incident_kind", "Incident kind",
          f"Only {ik['incident']} records ({pct(ik['incident'], N)}) are real incidents; research ({ik['research']}), policy ({ik['policy']}), vulnerability ({ik['vulnerability']}) and reports ({ik['report']}) make up the rest.",
          "Mixing kinds means 'incident counts' overstate realised attacks. policy/report records are always 'info' severity.",
          "Filter to incident_kind=incident for real-world loss statistics; use the rest for threat intel.")
    # 9 attack vs severity
    ct = pd.crosstab(df.primary_attack, df.severity).reindex(columns=SEVERITY_ORDER, fill_value=0)
    fig, ax = plt.subplots(figsize=(8, 6)); sns.heatmap(ct, annot=True, fmt="d", cmap="Reds", ax=ax); ax.set(title="Primary attack vs severity")
    _save(fig, "09_attack_vs_severity", "Attack vs severity",
          f"SUPPLY has the most critical items ({ct.loc['SUPPLY', 'critical']}), WEAPON {ct.loc['WEAPON', 'critical']}; GOV is entirely 'info' ({ct.loc['GOV', 'info']}).",
          "Supply-chain and weaponisation events carry the highest severity; governance items never do.",
          "Rank supply-chain (package/model/plugin provenance) controls first; gate agent dependencies.")
    # 10 attack vs harm
    hr = df.groupby("primary_attack").real_harm_confirmed.agg(["mean", "size"]).sort_values("mean")
    fig, ax = plt.subplots(figsize=(8, 5)); ax.barh(hr.index, hr["mean"] * 100, color=PAL[3])
    for i, (r, n) in enumerate(zip(hr["mean"], hr["size"])): ax.text(r * 100 + 1, i, f"{r * 100:.0f}% (n={n})", va="center")
    ax.set(title="Confirmed-harm rate by primary attack", xlabel="% confirmed", xlim=(0, 125))
    _save(fig, "10_attack_vs_harm", "Attack vs confirmed harm",
          f"CRED ({hr.loc['CRED', 'mean'] * 100:.0f}%) and ROGUE ({hr.loc['ROGUE', 'mean'] * 100:.0f}%) show the highest confirmed-harm rates (EXFIL n=2 is too small); GOV and SANDBOX are 0%.",
          "Credential theft and rogue-agent behaviour more often cause real damage; SANDBOX/GOV items are mostly research or policy (0 confirmed).",
          "Protect secrets first (vaulting, short-lived tokens) and constrain agent autonomy; treat 0% as 'unconfirmed'.")
    # 11 confidence
    cf = pd.crosstab(df.confidence_level, df.real_harm_confirmed)
    fig, ax = plt.subplots(figsize=(6.5, 4.2)); cf.plot(kind="bar", stacked=True, ax=ax, color=[PAL[2], PAL[3]]); ax.set(title="Confidence level (a=best) by harm"); ax.legend(["not confirmed", "confirmed"])
    _save(fig, "11_confidence", "Confidence level",
          f"{int((df.confidence_level == 'a').sum())} records ({pct((df.confidence_level == 'a').sum(), N)}) are grade 'a'; grades c/d total {int(df.confidence_level.isin(['c', 'd']).sum())}.",
          "Evidence quality is high overall, but low-grade items exist and must be flagged before any automated decision.",
          "Require analyst approval when confidence is below 'a'.")
    # 12 landmark
    lm = pd.crosstab(df.severity, df.is_landmark_event).reindex(SEVERITY_ORDER)
    fig, ax = plt.subplots(figsize=(7, 4.2)); lm.plot(kind="bar", ax=ax, color=[PAL[0], PAL[3]]); ax.set(title="Landmark events by severity"); ax.legend(["not landmark", "landmark"])
    _save(fig, "12_landmark", "Landmark events",
          f"{int(df.is_landmark_event.sum())} landmark events ({pct(df.is_landmark_event.sum(), N)}); {pct(lm.loc['critical', 1], lm.loc['critical'].sum())} of critical items are landmark.",
          "Landmark almost implies critical -> using it to predict severity would be circular (target leakage).",
          "Exclude is_landmark_event from severity models; keep as a reporting highlight.")
    # 13 source counts + domains
    dom = df.source_domain.value_counts().head(10)
    fig, ax = plt.subplots(1, 2, figsize=(12, 4.5)); ax[0].bar(["1 source"], [int((df.source_count == 1).sum())], color=PAL[0]); ax[0].set(title="source_count (constant =1)")
    sns.barplot(x=dom.values, y=dom.index, ax=ax[1], color=PAL[2]); ax[1].set(title="Top 10 source domains")
    _save(fig, "13_source_counts", "Source counts and domains",
          f"source_count is 1 for all {N} records; the top domain is {dom.index[0]} ({dom.iloc[0]}).",
          "Single-source records mean no corroboration, so each claim depends on one reference; top-10 domains cover {:.0f}% of records.".format(100 * dom.sum() / N),
          "Drop source_count from models; show the primary URL as citation and warn when only one source supports a claim.")
    # 14 co-occurrence
    co = pd.DataFrame([[int((df[f"atk_{a}"] & df[f"atk_{b}"]).sum()) if a != b else int(df[f"atk_{a}"].sum()) for b in ATTACK_CODES] for a in ATTACK_CODES], index=ATTACK_CODES, columns=ATTACK_CODES)
    off = [(co.loc[a, b], a, b) for a, b in itertools.combinations(ATTACK_CODES, 2)]; off.sort(reverse=True)
    fig, ax = plt.subplots(figsize=(8.5, 7)); sns.heatmap(co, annot=True, fmt="d", cmap="YlOrRd", ax=ax); ax.set(title="Attack label co-occurrence (diagonal = totals)")
    _save(fig, "14_cooccurrence", "Attack co-occurrence heatmap",
          f"Strongest pairs: {off[0][1]}+{off[0][2]} ({off[0][0]}), {off[1][1]}+{off[1][2]} ({off[1][0]}), {off[2][1]}+{off[2][2]} ({off[2][0]}).",
          "Injection->exfiltration and supply-chain->credential theft are common kill-chain links; single-label models miss them.",
          "Build detections for chains (IPI->EXFIL, SUPPLY->CRED), e.g. block outbound data after untrusted-content ingestion.")
    # 15 word cloud
    stop = set(STOPWORDS) | {"also", "one", "new", "used", "using", "recorded", "agent", "agents", "ai", "model", "models"}
    wc = WordCloud(width=1100, height=550, background_color="white", stopwords=stop, random_state=SEED).generate(" ".join(df.text_lower))
    fig, ax = plt.subplots(figsize=(11, 5.5)); ax.imshow(wc, interpolation="bilinear"); ax.axis("off"); ax.set_title("Word cloud of cleaned titles+summaries")
    _save(fig, "15_wordcloud", "Word cloud",
          "Most frequent content words include code, data, CVE, MCP, attacker, prompt, credentials and vendor names (OpenAI, Claude, Anthropic); label-leak sentences are removed and generic words filtered.",
          "Vocabulary shows code execution, credentials, prompts/injection and MCP tooling as the recurring AI-agent risk themes; vendor names show coverage concentrates on a few major AI vendors.",
          "Use these terms to seed detection keywords and RAG query expansion.")
    # 16 multi-label
    nl = df.n_attack_labels.value_counts().sort_index()
    fig, ax = plt.subplots(figsize=(6, 4)); ax.bar(nl.index.astype(str), nl.values, color=PAL[8]); ax.set(title="Labels per record", xlabel="# labels")
    for i, v in enumerate(nl.values): ax.text(i, v + 3, v, ha="center")
    _save(fig, "16_labels_per_record", "Labels per record",
          f"{nl.get(1, 0)} single-label, {nl.get(2, 0)} two-label, {nl.get(3, 0)} three-label records ({pct(df.is_multilabel.sum(), N)} multi-label).",
          "Over a quarter of incidents span several tactics, so multi-label classification is necessary.",
          "Report all labels per incident; do not collapse to the first tag.")
    # 17 severity over quarters
    sq = pd.crosstab(df.year_quarter, df.severity).reindex(columns=SEVERITY_ORDER, fill_value=0)
    fig, ax = plt.subplots(figsize=(9, 4.5)); sq.plot(kind="bar", stacked=True, ax=ax, color=[SEV_COL[s] for s in SEVERITY_ORDER]); ax.set(title="Severity mix per quarter")
    crit = df[df.severity == "critical"].groupby("year").size()
    _save(fig, "17_severity_over_time", "Severity over time",
          f"Critical items by year: {({int(k): int(v) for k, v in crit.items()})}. The mix stays high/critical-heavy while volume grows.",
          "Volume growth is not accompanied by a drop in severe items.",
          "Plan analyst capacity for rising volume; automate triage of info/medium items.")
    # 18 text length by kind
    fig, ax = plt.subplots(figsize=(8, 4.5)); sns.boxplot(data=df, x="incident_kind", y="word_count", ax=ax, palette="Set2", hue="incident_kind", legend=False); ax.set(title="Cleaned text length by kind")
    med = df.groupby("incident_kind").word_count.median()
    _save(fig, "18_text_length", "Text length",
          f"Median words: " + ", ".join(f"{k} {int(v)}" for k, v in med.items()) + ".",
          "Short texts (policy/report) give TF-IDF models little signal; long ones allow richer retrieval.",
          "Chunk long summaries for RAG and keep titles as extra retrieval fields.")
    save_json(RECORDS, VIZ / "eda_interpretations.json")
    md = ["# EDA interpretations (auto-generated from data)\n"]
    for r in RECORDS:
        md += [f"## {r['id']}. {r['title']}", f"![]({Path(r['file']).name})", f"**Interpretation:** {r['interpretation']}", f"**Cybersecurity implication:** {r['cyber_implication']}", f"**Actionable insight:** {r['actionable_insight']}", ""]
    (VIZ / "EDA_INTERPRETATIONS.md").write_text("\n".join(md), encoding="utf-8")
    print(f"{len(RECORDS)} charts written to {VIZ}")


if __name__ == "__main__":
    run()
