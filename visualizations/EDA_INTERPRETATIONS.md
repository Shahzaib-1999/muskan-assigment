# EDA interpretations (auto-generated from data)

## 1. Attack categories
![](01_attack_types.png)
**Interpretation:** GOV is the most frequent label (67 of 395 records, 17.0%); the 12 labels sum to 511 because 113 records carry 2-3 labels. GOV is largely policy/news items, not attacks.
**Cybersecurity implication:** Policy/governance items inflate counts relative to technical attack classes; real attack surface is CRED, WEAPON, IPI, INFRA and SUPPLY.
**Actionable insight:** Prioritise controls for CRED/IPI/SUPPLY/INFRA first; report GOV separately so attack statistics are not diluted.

## 2. Severity distribution
![](02_severity.png)
**Interpretation:** High dominates (157, 39.7%); critical 48; low only 9 (2.3%). 'info' (87) are non-incident items.
**Cybersecurity implication:** Severe skew toward high/critical means most archived events are serious, but 'low' is almost absent: severity models cannot learn it.
**Actionable insight:** Exclude 'low' from supervised severity modelling (n=9) and treat it with rules; use class-weighting for the rest.

## 3. Confirmed harm
![](03_harm.png)
**Interpretation:** 141 records (35.7%) have confirmed real-world harm; 254 do not.
**Cybersecurity implication:** 'Not confirmed' does NOT mean 'no harm': research/policy items could never carry confirmed harm, so labels are biased by record type.
**Actionable insight:** Report harm as 'confirmed vs unconfirmed' and never as a safety guarantee; model harm only with this caveat.

## 4. Monthly trend
![](04_monthly_trend.png)
**Interpretation:** Counts rise from ~7/month in early 2025 to ~26/month in Apr-Aug 2026, with a sharp spike in 2026-09 (80). 2026-10 is partial.
**Cybersecurity implication:** Growth may reflect archive coverage and curation batches, not just more attacks; the Sept-2026 spike is likely an ingestion batch.
**Actionable insight:** Do not quote this as attack-rate growth; use it only as 'recorded items' and drop the partial month when forecasting.

## 5. Yearly and quarterly counts
![](05_yearly_quarterly.png)
**Interpretation:** 2024: 1, 2025: 121, 2026 (to Oct): 273. 2026 already holds 69.1% of all records; 2026Q3 is the peak (135).
**Cybersecurity implication:** Uneven coverage windows (1 month in 2024, 10 in 2026) make year-on-year comparison unreliable.
**Actionable insight:** Compare rates per month rather than raw yearly totals; document the coverage window in every report.

## 6. Regions
![](06_regions.png)
**Interpretation:** GLOBAL accounts for 321 region tags (78.5%); the next largest is US (36).
**Cybersecurity implication:** Most items are not geographically attributable, so region is a weak predictor and cannot support regional risk claims.
**Actionable insight:** Avoid region-specific conclusions; use region only as a context filter.

## 7. AI involvement
![](07_ai_involvement.png)
**Interpretation:** 386 records (97.7%) have confirmed AI involvement; only 9 are disputed/unverified/not-applicable.
**Cybersecurity implication:** Near-constant field: it carries little predictive signal but flags the few disputed items that need analyst review.
**Actionable insight:** Route disputed/unverified records to human review; ignore the field for modelling.

## 8. Incident kind
![](08_incident_kind.png)
**Interpretation:** Only 162 records (41.0%) are real incidents; research (91), policy (72), vulnerability (55) and reports (15) make up the rest.
**Cybersecurity implication:** Mixing kinds means 'incident counts' overstate realised attacks. policy/report records are always 'info' severity.
**Actionable insight:** Filter to incident_kind=incident for real-world loss statistics; use the rest for threat intel.

## 9. Attack vs severity
![](09_attack_vs_severity.png)
**Interpretation:** SUPPLY has the most critical items (16), WEAPON 16; GOV is entirely 'info' (64).
**Cybersecurity implication:** Supply-chain and weaponisation events carry the highest severity; governance items never do.
**Actionable insight:** Rank supply-chain (package/model/plugin provenance) controls first; gate agent dependencies.

## 10. Attack vs confirmed harm
![](10_attack_vs_harm.png)
**Interpretation:** CRED (84%) and ROGUE (84%) show the highest confirmed-harm rates (EXFIL n=2 is too small); GOV and SANDBOX are 0%.
**Cybersecurity implication:** Credential theft and rogue-agent behaviour more often cause real damage; SANDBOX/GOV items are mostly research or policy (0 confirmed).
**Actionable insight:** Protect secrets first (vaulting, short-lived tokens) and constrain agent autonomy; treat 0% as 'unconfirmed'.

## 11. Confidence level
![](11_confidence.png)
**Interpretation:** 339 records (85.8%) are grade 'a'; grades c/d total 5.
**Cybersecurity implication:** Evidence quality is high overall, but low-grade items exist and must be flagged before any automated decision.
**Actionable insight:** Require analyst approval when confidence is below 'a'.

## 12. Landmark events
![](12_landmark.png)
**Interpretation:** 137 landmark events (34.7%); 89.6% of critical items are landmark.
**Cybersecurity implication:** Landmark almost implies critical -> using it to predict severity would be circular (target leakage).
**Actionable insight:** Exclude is_landmark_event from severity models; keep as a reporting highlight.

## 13. Source counts and domains
![](13_source_counts.png)
**Interpretation:** source_count is 1 for all 395 records; the top domain is genai.owasp.org (21).
**Cybersecurity implication:** Single-source records mean no corroboration, so each claim depends on one reference; top-10 domains cover 31% of records.
**Actionable insight:** Drop source_count from models; show the primary URL as citation and warn when only one source supports a claim.

## 14. Attack co-occurrence heatmap
![](14_cooccurrence.png)
**Interpretation:** Strongest pairs: IPI+EXFIL (24), CRED+SUPPLY (19), CRED+INFRA (7).
**Cybersecurity implication:** Injection->exfiltration and supply-chain->credential theft are common kill-chain links; single-label models miss them.
**Actionable insight:** Build detections for chains (IPI->EXFIL, SUPPLY->CRED), e.g. block outbound data after untrusted-content ingestion.

## 15. Word cloud
![](15_wordcloud.png)
**Interpretation:** Most frequent content words include code, data, CVE, MCP, attacker, prompt, credentials and vendor names (OpenAI, Claude, Anthropic); label-leak sentences are removed and generic words filtered.
**Cybersecurity implication:** Vocabulary shows code execution, credentials, prompts/injection and MCP tooling as the recurring AI-agent risk themes; vendor names show coverage concentrates on a few major AI vendors.
**Actionable insight:** Use these terms to seed detection keywords and RAG query expansion.

## 16. Labels per record
![](16_labels_per_record.png)
**Interpretation:** 282 single-label, 110 two-label, 3 three-label records (28.6% multi-label).
**Cybersecurity implication:** Over a quarter of incidents span several tactics, so multi-label classification is necessary.
**Actionable insight:** Report all labels per incident; do not collapse to the first tag.

## 17. Severity over time
![](17_severity_over_time.png)
**Interpretation:** Critical items by year: {2025: 9, 2026: 39}. The mix stays high/critical-heavy while volume grows.
**Cybersecurity implication:** Volume growth is not accompanied by a drop in severe items.
**Actionable insight:** Plan analyst capacity for rising volume; automate triage of info/medium items.

## 18. Text length
![](18_text_length.png)
**Interpretation:** Median words: incident 65, policy 44, report 77, research 94, vulnerability 71.
**Cybersecurity implication:** Short texts (policy/report) give TF-IDF models little signal; long ones allow richer retrieval.
**Actionable insight:** Chunk long summaries for RAG and keep titles as extra retrieval fields.
