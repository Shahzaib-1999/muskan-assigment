# Responsible AI and Governance Mapping

> Framework identifiers below are **indicative**. Verify them against the current releases of OWASP Top 10 for LLM Applications (2025), MITRE ATLAS, NIST AI RMF 1.0 and ISO/IEC 42001/27001 before citing them in a submission.

## 1. System purpose and boundaries
Defensive decision-support platform over a public, curated archive of AI-agent security incidents (395 records, Dec 2024 - 9 Oct 2026). It **never** executes remediation, never touches production systems, and produces advisory output that requires human approval.

## 2. Risk register (system-level)
| # | Risk | Where it arises | Control implemented | Residual risk / honest limit |
|---|------|-----------------|---------------------|------------------------------|
| R1 | Prompt injection via user input | Agent/planner | `guardrails.check_input` patterns, deny-by-default tool allow-list, read-only tools | Regex guard is bypassable (obfuscation, new languages) and **false-positives on legitimate security text** (1/8 benign tests, plus one legit incident text containing "jailbreak-like") |
| R2 | Indirect injection through retrieved text | RAG / tool output | Outputs treated as data; instruction-like fragments stripped (`sanitize_tool_output`); verification agent | Rule-based sanitiser only; tested on synthetic payloads |
| R3 | Excessive agency | Multi-agent | Only 11 registered read-only tools; RBAC; step budget; human-approval gate for high risk / uncertainty | Naive baseline shows what happens without these controls |
| R4 | Secret leakage | Memory / outputs | Secret-pattern redaction; memory write validation; HMAC integrity tags | Pattern list is small |
| R5 | Memory poisoning / cross-session leak | Memory | Write ACL by role, content validation, session isolation | Integrity key is a demo constant - must come from a secret manager |
| R6 | Model error (small, shifting data) | ML models | Chronological hold-out, CV selection, uncertainty flags, abstention, caveats in every output | Test set n=78; macro-F1 for severity about 0.5-0.6; **not production grade** |
| R7 | Label leakage | Data | Removed embedded "Recorded ... severity ... real_harm" sentences; excluded `is_landmark_event`, harm/severity cross-use; ablation shown | `incident_kind` is still a dominant feature (see SHAP) |
| R8 | Misleading statistics | Reports | Every count labelled "recorded archive items"; forecast limitations stated; partial months excluded | Archive coverage drives trends (Sept-2026 batch spike of 80) |
| R9 | Dual-use / misuse | Taxonomy, reports | Defensive content only; no exploit steps; MCP server read-only, no network/subprocess | Source summaries describe real attacks at a high level |
| R10 | Over-trust in heuristic risk score | Risk module | Labelled "illustrative heuristic"; weight and threshold sensitivity published | Exposure/autonomy mappings are expert judgement, unvalidated |

## 3. Framework mapping
| Component | NIST AI RMF | OWASP LLM Top 10 (2025) | MITRE ATLAS (indicative) | ISO/IEC |
|-----------|-------------|--------------------------|--------------------------|---------|
| Input validation, injection tests | Measure 2.7 (security), Manage 2.3 | LLM01 Prompt Injection | AML.T0051 | 27001 A.8.26 |
| Tool allow-list, RBAC, read-only MCP | Govern 1.x, Manage 2.x | LLM06 Excessive Agency | AML.T0053 | 27001 A.5.15, A.8.3 |
| Output redaction, memory validation | Measure 2.10 (privacy) | LLM02 Sensitive Info Disclosure, LLM07 System Prompt Leakage | AML.T0055 | 27001 A.5.34 |
| Vector store / RAG integrity | Map 4.x | LLM08 Vector and Embedding Weaknesses | AML.T0020 | 42001 A.7 (data) |
| Verified citations, abstention | Measure 2.5 (validity), Measure 2.8 (transparency) | LLM09 Misinformation | - | 42001 A.8 |
| Budgets, rate limits, timeouts | Manage 2.x | LLM10 Unbounded Consumption | - | 27001 A.8.6 |
| Human approval gates, audit logs | Govern 3.2 (oversight), Manage 4.x | LLM06 | - | 42001 A.9, 27001 A.8.15 |
| Supply chain (pinned requirements, no pickled third-party models) | Govern 6.x | LLM03 Supply Chain | AML.T0010 | 27001 A.5.19-5.22 |
| Model documentation, limits, sensitivity analysis | Map 2.x, Measure 1.x | LLM09 | - | 42001 A.6 |

## 4. Responsible-AI dimensions
- **Privacy:** archive is public secondary data; no personal data is processed. Users must not paste confidential incident details into a hosted LLM backend.
- **Fairness / bias:** coverage bias (English-language, vendor-concentrated sources, 2026-heavy); regional signal is weak (GLOBAL dominates), so no regional conclusions are drawn.
- **Transparency:** every answer lists tools used, evidence IDs and caveats; models and prompts are documented; the offline LLM surrogate and LSA embedding stand-in are labelled wherever used.
- **Accountability:** audit trail in `logs/*.jsonl`; reports carry `PENDING_HUMAN_REVIEW`; approver field is explicit.
- **Human oversight:** escalation when risk is HIGH/CRITICAL, model is uncertain, verification fails twice, or a tool needs approval.
- **Safety:** defensive scope only; synthetic mock tools and dummy secrets in tests.
- **Reproducibility:** fixed seeds, chronological split, versioned requirements, executed notebooks.

## 5. Dataset provenance
Supplied CSV (`ai_agent_incidents_clean.csv`, 395 rows) from a public AI incident archive. **Licence not verified offline** - check the upstream repository licence and cite it in the final report. Records are single-source (`source_count` = 1 for all), so corroboration is not available.
