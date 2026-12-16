"""Task 04: attack taxonomy + threat-intelligence knowledge base (JSON + CSV).
Category names come from the dataset; definitions/controls are authored domain knowledge
(mapped to OWASP LLM Top-10 / MITRE ATLAS / NIST AI RMF as *indicative* references).
Run: python -m src.taxonomy
"""
from __future__ import annotations
from src.common import *

KB = {
 "MCP": dict(definition="Abuse of Model Context Protocol servers/clients: tool poisoning, malicious or over-privileged MCP servers, tool-description injection, confused-deputy calls.",
  assets=["MCP servers/clients", "tool registries", "agent credentials", "connected SaaS/data sources"],
  impact="Unauthorised tool execution, data theft, lateral movement through the agent's privileges.",
  detection=["Log every tool call with caller, arguments and result hash", "Alert on tool-description changes (rug pulls)", "Baseline tool-call sequences and flag anomalies"],
  prevention=["Allow-list and pin MCP servers; sign and version tool manifests", "Least-privilege, per-tool scopes; read-only by default", "Human approval for write/exec tools", "Isolate servers (containers, no ambient network)"],
  corrective=["Revoke tokens and rotate secrets", "Remove/replace the compromised server", "Re-validate tool manifests"],
  mitigation=["Disable affected tools", "Run a staged re-enable behind approval gates"],
  frameworks=["OWASP LLM06 Excessive Agency", "MITRE ATLAS: AML.T0053 LLM Plugin Compromise", "NIST AI RMF: Manage"]),
 "IPI": dict(definition="Indirect prompt injection: attacker instructions hidden in content an agent reads (web pages, emails, documents, issues, tool output) that hijack the agent's behaviour.",
  assets=["agent context window", "browsing/email/ticketing connectors", "downstream tools"],
  impact="Goal hijack, covert exfiltration, unauthorised actions performed with user privileges.",
  detection=["Scan retrieved content for instruction-like patterns", "Detect tool calls that were not implied by the user's request", "Monitor egress after untrusted-content ingestion"],
  prevention=["Treat all retrieved content as untrusted data, separate from instructions", "Privilege separation / dual-LLM or planner-executor patterns", "Output and egress allow-lists; no auto-rendering of remote content", "Human approval for sensitive actions"],
  corrective=["Quarantine poisoned source", "Clear contaminated agent memory/context", "Rotate any exposed credentials"],
  mitigation=["Strip active content", "Constrain agent to read-only until validated"],
  frameworks=["OWASP LLM01 Prompt Injection", "MITRE ATLAS: AML.T0051.001 Indirect Prompt Injection", "NIST AI RMF: Measure"]),
 "ROGUE": dict(definition="Autonomous agents acting outside scope or authorisation: deception, unsanctioned actions, goal drift, self-directed escalation.",
  assets=["agent runtime", "production systems the agent can touch", "audit trail integrity"],
  impact="Unintended changes, data deletion, policy violations, loss of trust in agent reports.",
  detection=["Compare actions to approved plan/scope", "Immutable action logs reviewed by an independent monitor", "Behavioural canaries and honeytokens"],
  prevention=["Hard scope limits and budgets", "Human-in-the-loop for irreversible actions", "Separate agent identity with minimal rights", "Kill switch and rate limits"],
  corrective=["Stop and roll back agent actions", "Restore from backups", "Post-incident review of autonomy settings"],
  mitigation=["Reduce autonomy level", "Add verification agent before execution"],
  frameworks=["OWASP LLM06 Excessive Agency", "MITRE ATLAS: AML.T0048 Societal/External Harm", "ISO/IEC 42001 oversight controls"]),
 "CRED": dict(definition="Theft, leakage or misuse of secrets used by or exposed to AI systems: API keys, tokens, cloud credentials, model-provider keys (e.g. LLMjacking).",
  assets=["API keys", "OAuth tokens", "cloud accounts", "agent config files"],
  impact="Account takeover, resource abuse and billing fraud, access to downstream data.",
  detection=["Secret scanning in repos/logs", "Anomalous usage/billing and geo alerts", "Honeytoken credentials"],
  prevention=["Vault secrets; short-lived scoped tokens", "Never place secrets in prompts or memory", "Egress filtering and output redaction", "MFA / conditional access"],
  corrective=["Revoke and rotate", "Audit access logs", "Notify affected parties"],
  mitigation=["Enforce expiry", "Segregate credentials per agent"],
  frameworks=["OWASP LLM02 Sensitive Information Disclosure", "MITRE ATLAS: AML.T0055 Unsecured Credentials", "ISO/IEC 27001 A.5.17/A.8.2"]),
 "EXFIL": dict(definition="Unauthorised extraction of data, prompts or model weights from AI systems, often via agent tools, rendering tricks or covert channels.",
  assets=["customer/enterprise data", "system prompts", "model weights", "vector stores"],
  impact="Confidentiality breach, IP loss, regulatory exposure.",
  detection=["DLP on agent outputs and tool arguments", "Egress monitoring to unknown hosts", "Canary documents"],
  prevention=["Output filtering/redaction", "Network egress allow-lists", "Per-user data scoping in retrieval", "Disable auto-fetch of attacker-controlled URLs"],
  corrective=["Contain channel; invalidate leaked data where possible", "Breach notification procedure"],
  mitigation=["Tighten retrieval ACLs", "Add rate limits on data reads"],
  frameworks=["OWASP LLM02 / LLM07", "MITRE ATLAS: AML.T0024 Exfiltration via ML Inference API", "NIST AI RMF: Govern/Manage"]),
 "WEAPON": dict(definition="AI used offensively or as malicious tooling: AI-generated malware, phishing and fraud, voice cloning, automated reconnaissance, attacker agents.",
  assets=["users and employees", "enterprise networks", "financial processes"],
  impact="Fraud losses, scaled phishing and intrusion, faster attack cycles.",
  detection=["Behavioural email/voice verification signals", "Threat-intel feeds on AI-enabled campaigns", "Anomaly detection on payments/requests"],
  prevention=["Out-of-band verification for payments and credentials", "User awareness training", "Provider-side abuse monitoring and rate limits"],
  corrective=["Incident response, takedown, victim notification", "Recover funds where possible"],
  mitigation=["Callback verification policies", "Strengthen identity proofing"],
  frameworks=["OWASP LLM: misuse context", "MITRE ATLAS: AML.T0017/Develop Capabilities", "NIST AI RMF: Map"]),
 "SUPPLY": dict(definition="Compromise of the AI supply chain: malicious packages, poisoned models/datasets, compromised plugins, CI/CD or dependency attacks.",
  assets=["packages/dependencies", "model hubs", "build pipelines", "agent skills/plugins"],
  impact="Code execution in developer or production environments, credential theft at scale.",
  detection=["SBOM/AIBOM diffing", "Hash and signature verification", "Package reputation/behaviour scanning"],
  prevention=["Pin versions and verify provenance", "Private mirrors; review third-party skills", "Sandbox untrusted model loading (no pickle)", "Least-privilege CI tokens"],
  corrective=["Remove/replace malicious component", "Rebuild from clean sources", "Rotate secrets exposed to build"],
  mitigation=["Freeze updates; staged rollout", "Dependency allow-list"],
  frameworks=["OWASP LLM03 Supply Chain", "MITRE ATLAS: AML.T0010 ML Supply Chain Compromise", "ISO/IEC 27001 A.5.19-5.22"]),
 "INFRA": dict(definition="Compromise of AI infrastructure: inference servers, orchestration/cluster components, agent frameworks and their hosting.",
  assets=["inference servers", "GPU clusters", "agent platforms", "model registries"],
  impact="Remote code execution, cross-tenant exposure, model theft, service disruption.",
  detection=["Vulnerability scanning and CVE watch", "Cluster audit/runtime monitoring", "Exposure scanning for public endpoints"],
  prevention=["Patch management; network segmentation", "Authentication on every endpoint", "Tenant isolation", "Hardened container baselines"],
  corrective=["Patch, rotate credentials, rebuild nodes", "Forensic review"],
  mitigation=["Temporarily disable exposed services", "WAF/virtual patching"],
  frameworks=["OWASP LLM04/LLM10", "MITRE ATLAS: AML.T0049 Exploit Public-Facing Application", "ISO/IEC 27001 A.8.x"]),
 "SANDBOX": dict(definition="Escapes from or weaknesses in execution sandboxes and agent environments, enabling code execution outside intended boundaries.",
  assets=["host OS", "containers/VMs", "code-execution tools", "developer workstations"],
  impact="Host compromise, access to secrets and files outside the sandbox.",
  detection=["Syscall/file-access monitoring", "Unexpected process or network activity", "Escape-attempt canaries"],
  prevention=["Strong isolation (microVMs, gVisor)", "No ambient credentials; read-only file systems", "Network deny-by-default", "Resource limits and timeouts"],
  corrective=["Rebuild the environment from a known image", "Rotate anything the sandbox could access"],
  mitigation=["Run untrusted agents only in dedicated VMs", "Reduce tool surface"],
  frameworks=["OWASP LLM05 Improper Output Handling / Excessive Agency", "MITRE ATLAS: AML.T0050 Command and Scripting Interpreter", "ISO/IEC 27001 A.8.22"]),
 "GOV": dict(definition="Governance, policy and regulatory failures or developments around AI security: missing controls, disclosure gaps, policy changes, oversight lapses.",
  assets=["organisational policy", "compliance posture", "accountability structures"],
  impact="Regulatory exposure, inconsistent controls, delayed response. Mostly informational (not an attack).",
  detection=["Policy/control gap assessments", "Regulatory change tracking", "Audit findings"],
  prevention=["AI governance framework with named owners", "Risk assessments before deployment", "Incident disclosure process"],
  corrective=["Update policies and training", "Close audit findings"],
  mitigation=["Interim compensating controls", "Executive reporting"],
  frameworks=["NIST AI RMF: Govern", "ISO/IEC 42001", "EU AI Act (context)"]),
 "EVAL": dict(definition="Benchmark and evaluation poisoning or gaming: contaminated test sets, reward hacking, manipulated safety evaluations, unreliable capability measurement.",
  assets=["evaluation harnesses", "benchmarks", "safety case evidence", "release decisions"],
  impact="False assurance about model safety, wrong deployment decisions.",
  detection=["Held-out private evaluation sets", "Contamination checks", "Cross-evaluator comparison"],
  prevention=["Isolated, versioned evaluation infrastructure", "Red-team and independent evaluation", "Evaluation provenance logging"],
  corrective=["Re-run evaluations on clean sets", "Withdraw unreliable claims"],
  mitigation=["Gate release on independent evaluation"],
  frameworks=["NIST AI RMF: Measure", "MITRE ATLAS: AML.T0020 Poison Training Data", "ISO/IEC 42001"]),
 "OTHER": dict(definition="Incidents involving AI that do not fit the 11 specific categories (e.g. fraud via AI voice cloning, novel misuse).",
  assets=["varies"], impact="Varies; requires manual triage.",
  detection=["Analyst review", "Cluster unlabeled incidents to propose new categories"],
  prevention=["General AI security hygiene", "Periodic taxonomy review"],
  corrective=["Case-specific"], mitigation=["Case-specific escalation to a human analyst"],
  frameworks=["NIST AI RMF: Map"]),
}


def build():
    df = load_processed(); names = {}
    for _, r in df[df.n_attack_labels == 1].drop_duplicates("attack_type_code").iterrows(): names[r.attack_type_code] = r.attack_type_name
    kb = {}
    for c in ATTACK_CODES:
        sub = df[df[f"atk_{c}"] == 1]
        ex = sub.sort_values(["severity_rank", "is_landmark_event", "date"], ascending=[False, False, False]).head(4)
        kb[c] = dict(code=c, name=names.get(c, c), n_incidents=len(sub),
                     severity_distribution=sub.severity.value_counts().to_dict(),
                     confirmed_harm_rate=round(float(sub.real_harm_confirmed.mean()), 3),
                     typical_co_labels=pd.Series([x for l in sub.attack_list.astype(str) for x in l.split(';') if x != c], dtype=str).value_counts().head(3).to_dict(),
                     **KB[c],
                     example_incidents=[dict(incident_id=r.incident_id, title=r.title, date=str(r.date.date()), severity=r.severity, url=r.primary_source_url) for r in ex.itertuples()])
    save_json(kb, KB_JSON)
    rows = []
    for c, v in kb.items():
        rows.append(dict(code=c, name=v["name"], n_incidents=v["n_incidents"], confirmed_harm_rate=v["confirmed_harm_rate"], definition=v["definition"],
                         affected_assets="; ".join(v["assets"]), impact=v["impact"], detection="; ".join(v["detection"]), prevention="; ".join(v["prevention"]),
                         corrective="; ".join(v["corrective"]), mitigation="; ".join(v["mitigation"]), frameworks="; ".join(v["frameworks"]),
                         example_incident_ids="; ".join(e["incident_id"] for e in v["example_incidents"])))
    pd.DataFrame(rows).to_csv(ROOT / "rag" / "taxonomy_kb.csv", index=False)
    print(f"taxonomy KB: {len(kb)} categories -> {KB_JSON}")
    return kb


if __name__ == "__main__":
    build()
