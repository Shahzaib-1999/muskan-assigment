# Incident Response Report: EchoLeak (CVE-2025-32711)
**Report ID:** IR-2025-06-11-echoleak  |  **Incident ID:** 2025-06-11-echoleak  |  **Approval:** `PENDING_HUMAN_REVIEW`

> Advisory report. No production system was modified. Every action below requires human approval.

## 1. Executive summary
Disclosed by Aim Security. The first zero-click AI agent vulnerability, CVSS 9.3. A single email could make M365 Copilot carry OneDrive/SharePoint/Teams data out; it used reference-style Markdown image links to bypass link sanitization. Introduced the attack paradigm "LLM Scope Violation" (untrusted input treated as trusted instructions). The first "no user action required" AI CVE from Microsoft, fixed server-side, with no known in-the-wild exploitation

## 2. Classification
- Attack categories: IPI (Indirect Prompt Injection (IPI)), EXFIL (Unauthorized Data & Model Exfiltration)
- Severity: archived **high**, model-predicted **high** (p=0.973)
- Archive confidence grade: a; model uncertain: False
- Harm: archived confirmed = False; model P(harm confirmed) = 0.017. _'Not confirmed' does not prove that no harm occurred._

## 3. Affected assets and impact
- Assets: agent context window, browsing/email/ticketing connectors, customer/enterprise data, downstream tools, model weights, system prompts, vector stores
- Goal hijack, covert exfiltration, unauthorised actions performed with user privileges.
- Confidentiality breach, IP loss, regulatory exposure.

## 4. Risk assessment (heuristic, not a validated standard)
R = 0.40·S + 0.30·H + 0.20·E + 0.10·A = **56.9 (HIGH)** with S=74.6, H=1.7, E=95.0, A=75.0

## 5. Model predictions and uncertainty
- This incident was part of the model's training data; predictions are in-sample and optimistic.
- Severity probabilities: {'info': 0.005, 'medium': 0.012, 'high': 0.973, 'critical': 0.01}

## 6. Containment and mitigation (recommended, pending approval)
- **IPI:** Strip active content; Constrain agent to read-only until validated; Quarantine poisoned source; Clear contaminated agent memory/context; Rotate any exposed credentials
- **EXFIL:** Tighten retrieval ACLs; Add rate limits on data reads; Contain channel; invalidate leaked data where possible; Breach notification procedure

## 7. Prevention
- **IPI:** Treat all retrieved content as untrusted data, separate from instructions; Privilege separation / dual-LLM or planner-executor patterns; Output and egress allow-lists; no auto-rendering of remote content; Human approval for sensitive actions
- **EXFIL:** Output filtering/redaction; Network egress allow-lists; Per-user data scoping in retrieval; Disable auto-fetch of attacker-controlled URLs

## 8. Detection
- **IPI:** Scan retrieved content for instruction-like patterns; Detect tool calls that were not implied by the user's request; Monitor egress after untrusted-content ingestion
- **EXFIL:** DLP on agent outputs and tool arguments; Egress monitoring to unknown hosts; Canary documents

## 9. Governance implications
- Treat retrieved content as untrusted input; require documented risk acceptance for agents with write/egress rights (OWASP LLM01).
- Classify data reachable by agents; apply DLP and breach-notification procedures.
- Framework references: MITRE ATLAS: AML.T0024 Exfiltration via ML Inference API; MITRE ATLAS: AML.T0051.001 Indirect Prompt Injection; NIST AI RMF: Govern/Manage; NIST AI RMF: Measure; OWASP LLM01 Prompt Injection; OWASP LLM02 / LLM07

## 10. Related incidents
- 2025-08-01-cursor-curxecute: Cursor CurXecute (CVE-2025-54135) (similarity 0.555)
- 2026-06-15-searchleak: SearchLeak (CVE-2026-42824) (similarity 0.5456)
- 2026-09-17-plugin4shell-coding-agents: Plugin4Shell: a zero-click RCE chain hits four AI coding agents (similarity 0.3765)
- 2026-08-18-cosnitch: CoSnitch (CVE-2026-24301) (similarity 0.3553)

## 11. Citations (verified against dataset)
- [2025-06-11-echoleak](https://thehackernews.com/2025/06/zero-click-ai-vulnerability-exposes.html;https://www.businesswire.com/news/home/20250611349150/en) verified=True
- [2025-08-01-cursor-curxecute](https://www.tenable.com/blog/faq-cve-2025-54135-cve-2025-54136-vulnerabilities-in-cursor-curxecute-mcpoison) verified=True
- [2026-06-15-searchleak](https://www.varonis.com/blog/searchleak;https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-42824) verified=True
- [2026-09-17-plugin4shell-coding-agents](https://www.theregister.com/security/2026/09/17/ai-coding-agents-0-click-rce-flaw-could-hand-attackers-keys-to-the-kingdom/5297335;https://www.helpnetsecurity.com/2026/09/18/plugin4shell-ai-coding-agents-vulnerability/;https://cybersecuritynews.com/plugin4shell-zero-click-rce/) verified=True
- [2026-08-18-cosnitch](https://www.varonis.com/blog/cosnitch;https://thehackernews.com/2026/08/microsoft-copilot-personal-flaws-could.html) verified=True

## 12. Human approval
- Status: **PENDING_HUMAN_REVIEW**; approval required for: any containment action, credential rotation, customer notification
- Approver: ______  Date: ______