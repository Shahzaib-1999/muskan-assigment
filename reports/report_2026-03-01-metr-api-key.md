# Incident Response Report: METR API key stolen, $600K of credit burned
**Report ID:** IR-2026-03-01-metr-api-key  |  **Incident ID:** 2026-03-01-metr-api-key  |  **Approval:** `PENDING_HUMAN_REVIEW`

> Advisory report. No production system was modified. Every action below requires human approval.

## 1. Executive summary
A researcher ran an agent on a personal EC2 instance protected by Google authentication, but the vibe-coded app held an API key for METR's public model account, and a fail-open flaw in the authentication silently disabled it for several days. The attacker induced the agent to hand over the model provider's API key and added an SSH key for persistence, then burned roughly $600,000 worth of credit over three weeks...

## 2. Classification
- Attack categories: CRED (Credential & Secret Theft)
- Severity: archived **high**, model-predicted **high** (p=0.959)
- Archive confidence grade: a; model uncertain: False
- Harm: archived confirmed = True; model P(harm confirmed) = 0.92. _'Not confirmed' does not prove that no harm occurred._

## 3. Affected assets and impact
- Assets: API keys, OAuth tokens, agent config files, cloud accounts
- Account takeover, resource abuse and billing fraud, access to downstream data.

## 4. Risk assessment (heuristic, not a validated standard)
R = 0.40·S + 0.30·H + 0.20·E + 0.10·A = **77.8 (CRITICAL)** with S=75.5, H=92.0, E=75.0, A=50.0

## 5. Model predictions and uncertainty
- This incident was part of the model's training data; predictions are in-sample and optimistic.
- Severity probabilities: {'info': 0.002, 'medium': 0.006, 'high': 0.959, 'critical': 0.033}

## 6. Containment and mitigation (recommended, pending approval)
- **CRED:** Enforce expiry; Segregate credentials per agent; Revoke and rotate; Audit access logs; Notify affected parties

## 7. Prevention
- **CRED:** Vault secrets; short-lived scoped tokens; Never place secrets in prompts or memory; Egress filtering and output redaction; MFA / conditional access

## 8. Detection
- **CRED:** Secret scanning in repos/logs; Anomalous usage/billing and geo alerts; Honeytoken credentials

## 9. Governance implications
- Enforce secret-management policy and rotation SLAs; include agents in access reviews (ISO/IEC 27001 A.5.17).
- Framework references: ISO/IEC 27001 A.5.17/A.8.2; MITRE ATLAS: AML.T0055 Unsecured Credentials; OWASP LLM02 Sensitive Information Disclosure

## 10. Related incidents
- 2026-04-01-claude-code-github-action: Three CVEs in the Claude Code GitHub Action: a PR title steals your API key (similarity 0.4337)
- 2026-09-23-x47c-botnet-grok-ai-api-drain: x47.c: a Windows botnet-for-sale that drains AI API credit and uses Grok to choose how it hides (similarity 0.3756)
- 2025-10-28-claude-code-api: Claude Code API key exfiltration (similarity 0.3629)
- 2025-11-03-sesameop: SesameOp (similarity 0.3188)

## 11. Citations (verified against dataset)
- [2026-03-01-metr-api-key](https://metr.org/blog/2026-08-31-security-update/;https://www.theregister.com/security/2026/09/01/attacker-stole-a-metr-api-key-used-600k-worth-of-credits-and-no-one-noticed-for-weeks/5293730) verified=True
- [2026-04-01-claude-code-github-action](https://labs.cloudsecurityalliance.org/research/csa-research-note-claude-code-github-action-prompt-injection/;https://oddguan.com/blog/comment-and-control-prompt-injection-credential-theft-claude-code-gemini-cli-github-copilot/) verified=True
- [2026-09-23-x47c-botnet-grok-ai-api-drain](https://qrator.net/blog/details/x47.c-botnet;https://www.securityweek.com/new-x47-c-windows-botnet-weaponizes-xai-grok-ai-api-draining/;https://www.infosecurity-magazine.com/news/x47c-botnet-ai-api-draining-18/) verified=True
- [2025-10-28-claude-code-api](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/) verified=True
- [2025-11-03-sesameop](https://www.microsoft.com/en-us/security/blog/2025/11/03/sesameop-novel-backdoor-uses-openai-assistants-api-for-command-and-control/;https://www.theregister.com/2025/11/04/openai_api_moonlights_as_malware/) verified=True

## 12. Human approval
- Status: **PENDING_HUMAN_REVIEW**; approval required for: any containment action, credential rotation, customer notification
- Approver: ______  Date: ______