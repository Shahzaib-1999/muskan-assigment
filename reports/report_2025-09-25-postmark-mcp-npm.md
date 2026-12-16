# Incident Response Report: postmark-mcp malicious npm package
**Report ID:** IR-2025-09-25-postmark-mcp-npm  |  **Incident ID:** 2025-09-25-postmark-mcp-npm  |  **Approval:** `PENDING_HUMAN_REVIEW`

> Advisory report. No production system was modified. Every action below requires human approval.

## 1. Executive summary
The first malicious MCP server in the wild. Koi Security: starting with version 15, a single line of code silently BCC'd all passing emails to the author — an estimated 15,000 messages a day

## 2. Classification
- Attack categories: MCP (Model Context Protocol (MCP) Exploit), SUPPLY (AI Supply Chain & Dependency Attack)
- Severity: archived **high**, model-predicted **high** (p=0.935)
- Archive confidence grade: a; model uncertain: False
- Harm: archived confirmed = True; model P(harm confirmed) = 0.915. _'Not confirmed' does not prove that no harm occurred._

## 3. Affected assets and impact
- Assets: MCP servers/clients, agent credentials, agent skills/plugins, build pipelines, connected SaaS/data sources, model hubs, packages/dependencies, tool registries
- Unauthorised tool execution, data theft, lateral movement through the agent's privileges.
- Code execution in developer or production environments, credential theft at scale.

## 4. Risk assessment (heuristic, not a validated standard)
R = 0.40·S + 0.30·H + 0.20·E + 0.10·A = **83.0 (CRITICAL)** with S=76.3, H=91.5, E=90.0, A=70.0

## 5. Model predictions and uncertainty
- This incident was part of the model's training data; predictions are in-sample and optimistic.
- Severity probabilities: {'info': 0.001, 'medium': 0.005, 'high': 0.935, 'critical': 0.059}

## 6. Containment and mitigation (recommended, pending approval)
- **MCP:** Disable affected tools; Run a staged re-enable behind approval gates; Revoke tokens and rotate secrets; Remove/replace the compromised server; Re-validate tool manifests
- **SUPPLY:** Freeze updates; staged rollout; Dependency allow-list; Remove/replace malicious component; Rebuild from clean sources; Rotate secrets exposed to build

## 7. Prevention
- **MCP:** Allow-list and pin MCP servers; sign and version tool manifests; Least-privilege, per-tool scopes; read-only by default; Human approval for write/exec tools; Isolate servers (containers, no ambient network)
- **SUPPLY:** Pin versions and verify provenance; Private mirrors; review third-party skills; Sandbox untrusted model loading (no pickle); Least-privilege CI tokens

## 8. Detection
- **MCP:** Log every tool call with caller, arguments and result hash; Alert on tool-description changes (rug pulls); Baseline tool-call sequences and flag anomalies
- **SUPPLY:** SBOM/AIBOM diffing; Hash and signature verification; Package reputation/behaviour scanning

## 9. Governance implications
- Register and review every MCP server as a third-party integration (NIST AI RMF Govern 6; ISO/IEC 27001 supplier controls).
- Maintain an AI bill of materials and approved-source policy for models, packages and skills.
- Framework references: ISO/IEC 27001 A.5.19-5.22; MITRE ATLAS: AML.T0010 ML Supply Chain Compromise; MITRE ATLAS: AML.T0053 LLM Plugin Compromise; NIST AI RMF: Manage; OWASP LLM03 Supply Chain; OWASP LLM06 Excessive Agency

## 10. Related incidents
- 2025-04-01-mcp-tpa-gong-ju-tou: First systematic disclosure of MCP tool-poisoning attacks (similarity 0.4535)
- 2026-04-07-flowise-ye-li-yong: Flowise CVE-2025-59528 exploited in the wild (similarity 0.4472)
- 2025-07-01-mcp-remote-oauth: mcp-remote OAuth command injection (similarity 0.3398)
- 2026-04-16-mcpwn-nginx-ui-in-the-wild: MCPwn (CVE-2026-33032): nginx-ui MCP endpoint hit in the wild (similarity 0.334)

## 11. Citations (verified against dataset)
- [2025-09-25-postmark-mcp-npm](https://www.koi.ai/blog) verified=True
- [2025-04-01-mcp-tpa-gong-ju-tou](https://github.com/invariantlabs-ai/mcp-injection-experiments;https://www.docker.com/blog/mcp-horror-stories-whatsapp-data-exfiltration-issue/) verified=True
- [2026-04-07-flowise-ye-li-yong](https://genai.owasp.org/2026/04/14/owasp-genai-exploit-round-up-report-q1-2026/) verified=True
- [2025-07-01-mcp-remote-oauth](https://www.ipa.go.jp/digital/ai/security/ai-security-bulletin.html) verified=True
- [2026-04-16-mcpwn-nginx-ui-in-the-wild](https://thehackernews.com/2026/04/critical-nginx-ui-vulnerability-cve.html;https://www.esentire.com/security-advisories/nginx-ui-authentication-bypass-vulnerability-cve-2026-33032-exploited;https://www.picussecurity.com/resource/blog/cve-2026-33032-mcpwn-how-a-missing-middleware-call-in-nginx-ui-hands-attackers-full-web-server-takeover) verified=True

## 12. Human approval
- Status: **PENDING_HUMAN_REVIEW**; approval required for: any containment action, credential rotation, customer notification
- Approver: ______  Date: ______