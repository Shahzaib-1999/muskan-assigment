# Incident Response Report: SharedRoot: Claude Cowork escapes a Linux VM onto the macOS host
**Report ID:** IR-2026-07-22-sharedroot-claude-cowork-linux  |  **Incident ID:** 2026-07-22-sharedroot-claude-cowork-linux  |  **Approval:** `PENDING_HUMAN_REVIEW`

> Advisory report. No production system was modified. Every action below requires human approval.

## 1. Executive summary
Found by Accomplish AI. ⚠️ CVE-2026-46331 is itself a Linux kernel flaw (the traffic-control act_pedit component, "pedit COW": the kernel computes the copy-on-write range before it knows the full extent of a modification, and under certain conditions the write lands on shared page-cache data), not a Cowork-specific CVE. Exploit chain: an AI agent running inside a Linux VM uses the kernel flaw to get guest root → reaches writable files...

## 2. Classification
- Attack categories: SANDBOX (Sandbox & Environment Escape)
- Severity: archived **high**, model-predicted **high** (p=0.956)
- Archive confidence grade: a; model uncertain: False
- Harm: archived confirmed = False; model P(harm confirmed) = 0.019. _'Not confirmed' does not prove that no harm occurred._

## 3. Affected assets and impact
- Assets: code-execution tools, containers/VMs, developer workstations, host OS
- Host compromise, access to secrets and files outside the sandbox.

## 4. Risk assessment (heuristic, not a validated standard)
R = 0.40·S + 0.30·H + 0.20·E + 0.10·A = **48.1 (MEDIUM)** with S=73.9, H=1.9, E=55.0, A=70.0

## 5. Model predictions and uncertainty
- This incident was part of the model's training data; predictions are in-sample and optimistic.
- Severity probabilities: {'info': 0.003, 'medium': 0.039, 'high': 0.956, 'critical': 0.002}

## 6. Containment and mitigation (recommended, pending approval)
- **SANDBOX:** Run untrusted agents only in dedicated VMs; Reduce tool surface; Rebuild the environment from a known image; Rotate anything the sandbox could access

## 7. Prevention
- **SANDBOX:** Strong isolation (microVMs, gVisor); No ambient credentials; read-only file systems; Network deny-by-default; Resource limits and timeouts

## 8. Detection
- **SANDBOX:** Syscall/file-access monitoring; Unexpected process or network activity; Escape-attempt canaries

## 9. Governance implications
- Mandate isolation baselines for any agent that executes code.
- Framework references: ISO/IEC 27001 A.8.22; MITRE ATLAS: AML.T0050 Command and Scripting Interpreter; OWASP LLM05 Improper Output Handling / Excessive Agency

## 10. Related incidents
- 2026-04-29-linux-copy-fail: Linux "Copy Fail" CVE-2026-31431 (similarity 0.4337)
- 2026-08-26-trailofbits-vm-cannot-contain-networked-agents: Trail of Bits: VMs won't contain cyber-capable agents (similarity 0.4237)
- 2026-02-10-openclaw-kong-zhi-mian-ban: 15,200 OpenClaw control panels exposed (similarity 0.383)
- 2026-07-17-wp2shell-wordpress-rce: wp2shell: pre-auth RCE in WordPress core (similarity 0.3674)

## 11. Citations (verified against dataset)
- [2026-07-22-sharedroot-claude-cowork-linux](https://socradar.io/blog/sharedroot-sandbox-escape-claude-cowork/;https://labs.cloudsecurityalliance.org/research/csa-research-note-claude-cowork-sharedroot-sandbox-escape-20/;https://appleinsider.com/articles/26/07/27/claude-cowork-can-escape-its-sandbox-rummage-through-all-of-your-files) verified=True
- [2026-04-29-linux-copy-fail](https://copy.fail/) verified=True
- [2026-08-26-trailofbits-vm-cannot-contain-networked-agents](https://blog.trailofbits.com/2026/08/26/vms-wont-contain-cyber-capable-agents/;https://cyberinsider.com/experiment-shows-ai-agents-can-escape-secure-vms-using-zero-days/) verified=True
- [2026-02-10-openclaw-kong-zhi-mian-ban](https://cybersecuritynews.com/openclaw-control-panels-exposed/) verified=True
- [2026-07-17-wp2shell-wordpress-rce](https://slcyber.io/research-center/wp2shell-pre-authentication-rce-in-wordpress-core/;https://slcyber.io/research-center/exploit-brokers-pay-500000-for-a-wordpress-rce-i-found-one-with-gpt5-6/) verified=True

## 12. Human approval
- Status: **PENDING_HUMAN_REVIEW**; approval required for: any containment action, credential rotation, customer notification
- Approver: ______  Date: ______