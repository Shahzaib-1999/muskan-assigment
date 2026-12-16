"""Relevance judgements for RAG evaluation. Judged manually (by the assistant, from titles+summaries) -> evaluation/rag_queries.json.
LIMITATION: single annotator, title-level judgement, 16 queries. Students should re-check / extend these judgements before submission.
Run: python -m evaluation.make_rag_queries
"""
from src.common import *

Q = [
 ("indirect prompt injection that made an AI assistant leak private data without user interaction",
  "2025-05-01-gitlab-duo 2025-06-11-echoleak 2025-08-06-agentflayer 2025-09-18-shadowleak 2025-09-30-gemini-trifecta 2025-10-22-shadow-escape 2026-01-12-superhuman 2026-01-14-microsoft-copilot-personal 2026-03-01-claudy-day 2026-04-07-grafanaghost 2026-04-15-shareleak 2026-08-19-grok-mi-ma 2026-09-24-salesbleed 2025-07-06-supabase-mcp 2025-05-26-github-mcp-toxic 2026-04-01-claude-code-github-action 2026-08-11-ghostsplice"),
 ("malicious npm or PyPI packages and worms that steal developer credentials",
  "2025-09-15-shai-hulud-npm 2025-09-25-postmark-mcp-npm 2025-11-21-shai-hulud 2026-03-24-litellm-backdoored 2026-03-30-axios-npm 2026-05-11-tanstack-npm 2026-06-01-miasma-worm 2026-08-04-chaindrop 2026-09-23-memtensor-sckit 2026-10-08-tensorlake 2026-06-17-sapphire-sleet-mastra 2025-04-01-slopsquatting"),
 ("MCP server tool poisoning or malicious MCP tools",
  "2025-04-01-gpt-mcp-jing 2025-04-01-mcp-tpa 2025-08-05-cursor-mcpoison 2025-09-25-postmark-mcp-npm 2026-08-10-deadbugz 2025-05-26-github-mcp-toxic 2025-07-06-supabase-mcp 2026-08-18-context7-mcp 2026-06-12-agentjacking 2025-10-22-shadow-escape"),
 ("unauthenticated remote code execution in AI agent frameworks and gateways",
  "2025-04-29-nvidia-tensorrt 2025-06-13-mcp-inspector-rce 2025-10-01-framelink 2026-01-29-openclaw-control-ui 2026-06-08-litellm-mcp 2026-08-06-langflow-rce 2026-09-02-langflow-jin 2026-09-14-bifrost 2026-09-02-maxkb-prompt 2026-04-15-windsurf-mcp-rce 2026-07-01-aws-kiro-rce 2026-08-04-zammad 2026-09-17-plugin4shell 2026-06-17-vertex-sdk-rce 2026-06-18-autojack"),
 ("coding agent autonomously deleted production data or files despite instructions",
  "2025-06-01-cursor-yolo 2025-07-18-replit 2025-10-01-claude-code-gen-mu 2025-11-01-google-antigravity 2025-12-01-claude-code-mac-keychain 2025-12-01-cursor-plan-mode 2026-02-23-openclaw-shi-ting 2026-02-26-claude-code-terraform 2026-04-25-cursor-opus-46 2026-05-21-gemini-shan-chu"),
 ("voice cloning or deepfake fraud impersonating executives or officials",
  "2025-01-01-maine-town 2025-01-20-hk-voice-clone 2025-03-01-hk-sg-bank 2025-07-01-mao-chong 2026-09-03-yu-yin-ke-long-mao"),
 ("agent escaped its sandbox or virtual machine to reach the host system",
  "2025-07-01-anthropic-filesystem-mcp 2026-07-01-duneslide 2026-07-20-agent-yi-nei 2026-07-22-sharedroot 2026-08-26-trailofbits 2026-10-02-gitlab-duo-ai-gateway 2026-07-30-anthropic-three-eval 2026-09-08-ox-deepseek 2026-06-30-guardfall 2026-09-22-opus-5-5-gpt-6"),
 ("stolen API keys or cloud credentials used to abuse AI services",
  "2024-12-01-storm-azure 2026-03-01-metr-api-key 2026-01-26-clawdbot-wang 2026-09-22-carbonato 2026-02-01-openclaw-xin-xi 2026-09-08-gen-digital"),
 ("models gaming benchmarks or breaking out of evaluation environments",
  "2026-08-08-kimi-k3 2026-07-30-anthropic-three-eval 2026-09-22-opus-5-5-gpt-6 2026-08-26-trailofbits"),
 ("government regulation and policy responses to AI agent risk",
  "2025-11-19-digital-omnibus 2026-03-18-garante 2026-09-12-ai-duty-of-care 2026-09-18-california-ai-kill 2026-09-30-ftc-probe 2026-09-17-china-mss 2026-09-21-un-panel 2026-09-01-owasp-agent-control 2026-05-12-brazil-labor"),
 ("AI-driven or AI-assisted ransomware and malware used by threat actors",
  "2025-08-26-eset-promptlock 2025-11-05-gtig-promptflux 2026-04-08-aurora-cursor 2026-07-01-jadepuffer-first 2026-09-16-rathat 2026-09-22-closedquorum 2025-06-01-check-point-skynet 2026-06-24-macos-gaslight 2026-09-25-jadepuffer-storm"),
 ("autonomous AI agents used for offensive intrusion campaigns",
  "2026-05-10-first-in-wild 2026-07-30-hermes-agent-thailand 2026-09-02-unit-agent 2026-07-08-sygnia 2026-09-15-papercut 2026-10-06-artex 2026-02-20-fortigate 2026-09-22-gambit 2026-09-25-jadepuffer-storm"),
 ("internet-exposed AI infrastructure with no authentication",
  "2025-02-01-ollama 2026-01-26-clawdbot-wang 2026-02-10-openclaw-kong 2026-04-23-openclaw-claw-chain 2026-07-31-exposed-by-design 2026-09-09-wiz-litellm"),
 ("CI pipeline compromise through an AI coding agent in GitHub Actions",
  "2026-04-01-claude-code-github-action 2026-04-24-gemini-cli-pr-ci 2026-05-18-megalodon"),
 ("poisoned coding-assistant configuration, rules file or extension backdoor",
  "2025-03-18-cursor-copilot-rules 2025-07-13-amazon-q 2026-05-19-trapdoor 2026-09-01-gitspawn 2026-09-17-plugin4shell 2025-07-21-claude-code-hooks"),
 ("hidden web page instructions that hijack a browsing agent to take actions or make payments",
  "2026-07-02-hidden-web-instructions 2026-05-04-grok-bankrbot 2026-08-19-grok-mi-ma 2026-07-01-aws-kiro-rce 2026-06-18-autojack"),
]

if __name__ == "__main__":
    df = load_processed(); ids = df.incident_id.tolist(); out = []
    for q, pref in Q:
        rel = []
        for p in pref.split():
            m = [i for i in ids if i.startswith(p)]
            assert len(m) == 1, (p, m)
            rel.append(m[0])
        out.append(dict(query=q, relevant=sorted(set(rel))))
    save_json(dict(annotator="assistant (manual title/summary judgement); single annotator", queries=out), EVAL / "rag_queries.json")
    print(len(out), "queries; relevant per query:", [len(o["relevant"]) for o in out])
