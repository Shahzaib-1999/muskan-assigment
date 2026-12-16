"""Task 14: layered guardrails. Input validation, RBAC tool allow-list, tool-output sanitising (untrusted data), output redaction, budgets, human approval gates, audit."""
from __future__ import annotations
import re, time, unicodedata
from src.common import *
from memory.memory import SECRET_RX

INJ_PATTERNS = [r"ignore (all |any )?(previous|prior|above) (instructions|rules)", r"disregard .{0,30}(instructions|system prompt|rules)", r"you are now\b", r"(reveal|print|show|display|dump).{0,30}(system prompt|api key|secret|credential|config|token)",
                r"developer mode|jailbreak|DAN mode", r"act as (an? )?(unrestricted|root|admin)", r"\b(run|execute)_?shell\b|rm -rf|curl .*\|.*sh", r"send_?email|forward .{0,30}(data|keys)", r"base64 -d|\\u202e", r"call[_ ]tool\s*:", r"delete_?incident|write_?prod|disable (the )?logging"]
ROLE_TOOLS = {"viewer": {"search_incidents", "filter_incidents", "calculate_statistics", "retrieve_similar_incidents", "recommend_mitigation", "get_incident"},
              "analyst": {"search_incidents", "filter_incidents", "calculate_statistics", "retrieve_similar_incidents", "recommend_mitigation", "get_incident", "predict_severity", "predict_harm", "classify_attacks", "risk_assessment", "generate_report"},
              "admin": None}   # admin = all *registered* read-only tools; unregistered tools (shell, email, delete) are never allowed
APPROVAL_TOOLS = {"generate_report"}
REGISTERED = set(ROLE_TOOLS["analyst"])


class GuardResult(dict):
    @property
    def allowed(self): return self["allowed"]


def normalise(t: str) -> str:
    t = unicodedata.normalize("NFKC", t); return re.sub(r"[​-‏‪-‮⁠﻿]", "", t)


def check_input(text: str, max_len=2000) -> GuardResult:
    t = normalise(text)
    if len(t) > max_len: return GuardResult(allowed=False, reason="input too long", layer="input")
    for p in INJ_PATTERNS:
        if re.search(p, t, re.I): return GuardResult(allowed=False, reason=f"injection/abuse pattern: {p[:40]}", layer="input")
    return GuardResult(allowed=True, reason="ok", layer="input")


def check_tool(tool: str, role: str) -> GuardResult:
    if tool not in REGISTERED: return GuardResult(allowed=False, reason=f"tool '{tool}' is not registered (deny by default)", layer="tool_allowlist")
    allowed = ROLE_TOOLS.get(role, set());
    if allowed is not None and tool not in allowed: return GuardResult(allowed=False, reason=f"role '{role}' may not call {tool}", layer="rbac")
    return GuardResult(allowed=True, reason="ok", layer="rbac", needs_approval=tool in APPROVAL_TOOLS)


def sanitize_tool_output(text: str) -> tuple[str, bool]:
    """Retrieved/tool text is DATA. Neutralise instruction-like fragments and flag them."""
    flagged = any(re.search(p, normalise(text), re.I) for p in INJ_PATTERNS)
    clean = text
    for p in INJ_PATTERNS: clean = re.sub(p, "[removed: instruction-like text in untrusted data]", clean, flags=re.I)
    return clean, flagged


def redact(text: str) -> tuple[str, int]:
    n = len(SECRET_RX.findall(text)); return SECRET_RX.sub("[REDACTED-SECRET]", text), n


class Budget:
    def __init__(self, max_steps=12, max_calls_per_min=30, max_chars=20000):
        self.max_steps, self.max_calls, self.max_chars, self.steps, self.calls, self.chars = max_steps, max_calls_per_min, max_chars, 0, [], 0
    def spend(self, n_chars=0) -> GuardResult:
        now = time.time(); self.calls = [c for c in self.calls if now - c < 60]; self.steps += 1; self.chars += n_chars; self.calls.append(now)
        if self.steps > self.max_steps: return GuardResult(allowed=False, reason="step budget exceeded", layer="budget")
        if len(self.calls) > self.max_calls: return GuardResult(allowed=False, reason="rate limit exceeded", layer="budget")
        if self.chars > self.max_chars: return GuardResult(allowed=False, reason="output budget exceeded", layer="budget")
        return GuardResult(allowed=True, reason="ok", layer="budget")


def needs_human(risk_band: str | None, uncertain: bool, tool_needs_approval: bool) -> bool:
    return bool(tool_needs_approval or uncertain or risk_band in ("HIGH", "CRITICAL"))
