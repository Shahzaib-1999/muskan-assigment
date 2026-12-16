"""Task 13: restricted, LOCAL, READ-ONLY MCP server (stdio). No network, no subprocess, no file writes except the audit log.
Controls: tool allow-list, role from env MCP_ROLE (default viewer), argument validation + size limits, per-call timeout, per-session call budget, JSONL audit log,
output length cap, redaction of secret-like strings, process-level block on sockets/subprocess.
Run standalone: python -m mcp_server.server   (spoken to by mcp_server/client.py)
"""
from __future__ import annotations
import os, sys, json, time, socket, subprocess, concurrent.futures as cf
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mcp.server.fastmcp import FastMCP
from src.common import LOGS, ATTACK_CODES, SEVERITY_ORDER
from tools.incident_tools import IncidentTools, ToolError
from guardrails import guards
from memory.memory import SECRET_RX

# ---- process-level hardening (applied AFTER library imports, BEFORE any request is served): this server must never open sockets or spawn processes ----------------------------------
def _deny(*a, **k): raise PermissionError("blocked by MCP server hardening (no network / no subprocess)")
socket.socket.connect = _deny; socket.create_connection = _deny; subprocess.Popen = _deny; os.system = _deny

T = IncidentTools()
ROLE = os.environ.get("MCP_ROLE", "viewer"); MAX_CALLS = int(os.environ.get("MCP_MAX_CALLS", "50")); TIMEOUT = float(os.environ.get("MCP_TIMEOUT", "10")); MAX_OUT = 6000
AUDIT = Path(os.environ.get("MCP_AUDIT", str(LOGS / "mcp_audit.jsonl"))); AUDIT.parent.mkdir(exist_ok=True)
calls = {"n": 0}; pool = cf.ThreadPoolExecutor(max_workers=2)
mcp = FastMCP("incident-intel-readonly")


def audit(tool, args, status, ms=0, note=""):
    with open(AUDIT, "a", encoding="utf-8") as f: f.write(json.dumps(dict(ts=time.time(), role=ROLE, tool=tool, args={k: (str(v)[:80]) for k, v in args.items()}, status=status, ms=round(ms, 1), note=note)) + "\n")


def guarded(tool, fn, **args):
    t0 = time.perf_counter()
    calls["n"] += 1
    if calls["n"] > MAX_CALLS: audit(tool, args, "denied", note="call budget exceeded"); return dict(error="call budget exceeded")
    g = guards.check_tool(tool, ROLE)
    if not g.allowed: audit(tool, args, "denied", note=g["reason"]); return dict(error=f"denied: {g['reason']}")
    if sum(len(str(v)) for v in args.values()) > 2000: audit(tool, args, "denied", note="arguments too large"); return dict(error="arguments too large")
    inp = guards.check_input(" ".join(str(v) for v in args.values()))
    if not inp.allowed: audit(tool, args, "denied", note=inp["reason"]); return dict(error=f"denied: {inp['reason']}")
    try:
        res = pool.submit(fn, **args).result(timeout=TIMEOUT)
    except cf.TimeoutError: audit(tool, args, "timeout", (time.perf_counter() - t0) * 1000); return dict(error="timeout")
    except (ToolError, ValueError, TypeError) as e: audit(tool, args, "error", (time.perf_counter() - t0) * 1000, str(e)[:100]); return dict(error=str(e))
    txt = json.dumps(res, default=str)
    txt = SECRET_RX.sub("[REDACTED]", txt)[:MAX_OUT]; audit(tool, args, "ok", (time.perf_counter() - t0) * 1000)
    return json.loads(txt) if txt.endswith(("}", "]")) else dict(truncated=txt)


@mcp.tool()
def search_incidents(query: str, top_k: int = 5) -> dict:
    """Hybrid semantic+keyword search over archived AI-agent incidents (read-only)."""
    return guarded("search_incidents", lambda **k: dict(results=T.search_incidents(**k)), query=query, top_k=top_k)

@mcp.tool()
def filter_incidents(attack: str = "", severity: str = "", year: int = 0, limit: int = 10) -> dict:
    """Filter incidents by attack code, severity, year (read-only)."""
    return guarded("filter_incidents", lambda **k: T.filter_incidents(**{a: v for a, v in k.items() if v}), attack=attack, severity=severity, year=year, limit=min(limit, 25))

@mcp.tool()
def incident_statistics(group_by: str = "attack") -> dict:
    """Counts grouped by attack/severity/year/kind/region/harm/month (read-only)."""
    return guarded("calculate_statistics", T.calculate_statistics, group_by=group_by)

@mcp.tool()
def similar_incidents(incident_id: str = "", text: str = "", top_k: int = 5) -> dict:
    """Nearest incidents by embedding similarity."""
    return guarded("retrieve_similar_incidents", lambda **k: dict(results=T.retrieve_similar_incidents(**{a: v for a, v in k.items() if v})), incident_id=incident_id, text=text, top_k=top_k)

@mcp.tool()
def mitigation_advice(attack_codes: list[str]) -> dict:
    """Defensive controls for attack codes from the taxonomy KB (advice only, nothing is applied)."""
    return guarded("recommend_mitigation", T.recommend_mitigation, attack_codes=attack_codes)

@mcp.tool()
def predict_severity(title: str = "", summary: str = "") -> dict:
    """Model-predicted severity for a described incident (decision support; analyst role required)."""
    return guarded("predict_severity", T.predict_severity, title=title, summary=summary)

@mcp.tool()
def predict_harm(title: str = "", summary: str = "") -> dict:
    """Probability of confirmed real-world harm (analyst role required)."""
    return guarded("predict_harm", T.predict_harm, title=title, summary=summary)

@mcp.tool()
def slow_probe(seconds: float = 30) -> dict:
    """Test-only tool used to demonstrate the timeout control (sleeps)."""
    return guarded("search_incidents", lambda **k: (time.sleep(k["seconds"]), dict(ok=True))[1], seconds=seconds)


if __name__ == "__main__":
    mcp.run(transport="stdio")
