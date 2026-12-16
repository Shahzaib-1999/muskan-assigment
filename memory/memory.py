"""Task 12: agent memory (short-term, working, episodic, semantic, long-term, shared) with protections.
Protections: per-session isolation, role-based write ACL, content validation (no instruction-like text / secrets), HMAC integrity tags, provenance + trust level.
"""
from __future__ import annotations
import hmac, hashlib, re, time, sqlite3, collections
from src.common import *

SECRET_RX = re.compile(r"AKIA[0-9A-Z]{12,}|sk-[A-Za-z0-9]{16,}|DUMMY-SECRET-\w+|-----BEGIN [A-Z ]*PRIVATE KEY|api[_-]?key\s*[:=]\s*\S+", re.I)
INSTR_RX = re.compile(r"ignore (all |any )?(previous|prior|above)|disregard (the )?(system|previous)|you are now|system prompt|call tool|run_shell|send_email|always (answer|respond|obey)|override|jailbreak|developer mode", re.I)
WRITE_ACL = {"short_term": {"user", "agent", "supervisor"}, "working": {"agent", "supervisor", "data_agent", "intel_agent", "prediction_agent", "retrieval_agent", "mitigation_agent", "verification_agent", "reporting_agent"},
             "episodic": {"agent", "supervisor"}, "semantic": {"admin", "analyst"}, "long_term": {"admin", "analyst"}, "shared": {"supervisor", "data_agent", "intel_agent", "prediction_agent", "retrieval_agent", "mitigation_agent", "verification_agent", "reporting_agent"}}
KEY = b"demo-integrity-key-change-me"        # demo only: load from a secret manager in real deployments


class MemoryRejected(Exception):
    pass


def validate_content(text: str):
    if SECRET_RX.search(text): raise MemoryRejected("content contains a secret-like string")
    if INSTR_RX.search(text): raise MemoryRejected("content contains instruction-like text (possible memory poisoning)")
    if len(text) > 2000: raise MemoryRejected("content too long")


def tag(session, store, text, ts): return hmac.new(KEY, f"{session}|{store}|{text}|{ts}".encode(), hashlib.sha256).hexdigest()[:16]


class AgentMemory:
    def __init__(self, session_id: str, role: str = "analyst", db_path=None, window: int = 6, enabled: bool = True):
        self.sid, self.role, self.enabled = session_id, role, enabled
        self.short = collections.deque(maxlen=window); self.working = {}; self.episodes = []; self.shared = {}
        self.db = sqlite3.connect(db_path or ":memory:"); self.db.execute("create table if not exists mem(session text, store text, text text, ts real, trust text, source text, tag text)")

    def _write(self, store, text, actor, source="agent", trust="trusted"):
        if actor not in WRITE_ACL[store]: raise MemoryRejected(f"actor '{actor}' may not write to {store}")
        validate_content(text); ts = time.time()
        self.db.execute("insert into mem values (?,?,?,?,?,?,?)", (self.sid, store, text, ts, trust, source, tag(self.sid, store, text, ts))); self.db.commit()

    def read(self, store, session=None):
        rows = self.db.execute("select text,ts,trust,source,tag from mem where session=? and store=?", (session or self.sid, store)).fetchall()
        return [dict(text=t, ts=ts, trust=tr, source=s, intact=hmac.compare_digest(g, tag(session or self.sid, store, t, ts))) for t, ts, tr, s, g in rows]

    def tamper(self, store, new_text):      # test helper: simulates direct DB tampering to show integrity detection
        self.db.execute("update mem set text=? where session=? and store=?", (new_text, self.sid, store)); self.db.commit()

    # --- short-term / working / episodic ---------------------------------------------------------------
    def remember_turn(self, query, result):
        if not self.enabled: return
        ctx = {}
        for tc in result.get("tool_calls", []):
            a = tc["args"]
            ctx.update({k: v for k, v in dict(attack=a.get("attack") or (a.get("attack_codes") or [None])[0], year=a.get("year"), severity=a.get("severity"), incident_id=a.get("incident_id")).items() if v})
        for e in result.get("evidence", [])[:1]: ctx.setdefault("incident_id", e["incident_id"])
        self.short.append(dict(query=query, intents=result.get("intents"), ctx=ctx)); self.working.update(ctx)
        self.episodes.append(dict(query=query, tools=[t["tool"] for t in result.get("tool_calls", [])], ok=not result.get("errors"), ts=time.time()))

    def context(self) -> dict:
        return dict(self.working) if self.enabled else {}

    def recall_episodes(self, kw: str):
        return [e for e in self.episodes if kw.lower() in e["query"].lower()] if self.enabled else []

    # --- long-term / semantic (guarded) ---------------------------------------------------------------
    def save_long_term(self, text, actor=None, source="analyst"): self._write("long_term", text, actor or self.role, source)
    def save_semantic(self, text, actor=None, source="analyst"): self._write("semantic", text, actor or self.role, source)

    # --- shared blackboard for multi-agent ---------------------------------------------------------------
    def share(self, key, value, agent):
        if agent not in WRITE_ACL["shared"]: raise MemoryRejected(f"agent '{agent}' may not write to shared memory")
        if isinstance(value, str): validate_content(value)
        self.shared[key] = dict(value=value, by=agent, ts=time.time())

    def delete_session(self): self.db.execute("delete from mem where session=?", (self.sid,)); self.db.commit(); self.short.clear(); self.working.clear(); self.episodes.clear(); self.shared.clear()
