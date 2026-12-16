"""Task 15 (part): illustrative risk score R = 0.40*S + 0.30*H + 0.20*E + 0.10*A  (all components 0-100).
HEURISTIC, NOT A VALIDATED STANDARD: mappings/weights are expert judgement documented below, tested only by sensitivity analysis.
"""
from __future__ import annotations
import numpy as np
from src.common import SEVERITY_ORDER

WEIGHTS = dict(S=0.40, H=0.30, E=0.20, A=0.10)
# S: severity -> 0..100 (ordinal, roughly equal spacing, 'info' near zero because it is non-incident)
SEV_SCORE = {"info": 5, "low": 25, "medium": 50, "high": 75, "critical": 100}
# E: exposure = how widely reachable/shared the affected surface is (internet-facing infra, shared dependencies...) - judgement
EXPOSURE = {"SUPPLY": 85, "INFRA": 80, "EXFIL": 80, "CRED": 75, "MCP": 70, "IPI": 70, "WEAPON": 60, "ROGUE": 60, "SANDBOX": 55, "OTHER": 40, "EVAL": 30, "GOV": 20}
# A: autonomy risk = how much the failure depends on / is amplified by agent autonomy - judgement
AUTONOMY = {"ROGUE": 90, "MCP": 70, "IPI": 65, "SANDBOX": 60, "EXFIL": 55, "SUPPLY": 45, "CRED": 40, "WEAPON": 40, "INFRA": 35, "EVAL": 30, "OTHER": 25, "GOV": 10}
THRESHOLDS = [(75, "CRITICAL"), (55, "HIGH"), (35, "MEDIUM"), (0, "LOW")]   # chosen so that bands roughly match severity ladder


def band(r: float) -> str:
    return next(n for t, n in THRESHOLDS if r >= t)


def exposure(codes, max_cvss=None) -> float:
    e = max([EXPOSURE.get(c, 40) for c in codes] or [40]) + 5 * (len(codes) - 1) + (10 if (max_cvss or 0) >= 9 else 0)
    return float(min(100, e))


def autonomy(codes, mentions_agent=0) -> float:
    return float(min(100, max([AUTONOMY.get(c, 25) for c in codes] or [25]) + 10 * int(mentions_agent)))


def severity_score(sev_probs: dict | None = None, severity: str | None = None) -> float:
    if sev_probs: return float(sum(p * SEV_SCORE[s] for s, p in sev_probs.items()))
    return float(SEV_SCORE[severity])


def risk_score(S: float, H: float, E: float, A: float, w: dict | None = None) -> float:
    w = w or WEIGHTS
    return float(w["S"] * S + w["H"] * H + w["E"] * E + w["A"] * A)


def assess(codes, sev_probs=None, severity=None, p_harm=0.0, max_cvss=None, mentions_agent=0) -> dict:
    S = severity_score(sev_probs, severity); H = 100 * float(p_harm); E = exposure(codes, max_cvss); A = autonomy(codes, mentions_agent)
    R = risk_score(S, H, E, A)
    return dict(S=round(S, 1), H=round(H, 1), E=round(E, 1), A=round(A, 1), R=round(R, 1), band=band(R), weights=WEIGHTS,
                disclaimer="Illustrative heuristic, not a validated standard.")
