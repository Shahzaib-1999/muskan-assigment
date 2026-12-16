"""Shared paths, constants and loaders for the Agentic AI Security Platform."""
from __future__ import annotations
import json, os, random, re
from pathlib import Path
import numpy as np
import pandas as pd

os.environ.setdefault("EMBED_BACKEND", "lsa")   # offline default; set EMBED_BACKEND=st (Colab) for sentence-transformers
SEED = 42
ROOT = Path(__file__).resolve().parents[1]
RAW_CSV = ROOT / "datasets" / "original" / "ai_agent_incidents_clean.csv"
PROC_CSV = ROOT / "datasets" / "processed" / "incidents_processed.csv"
VIZ = ROOT / "visualizations"
MODELS = ROOT / "models"
LOGS = ROOT / "logs"
REPORTS = ROOT / "reports"
EVAL = ROOT / "evaluation"
KB_JSON = ROOT / "rag" / "taxonomy_kb.json"

ATTACK_CODES = ["MCP", "IPI", "ROGUE", "CRED", "EXFIL", "WEAPON",
                "SUPPLY", "INFRA", "SANDBOX", "GOV", "EVAL", "OTHER"]
SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITY_ORDER)}

# Labels embedded in the free-text summary by the archive curators ("Recorded `incident` / `EVAL` / `high` ...").
# They copy the targets into the input text, so they MUST be removed before any text model is trained.
_LEAK_RE = re.compile(r"Recorded\b.*$", re.S)
_MD_RE = re.compile(r"[*`_#>]+")
_EMOJI_RE = re.compile(r"[\U0001F000-\U0001FAFF☀-➿️]")


def seed_everything(seed: int = SEED) -> None:
    random.seed(seed); np.random.seed(seed); os.environ["PYTHONHASHSEED"] = str(seed)
    try:
        import torch; torch.manual_seed(seed)
    except Exception:
        pass


def strip_leak(text: str) -> str:
    return _LEAK_RE.sub("", text or "").strip()


def clean_text(text: str) -> str:
    t = strip_leak(text)
    t = _EMOJI_RE.sub(" ", t)
    t = re.sub(r"https?://\S+", " ", t)
    t = _MD_RE.sub(" ", t)
    return re.sub(r"\s+", " ", t).strip()


def load_raw() -> pd.DataFrame:
    return pd.read_csv(RAW_CSV)


def load_processed() -> pd.DataFrame:
    df = pd.read_csv(PROC_CSV, parse_dates=["date"])
    return df


def save_json(obj, path: Path) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(obj, indent=2, default=str, ensure_ascii=False), encoding="utf-8")


def time_split(df: pd.DataFrame, frac: float = 0.8):
    """Chronological hold-out: oldest `frac` of records train, newest test."""
    d = df.sort_values(["date", "incident_id"]).reset_index(drop=True)
    cut = int(len(d) * frac)
    return d.iloc[:cut].copy(), d.iloc[cut:].copy()
