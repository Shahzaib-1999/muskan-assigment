"""Task 01 + 02: dataset understanding, cleaning, feature engineering.
Run:  python -m src.preprocess
"""
from __future__ import annotations
import re
import pandas as pd, numpy as np
from src.common import *

ATTR_DOC = {
    "incident_id": ("identifier", "Unique key 'YYYY-MM-DD-slug'; used for citations. Not a model feature."),
    "date": ("temporal", "Date the item was recorded; drives time-series and chronological splits."),
    "year": ("numeric/temporal", "Derived from date (redundant)."),
    "month": ("temporal (str)", "YYYY-MM bucket; basis of monthly forecasting."),
    "title": ("text", "Short headline; NLP input."),
    "attack_type_code": ("categorical multi-label", "';'-separated codes from 12 base categories; multi-label TARGET."),
    "attack_type_name": ("categorical", "Human name of the code(s); redundant with code (leakage for label tasks)."),
    "incident_kind": ("categorical", "incident/research/policy/vulnerability/report. Almost determines severity='info' (leakage risk)."),
    "severity": ("ordinal categorical", "info<low<medium<high<critical; TARGET for severity task."),
    "confidence_level": ("ordinal categorical", "Evidence grade a(best)..d."),
    "real_harm_confirmed": ("boolean", "TARGET for harm task. False != 'no harm occurred', only 'not confirmed'."),
    "ai_involvement": ("categorical", "confirmed/disputed/unverified/not-applicable."),
    "region": ("categorical multi-valued", "';'-separated geography; GLOBAL dominates."),
    "is_landmark_event": ("boolean", "Curator flag for notable events; correlates with critical severity (leakage risk)."),
    "summary": ("text", "Long description; NLP/RAG input. Contains embedded label sentence -> stripped."),
    "source_count": ("numeric", "Number of sources; constant (=1) in this release -> zero information."),
    "primary_source_url": ("text/URL", "Citation source; used for provenance and RAG citations."),
}


def describe_dataset(df: pd.DataFrame) -> dict:
    return {
        "shape": list(df.shape),
        "dtypes": {c: str(t) for c, t in df.dtypes.items()},
        "missing": df.isna().sum().to_dict(),
        "duplicate_rows": int(df.duplicated().sum()),
        "duplicate_ids": int(df.incident_id.duplicated().sum()),
        "date_range": [str(df.date.min()), str(df.date.max())],
        "n_unique": df.nunique().to_dict(),
        "provenance": {
            "source": "Orca AI Incident Archive (Continuum-AI-Corp/Orca-AI-Incident-Archive), supplied CSV",
            "license": "NOT verified offline - open the repo LICENSE file and cite it in the report.",
            "note": "Records are curated/secondary; counts reflect archive coverage, not global attack prevalence.",
        },
    }


def build_features(raw: pd.DataFrame) -> pd.DataFrame:
    df = raw.copy()
    # ---- standardise labels / booleans / dates -------------------------------------------------
    for c in ["severity", "incident_kind", "confidence_level", "ai_involvement"]:
        df[c] = df[c].astype(str).str.strip().str.lower()
    df["attack_type_code"] = df["attack_type_code"].astype(str).str.upper().str.replace(r"\s*;\s*", ";", regex=True)
    df["region"] = df["region"].astype(str).str.upper().str.replace(r"\s*;\s*", ";", regex=True)
    for c in ["real_harm_confirmed", "is_landmark_event"]:
        df[c] = df[c].astype(str).str.lower().map({"true": 1, "false": 0, "1": 1, "0": 0}).astype(int)
    df["date"] = pd.to_datetime(df["date"], errors="coerce")
    df = df.drop_duplicates(subset=["incident_id"]).dropna(subset=["date"]).sort_values(["date", "incident_id"]).reset_index(drop=True)
    # ---- temporal ------------------------------------------------------------------------------
    df["year"] = df.date.dt.year; df["month_num"] = df.date.dt.month
    df["quarter"] = df.date.dt.quarter; df["year_quarter"] = df.date.dt.to_period("Q").astype(str)
    df["year_month"] = df.date.dt.to_period("M").astype(str)
    df["months_since_start"] = (df.date.dt.year - df.date.dt.year.min()) * 12 + df.date.dt.month - df.date.dt.month.min()
    # ---- multi-label attack codes --------------------------------------------------------------
    df["attack_list"] = df.attack_type_code.str.split(";")
    for c in ATTACK_CODES:
        df[f"atk_{c}"] = df.attack_list.apply(lambda l, c=c: int(c in l))
    df["n_attack_labels"] = df.attack_list.str.len()
    df["is_multilabel"] = (df.n_attack_labels > 1).astype(int)
    df["primary_attack"] = df.attack_list.str[0]
    # ---- region / source -----------------------------------------------------------------------
    df["region_list"] = df.region.str.split(";")
    df["n_regions"] = df.region_list.str.len()
    df["is_global"] = df.region.str.contains("GLOBAL").astype(int)
    df["primary_region"] = df.region_list.str[0]
    df["source_domain"] = df.primary_source_url.str.extract(r"https?://(?:www\.)?([^/]+)")[0]
    # ---- text ----------------------------------------------------------------------------------
    df["summary_had_label_leak"] = df.summary.str.contains(r"Recorded\b", regex=True).astype(int)
    df["text_clean"] = (df.title.fillna("") + ". " + df.summary.fillna("")).apply(clean_text)
    df["text_lower"] = df.text_clean.str.lower()
    df["title_words"] = df.title.str.split().str.len()
    df["summary_words_raw"] = df.summary.str.split().str.len()
    df["word_count"] = df.text_clean.str.split().str.len()
    df["char_count"] = df.text_clean.str.len()
    df["n_cve"] = df.summary.str.count(r"CVE-\d{4}-\d{4,7}")
    cv = df.summary.str.findall(r"CVSS\s*(?:v\d(?:\.\d)?\s*)?(\d{1,2}(?:\.\d)?)")
    df["max_cvss"] = cv.apply(lambda l: max(map(float, l)) if l else np.nan)
    df["has_cvss"] = df.max_cvss.notna().astype(int)
    df["mentions_agent"] = df.text_lower.str.contains(r"\bagent").astype(int)
    df["mentions_mcp"] = df.text_lower.str.contains(r"\bmcp\b|model context protocol").astype(int)
    # ---- ordinal encodings ---------------------------------------------------------------------
    df["severity_rank"] = df.severity.map(SEVERITY_RANK)
    df["confidence_rank"] = df.confidence_level.map({"a": 3, "b": 2, "c": 1, "d": 0})
    # ---- chronological split flag ------------------------------------------------------------
    tr, te = time_split(df)
    df["split"] = np.where(df.incident_id.isin(te.incident_id), "test", "train")
    return df


def main():
    seed_everything()
    raw = load_raw()
    before = describe_dataset(raw)
    df = build_features(raw)
    PROC_CSV.parent.mkdir(parents=True, exist_ok=True)
    out = df.copy()
    for c in ["attack_list", "region_list"]:
        out[c] = out[c].apply(lambda l: ";".join(l))
    out.to_csv(PROC_CSV, index=False)
    after = {"shape": list(df.shape), "missing_total": int(df.isna().sum().sum()),
             "leak_sentences_removed": int(df.summary_had_label_leak.sum()),
             "imbalance": {"severity": df.severity.value_counts().to_dict(),
                           "harm": df.real_harm_confirmed.value_counts().to_dict(),
                           **{f"atk_{c}": int(df[f'atk_{c}'].sum()) for c in ATTACK_CODES}},
             "constant_columns": [c for c in df.columns if df[c].astype(str).nunique() == 1],
             "split_sizes": df.split.value_counts().to_dict(),
             "split_date_cut": str(df[df.split == 'test'].date.min().date())}
    save_json({"before": before, "after": after, "attribute_dictionary": ATTR_DOC}, ROOT / "datasets" / "processed" / "task01_02_summary.json")
    print("raw", raw.shape, "-> processed", df.shape)
    print(json.dumps(after, indent=1, default=str))


if __name__ == "__main__":
    main()
