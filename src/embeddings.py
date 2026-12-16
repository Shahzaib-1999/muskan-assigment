"""Text embedding backends.
 - 'st'  : Sentence-Transformers (all-MiniLM-L6-v2). Needs internet to download the model once (works in Colab).
 - 'lsa' : TF-IDF + TruncatedSVD (+L2 norm). Fully offline stand-in used when 'st' is unavailable.
Select with env EMBED_BACKEND=st|lsa|auto (default auto = try st, fall back to lsa).
The backend that was actually used is always recorded, so results are never mislabelled.
"""
from __future__ import annotations
import os
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.decomposition import TruncatedSVD
from sklearn.preprocessing import Normalizer
from sklearn.pipeline import make_pipeline
from sklearn.base import BaseEstimator, TransformerMixin

ST_MODEL = "sentence-transformers/all-MiniLM-L6-v2"
_ST_CACHE = {}


def st_available() -> bool:
    if "ok" in _ST_CACHE: return _ST_CACHE["ok"]
    try:
        from sentence_transformers import SentenceTransformer
        _ST_CACHE["model"] = SentenceTransformer(ST_MODEL); _ST_CACHE["ok"] = True
    except Exception:
        _ST_CACHE["ok"] = False
    return _ST_CACHE["ok"]


class Embedder(BaseEstimator, TransformerMixin):
    def __init__(self, backend: str = "auto", dim: int = 100, seed: int = 42):
        self.backend, self.dim, self.seed = backend, dim, seed

    def _resolve(self):
        b = os.environ.get("EMBED_BACKEND", self.backend)
        if b == "auto": b = "st" if st_available() else "lsa"
        if b == "st" and not st_available(): b = "lsa"
        return b

    def fit(self, texts, y=None):
        self.backend_ = self._resolve()
        if self.backend_ == "lsa":
            n = min(self.dim, max(2, len(texts) - 1))
            self.pipe_ = make_pipeline(TfidfVectorizer(stop_words="english", sublinear_tf=True, min_df=2, ngram_range=(1, 2)),
                                       TruncatedSVD(n, random_state=self.seed), Normalizer(copy=False)).fit(list(texts))
        return self

    def transform(self, texts):
        if self.backend_ == "st":
            return _ST_CACHE["model"].encode(list(texts), normalize_embeddings=True, show_progress_bar=False)
        return self.pipe_.transform(list(texts))

    @property
    def description(self):
        return "sentence-transformers/all-MiniLM-L6-v2 (pretrained transformer)" if self.backend_ == "st" else f"LSA (TF-IDF + SVD-{self.dim}) offline stand-in, NOT a transformer"
