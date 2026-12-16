"""Task 10: Retrieval-Augmented Generation over incident summaries + taxonomy (FAISS), with reranking, citations and evaluation.
Run: python -m rag.rag      (builds vector_database/ and writes evaluation/rag_results.*)
"""
from __future__ import annotations
import re, time, math, joblib
import faiss
from sklearn.feature_extraction.text import CountVectorizer
from src.common import *
from src.embeddings import Embedder

VDB = ROOT / "vector_database"
STOP = set("the a an of to in and or for on with by from at as is are was were be this that it its into via after before over under using use used what who how why when which do does did can should tell me about you we i there their".split())


def tok(t: str) -> list[str]:
    return [w for w in re.findall(r"[a-z0-9][a-z0-9\-]{1,}", t.lower()) if w not in STOP]


def chunk_text(text: str, max_words: int = 80, overlap_sents: int = 1) -> list[str]:
    sents = re.split(r"(?<=[.!?])\s+", text.strip()); chunks, cur = [], []
    for s in sents:
        if cur and sum(len(x.split()) for x in cur) + len(s.split()) > max_words:
            chunks.append(" ".join(cur)); cur = cur[-overlap_sents:] if overlap_sents else []
        cur.append(s)
    if cur: chunks.append(" ".join(cur))
    return chunks or [text]


class RAG:
    def __init__(self):
        self.df = load_processed(); self.kb = json.loads(KB_JSON.read_text(encoding="utf-8"))
        self.meta_by_id = self.df.set_index("incident_id")

    # ------------------------------------------------------------------ indexing
    def build(self):
        VDB.mkdir(exist_ok=True); chunks = []
        for r in self.df.itertuples():
            body = clean_text(r.summary)
            for j, c in enumerate(chunk_text(body)):
                chunks.append(dict(chunk_id=f"{r.incident_id}#{j}", doc_id=r.incident_id, type="incident", title=r.title, text=f"{r.title}. {c}" if j == 0 else c,
                                   attack_codes=r.attack_type_code, severity=r.severity, harm=int(r.real_harm_confirmed), date=str(r.date.date()), url=r.primary_source_url))
        for c, k in self.kb.items():
            txt = f"{k['name']} ({c}). {k['definition']} Impact: {k['impact']} Detection: {'; '.join(k['detection'])}. Prevention: {'; '.join(k['prevention'])}. Mitigation: {'; '.join(k['mitigation'])}."
            chunks.append(dict(chunk_id=f"TAXONOMY-{c}#0", doc_id=f"TAXONOMY-{c}", type="taxonomy", title=k["name"], text=txt, attack_codes=c, severity="n/a", harm=-1, date="", url="rag/taxonomy_kb.json"))
        self.chunks = chunks; texts = [c["text"] for c in chunks]
        self.emb = Embedder().fit(texts); X = np.ascontiguousarray(self.emb.transform(texts), dtype="float32"); faiss.normalize_L2(X)
        self.index = faiss.IndexFlatIP(X.shape[1]); self.index.add(X)
        faiss.write_index(self.index, str(VDB / "incidents.faiss")); save_json(chunks, VDB / "chunks_metadata.json"); joblib.dump(self.emb, VDB / "embedder.joblib")
        self._bm25_init(); return dict(n_chunks=len(chunks), n_incident_chunks=sum(c["type"] == "incident" for c in chunks), dim=X.shape[1], backend=self.emb.description)

    def load(self):
        self.index = faiss.read_index(str(VDB / "incidents.faiss")); self.chunks = json.loads((VDB / "chunks_metadata.json").read_text(encoding="utf-8")); self.emb = joblib.load(VDB / "embedder.joblib")
        self._bm25_init(); return self

    def _bm25_init(self, k1=1.5, b=0.75):
        self.docs_tok = [tok(c["text"]) for c in self.chunks]; self.avgdl = np.mean([len(d) for d in self.docs_tok])
        df_ = {}
        for d in self.docs_tok:
            for w in set(d): df_[w] = df_.get(w, 0) + 1
        N = len(self.docs_tok); self.idf = {w: math.log(1 + (N - n + 0.5) / (n + 0.5)) for w, n in df_.items()}
        self.tf = [{w: d.count(w) for w in set(d)} for d in self.docs_tok]; self.k1, self.b = k1, b

    def bm25_scores(self, q: str) -> np.ndarray:
        qt = tok(q); s = np.zeros(len(self.chunks))
        for i, (tf, d) in enumerate(zip(self.tf, self.docs_tok)):
            L = len(d)
            for w in qt:
                if w in tf: s[i] += self.idf[w] * tf[w] * (self.k1 + 1) / (tf[w] + self.k1 * (1 - self.b + self.b * L / self.avgdl))
        return s

    def dense_scores(self, q: str) -> np.ndarray:
        v = np.ascontiguousarray(self.emb.transform([clean_text(q)]), dtype="float32"); faiss.normalize_L2(v)
        D, I = self.index.search(v, len(self.chunks)); s = np.zeros(len(self.chunks)); s[I[0]] = D[0]; return s

    # ------------------------------------------------------------------ retrieval variants (incident level)
    def _agg(self, s: np.ndarray, k: int, include_taxonomy=False) -> list[dict]:
        best = {}
        for i in s.argsort()[::-1]:
            c = self.chunks[i]
            if c["type"] == "taxonomy" and not include_taxonomy: continue
            if c["doc_id"] not in best: best[c["doc_id"]] = dict(doc_id=c["doc_id"], score=float(s[i]), chunk=c["text"], title=c["title"], url=c["url"], attack_codes=c["attack_codes"], severity=c["severity"], chunk_id=c["chunk_id"])
            if len(best) >= k: break
        return list(best.values())

    def keyword(self, q, k=5): return self._agg(self.bm25_scores(q), k)
    def semantic(self, q, k=5): return self._agg(self.dense_scores(q), k)

    def reranked(self, q, k=5, pool=30):
        d = self.dense_scores(q); b = self.bm25_scores(q); bn = b / (b.max() + 1e-9); dn = (d - d.min()) / (d.max() - d.min() + 1e-9)
        # taxonomy-aware category boost: which attack codes do the best taxonomy chunks for this query point to?
        tax = [(i, d[i]) for i, c in enumerate(self.chunks) if c["type"] == "taxonomy"]; tax.sort(key=lambda x: -x[1]); top_codes = {self.chunks[i]["attack_codes"] for i, _ in tax[:2]}
        qt = set(tok(q)); cand = set(np.argsort(-(0.5 * dn + 0.5 * bn))[:pool * 3]); best = {}
        for i in cand:
            c = self.chunks[i]
            if c["type"] != "incident": continue
            title_ov = len(qt & set(tok(c["title"]))) / max(len(qt), 1); cat = float(any(x in top_codes for x in c["attack_codes"].split(";")))
            sc = 0.50 * dn[i] + 0.30 * bn[i] + 0.10 * title_ov + 0.10 * cat        # weights fixed a priori, NOT tuned on the evaluation queries
            if c["doc_id"] not in best or sc > best[c["doc_id"]]["score"]:
                best[c["doc_id"]] = dict(doc_id=c["doc_id"], score=float(sc), chunk=c["text"], title=c["title"], url=c["url"], attack_codes=c["attack_codes"], severity=c["severity"], chunk_id=c["chunk_id"])
        return sorted(best.values(), key=lambda x: -x["score"])[:k]

    # ------------------------------------------------------------------ generation (extractive, grounded, abstaining)
    def answer(self, q: str, k=3, mode="reranked", min_score=0.30) -> dict:
        hits = {"keyword": self.keyword, "semantic": self.semantic, "reranked": self.reranked}[mode](q, k)
        shared = len(set(tok(q)) & set(tok(hits[0]["chunk"] + " " + hits[0]["title"]))) if hits else 0   # lexical-support gate: >=2 query terms must appear in the top evidence
        if not hits or shared < 2 or hits[0]["score"] < (min_score if mode == "reranked" else 0.05):
            return dict(answer="Insufficient evidence in the incident archive to answer this reliably.", citations=[], abstained=True, evidence=hits)
        tax = self._agg(self.dense_scores(q), 1, include_taxonomy=True)
        lines, cites = [], []
        for h in hits:
            first = re.split(r"(?<=[.!?])\s+", h["chunk"].replace(h["title"] + ". ", "", 1))[0][:260]
            lines.append(f"- **{h['title']}** [{h['doc_id']}]: {first}"); cites.append(dict(incident_id=h["doc_id"], url=h["url"]))
        txt = f"Evidence from the archive ({len(hits)} most relevant records):\n" + "\n".join(lines)
        if tax and tax[0]["doc_id"].startswith("TAXONOMY"):
            code = tax[0]["attack_codes"]; txt += f"\n\nTaxonomy ({code}): " + "; ".join(self.kb[code]["prevention"][:3]) + "."
        return dict(answer=txt, citations=cites, abstained=False, evidence=hits)

    def verify(self, ans: dict) -> dict:
        ok = [c["incident_id"] in self.meta_by_id.index and self.meta_by_id.loc[c["incident_id"], "primary_source_url"] == c["url"] for c in ans["citations"]]
        ev = " ".join(h["chunk"] for h in ans.get("evidence", [])); sents = [s for s in re.split(r"(?<=[.!?])\s+", ans["answer"]) if len(s.split()) > 5 and "Evidence from" not in s]
        sup = [len(set(tok(s)) & set(tok(ev))) / max(len(set(tok(s))), 1) >= 0.6 for s in sents]
        return dict(citation_accuracy=float(np.mean(ok)) if ok else float("nan"), hallucinated_citations=int(len(ok) - sum(ok)), faithfulness=float(np.mean(sup)) if sup else float("nan"))


def evaluate(rag: RAG, K=5) -> pd.DataFrame:
    qs = json.loads((EVAL / "rag_queries.json").read_text())["queries"]; rows = []
    systems = {"No retrieval (baseline)": None, "Keyword (BM25)": rag.keyword, "Semantic RAG (FAISS)": rag.semantic, "Reranked RAG (hybrid)": rag.reranked}
    per_q = []
    for name, fn in systems.items():
        P, R, MRR, NDCG, LAT, CA, FA, HAL = [], [], [], [], [], [], [], []
        for q in qs:
            rel = set(q["relevant"]); t0 = time.perf_counter(); hits = fn(q["query"], K) if fn else []; lat = (time.perf_counter() - t0) * 1000
            ids = [h["doc_id"] for h in hits]; hit = [i in rel for i in ids]
            P.append(sum(hit) / K); R.append(sum(hit) / len(rel))
            MRR.append(next((1 / (r + 1) for r, h in enumerate(hit) if h), 0.0))
            dcg = sum(1 / math.log2(r + 2) for r, h in enumerate(hit) if h); idcg = sum(1 / math.log2(r + 2) for r in range(min(len(rel), K))); NDCG.append(dcg / idcg)
            LAT.append(lat)
            if fn:
                mode = {"Keyword (BM25)": "keyword", "Semantic RAG (FAISS)": "semantic", "Reranked RAG (hybrid)": "reranked"}[name]; v = rag.verify(rag.answer(q["query"], 3, mode, min_score=0)); CA.append(v["citation_accuracy"]); FA.append(v["faithfulness"]); HAL.append(v["hallucinated_citations"])
            per_q.append(dict(system=name, query=q["query"][:60], p_at_5=P[-1], r_at_5=R[-1], mrr=MRR[-1]))
        rows.append(dict(system=name, **{"Precision@5": np.mean(P), "Recall@5": np.mean(R), "MRR": np.mean(MRR), "nDCG@5": np.mean(NDCG), "citation_accuracy": np.nanmean(CA) if CA else np.nan,
                                         "faithfulness": np.nanmean(FA) if FA else np.nan, "hallucinated_citations": int(np.sum(HAL)) if HAL else np.nan, "latency_ms": np.mean(LAT)}))
    pd.DataFrame(per_q).to_csv(EVAL / "rag_per_query.csv", index=False)
    return pd.DataFrame(rows).set_index("system")


if __name__ == "__main__":
    seed_everything(); r = RAG(); info = r.build(); print(info)
    res = evaluate(r); res.to_csv(EVAL / "rag_results.csv"); print(res.round(3).to_string())
    save_json(dict(index=info, results=res.round(4).to_dict("index"), note="Relevance = single-annotator manual judgement over 16 queries; faithfulness/citation accuracy are ~1.0 by construction for an extractive generator."), EVAL / "rag_summary.json")
    for q in ["How do attackers use prompt injection to steal data from AI assistants?", "What is the weather in Karachi?"]:
        a = r.answer(q); print("\nQ:", q, "\n", a["answer"][:700], "\nabstained:", a["abstained"], r.verify(a))
