"""Task 06: NLP + semantic intelligence. Run: python -m src.nlp"""
from __future__ import annotations
import re, collections
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt, seaborn as sns
import spacy, umap
from sklearn.cluster import KMeans, HDBSCAN
from sklearn.decomposition import LatentDirichletAllocation, PCA
from sklearn.feature_extraction.text import TfidfVectorizer, CountVectorizer
from sklearn.metrics import silhouette_score, adjusted_rand_score
from sklearn.metrics.pairwise import cosine_similarity
from wordcloud import WordCloud
from src.common import *
from src.embeddings import Embedder

NLP = None
EXTRA_STOP = {"ai", "agent", "model", "attacker", "use", "say", "also", "one", "new", "first", "record", "000", "2026", "2025"}


def get_nlp():
    global NLP
    if NLP is None: NLP = spacy.load("en_core_web_sm", disable=["parser"]); NLP.add_pipe("sentencizer")
    return NLP


def normalise(doc) -> list[str]:
    return [t.lemma_.lower() for t in doc if t.is_alpha and not t.is_stop and len(t) > 2 and t.lemma_.lower() not in EXTRA_STOP]


def textrank_summary(text: str, n: int = 2) -> str:
    sents = [s.text.strip() for s in get_nlp()(text).sents if len(s.text.split()) > 4]
    if len(sents) <= n: return " ".join(sents)
    S = cosine_similarity(TfidfVectorizer(stop_words="english").fit_transform(sents)); np.fill_diagonal(S, 0)
    S = S / np.maximum(S.sum(1, keepdims=True), 1e-9); r = np.ones(len(sents)) / len(sents)
    for _ in range(50): r = 0.15 / len(sents) + 0.85 * S.T @ r
    idx = sorted(np.argsort(-r)[:n]); return " ".join(sents[i] for i in idx)


def keywords(tfidf_row, vocab, k=6):
    idx = tfidf_row.toarray().ravel().argsort()[::-1][:k]; return [vocab[i] for i in idx if tfidf_row[0, i] > 0]


def run():
    seed_everything(); df = load_processed(); nlp = get_nlp()
    docs = list(nlp.pipe(df.text_clean.tolist(), batch_size=32))
    df["lemmas"] = [" ".join(normalise(d)) for d in docs]
    df["n_tokens"] = [len(d) for d in docs]; df["n_sentences"] = [len(list(d.sents)) for d in docs]
    out = {"avg_tokens": float(df.n_tokens.mean()), "avg_lemmas": float(df.lemmas.str.split().str.len().mean()),
           "non_ascii_text_share": float(df.text_clean.apply(lambda t: any(ord(c) > 127 for c in t)).mean()),
           "multilingual_note": "Supplied CSV is English; multilingual archive file not supplied, so multilingual exploration is limited to checking non-ASCII share. MiniLM-multilingual would be the extension."}
    # ---- TF-IDF + keyword extraction ------------------------------------------------------------------
    tf = TfidfVectorizer(ngram_range=(1, 2), min_df=3, max_df=0.6, sublinear_tf=True); Xt = tf.fit_transform(df.lemmas); vocab = tf.get_feature_names_out()
    df["keywords"] = [";".join(keywords(Xt[i], vocab)) for i in range(len(df))]
    cat_kw = {c: [vocab[j] for j in np.asarray(Xt[df[f"atk_{c}"].values == 1].mean(0)).ravel().argsort()[::-1][:8]] for c in ATTACK_CODES}
    out["top_keywords_per_category"] = cat_kw
    # ---- NER -------------------------------------------------------------------------------------------
    ents = collections.defaultdict(collections.Counter)
    for d in docs:
        for e in d.ents:
            if e.label_ in {"ORG", "PRODUCT", "GPE", "PERSON", "NORP"} and len(e.text) > 2: ents[e.label_][e.text.strip()] += 1
        for m in re.findall(r"CVE-\d{4}-\d{4,7}", d.text): ents["CVE"][m] += 1
    out["top_entities"] = {k: v.most_common(10) for k, v in ents.items()}
    fig, ax = plt.subplots(1, 3, figsize=(15, 4.5))
    for a, k in zip(ax, ["ORG", "PRODUCT", "GPE"]):
        t = pd.DataFrame(ents[k].most_common(12), columns=["e", "n"]); sns.barplot(data=t, y="e", x="n", ax=a, color="#4c72b0"); a.set(title=f"Top {k} entities (spaCy)", ylabel="")
    fig.tight_layout(); fig.savefig(VIZ / "nlp_entities.png", dpi=140); plt.close(fig)
    # ---- summarisation -----------------------------------------------------------------------------------
    df["auto_summary"] = [textrank_summary(t, 2) for t in df.text_clean]
    out["summary_compression"] = float((df.auto_summary.str.split().str.len() / df.word_count).mean())
    # ---- LDA topics -------------------------------------------------------------------------------------
    cvz = CountVectorizer(min_df=5, max_df=0.5, ngram_range=(1, 1)); Xc = cvz.fit_transform(df.lemmas); k_lda = 8
    lda = LatentDirichletAllocation(k_lda, random_state=SEED, learning_method="batch", max_iter=60).fit(Xc)
    terms = cvz.get_feature_names_out(); topics = {f"T{i}": [terms[j] for j in comp.argsort()[::-1][:10]] for i, comp in enumerate(lda.components_)}
    theta = lda.transform(Xc); df["topic"] = theta.argmax(1)
    out["lda_topics"] = topics; out["lda_perplexity"] = float(lda.perplexity(Xc))
    fig, ax = plt.subplots(1, 2, figsize=(15, 5))
    sns.heatmap(pd.DataFrame(theta).groupby(df.primary_attack.values).mean(), cmap="viridis", ax=ax[0], annot=True, fmt=".2f", annot_kws={"fontsize": 7}); ax[0].set(title="Mean LDA topic weight by primary attack", xlabel="topic")
    ax[1].bar(range(k_lda), np.bincount(df.topic, minlength=k_lda)); ax[1].set(title="Documents per dominant topic", xlabel="topic")
    fig.tight_layout(); fig.savefig(VIZ / "nlp_topics.png", dpi=140); plt.close(fig)
    # ---- embeddings, clustering ------------------------------------------------------------------------
    emb = Embedder(); E = emb.fit(df.text_clean).transform(df.text_clean); out["embedding_backend"] = emb.description
    np.save(ROOT / "vector_database" / "embeddings.npy", E)
    sil = {k: float(silhouette_score(E, KMeans(k, n_init=10, random_state=SEED).fit_predict(E))) for k in range(4, 13)}
    kbest = max(sil, key=sil.get); km = KMeans(kbest, n_init=10, random_state=SEED).fit(E); df["cluster"] = km.labels_
    hdb = HDBSCAN(min_cluster_size=8).fit(E); df["hdbscan"] = hdb.labels_
    out.update(silhouette_by_k=sil, kmeans_k=kbest, kmeans_silhouette=sil[kbest], hdbscan_clusters=int(len(set(hdb.labels_)) - (1 if -1 in hdb.labels_ else 0)),
               hdbscan_noise_share=float((hdb.labels_ == -1).mean()), kmeans_vs_hdbscan_ARI=float(adjusted_rand_score(km.labels_, hdb.labels_)))
    stats = []
    for c in range(kbest):
        s = df[df.cluster == c]; ct = " ".join(s.lemmas); top = pd.Series(ct.split()).value_counts().head(6).index.tolist()
        stats.append(dict(cluster=c, size=len(s), top_terms=", ".join(top), dominant_attack=s.primary_attack.mode().iat[0], attack_purity=float((s.primary_attack == s.primary_attack.mode().iat[0]).mean()),
                          harm_rate=float(s.real_harm_confirmed.mean()), mean_severity_rank=float(s.severity_rank.mean()), critical_share=float((s.severity == "critical").mean())))
    cs = pd.DataFrame(stats); cs.to_csv(EVAL / "nlp_cluster_stats.csv", index=False)
    pca = PCA(2, random_state=SEED).fit_transform(E); um = umap.UMAP(n_neighbors=15, min_dist=0.1, random_state=SEED).fit_transform(E)
    fig, ax = plt.subplots(1, 3, figsize=(18, 5.2))
    for a, Z, t in [(ax[0], pca, "PCA"), (ax[1], um, "UMAP")]:
        sc = a.scatter(Z[:, 0], Z[:, 1], c=df.cluster, cmap="tab10", s=18); a.set(title=f"{t} of embeddings - K-Means (k={kbest})")
    for c_ in df.primary_attack.unique(): m = df.primary_attack == c_; ax[2].scatter(um[m, 0], um[m, 1], s=16, label=c_)
    ax[2].legend(fontsize=7, ncol=2); ax[2].set(title="UMAP coloured by primary attack"); fig.tight_layout(); fig.savefig(VIZ / "nlp_clusters.png", dpi=140); plt.close(fig)
    # ---- similarity ------------------------------------------------------------------------------------------
    cent = np.vstack([E[df[f"atk_{c}"].values == 1].mean(0) for c in ATTACK_CODES]); S = cosine_similarity(cent)
    fig, ax = plt.subplots(figsize=(7.5, 6.2)); sns.heatmap(pd.DataFrame(S, index=ATTACK_CODES, columns=ATTACK_CODES), annot=True, fmt=".2f", cmap="mako_r", ax=ax, annot_kws={"fontsize": 7}); ax.set(title="Cosine similarity between category centroids")
    fig.tight_layout(); fig.savefig(VIZ / "nlp_similarity_heatmap.png", dpi=140); plt.close(fig)
    SIM = cosine_similarity(E); np.fill_diagonal(SIM, -1); i, j = np.unravel_index(np.argsort(SIM, axis=None)[::-1][:20:2], SIM.shape)
    pairs = [dict(a=df.incident_id[x], b=df.incident_id[y], sim=float(SIM[x, y]), title_a=df.title[x], title_b=df.title[y]) for x, y in zip(i, j)]
    out["most_similar_pairs"] = pairs[:6]
    queries = ["agent leaks API keys after prompt injection from a web page", "malicious npm package steals credentials from developers", "MCP server tool poisoning"]
    ret = {}
    for q in queries:
        qv = emb.transform([clean_text(q)]); sc = cosine_similarity(qv, E).ravel(); top = sc.argsort()[::-1][:3]
        ret[q] = [dict(incident_id=df.incident_id[t], title=df.title[t], score=float(sc[t])) for t in top]
    out["example_retrieval"] = ret
    wc = WordCloud(width=1000, height=500, background_color="white", random_state=SEED).generate(" ".join(df.lemmas))
    fig, ax = plt.subplots(figsize=(10, 5)); ax.imshow(wc); ax.axis("off"); ax.set_title("Word cloud of lemmatised text (spaCy)"); fig.tight_layout(); fig.savefig(VIZ / "nlp_wordcloud_lemmas.png", dpi=140); plt.close(fig)
    df[["incident_id", "lemmas", "keywords", "auto_summary", "topic", "cluster", "hdbscan"]].to_csv(ROOT / "datasets" / "processed" / "nlp_features.csv", index=False)
    save_json(out, EVAL / "nlp_summary.json")
    print(cs.round(2).to_string()); print({k: v for k, v in out.items() if k in ["kmeans_k", "kmeans_silhouette", "hdbscan_clusters", "hdbscan_noise_share", "embedding_backend", "summary_compression"]})
    print(json.dumps(out["lda_topics"], indent=0)[:900]); print(json.dumps(ret, indent=0)[:1200])


if __name__ == "__main__":
    run()
