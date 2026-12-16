"""Task 05: severity, confirmed-harm and multi-label attack models.
Design rules: every vectoriser/scaler lives INSIDE a Pipeline (fit on train only); chronological hold-out
(oldest 80% train / newest 20% test) + stratified CV on train; leakage features excluded and demonstrated.
Run: python -m src.ml
"""
from __future__ import annotations
import time, warnings, joblib
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt, seaborn as sns
from sklearn.base import clone
from sklearn.compose import ColumnTransformer
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, balanced_accuracy_score, precision_recall_fscore_support, f1_score, confusion_matrix,
                             roc_auc_score, average_precision_score, hamming_loss, jaccard_score, roc_curve, precision_recall_curve)
from sklearn.model_selection import StratifiedKFold, KFold, cross_validate
from sklearn.multiclass import OneVsRestClassifier
from sklearn.multioutput import ClassifierChain
from sklearn.naive_bayes import MultinomialNB, ComplementNB
from sklearn.pipeline import Pipeline, make_pipeline
from sklearn.preprocessing import OneHotEncoder, MinMaxScaler
from sklearn.svm import SVC, LinearSVC
from sklearn.tree import DecisionTreeClassifier
from xgboost import XGBClassifier
from src.common import *
from src.embeddings import Embedder
warnings.filterwarnings("ignore")

SEV_KEEP = ["info", "medium", "high", "critical"]           # 'low' (n=9) excluded: too few to learn/evaluate
SEV_INT = {s: i for i, s in enumerate(SEV_KEEP)}
CAT = ["incident_kind", "ai_involvement", "confidence_level", "primary_region"]
NUM = ["n_attack_labels", "word_count", "n_cve", "has_cvss", "mentions_mcp"]
ATK = [f"atk_{c}" for c in ATTACK_CODES]
LEAKY_EXTRA = ["is_landmark_event"]                         # ~90% of critical are landmark -> circular


def make_pre(text=True, cat=True, num=True, atk=True, extra=()):
    parts = []
    if text: parts.append(("txt", TfidfVectorizer(stop_words="english", ngram_range=(1, 2), min_df=2, max_features=6000, sublinear_tf=True), "text_clean"))
    if cat: parts.append(("cat", OneHotEncoder(handle_unknown="ignore"), CAT))
    if num: parts.append(("num", MinMaxScaler(), NUM + list(extra)))
    if atk: parts.append(("atk", "passthrough", ATK))
    return ColumnTransformer(parts)


def classifiers(n_classes, binary=False):
    xgb = dict(n_estimators=150, max_depth=4, learning_rate=0.1, subsample=0.9, colsample_bytree=0.6, random_state=SEED, n_jobs=1, verbosity=0)
    xgb["eval_metric"] = "logloss" if binary else "mlogloss"
    return {
        "Dummy (prior)": DummyClassifier(strategy="prior"),
        "Logistic Regression": LogisticRegression(max_iter=2000, C=3, class_weight="balanced"),
        "Naive Bayes": ComplementNB(alpha=0.3),
        "Decision Tree": DecisionTreeClassifier(max_depth=8, class_weight="balanced", random_state=SEED),
        "Random Forest": RandomForestClassifier(n_estimators=300, class_weight="balanced_subsample", random_state=SEED, n_jobs=1),
        "SVM (RBF)": SVC(C=3, kernel="rbf", class_weight="balanced", probability=True, random_state=SEED),
        "Gradient Boosting": GradientBoostingClassifier(n_estimators=120, max_depth=3, random_state=SEED),
        "XGBoost": XGBClassifier(**xgb),
    }


def scores(y, pred, proba=None, labels=None, binary=False):
    p, r, f, _ = precision_recall_fscore_support(y, pred, average="macro", zero_division=0)
    out = dict(accuracy=accuracy_score(y, pred), balanced_accuracy=balanced_accuracy_score(y, pred), precision_macro=p, recall_macro=r,
               f1_macro=f, f1_weighted=f1_score(y, pred, average="weighted", zero_division=0))
    try:
        if proba is not None:
            if binary: out["roc_auc"] = roc_auc_score(y, proba[:, 1]); out["pr_auc"] = average_precision_score(y, proba[:, 1])
            else:
                present = [i for i in labels if i in set(y)]
                out["roc_auc_ovr"] = roc_auc_score(y, proba[:, present] / proba[:, present].sum(1, keepdims=True), multi_class="ovr", labels=present)
    except Exception:
        pass
    return out


def run_models(train, test, ycol, y_map, binary, feats, tag, models=None, cv_rep=True):
    ytr, yte = train[ycol].map(y_map).values, test[ycol].map(y_map).values
    labels = sorted(set(y_map.values())); rows, fitted, preds, probs = [], {}, {}, {}
    cv = StratifiedKFold(5, shuffle=True, random_state=SEED)
    for name, clf in (models or classifiers(len(labels), binary)).items():
        pipe = Pipeline([("pre", make_pre(**feats)), ("clf", clone(clf))])
        cvres = cross_validate(pipe, train, ytr, cv=cv, scoring=["f1_macro", "balanced_accuracy"], n_jobs=1) if cv_rep else {}
        t0 = time.perf_counter(); pipe.fit(train, ytr); tt = time.perf_counter() - t0
        t0 = time.perf_counter(); pred = pipe.predict(test); ti = (time.perf_counter() - t0) / len(test) * 1000
        pr = pipe.predict_proba(test) if hasattr(pipe, "predict_proba") else None
        s = scores(yte, pred, pr, labels, binary)
        s.update(model=name, task=tag, cv_f1_macro=float(np.mean(cvres["test_f1_macro"])) if cvres else np.nan,
                 cv_f1_std=float(np.std(cvres["test_f1_macro"])) if cvres else np.nan, train_s=tt, infer_ms_per_row=ti)
        rows.append(s); fitted[name] = pipe; preds[name] = pred; probs[name] = pr
    return pd.DataFrame(rows).set_index("model"), fitted, preds, probs, yte


def plot_comparison(res, title, fname, metrics=("f1_macro", "balanced_accuracy", "accuracy")):
    fig, ax = plt.subplots(figsize=(10, 4.8)); res[list(metrics)].plot(kind="bar", ax=ax); ax.set(title=title, ylabel="score", ylim=(0, 1.05)); plt.xticks(rotation=35, ha="right")
    fig.tight_layout(); fig.savefig(VIZ / fname, dpi=140); plt.close(fig)


def plot_cm(y, pred, names, title, fname):
    cm = confusion_matrix(y, pred, labels=range(len(names)))
    fig, ax = plt.subplots(1, 2, figsize=(10, 4));
    sns.heatmap(cm, annot=True, fmt="d", cmap="Blues", xticklabels=names, yticklabels=names, ax=ax[0]); ax[0].set(title=title + " (counts)", xlabel="predicted", ylabel="true")
    sns.heatmap(cm / np.maximum(cm.sum(1, keepdims=True), 1), annot=True, fmt=".2f", cmap="Greens", xticklabels=names, yticklabels=names, ax=ax[1]); ax[1].set(title="row-normalised", xlabel="predicted")
    fig.tight_layout(); fig.savefig(VIZ / fname, dpi=140); plt.close(fig)


def severity_task(df):
    d = df[df.severity.isin(SEV_KEEP)]
    tr, te = d[d.split == "train"], d[d.split == "test"]
    out = {"classes": SEV_KEEP, "n_train": len(tr), "n_test": len(te), "test_class_counts": te.severity.value_counts().to_dict(), "train_class_counts": tr.severity.value_counts().to_dict()}
    main_feats = dict()                                             # text + meta + attack multi-hot (no landmark, no harm)
    res, fit, pred, prob, yte = run_models(tr, te, "severity", SEV_INT, False, main_feats, "severity")
    # transformer-slot model: embeddings + LR
    emb_pipe = Pipeline([("emb", ColumnTransformer([("e", Embedder(), "text_clean")])), ("clf", LogisticRegression(max_iter=3000, C=5, class_weight="balanced"))])
    ytr = tr.severity.map(SEV_INT).values; t0 = time.perf_counter(); emb_pipe.fit(tr, ytr); tt = time.perf_counter() - t0
    t0 = time.perf_counter(); pe = emb_pipe.predict(te); ti = (time.perf_counter() - t0) / len(te) * 1000
    desc = emb_pipe.named_steps["emb"].named_transformers_["e"].description
    s = scores(yte, pe, emb_pipe.predict_proba(te), list(range(4))); s.update(model=f"Embedding+LR [{'transformer' if 'MiniLM' in desc else 'LSA offline stand-in'}]", task="severity", train_s=tt, infer_ms_per_row=ti)
    res = pd.concat([res, pd.DataFrame([s]).set_index("model")]); fit[s["model"]] = emb_pipe; pred[s["model"]] = pe
    out["embedding_backend"] = desc
    # leakage ablations with the best classical model family (Random Forest)
    abl = {}
    for nm, ft, ex in [("text only", dict(cat=False, num=False, atk=False), ()), ("text+meta (main)", dict(), ()),
                       ("main + incident_kind removed", dict(cat=True), ()), ("main + is_landmark_event (LEAKY)", dict(extra=LEAKY_EXTRA), LEAKY_EXTRA)]:
        d_tr, d_te = tr.copy(), te.copy()
        if "kind removed" in nm:
            for x in (d_tr, d_te): x["incident_kind"] = "x"
        pipe = Pipeline([("pre", make_pre(**ft)), ("clf", RandomForestClassifier(n_estimators=300, class_weight="balanced_subsample", random_state=SEED))]).fit(d_tr, d_tr.severity.map(SEV_INT))
        p_ = pipe.predict(d_te); abl[nm] = dict(f1_macro=f1_score(d_te.severity.map(SEV_INT), p_, average="macro"), accuracy=accuracy_score(d_te.severity.map(SEV_INT), p_))
    out["leakage_ablation_random_forest"] = abl
    best = res.cv_f1_macro.idxmax(); out["best_model"] = best; out["selection_rule"] = "highest 5-fold CV macro-F1 on TRAIN (test set not used for selection)"
    plot_comparison(res, "Severity classification (chronological hold-out)", "ml_severity_comparison.png")
    plot_cm(yte, pred[best], SEV_KEEP, f"Severity: {best}", "ml_severity_confusion.png")
    # error analysis
    te2 = te.copy(); te2["pred"] = [SEV_KEEP[i] for i in pred[best]]
    err = te2[te2.pred != te2.severity][["incident_id", "title", "incident_kind", "severity", "pred"]]
    err.to_csv(EVAL / "severity_errors.csv", index=False); out["n_errors_best"] = len(err)
    joblib.dump(dict(model=fit[best], classes=SEV_KEEP, name=best), MODELS / "severity_model.joblib")
    return res, out, fit, te


def harm_task(df):
    tr, te = df[df.split == "train"], df[df.split == "test"]
    # severity is NOT a feature: harm and severity are curated jointly -> using it would leak
    res, fit, pred, prob, yte = run_models(tr, te, "real_harm_confirmed", {0: 0, 1: 1}, True, dict(extra=()), "harm")
    best = res.cv_f1_macro.idxmax()
    out = {"selection_rule": "highest 5-fold CV macro-F1 on TRAIN", "n_train": len(tr), "n_test": len(te), "train_pos_rate": float(tr.real_harm_confirmed.mean()), "test_pos_rate": float(te.real_harm_confirmed.mean()), "best_model": best,
           "caveat": "real_harm_confirmed=0 means harm was NOT CONFIRMED in the archive; it does not prove no harm occurred."}
    plot_comparison(res, "Confirmed-harm prediction (chronological hold-out)", "ml_harm_comparison.png", ("f1_macro", "balanced_accuracy", "roc_auc", "pr_auc"))
    plot_cm(yte, pred[best], ["not confirmed", "confirmed"], f"Harm: {best}", "ml_harm_confusion.png")
    fig, ax = plt.subplots(1, 2, figsize=(11, 4.2))
    for n in ["Logistic Regression", "Random Forest", "XGBoost", "SVM (RBF)", "Gradient Boosting"]:
        if prob[n] is None: continue
        fpr, tpr, _ = roc_curve(yte, prob[n][:, 1]); ax[0].plot(fpr, tpr, label=n)
        pr_, rc_, _ = precision_recall_curve(yte, prob[n][:, 1]); ax[1].plot(rc_, pr_, label=n)
    ax[0].plot([0, 1], [0, 1], "k--"); ax[0].set(title="ROC (harm)", xlabel="FPR", ylabel="TPR"); ax[1].set(title="Precision-Recall (harm)", xlabel="recall", ylabel="precision"); ax[0].legend(fontsize=8)
    fig.tight_layout(); fig.savefig(VIZ / "ml_harm_roc_pr.png", dpi=140); plt.close(fig)
    te2 = te.copy(); te2["pred"] = pred[best]; te2["p_harm"] = prob[best][:, 1] if prob[best] is not None else np.nan
    te2[te2.pred != te2.real_harm_confirmed][["incident_id", "title", "incident_kind", "real_harm_confirmed", "pred", "p_harm"]].to_csv(EVAL / "harm_errors.csv", index=False)
    joblib.dump(dict(model=fit[best], name=best), MODELS / "harm_model.joblib")
    return res, out, fit


def multilabel_task(df):
    tr, te = df[df.split == "train"], df[df.split == "test"]
    Ytr, Yte = tr[ATK].values, te[ATK].values
    keep = [i for i in range(12) if Ytr[:, i].sum() >= 3 and Yte[:, i].sum() >= 1]   # labels evaluable on both sides
    tf = lambda: TfidfVectorizer(stop_words="english", ngram_range=(1, 2), min_df=2, max_features=6000, sublinear_tf=True)
    models = {
        "Prior baseline": Pipeline([("t", tf()), ("c", OneVsRestClassifier(DummyClassifier(strategy="prior")))]),
        "TF-IDF + OvR LinearSVC": Pipeline([("t", tf()), ("c", OneVsRestClassifier(LinearSVC(C=0.7, class_weight="balanced")))]),
        "TF-IDF + OvR Logistic Reg": Pipeline([("t", tf()), ("c", OneVsRestClassifier(LogisticRegression(C=10, class_weight="balanced", max_iter=2000)))]),
        "TF-IDF + Classifier Chain LR": Pipeline([("t", tf()), ("c", ClassifierChain(LogisticRegression(C=10, class_weight="balanced", max_iter=2000), random_state=SEED))]),
        "Embedding + OvR LR": Pipeline([("e", Embedder()), ("c", OneVsRestClassifier(LogisticRegression(C=10, class_weight="balanced", max_iter=2000)))]),
    }
    rows, fit, preds = [], {}, {}
    for n, m in models.items():
        t0 = time.perf_counter(); m.fit(tr.text_clean, Ytr); tt = time.perf_counter() - t0
        t0 = time.perf_counter(); P = m.predict(te.text_clean); ti = (time.perf_counter() - t0) / len(te) * 1000
        P = np.asarray(P).astype(int)
        rows.append(dict(model=n, hamming_loss=hamming_loss(Yte, P), subset_accuracy=accuracy_score(Yte, P), f1_micro=f1_score(Yte, P, average="micro", zero_division=0),
                         f1_macro=f1_score(Yte[:, keep], P[:, keep], average="macro", zero_division=0), f1_samples=f1_score(Yte, P, average="samples", zero_division=0),
                         jaccard_samples=jaccard_score(Yte, P, average="samples", zero_division=0), train_s=tt, infer_ms_per_row=ti))
        cvs = []
        for a, b in KFold(5, shuffle=True, random_state=SEED).split(tr):
            mm = clone(m).fit(tr.text_clean.iloc[a], Ytr[a]); cvs.append(f1_score(Ytr[b], np.asarray(mm.predict(tr.text_clean.iloc[b])).astype(int), average="micro", zero_division=0))
        rows[-1]["cv_f1_micro"] = float(np.mean(cvs))
        fit[n] = m; preds[n] = P
    res = pd.DataFrame(rows).set_index("model"); best = res.cv_f1_micro.idxmax()
    bl = preds[best]; per = pd.DataFrame({"label": ATTACK_CODES, "support_test": Yte.sum(0), "support_train": Ytr.sum(0), "f1": [f1_score(Yte[:, i], bl[:, i], zero_division=0) for i in range(12)],
                                          "precision": [precision_recall_fscore_support(Yte[:, i], bl[:, i], average="binary", zero_division=0)[0] for i in range(12)],
                                          "recall": [precision_recall_fscore_support(Yte[:, i], bl[:, i], average="binary", zero_division=0)[1] for i in range(12)]})
    per.to_csv(EVAL / "multilabel_per_label.csv", index=False)
    fig, ax = plt.subplots(1, 2, figsize=(13, 4.8)); res[["f1_micro", "f1_macro", "f1_samples", "subset_accuracy"]].plot(kind="bar", ax=ax[0]); ax[0].set(title="Multi-label models (hold-out)", ylim=(0, 1)); ax[0].tick_params(axis="x", rotation=30)
    sns.barplot(data=per, x="f1", y="label", ax=ax[1], color="#4c72b0"); ax[1].set(title=f"Per-label F1: {best}")
    for i, (s, l) in enumerate(zip(per.support_test, per.label)): ax[1].text(0.01, i, f"n={s}", va="center", fontsize=8)
    fig.tight_layout(); fig.savefig(VIZ / "ml_multilabel.png", dpi=140); plt.close(fig)
    joblib.dump(dict(model=fit[best], labels=ATTACK_CODES, name=best), MODELS / "multilabel_model.joblib")
    out = dict(best_model=best, selection_rule="highest 5-fold CV micro-F1 on TRAIN", labels_evaluable_macro=[ATTACK_CODES[i] for i in keep], test_support=dict(zip(ATTACK_CODES, map(int, Yte.sum(0)))),
               embedding_backend=fit["Embedding + OvR LR"].named_steps["e"].description)
    return res, out, fit


def main():
    seed_everything(); EVAL.mkdir(exist_ok=True); MODELS.mkdir(exist_ok=True)
    df = load_processed()
    r1, o1, *_ = severity_task(df); r2, o2, _ = harm_task(df); r3, o3, _ = multilabel_task(df)
    r1.to_csv(EVAL / "ml_severity_results.csv"); r2.to_csv(EVAL / "ml_harm_results.csv"); r3.to_csv(EVAL / "ml_multilabel_results.csv")
    save_json(dict(severity=o1, harm=o2, multilabel=o3, split_cut=str(df[df.split == "test"].date.min().date()), seed=SEED), EVAL / "ml_summary.json")
    pd.set_option("display.width", 220); pd.set_option("display.max_columns", 30)
    print("\nSEVERITY\n", r1.round(3).to_string()); print(json.dumps(o1, indent=1, default=str))
    print("\nHARM\n", r2.round(3).to_string()); print(json.dumps(o2, indent=1, default=str))
    print("\nMULTILABEL\n", r3.round(3).to_string()); print(json.dumps(o3, indent=1, default=str))


if __name__ == "__main__":
    main()
