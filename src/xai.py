"""Task 15: explainability (SHAP, LIME), uncertainty/calibration, error analysis and risk-score sensitivity. Run: python -m src.xai"""
from __future__ import annotations
import warnings, joblib
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt, shap
from lime.lime_text import LimeTextExplainer
from scipy.stats import spearmanr
from sklearn.base import clone
from sklearn.model_selection import StratifiedKFold, cross_val_predict
from sklearn.pipeline import Pipeline
from sklearn.metrics import brier_score_loss
from sklearn.calibration import calibration_curve
from xgboost import XGBClassifier
from src.common import *
from src import risk
from src.ml import make_pre, SEV_KEEP, SEV_INT, CAT, NUM, ATK
warnings.filterwarnings("ignore")


def fit_xgb(train, ycol, y_map, binary):
    clf = XGBClassifier(n_estimators=150, max_depth=4, learning_rate=0.1, subsample=0.9, colsample_bytree=0.6, random_state=SEED, n_jobs=1, verbosity=0, eval_metric="logloss" if binary else "mlogloss")
    pipe = Pipeline([("pre", make_pre()), ("clf", clf)]); pipe.fit(train, train[ycol].map(y_map)); return pipe


def shap_global(pipe, X, names, title, fname, multi):
    Xt = pipe.named_steps["pre"].transform(X); Xt = Xt.toarray() if hasattr(Xt, "toarray") else Xt
    fn = [n.split("__", 1)[-1] for n in pipe.named_steps["pre"].get_feature_names_out()]
    sv = shap.TreeExplainer(pipe.named_steps["clf"]).shap_values(Xt)
    sv = np.stack(sv, -1) if isinstance(sv, list) else sv
    imp = np.abs(sv).mean(axis=(0, 2) if sv.ndim == 3 else 0); top = np.argsort(imp)[::-1][:20]
    fig, ax = plt.subplots(figsize=(8, 7)); ax.barh([fn[i] for i in top][::-1], imp[top][::-1], color="#4c72b0"); ax.set(title=title, xlabel="mean |SHAP|"); fig.tight_layout(); fig.savefig(VIZ / fname, dpi=140); plt.close(fig)
    return sv, Xt, fn, [(fn[i], float(imp[i])) for i in top[:12]]


def local_shap(pipe, sv, Xt, fn, i, cls, fname, title):
    v = sv[i, :, cls] if sv.ndim == 3 else sv[i]; top = np.argsort(np.abs(v))[::-1][:12]
    fig, ax = plt.subplots(figsize=(8, 5)); ax.barh([f"{fn[j]} = {Xt[i, j]:.2f}" for j in top][::-1], v[top][::-1], color=["#d73027" if x > 0 else "#4575b4" for x in v[top][::-1]]); ax.axvline(0, color="k", lw=.8)
    ax.set(title=title, xlabel="SHAP value (red pushes toward predicted class/harm)"); fig.tight_layout(); fig.savefig(VIZ / fname, dpi=140); plt.close(fig)
    return [(fn[j], float(v[j])) for j in top[:6]]


def risk_sensitivity(df, harm_oof):
    S = df.severity.map(risk.SEV_SCORE).values.astype(float); H = 100 * harm_oof
    E = np.array([risk.exposure(l.split(";"), m if m == m else None) for l, m in zip(df.attack_type_code, df.max_cvss)]); A = np.array([risk.autonomy(l.split(";"), a) for l, a in zip(df.attack_type_code, df.mentions_agent)])
    comp = np.vstack([S, H, E, A]).T; w0 = np.array([risk.WEIGHTS[k] for k in "SHEA"]); R0 = comp @ w0; top0 = set(np.argsort(-R0)[:40])
    out = dict(spearman_risk_vs_severity_rank=float(spearmanr(R0, df.severity_rank)[0]), band_counts={risk.band(x): int(c) for x, c in zip([90, 65, 45, 10], [0, 0, 0, 0])})
    out["band_counts"] = pd.Series([risk.band(x) for x in R0]).value_counts().to_dict()
    one = []
    for j, k in enumerate("SHEA"):
        for d in (-0.10, 0.10):
            w = w0.copy(); w[j] = max(w[j] + d, 0); w /= w.sum(); R = comp @ w; one.append(dict(weight=k, delta=d, spearman=float(spearmanr(R0, R)[0]), top40_overlap=len(top0 & set(np.argsort(-R)[:40])) / 40, band_changes=float(np.mean([risk.band(a) != risk.band(b) for a, b in zip(R0, R)]))))
    rng = np.random.default_rng(SEED); mc = []
    for _ in range(1000):
        w = rng.dirichlet(w0 * 20); R = comp @ w; mc.append((spearmanr(R0, R)[0], len(top0 & set(np.argsort(-R)[:40])) / 40))
    mc = np.array(mc); out.update(one_at_a_time=one, monte_carlo=dict(n=1000, spearman_mean=float(mc[:, 0].mean()), spearman_p5=float(np.percentile(mc[:, 0], 5)), top40_overlap_mean=float(mc[:, 1].mean()), top40_overlap_p5=float(np.percentile(mc[:, 1], 5))))
    th = []
    for sh in (-5, 5): th.append(dict(shift=sh, share_changing_band=float(np.mean([risk.band(x) != risk.band(x + sh) for x in R0]))))
    out["threshold_shift"] = th
    fig, ax = plt.subplots(1, 2, figsize=(12, 4.2)); o = pd.DataFrame(one); ax[0].barh([f"{r.weight} {r.delta:+.1f}" for r in o.itertuples()], 1 - o.spearman, color="#d95f02"); ax[0].set(title="Rank change (1 - Spearman) when one weight moves +/-0.10", xlabel="1 - rho")
    ax[1].hist(mc[:, 0], bins=30, color="#4c72b0"); ax[1].set(title="Monte-Carlo weight perturbation: Spearman vs baseline", xlabel="rho"); fig.tight_layout(); fig.savefig(VIZ / "risk_sensitivity.png", dpi=140); plt.close(fig)
    pd.DataFrame(dict(incident_id=df.incident_id, title=df.title, severity=df.severity, S=S, H=H.round(1), E=E, A=A, R=R0.round(1), band=[risk.band(x) for x in R0])).sort_values("R", ascending=False).to_csv(EVAL / "risk_scores_all.csv", index=False)
    return out


def run():
    seed_everything(); df = load_processed(); sev = df[df.severity.isin(SEV_KEEP)]; tr_s, te_s = sev[sev.split == "train"], sev[sev.split == "test"]; tr, te = df[df.split == "train"], df[df.split == "test"]; out = {}
    # ---- severity SHAP (XGBoost) ----
    ps = fit_xgb(tr_s, "severity", SEV_INT, False); sv, Xt, fn, top = shap_global(ps, te_s, None, "SHAP global importance - severity (XGBoost, test set)", "xai_shap_severity_global.png", True)
    pred = ps.predict(te_s); i = int(np.where((pred == 3))[0][0]) if (pred == 3).any() else 0
    out["severity_shap_top"] = top; out["severity_local_example"] = dict(incident_id=te_s.incident_id.iloc[i], title=te_s.title.iloc[i], predicted=SEV_KEEP[pred[i]], actual=te_s.severity.iloc[i], top_contrib=local_shap(ps, sv, Xt, fn, i, int(pred[i]), "xai_shap_severity_local.png", f"SHAP local: {te_s.incident_id.iloc[i][:40]} -> {SEV_KEEP[pred[i]]}"))
    # ---- harm SHAP (XGBoost) ----
    ph = fit_xgb(tr, "real_harm_confirmed", {0: 0, 1: 1}, True); svh, Xth, fnh, toph = shap_global(ph, te, None, "SHAP global importance - confirmed harm (XGBoost, test set)", "xai_shap_harm_global.png", False)
    ph_pred = ph.predict_proba(te)[:, 1]; j = int(np.argmax(ph_pred)); out["harm_shap_top"] = toph
    out["harm_local_example"] = dict(incident_id=te.incident_id.iloc[j], p_harm=float(ph_pred[j]), actual=int(te.real_harm_confirmed.iloc[j]), top_contrib=local_shap(ph, svh, Xth, fnh, j, 1, "xai_shap_harm_local.png", f"SHAP local (harm): {te.incident_id.iloc[j][:40]}"))
    # ---- LIME on the saved best harm model (SVM) ----
    best = joblib.load(MODELS / "harm_model.joblib")["model"]; row = te.iloc[[j]]
    def pf(texts): 
        d = pd.concat([row] * len(texts), ignore_index=True); d["text_clean"] = list(texts); return best.predict_proba(d)
    exp = LimeTextExplainer(class_names=["not confirmed", "confirmed"], random_state=SEED).explain_instance(row.text_clean.iat[0], pf, num_features=10, num_samples=800)
    fig = exp.as_pyplot_figure(); fig.set_size_inches(8, 4.5); fig.tight_layout(); fig.savefig(VIZ / "xai_lime_harm.png", dpi=140); plt.close(fig); out["lime_harm"] = dict(incident_id=row.incident_id.iat[0], weights=[(w, round(v, 4)) for w, v in exp.as_list()])
    # ---- uncertainty & calibration (harm, saved best model) ----
    pb = best.predict_proba(te)[:, 1]; y = te.real_harm_confirmed.values; fr, mp = calibration_curve(y, pb, n_bins=5, strategy="quantile")
    fig, ax = plt.subplots(1, 2, figsize=(11, 4.2)); ax[0].plot(mp, fr, "o-"); ax[0].plot([0, 1], [0, 1], "k--"); ax[0].set(title=f"Reliability (harm, n={len(te)})  Brier={brier_score_loss(y, pb):.3f}", xlabel="mean predicted", ylabel="observed rate")
    unc = np.abs(pb - 0.5); err = ((pb >= 0.5).astype(int) != y); q = pd.qcut(unc, 3, labels=["most uncertain", "middle", "most confident"], duplicates="drop")
    er = pd.Series(err).groupby(q).mean(); ax[1].bar(er.index.astype(str), er.values, color="#d95f02"); ax[1].set(title="Error rate by confidence tercile", ylabel="error rate"); fig.tight_layout(); fig.savefig(VIZ / "xai_uncertainty.png", dpi=140); plt.close(fig)
    out["uncertainty"] = dict(brier=float(brier_score_loss(y, pb)), error_by_confidence=er.round(3).to_dict(), most_uncertain=te.assign(p=pb).iloc[np.argsort(unc)[:5]][["incident_id", "p", "real_harm_confirmed"]].round(3).to_dict("records"))
    e = te.assign(p=pb, pred=(pb >= 0.5).astype(int)); e = e[e.pred != e.real_harm_confirmed]
    out["error_analysis"] = dict(n_errors=int(len(e)), by_kind=e.incident_kind.value_counts().to_dict(), by_primary_attack=e.primary_attack.value_counts().to_dict(), false_negatives=int(((e.pred == 0) & (e.real_harm_confirmed == 1)).sum()), false_positives=int(((e.pred == 1) & (e.real_harm_confirmed == 0)).sum()),
                                 examples=e[["incident_id", "title", "real_harm_confirmed", "p"]].head(6).round(3).to_dict("records"))
    # ---- risk score sensitivity (out-of-fold harm probabilities) ----
    oof = cross_val_predict(Pipeline([("pre", make_pre()), ("clf", clone(best.named_steps["clf"]))]), df, df.real_harm_confirmed, cv=StratifiedKFold(5, shuffle=True, random_state=SEED), method="predict_proba")[:, 1]
    out["risk"] = risk_sensitivity(df, oof); out["risk_formula"] = dict(weights=risk.WEIGHTS, thresholds=risk.THRESHOLDS, severity_map=risk.SEV_SCORE, exposure=risk.EXPOSURE, autonomy=risk.AUTONOMY)
    save_json(out, EVAL / "xai_summary.json"); print(json.dumps({k: out[k] for k in ["severity_shap_top", "harm_shap_top", "uncertainty", "error_analysis"]}, indent=1, default=str)[:2600]); print(json.dumps(out["risk"], indent=1, default=str)[:1800])


if __name__ == "__main__":
    run()
