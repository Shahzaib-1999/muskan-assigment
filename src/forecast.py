"""Task 07: forecast monthly RECORDED incidents through Dec-2027. Run: python -m src.forecast"""
from __future__ import annotations
import logging, warnings
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from statsmodels.tsa.arima.model import ARIMA
from statsmodels.tsa.holtwinters import ExponentialSmoothing
from src.common import *
warnings.filterwarnings("ignore"); logging.getLogger("cmdstanpy").setLevel(logging.ERROR); logging.getLogger("prophet").setLevel(logging.ERROR)


def f_naive(y, h):
    return np.repeat(y[-1], h), None
def f_ma(y, h, w=3):
    return np.repeat(np.mean(y[-w:]), h), None
def f_ets(y, h):
    m = ExponentialSmoothing(y, trend="add", damped_trend=True, initialization_method="estimated").fit()
    return m.forecast(h), m
def f_arima(y, h):
    m = ARIMA(y, order=(1, 1, 1)).fit(); return m.forecast(h), m
def f_prophet(y, h, idx=None):
    from prophet import Prophet
    d = pd.DataFrame({"ds": idx, "y": y}); m = Prophet(yearly_seasonality=False, weekly_seasonality=False, daily_seasonality=False, interval_width=0.8)
    m.fit(d); fut = m.make_future_dataframe(h, freq="MS"); return m.predict(fut).yhat.values[-h:], m

MODELS = {"Naive (last)": f_naive, "Moving average (3)": f_ma, "Holt damped ETS": f_ets, "ARIMA(1,1,1)": f_arima, "Prophet": f_prophet}


def rolling_origin(y, idx, init=10, h=3):
    rows = []
    for name, fn in MODELS.items():
        errs = []
        for t in range(init, len(y) - h + 1):
            try:
                p = fn(y[:t], h, idx[:t])[0] if name == "Prophet" else fn(y[:t], h)[0]
                errs.append(np.asarray(p) - y[t:t + h])
            except Exception as e:
                errs.append(np.full(h, np.nan))
        E = np.array(errs); rows.append(dict(model=name, MAE=np.nanmean(np.abs(E)), RMSE=np.sqrt(np.nanmean(E ** 2)), n_origins=len(E)))
    return pd.DataFrame(rows).set_index("model")


def run():
    seed_everything(); df = load_processed()
    m_all = df.groupby("year_month").size(); m_all.index = pd.PeriodIndex(m_all.index, freq="M")
    # Dec-2024 has 1 record (archive start) and Oct-2026 is partial (data stops 9 Oct): both excluded from fitting.
    ser = m_all.loc["2025-01":"2026-09"]; idx = ser.index.to_timestamp(); y = ser.values.astype(float)
    recon = dict(total_records=int(m_all.sum()), fitted_months=len(ser), fitted_total=int(ser.sum()), excluded={str(k): int(v) for k, v in m_all.drop(ser.index).items()},
                 reconciles=bool(int(m_all.sum()) == len(df)), max_month=str(ser.idxmax()), max_value=int(ser.max()))
    cv = rolling_origin(y, idx); cv_robust = None
    y_cap = y.copy(); y_cap[ser.index.get_loc(pd.Period("2026-09"))] = 31          # robustness: cap the Sept-2026 batch spike at Aug-level
    cv_robust = rolling_origin(y_cap, idx)
    H = 15; fidx = pd.period_range("2026-10", periods=H, freq="M").to_timestamp(); fc = {}; best = cv.RMSE.idxmin()
    resid_sd = np.std(np.diff(y)) if len(y) > 3 else 1.0
    for name, fn in MODELS.items():
        if name == "Prophet": p, mod = fn(y, H, idx); fc[name] = dict(mean=p)
        else: p, mod = fn(y, H)
        p = np.asarray(p, float)
        if name == "ARIMA(1,1,1)": ci = mod.get_forecast(H).conf_int(alpha=0.2); fc[name] = dict(mean=p, lo=ci[:, 0], hi=ci[:, 1])
        elif name == "Prophet":
            fut = mod.make_future_dataframe(H, freq="MS"); pr = mod.predict(fut); fc[name] = dict(mean=p, lo=pr.yhat_lower.values[-H:], hi=pr.yhat_upper.values[-H:])
        else:
            hh = np.arange(1, H + 1); fc[name] = dict(mean=p, lo=p - 1.28 * resid_sd * np.sqrt(hh), hi=p + 1.28 * resid_sd * np.sqrt(hh))   # random-walk-style 80% band
    # scenario: treat the Sep-2026 batch (80) as an ingestion artefact (capped at 31) -> ETS / Prophet on capped series
    sc = {}
    for nm in ["Holt damped ETS", "Prophet"]:
        p_, m_ = (MODELS[nm](y_cap, H, idx) if nm == "Prophet" else MODELS[nm](y_cap, H)); sc[nm + " (spike capped)"] = np.maximum(np.asarray(p_, float), 0)
    oct_pace = float((df.year_month == "2026-10").sum()) / 9 * 31
    fig, ax = plt.subplots(1, 2, figsize=(16, 5.2))
    for a, show in [(ax[0], ["Naive (last)", "Moving average (3)", "Holt damped ETS", "ARIMA(1,1,1)", "Prophet"]), (ax[1], [best])]:
        a.plot(idx, y, "k-o", label="history (Jan-25..Sep-26)", ms=4)
        a.scatter([pd.Timestamp("2026-10-01")], [int((df.year_month == "2026-10").sum())], color="red", marker="x", s=60, label="Oct-26 partial (to 9 Oct)")
        for n in show:
            a.plot(fidx, np.maximum(fc[n]["mean"], 0), "--", label=n)
            if "lo" in fc[n] and len(show) == 1: a.fill_between(fidx, np.maximum(fc[n]["lo"], 0), fc[n]["hi"], alpha=0.2, label="80% interval")
        if len(show) == 1:
            for n_, v_ in sc.items(): a.plot(fidx, v_, ":", lw=2, label=n_)
        a.axvline(pd.Timestamp("2026-09-15"), color="grey", ls=":"); a.set(ylabel="recorded items / month"); a.legend(fontsize=7)
    ax[0].set(title="Forecast comparison to Dec-2027"); ax[1].set(title=f"Best by rolling-origin RMSE: {best}, with 80% interval")
    fig.tight_layout(); fig.savefig(VIZ / "forecast_comparison.png", dpi=140); plt.close(fig)
    fdf = pd.DataFrame({"month": fidx.strftime("%Y-%m")});
    for n, v in fc.items():
        fdf[n] = np.round(np.maximum(v["mean"], 0), 1)
        if "lo" in v: fdf[n + " lo80"] = np.round(np.maximum(v["lo"], 0), 1); fdf[n + " hi80"] = np.round(v["hi"], 1)
    for n_, v_ in sc.items(): fdf[n_] = np.round(v_, 1)
    fdf.to_csv(EVAL / "forecast_values.csv", index=False)
    cv.to_csv(EVAL / "forecast_cv.csv"); cv_robust.to_csv(EVAL / "forecast_cv_capped_spike.csv")
    out = dict(reconciliation=recon, rolling_origin=cv.round(3).to_dict("index"), rolling_origin_spike_capped=cv_robust.round(3).to_dict("index"), best_model=best, oct_2026_pace_extrapolated=oct_pace, capped_spike_forecast_2027_total={k: float(v[3:].sum()) for k, v in sc.items()},
               note_on_best="Holt ETS wins RMSE mainly because it follows the Sep-2026 spike; it extrapolates ~180/month by Dec-2027 which is implausible given the partial Oct-2026 pace. Treat as scenario, not prediction.",
               best_model_total_2027=float(np.maximum(fc[best]["mean"], 0)[3:].sum()),
               limitations=["21 monthly points cannot support seasonality or reliable trend estimation.",
                            "Counts measure what the archive RECORDED; coverage/curation changes (e.g. the Sep-2026 batch of 80) drive the series, so this says nothing about global attack prevalence.",
                            f"Rolling-origin uses only {int(cv.n_origins.iat[0])} origins x 3 steps: error estimates are very noisy and dominated by the Sep-2026 spike.",
                            "Intervals for naive/MA/ETS are heuristic random-walk bands; ARIMA/Prophet intervals assume model correctness."])
    save_json(out, EVAL / "forecast_summary.json")
    print(json.dumps(recon, indent=1)); print(cv.round(2)); print(cv_robust.round(2)); print("best", best); print(fdf[["month", best]].head(15).T.to_string())


if __name__ == "__main__":
    run()
