"""Analysis layer tests on SYNTHETIC fixtures (never results)."""
import os

import numpy as np
import pandas as pd
import pytest

from pc2.analysis import SyntheticDataError, load_run, wilson
from pc2.analysis import evaluate as ev
from pc2.analysis import figures
from pc2.analysis.stats import bootstrap_ci, factor_effects, firth_logit
from pc2.analysis.survival import km_by_group, survival_table


@pytest.fixture(scope="module")
def trials(synthetic_root):
    return load_run(synthetic_root, allow_synthetic=True)


def test_synthetic_runs_are_refused(synthetic_root):
    with pytest.raises(SyntheticDataError):
        load_run(synthetic_root)


def test_wilson():
    assert wilson(0, 0) is None
    lo, hi = wilson(5, 10)
    assert 0.2 < lo < 0.5 < hi < 0.8
    assert wilson(10, 10)[1] == pytest.approx(1.0) and wilson(10, 10)[0] > 0.6


def test_frames_and_summary(trials):
    units, tdf, ts = ev.evaluate(trials)
    assert len(tdf) == len(trials)
    assert set(units["outcome"]) <= {"tp", "fp", "fn", "tn", "time_miss"}
    s = ev.summarize(units, tdf, ts)
    assert 0 <= s["precision"] <= 1 and s["tn"] > 0
    by = ev.summarize(units, by="stage")
    assert len(by) == 8
    hm = ev.attack_surface(tdf)
    assert hm.shape[0] >= 2


def test_factor_effects_modes():
    rng = np.random.default_rng(0)
    n = 400
    d = pd.DataFrame(dict(channel=rng.choice(["a", "b"], n), fmt=rng.choice(["jpeg", "png", "mp4"], n),
                          noise=rng.choice(["low", "high"], n)))
    lin = -0.5 + 1.2 * (d.channel == "b") + 0.8 * (d.fmt == "mp4")
    d["y"] = (rng.random(n) < 1 / (1 + np.exp(-lin))).astype(int)
    r = factor_effects(d, factors=("channel", "fmt", "noise"), group="fmt")
    assert r["method"] == "gee"
    row = r["table"][r["table"].term.str.contains("channel")].iloc[0]
    assert row.odds_ratio > 1.5
    # separation -> Firth
    d2 = d.copy()
    d2.loc[d2.channel == "b", "y"] = 1
    r2 = factor_effects(d2, factors=("channel", "fmt", "noise"), group="fmt")
    assert r2["method"] == "firth" and np.isfinite(r2["table"].coef).all()
    # deterministic outcome per configuration cell -> descriptive
    d3 = d.copy()
    d3["y"] = ((d3.channel == "b") & (d3.fmt != "png")).astype(int)
    r3 = factor_effects(d3, factors=("channel", "fmt", "noise"))
    assert r3["method"] == "descriptive" and "ci" in r3["table"]


def test_firth_finite_under_separation():
    X = np.column_stack([np.ones(20), np.r_[np.zeros(10), np.ones(10)]])
    y = np.r_[np.zeros(10), np.ones(10)]
    b, se = firth_logit(X, y)
    assert np.all(np.isfinite(b)) and abs(b[1]) < 10


def test_bootstrap_grouped():
    d = pd.DataFrame(dict(g=np.repeat(np.arange(10), 5), y=np.tile([0, 1, 1, 0, 1], 10)))
    r = bootstrap_ci(d, lambda x: x["y"].mean(), "g", n_boot=200)
    assert r["lo"] <= r["point"] <= r["hi"]
    assert bootstrap_ci(d.iloc[:0], lambda x: None, "g")["point"] is None


def test_survival():
    df = pd.DataFrame(dict(group=["a"] * 6 + ["b"] * 4,
                           last_present=[10, 10, 60, 60, 300, 300, 60, 60, 60, 10],
                           first_absent=[60, 60, 300, None, None, None, None, None, None, 60]))
    t = survival_table(df)
    a300 = t[(t.group == "a") & (t.t == 300)].survival.iloc[0]
    assert abs(a300 - 4 / 9) < 1e-9
    assert km_by_group(df)["b"].survival_function_.iloc[-1, 0] == pytest.approx(3 / 4)


def test_ablations_and_figures(trials, tmp_path):
    sub = trials[:12]
    groups = [t["spec"].trial_id for t in sub]
    abl = pd.concat([ev.ablate_param(sub, "clock", ["multi", "none"]),
                     ev.ablate_confidence(sub, groups, n_splits=3)], ignore_index=True)
    assert set(abl["ablation"]) == {"clock", "confidence"}
    sw = ev.tolerance_sweep(sub, [int(50e6), int(2e9), int(10e9)])
    rec = [r for r in sw["recall"] if r is not None]
    assert rec == sorted(rec)  # recall is monotone in tolerance
    units, tdf, ts = ev.evaluate(sub)
    out = []
    out.append(figures.heatmap(ev.attack_surface(tdf), str(tmp_path / "h.pdf"), synthetic=True))
    out.append(figures.ablation_bars(abl, str(tmp_path / "a.pdf"), synthetic=True))
    out.append(figures.tolerance_curve(sw, str(tmp_path / "t.pdf"), synthetic=True))
    from pc2.correlate.calibrate import reliability_bins
    out.append(figures.reliability_diagram({"m": reliability_bins([0.1, 0.9, 0.8], [0, 1, 1])},
                                           str(tmp_path / "r.pdf"), synthetic=True))
    df = pd.DataFrame(dict(group=["a"] * 3, last_present=[10, 10, 60], first_absent=[60, None, None]))
    out.append(figures.km_curves(km_by_group(df), str(tmp_path / "k.pdf"), synthetic=True))
    for p in out:
        assert os.path.getsize(p) > 1000 and open(p, "rb").read(4) == b"%PDF"


def test_checked_in_fixture_layout():
    root = os.path.join(os.path.dirname(__file__), "fixtures", "SYNTHETIC_run")
    if not os.path.isdir(root):
        pytest.skip("regenerate with: python -m tests.pc2.fixtures.synth")
    with pytest.raises(SyntheticDataError):
        load_run(root)
    tr = load_run(root, allow_synthetic=True)
    assert tr and all(t["synthetic"] for t in tr)
    for name in ("spec.json", "anchor_pre.json", "anchor_post.json", "ledger.json", "witness.json",
                 "observations.jsonl", os.path.join("reference", "ref_events.jsonl")):
        assert os.path.exists(os.path.join(tr[0]["dir"], name))
