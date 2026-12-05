"""Confidence intervals and paired significance tests for the RAG evaluation outputs (no LLM calls).

Run from the folder that holds the evaluation CSVs:
    python scripts/eval_stats.py

It reads whichever of these files exist:
  eval_rag_judge_<run>.csv   one row per judged incident (eval_rag_judge.py; run = graph, vector, graph_oracle,
                             graph_correctness, vector_correctness, graph_oracle_correctness, ...)
  eval_top_k.csv             one row per incident and k (eval_top_k.py)

and reports
  1. the mean of every metric with a 95% bootstrap confidence interval (10,000 resamples of incidents),
     overall and split by whether the detector's technique was right;
  2. paired comparisons on the same incidents:
       graph vs vector, graph vs graph_oracle (each also for the _correctness runs), and k = 1, 3 vs 5;
     binary metrics (correct_main, correct_any, mentions_truth, hit) use the exact McNemar test,
     continuous metrics use the Wilcoxon signed-rank test; both report the mean difference with a paired
     bootstrap 95% CI.
Within each comparison the p-values are also Holm-adjusted across its metrics (p_holm), so a single small p-value
among many metrics is not over-read. Primary comparisons: top-k k = 5 vs k = 3 (Recall@k, faithfulness) and
GraphRAG vs vector (answer correctness).
Writes eval_stats.json.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd
from scipy import stats

JUDGE_METRICS = ["contextual_precision", "contextual_recall", "contextual_relevancy", "faithfulness",
                 "answer_relevancy", "groundedness", "unsupported_claims", "correct_main", "correct_any", "mentions_truth"]
TOPK_METRICS = ["truth_in_top_k", "hit", "precision", "recall", "mrr", "ndcg", "groundedness", "faithfulness",
                "answer_relevancy"]
BINARY = {"correct_main", "correct_any", "mentions_truth", "hit", "truth_in_top_k", "detector_correct"}
B = 10_000
RNG = np.random.default_rng(0)


def as_float(series: pd.Series) -> pd.Series:
    if series.dtype == object:
        series = series.map(lambda v: {"true": 1.0, "false": 0.0}.get(str(v).strip().lower(), v))
    return pd.to_numeric(series, errors="coerce").astype(float)


def ci(values) -> dict | None:
    x = np.asarray(pd.Series(values).dropna(), dtype=float)
    if len(x) == 0:
        return None
    means = x[RNG.integers(0, len(x), (B, len(x)))].mean(axis=1)
    return {"mean": round(float(x.mean()), 4), "ci95": [round(float(np.percentile(means, 2.5)), 4),
                                                        round(float(np.percentile(means, 97.5)), 4)], "n": int(len(x))}


def paired(a: pd.Series, b: pd.Series, metric: str) -> dict | None:
    """a and b indexed by incident; returns the difference b - a."""
    both = pd.concat([a.rename("a"), b.rename("b")], axis=1).dropna()
    if len(both) < 2:
        return None
    d = (both.b - both.a).to_numpy()
    boot = d[RNG.integers(0, len(d), (B, len(d)))].mean(axis=1)
    out = {"n": int(len(both)), "mean_a": round(float(both.a.mean()), 4), "mean_b": round(float(both.b.mean()), 4),
           "diff_b_minus_a": round(float(d.mean()), 4),
           "diff_ci95": [round(float(np.percentile(boot, 2.5)), 4), round(float(np.percentile(boot, 97.5)), 4)]}
    if metric in BINARY:
        only_a = int(((both.a == 1) & (both.b == 0)).sum())
        only_b = int(((both.a == 0) & (both.b == 1)).sum())
        p = stats.binomtest(only_b, only_a + only_b, 0.5).pvalue if only_a + only_b else 1.0
        out.update({"test": "McNemar (exact)", "only_a": only_a, "only_b": only_b, "p": round(float(p), 4)})
    else:
        if np.allclose(d, 0):
            p = 1.0
        else:
            p = stats.wilcoxon(both.a, both.b, zero_method="zsplit").pvalue
        out.update({"test": "Wilcoxon signed-rank", "p": round(float(p), 4)})
    return out


def holm(block: dict) -> None:
    """Holm-adjust the p-values of one comparison family in place (adds p_holm)."""
    items = sorted(((r["p"], m) for m, r in block.items()), key=lambda x: x[0])
    k, running = len(items), 0.0
    for i, (p, m) in enumerate(items):
        running = max(running, min(1.0, (k - i) * p))
        block[m]["p_holm"] = round(running, 4)


def load_judge(folder: Path) -> dict[str, pd.DataFrame]:
    runs = {}
    for f in sorted(folder.glob("eval_rag_judge_*.csv")):
        run = f.stem.removeprefix("eval_rag_judge_")
        if run.endswith("dryrun"):
            continue
        df = pd.read_csv(f)
        if "error" in df:                     # a contextual-judge error voids only the contextual metrics of that row
            ctx = [m for m in ("contextual_precision", "contextual_recall", "contextual_relevancy", "faithfulness",
                               "answer_relevancy", "unsupported_claims") if m in df]
            df.loc[df["error"].notna(), ctx] = np.nan
        for m in [*JUDGE_METRICS, "detector_correct"]:
            if m in df:
                df[m] = as_float(df[m])
        runs[run] = df.set_index("incident_id")
    return runs


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dir", default=".", help="folder with the evaluation CSVs")
    args = parser.parse_args()
    folder = Path(args.dir)
    result = {"bootstrap_resamples": B, "runs": {}, "comparisons": {}, "top_k": {}}

    runs = load_judge(folder)
    for run, df in runs.items():
        block = {"incidents": len(df)}
        for m in JUDGE_METRICS:
            if m in df and df[m].notna().any():
                block[m] = {"all": ci(df[m])}
                if "detector_correct" in df:
                    block[m]["detector_right"] = ci(df.loc[df.detector_correct == 1, m])
                    block[m]["detector_wrong"] = ci(df.loc[df.detector_correct == 0, m])
        result["runs"][run] = block

    pairs = []
    for suffix in ("", "_correctness"):
        pairs += [(f"vector{suffix}", f"graph{suffix}"), (f"graph{suffix}", f"graph_oracle{suffix}"),
                  (f"vector{suffix}", f"vector_oracle{suffix}")]
    for a, b in pairs:
        if a in runs and b in runs:
            block = {}
            for m in JUDGE_METRICS:
                if m in runs[a] and m in runs[b] and runs[a][m].notna().any() and runs[b][m].notna().any():
                    r = paired(runs[a][m], runs[b][m], m)
                    if r:
                        block[m] = r
            holm(block)
            result["comparisons"][f"{b} vs {a}"] = block

    topk = folder / "eval_top_k.csv"
    if topk.exists():
        df = pd.read_csv(topk).rename(columns=lambda c: c[:-2] if c.endswith("@k") else c)
        for m in TOPK_METRICS:
            if m in df:
                df[m] = as_float(df[m])
        for k, g in df.groupby("k"):
            result["top_k"][f"k={k}"] = {m: ci(g[m]) for m in TOPK_METRICS if m in g and g[m].notna().any()}
        wide = {k: g.set_index("incident_id") for k, g in df.groupby("k")}
        for a in (1, 3):
            if a in wide and 5 in wide:
                block = {}
                for m in TOPK_METRICS:
                    if m in wide[a] and wide[a][m].notna().any() and wide[5][m].notna().any():
                        r = paired(wide[a][m], wide[5][m], m)
                        if r:
                            block[m] = r
                holm(block)
                result["comparisons"][f"k=5 vs k={a}"] = block

    Path(folder / "eval_stats.json").write_text(json.dumps(result, indent=2))

    def fmt(c):
        return f"{c['mean']:.3f} [{c['ci95'][0]:.3f}, {c['ci95'][1]:.3f}] n={c['n']}" if c else "-"
    for run, block in result["runs"].items():
        print(f"\n== {run} ({block['incidents']} incidents): mean [95% CI]")
        for m, v in block.items():
            if isinstance(v, dict):
                print(f"  {m:22s} all {fmt(v['all'])}" + (f" | right {fmt(v.get('detector_right'))} | wrong {fmt(v.get('detector_wrong'))}"
                                                         if "detector_right" in v else ""))
    for k, block in result["top_k"].items():
        print(f"\n== top-k {k}")
        for m, c in block.items():
            print(f"  {m:22s} {fmt(c)}")
    for name, block in result["comparisons"].items():
        print(f"\n== {name}: difference [95% CI], test, p")
        for m, r in block.items():
            print(f"  {m:22s} {r['mean_a']:.3f} -> {r['mean_b']:.3f}  diff {r['diff_b_minus_a']:+.3f} "
                  f"[{r['diff_ci95'][0]:+.3f}, {r['diff_ci95'][1]:+.3f}]  {r['test']}, p = {r['p']}, Holm p = {r.get('p_holm')}  (n={r['n']})")
    print("\n-> eval_stats.json")


if __name__ == "__main__":
    main()
