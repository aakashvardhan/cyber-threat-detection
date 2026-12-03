"""Add Laya's full-test-split predictions to model_outputs.jsonl (the Research tab).

Laya (laya/laya_runs/laya_full_train) scores every test edge offline on a GPU and saves
full_test/predictions.npz: one row per edge (edge_id) and one column per question
("detection", "tactic_<name>", "mitre_<technique>"). test_manifest.parquet maps edge_id to
window_start, src_ip_zeek and dest_ip_zeek, which is how model_outputs.jsonl rows are matched to the
console's test edges.

The script replaces any earlier Laya rows and keeps the other models' rows. It stops if an edge
cannot be matched to the replay file, so a wrong manifest cannot silently drop predictions.

    python scripts/import_laya_predictions.py --predictions data/laya/predictions.npz \
        --manifest data/laya/test_manifest.parquet
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

MODEL = "Laya"
DATA = Path(__file__).resolve().parents[1] / "data"


def laya_rows(predictions: Path, manifest: Path, threshold: float) -> list[dict]:
    z = np.load(predictions, allow_pickle=False)
    frame = pd.read_parquet(manifest)
    if len(frame) != len(z["edge_id"]) or not (frame["edge_id"].to_numpy(dtype=str) == z["edge_id"]).all():
        raise SystemExit("test_manifest.parquet and predictions.npz list different edges or a different order")
    questions = [str(q) for q in z["question_ids"]]
    if questions[0] != "detection":
        raise SystemExit(f"Expected the first question to be 'detection', got {questions[0]!r}")
    probs = z["probabilities"].astype(float)
    mitre = [i for i, q in enumerate(questions) if q.startswith("mitre_")]
    tactic = [i for i, q in enumerate(questions) if q.startswith("tactic_")]

    rows = []
    for k, edge in enumerate(frame.itertuples(index=False)):
        p_attack = float(probs[k, 0])
        row = {"window_start": pd.Timestamp(edge.window_start).strftime("%Y-%m-%dT%H:%M:%SZ"),
               "src_ip_zeek": str(edge.src_ip_zeek), "dest_ip_zeek": str(edge.dest_ip_zeek),
               "model": MODEL, "label": "attack" if p_attack >= threshold else "normal",
               "attack_probability": round(p_attack, 4)}
        if p_attack >= threshold:
            t = max(mitre, key=lambda i: probs[k, i])
            row["technique_id"] = questions[t].removeprefix("mitre_")
            row["confidence"] = round(float(probs[k, t]), 4)
            a = max(tactic, key=lambda i: probs[k, i])
            row["tactic"] = questions[a].removeprefix("tactic_")
        rows.append(row)
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--predictions", type=Path, required=True, help="full_test/predictions.npz")
    parser.add_argument("--manifest", type=Path, required=True, help="test_manifest.parquet")
    parser.add_argument("--outputs", type=Path, default=DATA / "model_outputs.jsonl", help="model_outputs.jsonl to update")
    parser.add_argument("--replay", type=Path, default=DATA / "test_edges.parquet", help="the console's replay file")
    parser.add_argument("--threshold", type=float, default=0.5,
                        help="attack threshold (0.5 is the reported operating point; F1 0.998 on the full split)")
    parser.add_argument("--allow-missing", type=int, default=0,
                        help="skip up to this many Laya edges that are not in the replay file (default 0: stop)")
    args = parser.parse_args(argv)

    rows = laya_rows(args.predictions, args.manifest, args.threshold)

    replay = pd.read_parquet(args.replay, columns=["window_start", "src_ip_zeek", "dest_ip_zeek"])
    keys = {(pd.Timestamp(w).strftime("%Y-%m-%dT%H:%M:%SZ"), str(s), str(d))
            for w, s, d in replay.itertuples(index=False)}
    missing = [r for r in rows if (r["window_start"], r["src_ip_zeek"], r["dest_ip_zeek"]) not in keys]
    if len(missing) > args.allow_missing:
        print(f"{len(missing):,} of {len(rows):,} Laya edges are not in {args.replay}; first: {missing[0]}", file=sys.stderr)
        return 1
    if missing:
        skip = {id(r) for r in missing}
        rows = [r for r in rows if id(r) not in skip]
        print(f"Skipped {len(missing):,} Laya edges that are not in {args.replay}", file=sys.stderr)

    kept = []
    if args.outputs.exists():
        with args.outputs.open(encoding="utf-8") as handle:
            kept = [line for line in handle if line.strip() and json.loads(line).get("model") != MODEL]
    tmp = args.outputs.with_suffix(".jsonl.tmp")
    with tmp.open("w", encoding="utf-8") as out:
        for line in kept:
            out.write(line if line.endswith("\n") else line + "\n")
        for row in rows:
            out.write(json.dumps(row) + "\n")
    tmp.replace(args.outputs)
    attacks = sum(r["label"] == "attack" for r in rows)
    print(f"Wrote {len(rows):,} Laya rows ({attacks:,} attack) and kept {len(kept):,} rows of other models in {args.outputs}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
