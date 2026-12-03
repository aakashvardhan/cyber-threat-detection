"""Add the GraphRAG detector's test-split predictions to model_outputs.jsonl (the Research tab).

The GraphRAG detector (GraphRAG/ notebook, Sai) retrieves similar training attack cases with kNN and
expands them over a case graph; Llama 3.2 3B (Ollama) then gives the final labels. It is scored offline
on every test edge. Its output folder (outputs/ollama_fast/llama3.2_3b) holds two JSONL files with one
row per test edge:

    graphrag_outputs.jsonl          full pipeline (retrieval + LLM)
    graph_retrieval_outputs.jsonl   retrieval stage only (ablation)

The script renames the models for the console, turns "benign" into "normal", marks timestamps as UTC,
replaces earlier rows of these models and keeps the other models' rows. It stops if more edges than
--allow-missing cannot be matched to the replay file.

    python scripts/import_graphrag_predictions.py --folder data/graphrag/llama3.2_3b
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import pandas as pd

DATA = Path(__file__).resolve().parents[1] / "data"
FILES = {
    "graphrag_outputs.jsonl": "GraphRAG detector (Llama 3.2 3B)",
    "graph_retrieval_outputs.jsonl": "GraphRAG retrieval only",
}
MODELS = set(FILES.values())


def utc(value: str) -> str:
    """The notebook writes naive UTC timestamps; the console uses ...Z."""
    ts = pd.Timestamp(value)
    ts = ts.tz_localize("UTC") if ts.tzinfo is None else ts.tz_convert("UTC")
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ")


def graphrag_rows(folder: Path, include_retrieval: bool) -> list[dict]:
    rows = []
    for name, model in FILES.items():
        if model != FILES["graphrag_outputs.jsonl"] and not include_retrieval:
            continue
        path = folder / name
        if not path.exists():
            raise SystemExit(f"{path} not found")
        with path.open(encoding="utf-8") as handle:
            for line in handle:
                if not line.strip():
                    continue
                r = json.loads(line)
                attack = r.get("label") == "attack"
                row = {"window_start": utc(r["window_start"]), "src_ip_zeek": str(r["src_ip_zeek"]),
                       "dest_ip_zeek": str(r["dest_ip_zeek"]), "model": model,
                       "label": "attack" if attack else "normal", "attack_probability": r.get("attack_probability")}
                if attack and r.get("technique_id"):
                    row["technique_id"] = r["technique_id"]
                    if r.get("confidence") is not None:
                        row["confidence"] = round(float(r["confidence"]), 4)
                rows.append(row)
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--folder", type=Path, required=True, help="the llama3.2_3b output folder")
    parser.add_argument("--no-retrieval", action="store_true", help="skip the retrieval-only ablation")
    parser.add_argument("--outputs", type=Path, default=DATA / "model_outputs.jsonl", help="model_outputs.jsonl to update")
    parser.add_argument("--replay", type=Path, default=DATA / "test_edges.parquet", help="the console's replay file")
    parser.add_argument("--allow-missing", type=int, default=0,
                        help="skip up to this many edges per model that are not in the replay file (default 0: stop)")
    args = parser.parse_args(argv)

    rows = graphrag_rows(args.folder, include_retrieval=not args.no_retrieval)

    replay = pd.read_parquet(args.replay, columns=["window_start", "src_ip_zeek", "dest_ip_zeek"])
    keys = {(pd.Timestamp(w).strftime("%Y-%m-%dT%H:%M:%SZ"), str(s), str(d))
            for w, s, d in replay.itertuples(index=False)}
    missing = [r for r in rows if (r["window_start"], r["src_ip_zeek"], r["dest_ip_zeek"]) not in keys]
    per_model = max((sum(r["model"] == m for r in missing) for m in MODELS), default=0)
    if per_model > args.allow_missing:
        print(f"{len(missing):,} of {len(rows):,} GraphRAG rows are not in {args.replay}; first: {missing[0]}",
              file=sys.stderr)
        return 1
    if missing:
        skip = {id(r) for r in missing}
        rows = [r for r in rows if id(r) not in skip]
        print(f"Skipped {len(missing):,} GraphRAG rows that are not in {args.replay}", file=sys.stderr)

    kept = []
    if args.outputs.exists():
        with args.outputs.open(encoding="utf-8") as handle:
            kept = [line for line in handle if line.strip() and json.loads(line).get("model") not in MODELS]
    tmp = args.outputs.with_suffix(".jsonl.tmp")
    with tmp.open("w", encoding="utf-8") as out:
        for line in kept:
            out.write(line if line.endswith("\n") else line + "\n")
        for row in rows:
            out.write(json.dumps(row) + "\n")
    tmp.replace(args.outputs)
    for model in sorted({r["model"] for r in rows}):
        n = sum(r["model"] == model for r in rows)
        attacks = sum(r["model"] == model and r["label"] == "attack" for r in rows)
        print(f"Wrote {n:,} rows ({attacks:,} attack) for {model}")
    print(f"Kept {len(kept):,} rows of other models in {args.outputs}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
