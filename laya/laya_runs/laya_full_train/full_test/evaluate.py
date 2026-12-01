"""Evaluate the calibrated Laya checkpoint on the full Graph Transformer test split."""
import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd

RUN = Path(__file__).resolve().parents[1]
OUT = RUN / "full_test"
NOTEBOOK = Path("Laya_baseline_and_finetuning_new.ipynb")
REFERENCE = Path("/reference/transformer_metrics.csv")
CHECKPOINT = RUN / "finetuned_checkpoint"
EXPECTED_ROWS = 69_161
CHUNK_SIZE = 128


def main():
    notebook = json.loads(NOTEBOOK.read_text(encoding="utf-8"))
    ns = {"__name__": "__main__"}

    def run_cell(index, before=None):
        code = "".join(notebook["cells"][index]["source"])
        if before is not None:
            assert code.count(before) == 1, f"Notebook cell {index} changed"
            code = code.split(before, 1)[0]
        exec(compile(code, f"{NOTEBOOK} cell {index}", "exec"), ns)

    run_cell(3)
    torch = ns["torch"]
    if not torch.cuda.is_available():
        raise RuntimeError("CUDA is required for this evaluation")
    device = torch.device("cuda")
    config = json.loads((RUN / "run_config.json").read_text())
    settings = json.loads((RUN / "decision_settings.json").read_text())
    questions = json.loads((RUN / "questions.json").read_text())
    metadata = json.loads((RUN / "question_metadata.json").read_text())
    qids = settings["question_ids"]
    assert qids == list(questions) == [item["qid"] for item in metadata]
    ns.update(config, QUESTIONS=questions, QUESTION_META=metadata, QIDS=qids)
    run_cell(7, before="train_full = load_split(")
    run_cell(9, before="if INCLUDE_NETWORK_CONTEXT:")
    run_cell(13, before="with (OUTPUT_DIR /")
    frame = ns["load_split"](Path(config["TEST_PATH"]), "test")
    manifest = pd.read_parquet(RUN / "test_manifest.parquet")
    assert len(frame) == len(manifest) == EXPECTED_ROWS
    assert frame.edge_id.equals(manifest.edge_id)
    assert int(frame.binary_target.sum()) == 5670
    assert frame.window_start.nunique() == 2518
    if config["INCLUDE_NETWORK_CONTEXT"]:
        frame = ns["add_network_context"](frame)
    truth, observed = ns["target_arrays"](frame)
    texts = [ns["state_from_row"](row) for row in frame.to_dict("records")]
    state_ids, states = pd.factorize(np.asarray(texts, dtype=object), sort=False)
    del texts

    fingerprint = hashlib.sha256()
    for value in states:
        fingerprint.update(value.encode("utf-8") + b"\0")
    for path in (RUN / "decision_settings.json", RUN / "questions.json", RUN / "run_config.json",
                 CHECKPOINT / "model.safetensors"):
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(4 * 1024 * 1024), b""):
                fingerprint.update(block)
    chunks = OUT / ("margins_" + fingerprint.hexdigest()[:20])
    chunks.mkdir(exist_ok=True)
    print(f"{EXPECTED_ROWS:,} edges, {len(states):,} distinct model inputs, {torch.cuda.get_device_name(0)}", flush=True)

    model, tokenizer, _ = ns["load_checkpoint"](str(CHECKPOINT))
    model.to(device).eval()
    max_len, head_max = config["MAX_LEN"], config["HEAD_MAX_LEN"]
    rooms = []
    for qid in qids:
        question = ns["to_internal"](qid, questions[qid])
        head, markers, stats = ns["build_head"](tokenizer, question, head_max)
        assert len(markers) == stats["options_distinct"] == 2
        assert stats["tokens_per_option"] is None
        rooms.append(max_len - len(head) - 1)
    for start in range(0, len(states), 256):
        tokens = tokenizer(list(states[start:start + 256]), add_special_tokens=False, truncation=False)["input_ids"]
        if max(map(len, tokens)) > min(rooms):
            raise ValueError(f"Input exceeds available tokens in chunk at {start}")

    batch_size = 32
    expected = dict.fromkeys(qids, "A")
    margins = np.empty((len(states), len(qids)), dtype=np.float32)
    for start in range(0, len(states), CHUNK_SIZE):
        end = min(start + CHUNK_SIZE, len(states))
        path = chunks / f"{start:06d}.npy"
        if path.exists():
            part = np.load(path, allow_pickle=False)
        else:
            rows = [{"state": state, "questions": questions, "expected": expected} for state in states[start:end]]
            items, skipped = ns["items_from_rows"](tokenizer, rows, max_len, head_max)
            if skipped or len(items) != (end - start) * len(qids):
                raise ValueError(f"Prediction items missing at {start}: {skipped}")
            while True:
                try:
                    records = ns["calibration_records"](model, tokenizer, items, device, max_len, head_max, batch_size=batch_size)
                    break
                except torch.cuda.OutOfMemoryError:
                    if batch_size <= 4:
                        raise
                    batch_size //= 2
                torch.cuda.empty_cache()
                print(f"Reducing GPU batch size to {batch_size}", flush=True)
            part = np.asarray([float(logits[1] - logits[0]) for _, logits, _, k in records if k == 2], dtype=np.float32)
            part = part.reshape(end - start, len(qids))
            if not np.isfinite(part).all():
                raise FloatingPointError(f"Nonfinite margins at {start}")
            with path.with_suffix(".tmp").open("wb") as stream:
                np.save(stream, part)
            path.with_suffix(".tmp").replace(path)
        assert part.shape == (end - start, len(qids)) and np.isfinite(part).all()
        margins[start:end] = part
        print(f"Scored {end:,}/{len(states):,} distinct inputs", flush=True)

    margins = margins[state_ids]
    probs = ns["expit"](margins / float(settings["fine_temperature"]))
    thresholds = np.asarray(settings["finetuned_thresholds"], dtype=float)
    assert thresholds.shape == (len(qids),)
    np.savez_compressed(OUT / "predictions.npz", edge_id=frame.edge_id.to_numpy(dtype=str),
                        question_ids=np.asarray(qids), truth=truth, observed=observed,
                        margins=margins, probabilities=probs, tuned_thresholds=thresholds)
    reference = pd.read_csv(REFERENCE).set_index("split").loc["test"]
    comparison = [{"model": "Graph Transformer", "threshold": "0.5", "edges": len(frame),
                   **reference.drop(labels="loss").to_dict()}]
    for name, threshold in (("0.5", 0.5), ("validation-tuned", thresholds)):
        scores = {"model": "Laya", "threshold": name, "edges": len(frame)}
        hard = probs >= threshold
        scores.update(binary_accuracy=ns["accuracy_score"](truth[:, 0], hard[:, 0]),
                      binary_precision=ns["precision_score"](truth[:, 0], hard[:, 0], zero_division=0),
                      binary_recall=ns["recall_score"](truth[:, 0], hard[:, 0], zero_division=0),
                      binary_f1=ns["f1_score"](truth[:, 0], hard[:, 0], zero_division=0),
                      binary_roc_auc=ns["roc_auc_score"](truth[:, 0], probs[:, 0]),
                      binary_pr_auc=ns["average_precision_score"](truth[:, 0], probs[:, 0]))
        for family in ("tactic", "mitre"):
            columns = [index for index, item in enumerate(metadata) if item["task"] == family]
            y, p = truth[:, columns], hard[:, columns]
            scores.update({
                f"{family}_micro_f1": ns["f1_score"](y, p, average="micro", zero_division=0),
                f"{family}_macro_f1": ns["f1_score"](y, p, average="macro", zero_division=0),
                f"{family}_hamming_loss": float(np.mean(y != p)),
                f"{family}_exact_match": float(np.mean(np.all(y == p, axis=1))),
            })
        comparison.append(scores)
    result = pd.DataFrame(comparison)
    result.to_csv(OUT / "comparison.csv.tmp", index=False)
    (OUT / "comparison.csv.tmp").replace(OUT / "comparison.csv")
    print(result.to_string(index=False), flush=True)


if __name__ == "__main__":
    main()