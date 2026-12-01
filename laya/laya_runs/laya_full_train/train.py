"""Train Laya on every shared training edge and run the full held-out comparison."""
import gc
import hashlib
import importlib.util
import json
import math
import os
import random
from dataclasses import asdict
from pathlib import Path

import numpy as np
import pandas as pd
import torch
import laya.train as sdk

RUN = Path(__file__).resolve().parent
RUN_NAME = RUN.name
NOTEBOOK = Path("Laya_baseline_and_finetuning_new.ipynb")
TOKEN_BLOCK = 1024
SAVE_EVERY_UPDATES = 500
TRAIN_EDGES = 541_763


def atomic_state(path, state):
    temp = path.with_suffix(".tmp")
    torch.save(state, temp)
    temp.replace(path)


def choose_decisions(truth, observed, qids, ratio, seed):
    rng = np.random.default_rng(seed)
    decisions, report = [], []
    for col, qid in enumerate(qids):
        positive = np.flatnonzero(observed[:, col] & (truth[:, col] == 1))
        negative = np.flatnonzero(observed[:, col] & (truth[:, col] == 0))
        if col > 0 and ratio is not None and len(negative) > ratio * len(positive):
            negative = rng.choice(negative, size=ratio * len(positive), replace=False)
        decisions.append((np.concatenate([positive, negative]) * len(qids) + col).astype(np.int32))
        report.append({"qid": qid, "positive_decisions": len(positive),
                       "negative_decisions": len(negative), "total": len(positive) + len(negative)})
    assert report[0]["total"] == len(truth)
    return np.concatenate(decisions), pd.DataFrame(report)


def encode_training_states(frame, tokenizer, state_from_row, room, max_len):
    blocks = []
    for start in range(0, len(frame), TOKEN_BLOCK):
        texts = [state_from_row(row) for row in frame.iloc[start:start + TOKEN_BLOCK].to_dict("records")]
        clean = [sdk.serialize_state(text).replace(tokenizer.mask_token, " ") for text in texts]
        batch = tokenizer(clean, add_special_tokens=False, truncation=False)["input_ids"]
        lengths = np.asarray([len(ids) for ids in batch], dtype=np.int16)
        max_length = int(lengths.max())
        if max_length > room:
            raise ValueError(f"Training edge {start + int(lengths.argmax())} exceeds the state token budget")
        if start == 0:
            assert batch[0] == sdk.encode_state(tokenizer, texts[0], max_len)
        tokens = np.empty((len(batch), max_length), dtype=np.int32)
        for index, ids in enumerate(batch):
            tokens[index, :len(ids)] = ids
        blocks.append((tokens, lengths))
        if len(blocks) % 50 == 0:
            print(f"Tokenized {start + len(batch):,}/{len(frame):,} training edges", flush=True)
    return blocks


def configure_model(model, cfg):
    if cfg.gradient_checkpointing and hasattr(model.encoder, "gradient_checkpointing_enable"):
        model.encoder.gradient_checkpointing_enable(gradient_checkpointing_kwargs={"use_reentrant": False})
    model.head_checkpointing = cfg.gradient_checkpointing
    groups = [{"params": [p for n, p in model.named_parameters() if n.startswith("encoder.") and p.requires_grad],
               "lr": cfg.encoder_lr},
              {"params": [p for n, p in model.named_parameters() if not n.startswith("encoder.") and p.requires_grad],
               "lr": cfg.head_lr}]
    return groups


def train(model, tokenizer, decisions, truth, blocks, prototypes, cfg, device, signature, select):
    cfg.validate()
    assert cfg.loss == "soft-ce" and not cfg.freeze_encoder
    groups = configure_model(model, cfg)
    params = [p for group in groups for p in group["params"]]
    optimizer = torch.optim.AdamW(groups, weight_decay=cfg.weight_decay)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(
        optimizer, T_max=sdk.optimizer_updates(len(decisions), cfg.micro_batch, cfg.grad_accum, cfg.epochs),
        eta_min=cfg.min_lr)
    scaler = torch.amp.GradScaler("cuda")
    torch.manual_seed(cfg.seed)
    option_rng = random.Random(cfg.seed)
    steps = math.ceil(len(decisions) / cfg.micro_batch)
    resume = RUN / "training_resume.pt"
    progress = {"epoch": 0, "next_step": 0, "total_loss": 0., "updates": 0, "history": []}

    if resume.is_file():
        saved = torch.load(resume, map_location="cpu", weights_only=True)
        if saved["signature"] != signature:
            raise ValueError("Saved optimizer state uses different settings or data")
        model.load_state_dict(saved["model"])
        optimizer.load_state_dict(saved["optimizer"])
        scheduler.load_state_dict(saved["scheduler"])
        scaler.load_state_dict(saved["scaler"])
        torch.set_rng_state(saved["cpu_rng"])
        torch.cuda.set_rng_state(saved["cuda_rng"], device)
        option_rng.setstate(saved["option_rng"])
        progress.update(saved["progress"])
        del saved
        print(f"Resuming at epoch {progress['epoch'] + 1}, step {progress['next_step']}", flush=True)

    def save(epoch, next_step, total_loss):
        progress.update(epoch=epoch, next_step=next_step, total_loss=total_loss)
        atomic_state(resume, {"signature": signature, "model": model.state_dict(),
                             "optimizer": optimizer.state_dict(), "scheduler": scheduler.state_dict(),
                             "scaler": scaler.state_dict(), "cpu_rng": torch.get_rng_state(),
                             "cuda_rng": torch.cuda.get_rng_state(device), "option_rng": option_rng.getstate(),
                             "progress": progress})

    for epoch in range(progress["epoch"], cfg.epochs):
        order = np.random.default_rng(cfg.seed + epoch).permutation(len(decisions))
        start_step = progress["next_step"]
        total = progress["total_loss"]
        optimizer.zero_grad(set_to_none=True)
        model.train()
        for step in range(start_step, steps):
            start = step * cfg.micro_batch
            chunk = []
            for decision in decisions[order[start:start + cfg.micro_batch]]:
                row, question = divmod(int(decision), truth.shape[1])
                block, offset = divmod(row, TOKEN_BLOCK)
                tokens, lengths = blocks[block]
                item = dict(prototypes[question][truth[row, question]],
                            state_ids=tokens[offset, :lengths[offset]].tolist())
                order_options = sdk.draw_option_order(item, option_rng, cfg.shuffle_options)
                chunk.append(sdk.encode_item(tokenizer, item, cfg.max_len, cfg.head_max_len, order_options))

            batch = sdk.collate_items([chunk], tokenizer.pad_token_id)
            logits = sdk._forward(model, batch, device, amp=True, detach_encoder=False)
            loss = sdk.soft_ce_loss(logits, batch["target"].to(device), batch["marker_mask"].to(device))
            window_size = min(cfg.grad_accum, steps - (step // cfg.grad_accum) * cfg.grad_accum)
            scaler.scale(loss / window_size).backward()
            recent = loss.item()
            total += recent
            if (step + 1) % cfg.grad_accum == 0 or step + 1 == steps:
                scaler.unscale_(optimizer)
                torch.nn.utils.clip_grad_norm_(params, cfg.grad_clip)
                scaler.step(optimizer)
                scaler.update()
                scheduler.step()
                optimizer.zero_grad(set_to_none=True)
                progress["updates"] += 1
                if progress["updates"] % SAVE_EVERY_UPDATES == 0 or progress["updates"] == 1:
                    save(epoch, step + 1, total)
            if step == 0 or (step + 1) % cfg.log_every == 0:
                print(f"Epoch {epoch + 1}/{cfg.epochs} step {step + 1:,}/{steps:,} loss {recent:.4f}", flush=True)

        row = select(epoch, total / steps, progress["history"])
        progress["history"].append(row)
        save(epoch + 1, 0, 0.)
        pd.DataFrame(progress["history"]).to_csv(RUN / "training_history.csv", index=False)
        best = max(progress["history"], key=lambda item: item["selection_ap"])
        (RUN / "best_selection.json").write_text(json.dumps(best, indent=2))
    return max(progress["history"], key=lambda item: item["selection_ap"])


def main():
    comparison = RUN / "full_test/comparison.csv"
    predictions = RUN / "full_test/predictions.npz"
    checkpoint = RUN / "finetuned_checkpoint/model.safetensors"
    if (comparison.is_file() and predictions.is_file() and checkpoint.is_file()
            and comparison.stat().st_mtime_ns >= predictions.stat().st_mtime_ns):
        print("Training and full test have already completed.")
        return
    notebook = json.loads(NOTEBOOK.read_text(encoding="utf-8"))
    ns = {"__name__": "__main__"}

    def cell(index, before=None, replacements=()):
        source = "".join(notebook["cells"][index]["source"])
        if before is not None:
            assert source.count(before) == 1
            source = source.split(before, 1)[0]
        for old, new in replacements:
            assert source.count(old) == 1, (index, old)
            source = source.replace(old, new)
        exec(compile(source, f"{NOTEBOOK} cell {index}", "exec"), ns)

    cell(3)
    if not torch.cuda.is_available():
        raise RuntimeError("CUDA required")
    micro = int(os.environ.get("LAYA_MICRO_BATCH", "4"))
    if micro not in (2, 4, 8):
        raise ValueError("Choose 2, 4, or 8 for LAYA_MICRO_BATCH")
    cell(5, replacements=(('RUN_NAME = "laya_multitask_graph_transformer_v1"', f'RUN_NAME = "{RUN_NAME}"'),
                          ('TRAIN_MAX_ROWS = 10_000', 'TRAIN_MAX_ROWS = None'),
                          ('MICRO_BATCH = 2', f'MICRO_BATCH = {micro}'),
                          ('GRAD_ACCUM = 32', f'GRAD_ACCUM = {64 // micro}'),
                          ('ALLOW_OVERWRITE = False', 'ALLOW_OVERWRITE = True')))
    cell(7)
    cell(9)
    cell(11)
    cell(13, before='with (OUTPUT_DIR /')
    cell(15, before='display(pd.DataFrame([check_text_budget', replacements=(
        ('laya_runs/laya_binary_pilot_v2/finetuned_checkpoint', '/laya-init'),))
    cell(17)
    device, tokenizer = ns["DEVICE"], ns["tokenizer"]
    frame, qids = ns["train_df"], ns["QIDS"]
    assert len(frame) == TRAIN_EDGES
    assert frame.edge_id.equals(ns["train_full"].edge_id)
    assert len(ns["test_df"]) == 69_161 and ns["test_df"].edge_id.equals(ns["test_full"].edge_id)
    truth, observed = ns["target_arrays"](frame)
    decisions, support = choose_decisions(truth, observed, qids, ns["AUX_NEGATIVES_PER_POSITIVE"], ns["SEED"])
    support.to_csv(RUN / "training_decision_support.csv", index=False)
    print(f"All {len(frame):,} training edges, {len(decisions):,} decisions per epoch", flush=True)
    cfg = sdk.TrainConfig(
        epochs=ns["EPOCHS"], micro_batch=micro, grad_accum=64 // micro,
        encoder_lr=ns["ENCODER_LR"], head_lr=ns["HEAD_LR"], loss=ns["LOSS"],
        shuffle_options=("choice",), freeze_encoder=False, seed=ns["SEED"],
        max_len=ns["MAX_LEN"], head_max_len=ns["HEAD_MAX_LEN"],
        amp=True, gradient_checkpointing=True, log_every=100)
    fingerprint = hashlib.sha256(decisions.tobytes())
    for values in (truth, observed, pd.util.hash_pandas_object(frame.edge_id, index=False).to_numpy()):
        fingerprint.update(values.tobytes())
    for path in (NOTEBOOK, Path(__file__), RUN / "questions.json", RUN / "run_config.json"):
        fingerprint.update(path.read_bytes())

    model = ns["model"]
    prototypes = []
    for qid in qids:
        items = []
        for target in ([1., 0.], [0., 1.]):
            item, reason = sdk.make_item(tokenizer, ns["INTERNAL_QUESTIONS"][qid], target, [], cfg.head_max_len, cfg.max_len)
            if reason:
                raise ValueError(f"Invalid training question {qid}: {reason}")
            items.append(item)
        prototypes.append(items)
    blocks = encode_training_states(frame, tokenizer, ns["state_from_row"], ns["MIN_STATE_ROOM"], cfg.max_len)
    ns["check_text_budget"](ns["select_df"], "selection")
    ns["check_text_budget"](ns["calibration_df"], "calibration")
    fine_cfg = dict(ns["base_cfg"], temperature=[1., 1., 1.])
    for key in ("temperature_by_options", "binning_map"):
        fine_cfg.pop(key, None)
    fine_cfg["training"] = {"experiment": RUN_NAME, "laya_train": asdict(cfg), "training_edges": TRAIN_EDGES}

    def select(epoch, loss, history):
        margins, _ = ns["predict_margins"](model, tokenizer, ns["select_df"])
        score = ns["selection_score"](ns["select_df"], margins)
        if not history or score > max(item["selection_ap"] for item in history):
            sdk.save_checkpoint(model, tokenizer, fine_cfg, str(RUN / f"selected_epoch_{epoch + 1}"))
        print(f"Epoch {epoch + 1}: selection AP={score:.6f}", flush=True)
        return {"epoch": epoch + 1, "train_loss": loss, "selection_ap": score}

    best = train(model, tokenizer, decisions, truth, blocks, prototypes, cfg, device, fingerprint.hexdigest(), select)
    del blocks, model
    ns["BEST_DIR"] = RUN / f"selected_epoch_{best['epoch']}"
    ns["best"] = best
    if not (RUN / "decision_settings.json").is_file():
        del ns["model"]
        gc.collect()
        torch.cuda.empty_cache()
        baseline, ns["tokenizer"], _ = sdk.load_checkpoint(ns["BASE_PATH"])
        ns["model"] = baseline.to(device).eval()
        del baseline
        cell(19)
        cell(23)
    del ns
    gc.collect()
    torch.cuda.empty_cache()
    spec = importlib.util.spec_from_file_location("full_test", RUN / "full_test/evaluate.py")
    evaluate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(evaluate)
    evaluate.main()


if __name__ == "__main__":
    main()
