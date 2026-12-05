"""How long does GraphSAGE take to score one very large five-minute window?

The JMeter test measured the small windows of the UWF data (median 22 edges). A real network can put far more
edges into one window, and that window must be scored within its five minutes. This script builds synthetic
windows of 1,000 to 1,000,000 edges and times each stage:

  build  - pandas/NumPy feature engineering and graph construction (CPU, the app's own build_graph)
  cpu    - the GraphSAGE forward pass on CPU
  gpu    - the same forward pass on a CUDA GPU (if available), plus the copy to the GPU

Synthetic windows: edges are sampled with replacement from the real test split (so the traffic features are
realistic), and their endpoints are drawn at random from a pool of hosts sized for an average of about --degree edges
per host (a random graph; it can contain a few small disconnected parts, which does not change the per-edge cost of
the GraphSAGE layers). Only timing is measured; the predictions are not scored.

Run from backend/ (paths as in the app's .env):
    python scripts/bench_window_scale.py
    python scripts/bench_window_scale.py --sizes 1000 10000 100000 1000000 --repeats 3

Writes bench_window_scale.csv and prints a table.
"""
from __future__ import annotations

import argparse
import gc
import json
import os
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.detectors import GraphSAGEDetector  # noqa: E402


def synthetic_window(base: pd.DataFrame, n_edges: int, degree: float, rng: np.random.Generator) -> pd.DataFrame:
    rows = base.iloc[rng.integers(0, len(base), n_edges)].reset_index(drop=True).copy()
    hosts = max(10, int(2 * n_edges / degree))                    # each edge touches two hosts
    src = rng.integers(0, hosts, n_edges)
    dst = rng.integers(0, hosts - 1, n_edges)
    dst = dst + (dst >= src)                                      # no self-loops
    rows["src_ip_zeek"] = [f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}" for i in src]
    rows["dest_ip_zeek"] = [f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}" for i in dst]
    rows["window_start"] = pd.Timestamp("2026-01-01")
    return rows


def timed(fn, repeats: int, sync=None):
    times, out = [], None
    for _ in range(repeats):
        if sync:
            sync()
        out = None                                   # release the previous result before the next call
        t0 = time.perf_counter()
        out = fn()
        if sync:
            sync()
        times.append(time.perf_counter() - t0)
    return float(np.median(times)), out


def main() -> None:
    parser = argparse.ArgumentParser()
    data_dir = Path(os.environ.get("DATA_DIR", "./data"))
    parser.add_argument("--checkpoint", default=os.environ.get("MODEL_CHECKPOINT", str(data_dir / "graphsage_exp1_best_model.pt")))
    parser.add_argument("--preprocessing", default=os.environ.get("PREPROCESSING_OBJECTS", str(data_dir / "preprocessing_objects.joblib")))
    parser.add_argument("--edges", default=os.environ.get("REPLAY_FILE", str(data_dir / "test_edges.parquet")))
    parser.add_argument("--sizes", type=int, nargs="+", default=[1_000, 10_000, 100_000, 1_000_000])
    parser.add_argument("--degree", type=float, default=10.0, help="average edges per host")
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--out", default="bench_window_scale.csv")
    args = parser.parse_args()

    import torch
    det = GraphSAGEDetector(args.checkpoint, args.preprocessing)
    base = pd.read_parquet(args.edges)
    rng = np.random.default_rng(0)
    cuda = torch.cuda.is_available()
    gpu_model = None
    if cuda:
        import copy
        gpu_model = copy.deepcopy(det.model).to("cuda").eval()
        print(f"GPU: {torch.cuda.get_device_name(0)}", flush=True)
    else:
        print("No CUDA GPU found: timing CPU only", flush=True)
    print(f"CPU threads: {torch.get_num_threads()}", flush=True)

    results = []
    for n in args.sizes:
        window = synthetic_window(base, n, args.degree, rng)
        build_s, data = timed(lambda: det.build_graph(window), args.repeats)
        row = {"edges": n, "hosts": int(data.num_nodes), "build_s": round(build_s, 4)}

        with torch.no_grad():
            det.model(data)                                        # warm-up
            cpu_s, _ = timed(lambda: det.model(data), args.repeats)
        row["cpu_forward_s"] = round(cpu_s, 4)

        if cuda:
            sync = torch.cuda.synchronize
            copies = []
            for _ in range(args.repeats):                          # Data.to moves in place: copy a fresh CPU clone each time
                fresh = data.clone()
                sync(); t0 = time.perf_counter()
                gdata = fresh.to("cuda")
                sync(); copies.append(time.perf_counter() - t0)
                if len(copies) < args.repeats:
                    del gdata, fresh
                    torch.cuda.empty_cache()
            copy_s = float(np.median(copies))
            torch.cuda.reset_peak_memory_stats()                   # peak for one graph copy plus one forward pass
            with torch.no_grad():
                gpu_model(gdata)                                   # warm-up (kernel selection)
                gpu_s, _ = timed(lambda: gpu_model(gdata), args.repeats, sync)
            row.update({"gpu_copy_s": round(copy_s, 4), "gpu_forward_s": round(gpu_s, 4),
                        "gpu_peak_mem_mb": round(torch.cuda.max_memory_allocated() / 2**20, 1)})
            del gdata
            torch.cuda.empty_cache()

        row["total_cpu_s"] = round(build_s + cpu_s, 4)
        if cuda:
            row["total_gpu_s"] = round(build_s + row["gpu_copy_s"] + row["gpu_forward_s"], 4)
        row["cpu_edges_per_s"] = int(n / row["total_cpu_s"])
        results.append(row)
        print(json.dumps(row), flush=True)
        del window, data
        gc.collect()

    df = pd.DataFrame(results)
    df.to_csv(args.out, index=False)
    print("\n" + df.to_string(index=False))
    print(f"\nA five-minute window must be scored within 300 s. -> {args.out}")


if __name__ == "__main__":
    main()
