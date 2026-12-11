# GraphRAG with the fine-tuned Qwen: results

Outputs of two Colab runs on the full test split (69,161 edges), copied from the shared drive
(`Shareddrives/298B/llm_finetune/`). Every row below is scored with the same function (Sai's `evaluate()`), on the same
edges, with the same evidence (Sai's saved retrieval): attack decision at 0.5, tactics and techniques over all edges with
the 13-tactic / 27-technique vocabulary.

| Model | Attack F1 | PR-AUC | Binary macro / micro F1 | Tactic micro / macro | Technique micro / macro |
|---|---|---|---|---|---|
| GraphRAG retrieval only (no LLM) | 0.983 | 0.988 | 0.991 / 0.997 | 0.923 / 0.394 | 0.935 / 0.257 |
| GraphRAG + llama3.2:3b (Sai, Ollama) | 0.946 | 0.914 | 0.970 / 0.991 | 0.884 / 0.328 | 0.341 / 0.085 |
| Original Qwen adapter, no evidence | 0.904 | 0.984 | 0.947 / 0.983 | 0.854 / 0.390 | 0.789 / 0.175 |
| GraphRAG + original Qwen adapter | 0.844 | 0.967 | 0.914 / 0.970 | 0.753 / 0.317 | 0.705 / 0.171 |
| GraphRAG + Qwen retrained with evidence | 0.969 | 0.997 | 0.983 / 0.995 | 0.909 / 0.432 | 0.918 / 0.202 |

## Folders

| Folder | Notebook | Drive source | Contents |
|---|---|---|---|
| `original_adapter/` | `../GraphRAG_Qwen_Finetuned.ipynb` | `llm_finetune/graphrag_qwen/outputs/` | Metrics, run manifest, and per-edge scores (`*_arrays.npz`, `*_answers.parquet`) for the original adapter with and without the evidence line |
| `evidence_trained/` | `../GraphRAG_Qwen_EvidenceTrained.ipynb` | `llm_finetune/graphrag_qwen_evidence_trained/outputs/` | The same for the retrained adapter, plus its training and validation prompts with evidence and the training log |
| `evidence_trained/adapter/` | | `llm_finetune/sai_split_evidence/adapter/` | Adapter configuration, chat template and tokenizer configuration (as for the Mistral adapters, without weights) |

The two notebooks in `notebooks/graphRAG/` are the executed copies from these runs, with their outputs.

## Run notes

- Retrieval recomputed in Colab differed from Sai's saved retrieval on 2 attack decisions and 4 tactic / technique rows
  (largest difference 0.235), with the same 6,000 training cases: ties between identical connections are broken
  differently on another machine. Both runs therefore use Sai's saved retrieval (`RETRIEVAL_SOURCE = "saved"`).
- Retraining took 10.5 minutes on Colab: 5,019 training prompts (2,287 attacks) with leave-window-out evidence and 482
  validation prompts, training loss 0.118 to 0.016, validation loss 0.018 to 0.016. The training sample follows the
  original recipe (up to 500 per attack combination, the same number of normal connections, duplicate texts removed) on
  the same split, but it is not the same rows as the original adapter's 4,998.
- The split files used by the original fine-tuning (`07 GraphSAGE - data prep artifacts/processed_edges`) and by
  GraphRAG (`GraphRAG/edge_data`) contain identical edges and labels (check at the end of the retraining notebook).

## Not in the repository

These stay on the shared drive:

- `*_outputs.jsonl`, per-edge outputs in the console format (16.8 to 17.3 MB each): over the 10 MB download limit of the
  Drive connector used to copy the results. They can be rebuilt from the `*_arrays.npz` files with `compatible_record()`.
- `adapter_model.safetensors` (161 MB, above GitHub's 100 MB file limit) and `tokenizer.json` (11.4 MB, the standard
  Qwen2.5 tokenizer): `llm_finetune/sai_split_evidence/adapter/`.
- `qwen_cache/` (raw answers keyed by prompt; the same answers are in `*_answers.parquet`), and the recomputed retrieval
  artifacts (`artifacts/`, `*_retrieval_arrays.npz`, `graph_retrieval_outputs.jsonl`), which duplicate Sai's.

All scores are on the random window split, where near-duplicate connections appear in training and test; retrieval-based
models probably benefit most from that.
