// The six detection models, as described on the team poster (Figure 1) and in their training notebooks and configs.
// Keyed by the model ID that GET /models returns; `metrics` is the model's name in metrics.json.

const GRAPH_INPUT = 'PyTorch Geometric window graphs: nodes = IPs (22 features), edges = pairs (56 features)';
const TEXT_INPUT = 'One plain-text summary per pair: counts, bytes, packets, duration, ports, services, conn. states, '
  + 'activity in the same window; no IPs, times or dataset names';

export const MODELS = {
  graphsage: {
    no: 1, name: 'GraphSAGE', icon: 'graphsage', metrics: 'GraphSAGE',
    kind: 'Trained from scratch', base: 'None (graph neural network)',
    short: '2 SAGEConv layers, 3 output heads',
    input: GRAPH_INPUT, trainedOn: 'Colab GPU · PyTorch Geometric',
    params: [
      ['Layers', '2 SAGEConv layers, 3 output heads (attack, tactic, technique), dropout 0.3'],
      ['Optimizer', 'AdamW, learning rate 1e-3, weight decay 1e-4'],
      ['Training', 'Batches of 64 window graphs, up to 20 epochs, early stopping after 5 epochs without improvement'],
    ],
    pending: 'Training parameters to be confirmed by Sai',
  },
  mistral: {
    no: 2, name: 'Mistral (Multi-LoRA)', icon: 'mistral', metrics: 'Mistral-7B multi-LoRA',
    kind: 'Fine-tuned LLM (QLoRA)', base: 'mistralai/Mistral-7B-Instruct-v0.3',
    short: '3 LoRA adapters, 4-bit NF4',
    input: TEXT_INPUT, trainedOn: 'RTX 5080 · PEFT, TRL',
    params: [
      ['Adapters', '3 LoRA adapters (attack, tactic, technique), rank 16, alpha 16, dropout 0, on all attention and MLP projections'],
      ['Quantization', '4-bit NF4'],
      ['Optimizer', 'Paged AdamW 8-bit, learning rate 2e-4, weight decay 0.01, 3% warmup'],
      ['Training', '1 epoch, batch 1 × gradient accumulation 8, max sequence length 1,024'],
    ],
  },
  qwen: {
    no: 3, name: 'Qwen2.5-7B (QLoRA)', icon: 'qwen', metrics: 'Qwen2.5-7B QLoRA',
    kind: 'Fine-tuned LLM (QLoRA)', base: 'Qwen2.5-7B-Instruct (Unsloth 4-bit)',
    short: 'One JSON answer, rank 16',
    input: TEXT_INPUT, trainedOn: 'Colab A100 · Unsloth',
    params: [
      ['Adapter', 'LoRA rank 16, alpha 16, dropout 0'],
      ['Optimizer', 'AdamW 8-bit, learning rate 2e-4, linear schedule, 3% warmup, weight decay 0.01'],
      ['Training', '1 epoch, batch 8 × gradient accumulation 2, max sequence length 1,024'],
      ['Output', 'One JSON answer with the label, tactic and technique'],
    ],
  },
  hgt: {
    no: 4, name: 'Hierarchical Graph Transformer', icon: 'transformer', metrics: 'HGT',
    kind: 'Trained from scratch', base: 'None (graph transformer)',
    short: 'Edge-aware attention, 4 heads',
    input: GRAPH_INPUT, trainedOn: 'Colab GPU · PyTorch Geometric',
    params: [
      ['Layers', '2 TransformerConv layers, edge-aware attention, 4 heads, hidden size 32, dropout 0.35'],
      ['Heads', 'Cascaded: attack → tactic → technique'],
      ['Optimizer', 'Adam, learning rate 1e-4, weight decay 1e-3'],
      ['Training', 'Batches of 64 window graphs, up to 50 epochs, early stopping after 10, seed 42'],
    ],
  },
  laya: {
    no: 5, name: 'Laya (Fine-tuned)', icon: 'laya', metrics: 'Laya',
    kind: 'Fine-tuned classifier', base: 'convaiinnovations/laya (Laya SDK 0.4.15)',
    short: 'One yes/no question per label',
    input: TEXT_INPUT, trainedOn: 'Docker GPU · Laya SDK',
    params: [
      ['Questions', '41 yes/no questions per edge (attack, 13 tactics, 27 techniques)'],
      ['Fine-tuning', 'Full fine-tuning (encoder not frozen), encoder learning rate 2.5e-5, head learning rate 1e-4, soft cross-entropy'],
      ['Training', '4 epochs (best at epoch 2), micro-batch 4 × gradient accumulation 16, max length 512, half attack edges'],
      ['Thresholds', 'Calibrated per question on validation windows'],
    ],
  },
  graphrag: {
    no: 6, name: 'GraphRAG Detector (Llama 3.2 3B)', icon: 'graphrag', metrics: 'GraphRAG detector (Llama 3.2 3B)',
    kind: 'Pretrained LLM + retrieval', base: 'Llama 3.2 3B (Ollama, 4-bit), not fine-tuned',
    short: 'Similar past attack cases, then the LLM decides',
    input: 'kNN retrieval over a case graph built from training data only', trainedOn: 'Ollama · local GPU',
    params: [
      ['Case graph', '6,000 attack cases from the training split'],
      ['Retrieval', 'Cosine kNN, 8 seed cases, expanded over the case graph, top 8 cases to the LLM'],
      ['LLM', 'Llama 3.2 3B, temperature 0, seed 42'],
      ['Ablation', 'Retrieval alone, without the LLM, is the last row of the table'],
    ],
  },
};

export const ORDER = ['graphsage', 'mistral', 'qwen', 'hgt', 'laya', 'graphrag'];

/** The catalog entry for an ID from GET /models, or a plain one for models the catalog does not know. */
export function modelInfo(id, name) {
  return MODELS[id] ?? { no: null, name: name ?? id, icon: 'graphsage', metrics: name, kind: 'Detection model', base: '—', short: '', params: [] };
}

// Simple line logos, one per model (stroke only, currentColor)
const PATHS = {
  graphsage: (
    <>
      <circle cx="12" cy="12" r="2.6" /><circle cx="4.5" cy="6" r="1.8" /><circle cx="19.5" cy="6" r="1.8" />
      <circle cx="4.5" cy="18" r="1.8" /><circle cx="19.5" cy="18" r="1.8" />
      <path d="M6 7.2 10 10.4M18 7.2 14 10.4M6 16.8l4-3.2M18 16.8l-4-3.2" />
    </>
  ),
  transformer: (
    <>
      <rect x="9" y="3" width="6" height="4" rx="1" /><rect x="3" y="17" width="6" height="4" rx="1" /><rect x="15" y="17" width="6" height="4" rx="1" />
      <rect x="9" y="10" width="6" height="4" rx="1" /><path d="M12 7v3M12 14v1.5M6 17v-1.5h12V17" />
    </>
  ),
  mistral: (
    <>
      <path d="M4 5h16v11H9l-4 3.5V16H4z" /><path d="M8 9.5h8M8 12.5h5" />
    </>
  ),
  qwen: (
    <>
      <path d="M12 3 20 7.5v9L12 21l-8-4.5v-9z" /><path d="M12 3v18M4 7.5l8 4.5 8-4.5" />
    </>
  ),
  laya: (
    <>
      <path d="m4 6 1.5 1.5L8 5M4 12l1.5 1.5L8 11M4 18l1.5 1.5L8 17" /><path d="M11 6.5h9M11 12.5h9M11 18.5h9" />
    </>
  ),
  graphrag: (
    <>
      <circle cx="10" cy="10" r="6" /><path d="m14.5 14.5 5.5 5.5" />
      <circle cx="8" cy="8.5" r="1.1" /><circle cx="12.3" cy="9" r="1.1" /><circle cx="9.6" cy="12.4" r="1.1" />
      <path d="M8.9 9.1 11.3 9M8.5 9.5l.7 2M11.8 10l-1.5 1.6" />
    </>
  ),
};

export function ModelLogo({ icon, size = 24 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5"
      strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      {PATHS[icon] ?? PATHS.graphsage}
    </svg>
  );
}

/** Full name for a model as GET /incidents or a model_outputs row names it ("HGT", "Laya", ...). */
export function fullName(name) {
  const hit = Object.values(MODELS).find((m) => m.metrics === name || m.name === name);
  return hit?.name ?? name;
}

/** The catalog entry for a model named the way GET /incidents names the live model. */
export function infoByName(name) {
  const id = Object.keys(MODELS).find((k) => MODELS[k].metrics === name || MODELS[k].name === name);
  return id ? { id, ...MODELS[id] } : modelInfo(name, name);
}
