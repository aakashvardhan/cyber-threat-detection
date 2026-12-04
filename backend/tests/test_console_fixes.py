"""Fixes found when testing the AWS deployment: Zeek outcome groups, the knowledge-base page with GraphRAG,
and importing Laya's full-test-split predictions into model_outputs.jsonl."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import pandas as pd
import pytest
from fastapi.testclient import TestClient

from app.graph import _outcome
from app.main import create_app
from app.research import ModelOutputs
from conftest import API_KEY

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import import_laya_predictions  # noqa: E402


# ---------------------------------------------------------------- Zeek connection outcomes
@pytest.mark.parametrize("state, outcome", [
    ("S0", "no_reply"), ("SH", "no_reply"), ("RSTOS0", "no_reply"),
    ("REJ", "refused"),
    # established, or the target sent a SYN-ACK: it answered (port open), then the connection was reset
    ("RSTO", "answered"), ("RSTR", "answered"), ("RSTRH", "answered"), ("SHR", "answered"),
    ("SF", "completed"), ("S1", "completed"), ("S2", "completed"), ("S3", "completed"),
    ("OTH", "unknown"), (None, "unknown"),
])
def test_zeek_states_map_to_outcomes(state, outcome):
    assert _outcome(state) == outcome


# ---------------------------------------------------------------- knowledge base
def test_knowledge_base_counts_every_mitigation_link(client):
    body = client.get("/knowledge-base").json()
    mitre = next(s for s in body["sources"] if s["source"] == "mitre")
    kb = client.app.state.app_state.kb
    assert mitre["links"] == sum(len(v) for v in kb.mitigations.values()) > 0
    assert "graph" not in body and body["retrieval"] == "token overlap"     # no GraphRAG in this app


def test_knowledge_base_names_graphrag_and_the_graph(make_settings, tmp_path):
    from test_graph_rag import make_stix
    app = create_app(make_settings(attack_stix=make_stix(tmp_path / "stix.json"), retriever="graph"))
    with TestClient(app, headers={"X-API-Key": API_KEY}) as c:
        body = c.get("/knowledge-base").json()
        stats = c.app.state.app_state.graph_rag.graph.stats()
    assert body["retrieval"].startswith("GraphRAG over the ATT&CK knowledge graph (in memory)")
    graph = body["graph"]
    assert {k: graph[k] for k in ("store", "nodes", "relationships", "communities")} == {
        "store": "networkx", "nodes": stats["nodes"], "relationships": stats["edges"], "communities": stats["communities"]}
    assert graph["node_types"] == stats["node_types"]
    assert sum(r["count"] for r in graph["relations"]) == stats["edges"]
    assert {"source": "Group", "relation": "USES", "target": "Technique"}.items() <= next(
        r for r in graph["relations"] if r["relation"] == "USES" and r["source"] == "Group").items()


def test_technique_graph_shows_the_neighbourhood(make_settings, tmp_path):
    from test_graph_rag import make_stix
    app = create_app(make_settings(attack_stix=make_stix(tmp_path / "stix.json"), retriever="graph"))
    with TestClient(app, headers={"X-API-Key": API_KEY}) as c:
        body = c.get("/knowledge-base/t1110/graph").json()
        assert c.get("/knowledge-base/T1110.001/graph").json()["technique_id"] == "T1110"   # drawn on the parent
        assert c.get("/knowledge-base/T9999/graph").status_code == 404
    assert body["technique_id"] == "T1110"
    nodes = {n["id"]: n for n in body["graph"]["nodes"]}
    assert nodes["T1110"]["role"] == "seed"
    assert any(n["role"] == "user" for n in nodes.values())
    assert any(n["role"] == "mitigation" for n in nodes.values())
    assert all(e["source"] in nodes and e["target"] in nodes for e in body["graph"]["edges"])


# ---------------------------------------------------------------- Laya predictions
def laya_files(tmp_path: Path, n: int = 4):
    windows = pd.to_datetime(["2024-03-01 13:55"] * n)
    manifest = pd.DataFrame({"edge_id": [f"e{i}" for i in range(n)], "window_start": windows,
                             "src_ip_zeek": "143.88.10.12", "dest_ip_zeek": [f"143.88.11.{i + 1}" for i in range(n)],
                             "split": "test"})
    questions = ["detection", "tactic_Reconnaissance", "tactic_Credential Access", "mitre_T1595", "mitre_T1110"]
    probs = np.array([[0.99, 0.9, 0.1, 0.95, 0.2],
                      [0.97, 0.2, 0.8, 0.3, 0.9],
                      [0.10, 0.6, 0.1, 0.7, 0.1],      # below the attack threshold: no technique
                      [0.50, 0.1, 0.1, 0.4, 0.6]], dtype=np.float32)[:n]
    np.savez_compressed(tmp_path / "predictions.npz", edge_id=manifest.edge_id.to_numpy(dtype=str),
                        question_ids=np.asarray(questions), probabilities=probs)
    manifest.to_parquet(tmp_path / "test_manifest.parquet")
    replay = manifest[["window_start", "src_ip_zeek", "dest_ip_zeek"]].copy()
    replay.to_parquet(tmp_path / "test_edges.parquet")
    return tmp_path / "predictions.npz", tmp_path / "test_manifest.parquet", tmp_path / "test_edges.parquet"


def test_laya_import_replaces_laya_rows_and_keeps_the_others(tmp_path):
    predictions, manifest, replay = laya_files(tmp_path)
    outputs = tmp_path / "model_outputs.jsonl"
    outputs.write_text(json.dumps({"event_id": "uwf-test-0", "model": "GraphSAGE", "label": "attack"}) + "\n"
                       + json.dumps({"event_id": "uwf-test-0", "model": "Laya", "label": "normal"}) + "\n")
    assert import_laya_predictions.main(["--predictions", str(predictions), "--manifest", str(manifest),
                                         "--outputs", str(outputs), "--replay", str(replay)]) == 0
    rows = [json.loads(line) for line in outputs.read_text().splitlines()]
    assert [r["model"] for r in rows] == ["GraphSAGE", "Laya", "Laya", "Laya", "Laya"]
    laya = rows[1:]
    assert [r["label"] for r in laya] == ["attack", "attack", "normal", "attack"]
    assert [r.get("technique_id") for r in laya] == ["T1595", "T1110", None, "T1110"]
    assert laya[1]["tactic"] == "Credential Access" and laya[0]["window_start"] == "2024-03-01T13:55:00Z"

    frame = pd.read_parquet(replay)
    frame["event_id"] = [f"uwf-test-{i}" for i in range(len(frame))]
    loaded = ModelOutputs.load(outputs, SimpleNamespace(frame=frame))
    assert sum(r["model"] == "Laya" for rows in loaded.by_event.values() for r in rows) == 4


def test_laya_import_stops_when_an_edge_is_not_in_the_replay(tmp_path):
    predictions, manifest, replay = laya_files(tmp_path)
    pd.read_parquet(replay).iloc[:2].to_parquet(replay)                 # two edges missing
    outputs = tmp_path / "model_outputs.jsonl"
    assert import_laya_predictions.main(["--predictions", str(predictions), "--manifest", str(manifest),
                                         "--outputs", str(outputs), "--replay", str(replay)]) == 1
    assert not outputs.exists()

    base = ["--predictions", str(predictions), "--manifest", str(manifest), "--outputs", str(outputs), "--replay", str(replay)]
    assert import_laya_predictions.main(base + ["--allow-missing", "1"]) == 1       # more missing than allowed
    assert not outputs.exists()
    assert import_laya_predictions.main(base + ["--allow-missing", "2"]) == 0
    rows = [json.loads(line) for line in outputs.read_text().splitlines()]
    assert len(rows) == 2


def test_laya_import_stops_when_manifest_and_predictions_disagree(tmp_path):
    predictions, manifest, replay = laya_files(tmp_path)
    pd.read_parquet(manifest).iloc[::-1].to_parquet(manifest)          # same edges, other order
    with pytest.raises(SystemExit, match="different order"):
        import_laya_predictions.laya_rows(predictions, manifest, 0.5)


import import_graphrag_predictions  # noqa: E402


def graphrag_folder(tmp_path: Path):
    folder = tmp_path / "llama3.2_3b"
    folder.mkdir()
    edges = [("2024-03-01T13:55:00", "143.88.10.12", "143.88.11.1"), ("2024-03-01T14:00:00", "143.88.10.12", "143.88.11.2")]
    for name, model in (("graphrag_outputs.jsonl", "graphrag_ollama_fast"), ("graph_retrieval_outputs.jsonl", "graph_retrieval")):
        rows = [{"window_start": edges[0][0], "src_ip_zeek": edges[0][1], "dest_ip_zeek": edges[0][2], "model": model,
                 "label": "attack", "attack_probability": 1.0, "technique_id": "T1595", "confidence": 0.9},
                {"window_start": edges[1][0], "src_ip_zeek": edges[1][1], "dest_ip_zeek": edges[1][2], "model": model,
                 "label": "benign", "attack_probability": 0.0, "technique_id": None, "confidence": None}]
        (folder / name).write_text("".join(json.dumps(r) + "\n" for r in rows))
    replay = pd.DataFrame({"window_start": pd.to_datetime([e[0] for e in edges], utc=True),
                           "src_ip_zeek": [e[1] for e in edges], "dest_ip_zeek": [e[2] for e in edges]})
    replay.to_parquet(tmp_path / "test_edges.parquet")
    return folder, tmp_path / "test_edges.parquet"


def test_graphrag_import_renames_models_and_keeps_the_others(tmp_path):
    folder, replay = graphrag_folder(tmp_path)
    outputs = tmp_path / "model_outputs.jsonl"
    outputs.write_text(json.dumps({"event_id": "uwf-test-0", "model": "Laya", "label": "attack"}) + "\n"
                       + json.dumps({"event_id": "uwf-test-0", "model": "GraphRAG retrieval only", "label": "attack"}) + "\n")
    args = ["--folder", str(folder), "--outputs", str(outputs), "--replay", str(replay)]
    assert import_graphrag_predictions.main(args) == 0
    rows = [json.loads(line) for line in outputs.read_text().splitlines()]
    assert [r["model"] for r in rows] == ["Laya"] + ["GraphRAG detector (Llama 3.2 3B)"] * 2 + ["GraphRAG retrieval only"] * 2
    assert [r["label"] for r in rows[1:3]] == ["attack", "normal"]
    assert rows[1]["window_start"] == "2024-03-01T13:55:00Z" and rows[1]["technique_id"] == "T1595"
    assert "technique_id" not in rows[2]

    assert import_graphrag_predictions.main(args + ["--no-retrieval"]) == 0
    assert {json.loads(line)["model"] for line in outputs.read_text().splitlines()} == {"Laya", "GraphRAG detector (Llama 3.2 3B)"}


def test_graphrag_import_stops_when_an_edge_is_not_in_the_replay(tmp_path):
    folder, replay = graphrag_folder(tmp_path)
    pd.read_parquet(replay).iloc[:1].to_parquet(replay)
    outputs = tmp_path / "model_outputs.jsonl"
    args = ["--folder", str(folder), "--outputs", str(outputs), "--replay", str(replay)]
    assert import_graphrag_predictions.main(args) == 1 and not outputs.exists()
    assert import_graphrag_predictions.main(args + ["--allow-missing", "1"]) == 0
    assert len(outputs.read_text().splitlines()) == 2


def test_reports_about_counts_sub_technique_spans(tmp_path):
    from test_graph_rag import make_stix
    from app.attack_graph import AttackGraph
    chunks = [{"id": "c1", "text": "guessed passwords", "metadata": {"report": "r1", "report_title": "Report one", "technique_id": "T1110"}},
              {"id": "c2", "text": "sprayed passwords", "metadata": {"report": "r1", "technique_id": "T1110"}},
              {"id": "c3", "text": "scanned hosts", "metadata": {"report": "r2", "technique_id": "T1595.002"}}]
    graph = AttackGraph.from_stix(make_stix(tmp_path / "stix.json"), cti_chunks=chunks)
    assert graph.reports_about("T1110") == [("R-r1", 2)]
    assert graph.reports_about("T1595") == [("R-r2", 1)]
    assert {"source": "Report", "relation": "DESCRIBES", "target": "Technique", "count": 2} in graph.relation_types()
