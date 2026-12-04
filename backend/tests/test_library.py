"""Reports added to the knowledge base while running (app/library.py, /knowledge-base/documents, /knowledge-base/sync)."""
from __future__ import annotations

import base64

import pytest
from fastapi.testclient import TestClient

from app.library import KnowledgeLibrary, TechniqueLinker, html_to_text, parse_feed, split_chunks
from app.main import create_app
from app.store import MemoryStore
from conftest import API_KEY

TECHNIQUES = {"T1110": {"name": "Brute Force"}, "T1110.003": {"name": "Password Spraying"},
              "T1595": {"name": "Active Scanning"}, "T1059": {"name": "Command and Scripting Interpreter"}}

REPORT = ("Joint advisory. The actors used automated scanning tools against exposed Exchange servers [T1595]. "
          "They then ran password spraying against every mailbox they found, trying a few common passwords per "
          "account to avoid lockouts. Defenders should enforce multi-factor authentication and alert on many failed "
          "logins from one source across many accounts. ") * 3

PAGE = """<html><head><title>AA26-999A Example advisory | CISA</title></head><body><nav>Menu</nav><main>
<h1>Example advisory</h1><p>The actors brute forced VPN accounts (T1110) and used Password Spraying.</p>
<table><tr><th>Technique</th><th>ID</th></tr><tr><td>Brute Force</td><td>T1110</td></tr></table>
<p>""" + "More detail about the intrusion and the defensive measures. " * 10 + """</p></main><footer>x</footer></body></html>"""

FEED = """<?xml version="1.0"?><rss version="2.0"><channel><title>CISA</title>
<item><title>AA26-999A Example advisory</title><link>https://www.cisa.gov/aa26-999a</link>
<pubDate>Tue, 01 Dec 2026 12:00:00 -0500</pubDate></item>
<item><title>ICS advisory about a PLC</title><link>https://www.cisa.gov/icsa-26-1</link>
<pubDate>Mon, 30 Nov 2026 12:00:00 -0500</pubDate></item></channel></rss>"""


def test_text_helpers():
    title, text = html_to_text(PAGE)
    assert title.startswith("AA26-999A") and "Menu" not in text and "Brute Force | T1110" in text
    chunks = split_chunks(REPORT)
    assert all(len(c) <= 950 for c in chunks) and len(chunks) >= 2
    linker = TechniqueLinker(TECHNIQUES)
    assert linker.link("We saw T1595 and password spraying, and T9999.") == ["T1110.003", "T1595"]
    items = parse_feed(FEED)
    assert [i["link"] for i in items] == ["https://www.cisa.gov/aa26-999a", "https://www.cisa.gov/icsa-26-1"]
    assert items[0]["published"] == "2026-12-01T17:00:00Z"


def test_library_add_delete_and_reload():
    store = MemoryStore()
    library = KnowledgeLibrary(store, linker=TechniqueLinker(TECHNIQUES))
    doc = library.add("Spray advisory", REPORT, url="https://example.org/a", actor="jane")
    assert doc["doc_id"] == "DOC-0001" and doc["techniques"] == ["T1110.003", "T1595"] and doc["added_by"] == "jane"
    chunk = library.chunks()[0]
    assert chunk["metadata"]["report"] == "DOC-0001" and chunk["metadata"]["uploaded"] is True
    again = KnowledgeLibrary(store, linker=TechniqueLinker(TECHNIQUES))          # loaded on the next start
    assert [d["doc_id"] for d in again.listing()] == ["DOC-0001"]
    again.delete("DOC-0001")
    assert KnowledgeLibrary(store).listing() == []                                # the tombstone wins
    with pytest.raises(Exception):
        library.add("Too short", "hello")


def test_upload_makes_the_report_citable(make_settings):
    app = create_app(make_settings())
    with TestClient(app, headers={"X-API-Key": API_KEY}) as c:
        before = next(s for s in c.get("/knowledge-base").json()["sources"] if s["source"] == "cti")["items"]
        r = c.post("/knowledge-base/documents", json={"title": "Scan advisory", "url": "https://example.org/a", "text": REPORT})
        assert r.status_code == 201, r.text
        doc = r.json()
        assert "T1595" in doc["techniques"] and doc["origin"] == "upload"
        after = next(s for s in c.get("/knowledge-base").json()["sources"] if s["source"] == "cti")["items"]
        assert after == before + doc["chunk_count"]
        page = c.get("/knowledge-base/T1595?limit=100").json()
        assert any(i["ref"] == doc["doc_id"] for i in page["items"]["cti"])
        listing = c.get("/knowledge-base/documents").json()
        assert [d["doc_id"] for d in listing["documents"]] == [doc["doc_id"]] and listing["sync"]["enabled"] is False
        html_file = base64.b64encode(PAGE.encode()).decode()
        r = c.post("/knowledge-base/documents", json={"filename": "advisory.html", "content_base64": html_file})
        assert r.status_code == 201 and r.json()["title"].startswith("AA26-999A")
        assert c.post("/knowledge-base/documents", json={"text": "too short"}).status_code == 422
        assert c.post("/knowledge-base/documents", json={}).status_code == 400
        again = c.post("/knowledge-base/documents", json={"title": "Scan advisory!", "text": REPORT})
        assert again.status_code == 409 and doc["doc_id"] in again.json()["detail"]                  # same title
        again = c.post("/knowledge-base/documents", json={"title": "Other", "url": "https://example.org/a/", "text": REPORT})
        assert again.status_code == 409                                                                # same link
        assert c.delete(f"/knowledge-base/documents/{doc['doc_id']}").status_code == 204
        assert not any(i["ref"] == doc["doc_id"] for i in c.get("/knowledge-base/T1595?limit=100").json()["items"]["cti"])
        assert c.delete(f"/knowledge-base/documents/{doc['doc_id']}").status_code == 404


def test_graphrag_cites_an_added_report(make_settings, tmp_path):
    from test_graph_rag import make_stix
    app = create_app(make_settings(attack_stix=make_stix(tmp_path / "stix.json"), retriever="graph"))
    with TestClient(app, headers={"X-API-Key": API_KEY}) as c:
        doc = c.post("/knowledge-base/documents", json={"title": "Spray advisory", "text": REPORT.replace("[T1595]", "[T1110]")}).json()
        rag = c.app.state.app_state.graph_rag
        evidence = rag.retrieve("T1110", None, "password spraying mailbox lockouts").evidence
        assert any(e["source"] == "cti" and "Spray advisory" in e["title"] and e["origin"] == "upload" for e in evidence)
        graph = c.get("/knowledge-base/T1110/graph").json()
        assert any(n["role"] == "report" and n["name"] == "Spray advisory" and n["origin"] == "upload" and n["added_at"]
                   for n in graph["graph"]["nodes"])
        assert c.get("/knowledge-base").json()["graph"]["added_reports"] == 1
        reports = c.get("/knowledge-base/graph/nodes", params={"type": "Report", "q": "spray"}).json()
        assert reports["total"] == 1 and reports["nodes"][0]["origin"] == "upload" and reports["nodes"][0]["techniques"] >= 1
        detail = c.get(f"/knowledge-base/graph/nodes/R-{doc['doc_id']}").json()
        assert "T1110" in [t["technique_id"] for t in detail["technique_list"]] and detail["neighbours"]["Technique"] >= 1
        c.delete(f"/knowledge-base/documents/{doc['doc_id']}")
        assert f"R-{doc['doc_id']}" not in rag.graph.nodes
        graph = c.get("/knowledge-base/T1110/graph").json()                     # the cached neighbourhood was dropped
        assert not any(n["role"] == "report" and n["name"] == "Spray advisory" for n in graph["graph"]["nodes"])


def test_sync_adds_only_advisories_about_the_models_techniques():
    library = KnowledgeLibrary(None, linker=TechniqueLinker(TECHNIQUES))
    library.model_techniques = lambda: {"T1110"}
    library.configure_sync(["https://www.cisa.gov/feed.xml"], 6)
    pages = {"https://www.cisa.gov/feed.xml": FEED, "https://www.cisa.gov/aa26-999a": PAGE,
             "https://www.cisa.gov/icsa-26-1": "<html><main><p>" + "A PLC firmware flaw. " * 30 + "</p></main></html>"}
    result = library.run_sync(fetch=pages.__getitem__)
    assert [d["url"] for d in result["added"]] == ["https://www.cisa.gov/aa26-999a"] and result["skipped"] == 1
    assert result["added"][0]["origin"] == "cisa" and result["added"][0]["model_techniques"] == ["T1110"]
    assert library.run_sync(fetch=pages.__getitem__)["added"] == []                 # already added: not twice
    assert library.sync_status()["last_sync"] and library.sync_status()["last_error"] is None
    broken = library.run_sync(fetch=lambda url: (_ for _ in ()).throw(OSError("blocked")))
    assert broken["errors"] and "blocked" in library.sync_status()["last_error"]


def test_added_report_is_embedded_without_a_rebuild():
    chromadb = pytest.importorskip("chromadb")
    from app.knowledge import KnowledgeBase
    from app.vector_store import VectorStore
    calls = []

    def embed(texts):
        calls.append(len(texts))
        return [[1.0, float(len(t) % 7), 0.5] for t in texts]

    cti = [{"id": "cti-1", "text": "Old report text about brute force.", "metadata": {"technique_id": "T1110", "report": "R1"}}]
    kb = KnowledgeBase()
    kb.add_chunks("cti", cti)
    kb.vector = VectorStore.from_sources(chromadb.EphemeralClient(), embed, "fake", {"cti": cti})
    calls.clear()
    library = KnowledgeLibrary(None, kb, linker=TechniqueLinker(TECHNIQUES))
    doc = library.add("Spray advisory", REPORT)
    assert calls == [doc["chunk_count"]]                                  # only the new chunks were embedded
    assert kb.vector.cols["cti"].count() == 1 + doc["chunk_count"]
    assert kb.vector.counts["cti"]["T1595"] >= 1
    library.delete(doc["doc_id"])
    assert kb.vector.cols["cti"].count() == 1 and len(kb.chunks["cti"]) == 1


def test_browsing_the_graph_by_node_type(make_settings, tmp_path):
    from test_graph_rag import make_stix
    app = create_app(make_settings(attack_stix=make_stix(tmp_path / "stix.json"), retriever="graph"))
    with TestClient(app, headers={"X-API-Key": API_KEY}) as c:
        groups = c.get("/knowledge-base/graph/nodes", params={"type": "Group"}).json()
        assert groups["total"] >= 1 and all(g["type"] == "Group" for g in groups["nodes"])
        assert groups["nodes"] == sorted(groups["nodes"], key=lambda g: (-g["links"], g["name"]))
        first = groups["nodes"][0]
        detail = c.get(f"/knowledge-base/graph/nodes/{first['id']}").json()
        assert detail["techniques"] == len(detail["technique_list"]) >= 1
        assert c.get("/knowledge-base/graph/nodes", params={"type": "Group", "q": "zzz-none"}).json()["total"] == 0
        assert c.get("/knowledge-base/graph/nodes/NOPE").status_code == 404
