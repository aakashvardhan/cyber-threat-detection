"""Threat reports added while the console runs (Knowledge base page): uploaded by an analyst or synced from CISA.

A new report becomes part of the knowledge base the RAG pipeline cites, without a rebuild:
  1. its text is split into chunks of about 900 characters;
  2. each chunk is linked to ATT&CK techniques: IDs written in it (T1110, T1110.003) and technique names of two words
     or more ("Password Spraying"). A report with no link at all gets the closest techniques by vector search;
  3. the chunks join the CTI source: the token index, the Chroma "cti" collection (only the new chunks are embedded)
     and the knowledge graph, as a Report node with DESCRIBES edges to its techniques (in memory and in Neo4j), so
     GraphRAG and the incident chat can cite it right away;
  4. the report is saved in the incident store (DynamoDB on AWS) and loaded again on every start.
Only the explanation layer changes: detection and the models' numbers do not.

Auto sync reads CISA's cybersecurity-advisory RSS feed, keeps advisories that mention a technique the live model can
predict, and adds them as above (one source of truth for both paths: `add`).
"""
from __future__ import annotations

import html
import io
import logging
import re
import threading
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser

log = logging.getLogger(__name__)

PARTITION = "__knowledge__"           # partition key in the incident store
MAX_TEXT_CHARS = 150_000              # one report must fit in a DynamoDB item (400 KB)
MAX_UPLOAD_BYTES = 15 * 1024 * 1024
CHUNK_CHARS = 900
MAX_CHUNKS = 220
TECHNIQUE_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
USER_AGENT = "Mozilla/5.0 (compatible; ThreatConsole/0.9; +https://github.com/aakashvardhan/cyber-threat-detection)"


class LibraryError(Exception):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code, self.detail = status_code, detail


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------ text
class _TextParser(HTMLParser):
    SKIP = {"script", "style", "nav", "header", "footer", "noscript", "svg", "form", "button"}
    BLOCK = {"p", "div", "section", "article", "li", "ul", "ol", "h1", "h2", "h3", "h4", "h5", "h6", "tr", "table",
             "br", "blockquote", "pre", "dd", "dt"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.skip = 0
        self.title = ""
        self._in_title = False
        self.main_start: int | None = None

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP:
            self.skip += 1
        elif tag == "title":
            self._in_title = True
        elif tag in ("main", "article") and self.main_start is None:
            self.main_start = len(self.parts)
        if tag in self.BLOCK:
            self.parts.append("\n")
        elif tag in ("td", "th"):
            self.parts.append(" | ")

    def handle_endtag(self, tag):
        if tag in self.SKIP and self.skip:
            self.skip -= 1
        elif tag == "title":
            self._in_title = False
        if tag in self.BLOCK:
            self.parts.append("\n")

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        elif not self.skip:
            self.parts.append(data)


def html_to_text(page: str) -> tuple[str, str]:
    """(title, text) of an HTML page; the <main>/<article> part when there is one. Table cells are kept as 'a | b'."""
    parser = _TextParser()
    parser.feed(page)
    parts = parser.parts[parser.main_start:] if parser.main_start is not None else parser.parts
    return re.sub(r"\s+", " ", parser.title).strip(), tidy("".join(parts))


def tidy(text: str) -> str:
    lines = [re.sub(r"[ \t ]+", " ", line).strip(" |") for line in text.splitlines()]
    out, blank = [], 0
    for line in lines:
        if line.strip():
            out.append(line.strip())
            blank = 0
        elif blank == 0 and out:
            out.append("")
            blank = 1
    return "\n".join(out).strip()


def extract_text(filename: str, data: bytes) -> tuple[str | None, str]:
    """(title, text) of an uploaded PDF, HTML, Markdown or plain-text file."""
    name = (filename or "").lower()
    if name.endswith(".pdf") or data[:5] == b"%PDF-":
        try:
            from pypdf import PdfReader
        except ImportError as exc:  # pragma: no cover - pypdf is in requirements.txt
            raise LibraryError(415, "PDF support is not installed on the server (pypdf)") from exc
        try:
            reader = PdfReader(io.BytesIO(data))
            title = (reader.metadata or {}).get("/Title") if reader.metadata else None
            text = "\n\n".join((page.extract_text() or "") for page in reader.pages)
        except Exception as exc:  # noqa: BLE001
            raise LibraryError(422, f"Could not read the PDF ({type(exc).__name__})") from exc
        return (str(title).strip() or None) if title else None, tidy(text)
    raw = data.decode("utf-8", errors="replace")
    if name.endswith((".html", ".htm")) or raw.lstrip()[:15].lower().startswith(("<!doctype", "<html")):
        title, text = html_to_text(raw)
        return title or None, text
    return None, tidy(raw)


def split_chunks(text: str, size: int = CHUNK_CHARS) -> list[str]:
    """Paragraph-aligned chunks of about `size` characters; long paragraphs are cut at sentence ends."""
    pieces: list[str] = []
    for para in re.split(r"\n\s*\n|\n(?=[A-Z0-9•\-*])", text):
        para = re.sub(r"\s+", " ", para).strip()
        if not para:
            continue
        while len(para) > size:
            cut = max(para.rfind(". ", 0, size), para.rfind("; ", 0, size))
            cut = cut + 1 if cut > size // 3 else size
            pieces.append(para[:cut].strip())
            para = para[cut:].strip()
        pieces.append(para)
    chunks, current = [], ""
    for piece in pieces:
        if current and len(current) + len(piece) + 1 > size:
            chunks.append(current)
            current = piece
        else:
            current = f"{current} {piece}".strip()
    if current:
        chunks.append(current)
    return [c for c in chunks if len(c) >= 40]


# ------------------------------------------------------------------ technique links
class TechniqueLinker:
    """ATT&CK IDs written in the text, plus technique names of two words or more (case-insensitive, whole words)."""

    def __init__(self, techniques: dict[str, dict]):
        self.known = set(techniques)
        self.names = []
        for tid, info in techniques.items():
            name = str(info.get("name") or "").strip()
            if len(name.split()) >= 2 and len(name) >= 8:
                self.names.append((re.compile(r"\b" + re.escape(name.lower()) + r"\b"), tid))

    def link(self, text: str) -> list[str]:
        found = {m for m in TECHNIQUE_ID.findall(text) if m in self.known or m.split(".")[0] in self.known}
        low = text.lower()
        found |= {tid for pattern, tid in self.names if pattern.search(low)}
        return sorted(found)


# ------------------------------------------------------------------ the library
class KnowledgeLibrary:
    def __init__(self, store=None, kb=None, linker: TechniqueLinker | None = None):
        self.store = store
        self.kb = kb
        self.linker = linker or TechniqueLinker(getattr(kb, "techniques", {}) or {})
        self.docs: dict[str, dict] = {}
        self.lock = threading.RLock()
        self.graph = None                 # GraphRetriever, set by build_state
        self.model_techniques = lambda: set()
        self.on_change = lambda: None     # e.g. clear cached technique graphs
        self.sync = {"enabled": False, "feeds": [], "every_hours": 0, "last_sync": None, "last_error": None,
                     "last_added": [], "running": False}
        if store is not None:
            try:
                for doc_id, fields in store.load_all(PARTITION).items():
                    doc = fields.get("document")
                    if isinstance(doc, dict) and not doc.get("deleted") and doc.get("chunks"):
                        self.docs[doc_id] = doc
            except Exception as exc:  # noqa: BLE001 - start without them rather than fail
                log.warning("Could not load added reports (%s: %s)", type(exc).__name__, exc)
        self.counter = max((int(d.split("-")[-1]) for d in self.docs if d.split("-")[-1].isdigit()), default=0)

    # ----- views -----
    def chunks(self, doc: dict | None = None) -> list[dict]:
        """CTI-format chunks (as in cti_chunks.jsonl) of one report, or of all of them in the order they were added."""
        docs = [doc] if doc is not None else sorted(self.docs.values(), key=lambda d: d["added_at"])
        out = []
        for d in docs:
            for i, c in enumerate(d["chunks"]):
                ids = c.get("technique_ids") or []
                out.append({"id": f"{d['doc_id']}-{i:03d}", "text": c["text"],
                            "metadata": {"report": d["doc_id"], "report_title": d["title"], "report_url": d.get("url"),
                                         "source_name": d["title"], "url": d.get("url"), "uploaded": True,
                                         "origin": d["origin"], "added_at": d["added_at"],
                                         **({"technique_id": ids[0], "technique_ids": ids} if ids else {})}})
        return out

    def summary(self, doc: dict) -> dict:
        keys = ("doc_id", "title", "url", "origin", "added_at", "added_by", "published", "techniques",
                "model_techniques", "chunk_count")
        return {k: doc.get(k) for k in keys}

    def listing(self) -> list[dict]:
        return sorted((self.summary(d) for d in self.docs.values()), key=lambda d: d["added_at"], reverse=True)

    def has_url(self, url: str) -> bool:
        return self.find(url=url) is not None

    @staticmethod
    def _key(text: str | None) -> str:
        return re.sub(r"[^a-z0-9]+", " ", (text or "").lower()).strip()

    def find(self, url: str | None = None, title: str | None = None) -> dict | None:
        """An added report with the same source link, or the same title (case and punctuation ignored)."""
        u = (url or "").strip().rstrip("/")
        t = self._key(title)
        for d in self.docs.values():
            if u and (d.get("url") or "").strip().rstrip("/") == u:
                return d
            if t and len(t) >= 12 and self._key(d.get("title")) == t:
                return d
        return None

    # ----- changes -----
    def add(self, title: str, text: str, url: str | None = None, origin: str = "upload", actor: str = "analyst",
            published: str | None = None, require_model_link: bool = False) -> dict:
        text = (text or "").strip()
        if len(text) < 200:
            raise LibraryError(422, "The report has too little text to use (at least 200 characters)")
        title = re.sub(r"\s+", " ", (title or "").strip())[:200] or "Untitled report"
        same = self.find(url=url, title=title)
        if same is not None:
            raise LibraryError(409, f"Already in the knowledge base as {same['doc_id']} \"{same['title']}\"")
        truncated = len(text) > MAX_TEXT_CHARS
        pieces = split_chunks(text[:MAX_TEXT_CHARS])[:MAX_CHUNKS]
        chunks = [{"text": p, "technique_ids": self.linker.link(p)} for p in pieces]
        techniques = sorted({t for c in chunks for t in c["technique_ids"]})
        if not techniques and getattr(self.kb, "vector", None) is not None:
            guessed = [t for t in self.kb.vector.techniques_for(f"{title}. {text[:2000]}", k=3) if t]
            for c in chunks:
                c["technique_ids"] = guessed
            techniques = sorted(set(guessed))
        parents = {t.split(".")[0] for t in techniques}
        on_model = sorted(parents & set(self.model_techniques()))
        if require_model_link and not on_model:
            raise LibraryError(422, "The report does not mention any technique the live model can predict")
        with self.lock:
            self.counter += 1
            doc = {"doc_id": f"DOC-{self.counter:04d}", "title": title, "url": url or None, "origin": origin,
                   "added_at": now_iso(), "added_by": actor, "published": published, "techniques": techniques,
                   "model_techniques": on_model, "chunk_count": len(chunks), "truncated": truncated, "chunks": chunks}
            self._index(doc)
            self.docs[doc["doc_id"]] = doc
        self._save(doc["doc_id"], doc)
        self.on_change()
        log.info("Added %s %r: %d chunks, techniques %s", doc["doc_id"], title, len(chunks), techniques)
        return self.summary(doc)

    def delete(self, doc_id: str) -> None:
        with self.lock:
            doc = self.docs.pop(doc_id, None)
            if doc is None:
                raise LibraryError(404, f"No added report with ID {doc_id}")
            ids = [c["id"] for c in self.chunks(doc)]
            if self.kb is not None:
                self.kb.add_chunks("cti", [c for c in self.kb.chunks.get("cti", []) if c["id"] not in set(ids)])
                vector = getattr(self.kb, "vector", None)
                if vector is not None and "cti" in vector.cols:
                    vector.cols["cti"].delete(ids=ids)
                    self._recount(vector)
            if self.graph is not None:
                self.graph.remove_report(f"R-{doc_id}")
        self._save(doc_id, {"doc_id": doc_id, "deleted": True, "deleted_at": now_iso()})
        self.on_change()

    def _index(self, doc: dict) -> None:
        new = self.chunks(doc)
        if self.kb is not None:
            self.kb.add_chunks("cti", [*self.kb.chunks.get("cti", []), *new])
            vector = getattr(self.kb, "vector", None)
            if vector is not None:
                from app.vector_store import _meta
                if "cti" not in vector.cols:     # no CTI-HAL file: the first added report starts the collection
                    vector.cols["cti"] = vector.client.get_or_create_collection("cti", metadata={"hnsw:space": "cosine"})
                vector.cols["cti"].add(ids=[c["id"] for c in new], documents=[c["text"] for c in new],
                                       metadatas=[_meta(c["metadata"]) for c in new],
                                       embeddings=vector.embed([c["text"] for c in new]))
                self._recount(vector)
        if self.graph is not None:
            self.graph.add_reports(new)

    def _recount(self, vector) -> None:
        from collections import Counter

        from app.vector_store import _meta
        vector.counts["cti"] = Counter(t for c in self.kb.chunks.get("cti", [])
                                       for t in _meta(c.get("metadata", {})).get("technique_ids", []))

    def _save(self, doc_id: str, doc: dict) -> None:
        if self.store is None:
            return
        try:
            self.store.save(PARTITION, doc_id, {"document": doc})
        except Exception as exc:  # noqa: BLE001 - the report still works until the next restart
            log.warning("Could not save %s (%s: %s)", doc_id, type(exc).__name__, exc)

    # ----- CISA sync -----
    def configure_sync(self, feeds: list[str], every_hours: float) -> None:
        self.sync.update({"enabled": bool(feeds) and every_hours > 0, "feeds": feeds, "every_hours": every_hours})

    def run_sync(self, fetch=None, limit: int = 8) -> dict:
        """Read the feeds, add new advisories that mention a technique the live model can predict."""
        fetch = fetch or http_get
        if self.sync["running"]:
            raise LibraryError(409, "A sync is already running")
        self.sync["running"] = True
        added, skipped, errors = [], 0, []
        try:
            for feed in self.sync["feeds"]:
                try:
                    items = parse_feed(fetch(feed))
                except Exception as exc:  # noqa: BLE001
                    errors.append(_short_error(feed, exc))
                    continue
                for item in items:
                    if len(added) >= limit:
                        break
                    if not item["link"] or self.has_url(item["link"]):
                        continue
                    try:
                        title, text = html_to_text(fetch(item["link"]))
                        doc = self.add(item["title"] or title, text, url=item["link"], origin="cisa", actor="auto sync",
                                       published=item.get("published"), require_model_link=True)
                        added.append(doc)
                    except LibraryError:
                        skipped += 1           # nothing about the model's techniques, or too little text
                    except Exception as exc:  # noqa: BLE001
                        errors.append(_short_error(item["link"], exc))
        finally:
            self.sync["running"] = False
        self.sync.update({"last_sync": now_iso(), "last_error": "; ".join(errors[:3]) or None,
                          "last_added": [d["doc_id"] for d in added]})
        return {"added": added, "skipped": skipped, "errors": errors}

    def start_sync_thread(self) -> None:
        if not self.sync["enabled"]:
            return

        def loop():
            time.sleep(30)                    # let the backend finish starting
            while True:
                try:
                    self.run_sync()
                except LibraryError:
                    pass
                except Exception:  # noqa: BLE001
                    log.exception("Knowledge sync failed")
                time.sleep(self.sync["every_hours"] * 3600)

        threading.Thread(target=loop, name="knowledge-sync", daemon=True).start()

    def sync_status(self) -> dict:
        return {k: self.sync[k] for k in ("enabled", "feeds", "every_hours", "last_sync", "last_error", "last_added", "running")}


def _short_error(url: str, exc: Exception) -> str:
    from urllib.parse import urlparse
    host = urlparse(url).netloc or url
    kind = type(exc).__name__
    if kind in ("ProxyError", "ConnectionError", "ConnectTimeout", "ReadTimeout", "Timeout", "SSLError"):
        return f"could not reach {host} ({kind}); check that the server can reach the internet"
    status = getattr(getattr(exc, "response", None), "status_code", None)
    if status:
        return f"{host} answered HTTP {status}"
    return f"{host}: {kind}: {exc}"[:200]


def http_get(url: str, timeout: float = 20.0) -> str:
    import requests
    response = requests.get(url, timeout=timeout, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
    response.raise_for_status()
    return response.text


def parse_feed(xml_text: str) -> list[dict]:
    """Items of an RSS 2.0 or Atom feed: title, link, published (ISO), newest first."""
    root = ET.fromstring(xml_text.encode("utf-8") if isinstance(xml_text, str) else xml_text)
    items = []
    for node in root.iter():
        tag = node.tag.rsplit("}", 1)[-1]
        if tag not in ("item", "entry"):
            continue
        get = {c.tag.rsplit("}", 1)[-1]: c for c in node}
        link = (get["link"].text or get["link"].get("href") or "").strip() if "link" in get else ""
        date = None
        for key in ("pubDate", "published", "updated"):
            if key in get and get[key].text:
                try:
                    stamp = get[key].text.strip()
                    parsed = parsedate_to_datetime(stamp) if key == "pubDate" else datetime.fromisoformat(stamp.replace("Z", "+00:00"))
                    date = parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                except (TypeError, ValueError):
                    pass
                break
        title = html.unescape((get["title"].text or "").strip()) if "title" in get else ""
        items.append({"title": title, "link": link, "published": date})
    return sorted(items, key=lambda i: i["published"] or "", reverse=True)
