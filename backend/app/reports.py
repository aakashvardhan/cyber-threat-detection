"""Investigation reports (Reports page; GET/POST /reports).

A report is a snapshot: it copies what the console knows about the chosen incidents at the moment it is generated
(detection, the cited explanation and its evidence, the model explanation, mitigations, the analyst's activity and
chat) and is saved in the incident store under a reserved partition key. It does not change when the incidents
are edited later, so it can serve as the record of what was known and decided.

  incident  one section per incident (1-20 incidents), for handing an investigation over or filing it
  summary   counts by status, technique, tactic and source over the chosen incidents (or every incident of the
            live model), with a short overview written from those counts (no LLM, so it is always available)

An incident report made from the console is a draft. When an incident is closed, a final report is written in the
background (FinalReports); closing it again after a reopen writes version 2 and marks version 1 superseded.

Nothing new is computed for a report except waiting, for a bounded time, for an explanation or a GNNExplainer
result that has not finished yet; a report generated before they finish says so.
"""
from __future__ import annotations

import json
import logging
import threading
import time
from collections import Counter

from app.graph import window_graph
from app.timeutil import iso, now_iso

log = logging.getLogger(__name__)

PARTITION = "__reports__"           # partition key in the incident store
MAX_INCIDENT_SECTIONS = 20
MAX_EDGES = 40                      # per section; the report says how many there were
MAX_EVIDENCE_TEXT = 700
MAX_SUMMARY_ROWS = 100
MAX_REPORT_BYTES = 330_000          # below the store's per-item budget
OPEN = {"new", "confirmed", "investigating"}


class ReportError(Exception):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code, self.detail = status_code, detail


class ReportStore:
    """Saved reports, newest first. Kept in memory and in the incident store (DynamoDB on AWS)."""

    def __init__(self, store=None):
        self.store = store
        self.lock = threading.Lock()
        self.reports: dict[str, dict] = {}
        if store is not None:
            try:
                for report_id, fields in store.load_all(PARTITION).items():
                    if isinstance(fields.get("report"), dict):
                        self.reports[report_id] = fields["report"]
            except Exception as exc:  # noqa: BLE001 - start empty rather than fail
                log.warning("Could not load saved reports (%s: %s)", type(exc).__name__, exc)
        self.counter = max((int(r.split("-")[-1]) for r in self.reports if r.split("-")[-1].isdigit()), default=0)

    def next_id(self) -> str:
        with self.lock:
            self.counter += 1
            return f"RPT-{self.counter:04d}"

    def save(self, report: dict) -> None:
        with self.lock:
            self.reports[report["report_id"]] = report
        if self.store is not None:
            self.store.save(PARTITION, report["report_id"], {"report": report})

    def get(self, report_id: str) -> dict | None:
        return self.reports.get(report_id)

    def listing(self) -> list[dict]:
        keys = ("report_id", "type", "kind", "version", "superseded_by", "title", "created_at", "created_by", "model",
                "incident_count")
        rows = [{k: r.get(k) for k in keys} for r in self.reports.values()]
        return sorted(rows, key=lambda r: r["created_at"] or "", reverse=True)


# ------------------------------------------------------------------ building
def _wait(get, done, timeout: float, poll: float = 0.5):
    """Call get() until done(result) or the timeout; return the last result."""
    deadline = time.monotonic() + timeout
    result = get()
    while not done(result) and time.monotonic() < deadline:
        time.sleep(poll)
        result = get()
    return result


def window_summary(state, incident) -> dict:
    """The same numbers as the console's "What happened in this 5-minute window" panel, for the latest window."""
    g = window_graph(state.controller.state, incident, incident.last_window, state.detector.threshold)
    out = [e for e in g["edges"] if e["source_ip"] == incident.source_ip]
    outcomes = Counter(e["outcome"] for e in out)
    ports = Counter(e["port"] for e in out if e["port"] is not None)
    two_hop = [e for e in g["edges"] if e["in_two_hop"]]
    return {"window_start": g["window_start"], "seen_at": (g.get("seen_at") or {}).get(g["window_start"]),
            "windows": len(g["windows"]),
            "targets": len({e["destination_ip"] for e in out}),
            "attempts": sum(e["connection_count"] for e in out),
            "top_ports": [p for p, _ in ports.most_common(3)],
            "outcomes": {k: outcomes.get(k, 0) for k in ("no_reply", "refused", "answered", "completed", "unknown")},
            "bytes_sent": sum(e["orig_bytes"] for e in out),
            "ports": _ports(out),
            "flagged_links": sum(1 for e in two_hop if e["flagged"]), "links": len(two_hop)}


def _ports(edges: list[dict]) -> list[dict]:
    """Hosts and connections per destination port (the report's attack graph: source -> service -> hosts)."""
    by: dict = {}
    for e in edges:
        row = by.setdefault(e["port"], {"port": e["port"], "service": e["service"], "hosts": set(), "attempts": 0,
                                        "flagged": 0})
        row["hosts"].add(e["destination_ip"])
        row["attempts"] += e["connection_count"]
        row["flagged"] += 1 if e["flagged"] else 0
    rows = sorted(by.values(), key=lambda r: (-len(r["hosts"]), -r["attempts"]))[:6]
    return [{**r, "hosts": len(r["hosts"])} for r in rows]


def _traffic(incident) -> list[dict]:
    """Flagged edges per window over the incident's lifetime (the report's "when it happened" chart)."""
    by: dict = {}
    for e in incident.edges:
        row = by.setdefault(e.window_start, {"window_start": iso(e.window_start), "seen_at": e.seen_at, "edges": 0,
                                             "max_probability": 0.0})
        row["edges"] += 1
        row["max_probability"] = max(row["max_probability"], round(float(e.attack_probability), 4))
    return [by[k] for k in sorted(by)][-48:]


def _kg_context(trace: dict | None) -> dict | None:
    """A few names per role from the GraphRAG trace (who uses the technique, what tends to follow, mitigations,
    reports), for the report's knowledge-graph panel."""
    nodes = ((trace or {}).get("graph") or {}).get("nodes") or []
    if not nodes:
        return None
    out: dict[str, list[str]] = {}
    for n in sorted(nodes, key=lambda n: -(n.get("score") or 0)):
        role = n.get("role")
        if role in ("seed", "user", "next", "mitigation", "report", "tactic") and len(out.setdefault(role, [])) < 4:
            out[role].append(n["id"] if role in ("seed", "next") else (n.get("name") or n["id"]))
    return out


def _timeline(activity: list[dict]) -> list[dict]:
    """Status changes in order (who and when), for the report's response timeline."""
    out, last = [], None
    for a in activity:
        if a.get("status") != last and not a.get("report_id"):
            out.append({"status": a.get("status"), "at": a.get("at"), "actor": a.get("actor"),
                        "step": a.get("step"), "correction": bool(a.get("correction"))})
            last = a.get("status")
    return out


def incident_section(state, incident, detail_fn, wait_s: float) -> dict:
    # an explanation is generated on first view; wait a little so a report of a new incident still has one
    _wait(lambda: state.explanations.view(incident), lambda e: e.get("status") != "generating", wait_s)
    model_ex = _wait(lambda: state.model_explainer.view(incident), lambda m: m.get("status") != "computing", wait_s)
    detail = detail_fn(state, incident)
    explanation = detail["explanation"]
    applied = set(detail.get("mitigations_applied") or [])
    keep = ("incident_id", "source_ip", "technique_id", "technique_name", "tactic", "max_attack_probability",
            "severity", "target_count", "edge_count", "first_seen", "last_seen", "status", "technique_override",
            "verdict", "mitre_candidates", "tactic_prediction", "related_incident_ids", "models")
    section = {k: detail.get(k) for k in keep}
    section["window"] = window_summary(state, incident)
    section["edges"] = [{k: e.get(k) for k in ("event_id", "window_start", "seen_at", "destination_ip", "attack_probability")}
                        for e in detail["edges"][:MAX_EDGES]]
    section["explanation"] = {k: explanation.get(k) for k in
                              ("status", "mode", "model", "groundedness", "summary", "sentences", "next_steps", "stale",
                               "message")}
    # the report cites the same top-k chunks as the console (knowledge-graph facts go in the knowledge-graph panel)
    section["evidence"] = [{**{k: e.get(k) for k in ("evidence_id", "source", "level", "ref", "title", "url", "rank",
                                                      "similarity", "source_label")},
                            "text": (e.get("text") or "")[:MAX_EVIDENCE_TEXT]}
                           for e in (detail.get("evidence") or []) if e.get("cited", e.get("source") != "graph")]
    section["mitigations"] = [{**m, "applied": m["mitigation_id"] in applied} for m in detail["mitigations"]]
    section["model_explanation"] = ({k: model_ex.get(k) for k in ("status", "method", "edge", "edge_features",
                                                                   "node_features", "faithfulness")}
                                    if model_ex.get("status") == "ready" else {"status": model_ex.get("status"),
                                                                               "message": model_ex.get("message")})
    section["custom_mitigations"] = list(incident.custom_mitigations)
    section["conclusion"] = incident.conclusion
    section["dismiss_reason"] = incident.dismiss_reason
    section["traffic"] = _traffic(incident)
    section["kg_context"] = _kg_context(detail.get("retrieval_trace"))
    section["timeline"] = _timeline(detail.get("activity") or [])
    section["activity"] = (detail.get("activity") or [])[-50:]
    section["chat"] = [{k: m.get(k) for k in ("role", "text", "at")} for m in (incident.chat or [])][-20:]
    return section


def summary_section(state, incidents, summary_fn, level: float) -> dict:
    rows = [summary_fn(state, i) for i in incidents]
    by_status = Counter(r["status"] for r in rows)
    by_technique = Counter((r["technique_id"], r["technique_name"]) for r in rows)
    by_tactic = Counter(r["tactic"] or "unknown" for r in rows)
    sources: dict[str, dict] = {}
    for inc, r in zip(incidents, rows):
        s = sources.setdefault(r["source_ip"], {"source_ip": r["source_ip"], "incidents": 0, "targets": set(),
                                                "techniques": set()})
        s["incidents"] += 1
        s["targets"] |= {e.destination_ip for e in inc.edges}
        s["techniques"].add(r["technique_id"])
    top_sources = sorted(sources.values(), key=lambda s: (-s["incidents"], -len(s["targets"]), s["source_ip"]))[:10]
    mitigations = Counter(m for r in rows for m in (r.get("mitigations_applied") or []))
    mitigations.update(f"Custom: {m}" for i in incidents for m in i.custom_mitigations)
    dismissed = Counter(i.dismiss_reason or "No reason given" for i in incidents if i.status == "dismissed")
    by_day: dict[str, dict] = {}
    for r in rows:
        d = by_day.setdefault(r["first_seen"][:10], {"day": r["first_seen"][:10], "incidents": 0, "high": 0})
        d["incidents"] += 1
        d["high"] += 1 if (r["severity"] == "high" or (r["severity"] is None and r["max_attack_probability"] >= level)) else 0
    contain_minutes = [m for i in incidents if (m := _minutes_to_contain(i.activity)) is not None]
    actions = sum(1 for i in incidents for a in (i.activity or []) if a.get("actor") != "system")
    high = [r for r in rows if r["status"] in OPEN and (r["severity"] == "high"
                                                         or (r["severity"] is None and r["max_attack_probability"] >= level))]
    ranked = sorted(rows, key=lambda r: (-r["max_attack_probability"], r["incident_id"]))
    names = {tid: name for (tid, name) in by_technique}
    return {
        "incident_count": len(rows),
        "first_seen": min((r["first_seen"] for r in rows), default=None),
        "last_seen": max((r["last_seen"] for r in rows), default=None),
        "edges": sum(r["edge_count"] for r in rows),
        "by_status": dict(by_status),
        "by_technique": [{"technique_id": t, "name": n, "incidents": c} for (t, n), c in by_technique.most_common()],
        "by_tactic": [{"tactic": t, "incidents": c} for t, c in by_tactic.most_common()],
        "top_sources": [{"source_ip": s["source_ip"], "incidents": s["incidents"], "targets": len(s["targets"]),
                         "techniques": sorted(s["techniques"])} for s in top_sources],
        "high_confidence_open": len(high),
        "mitigations_applied": [{"mitigation_id": m, "incidents": c} for m, c in mitigations.most_common()],
        "by_day": [by_day[k] for k in sorted(by_day)],
        "dismiss_reasons": [{"reason": k, "incidents": c} for k, c in dismissed.most_common()],
        "handled": sum(by_status.get(s, 0) for s in ("contained", "closed", "dismissed")),
        "median_minutes_to_contain": sorted(contain_minutes)[len(contain_minutes) // 2] if contain_minutes else None,
        "analyst_actions": actions,
        "incidents": [{k: r[k] for k in ("incident_id", "technique_id", "technique_name", "tactic", "source_ip",
                                         "target_count", "edge_count", "max_attack_probability", "status",
                                         "first_seen", "last_seen")} for r in ranked[:MAX_SUMMARY_ROWS]],
        "incidents_listed": min(len(rows), MAX_SUMMARY_ROWS),
        "overview": overview_text(rows, by_status, by_technique, top_sources, high, level, names),
    }


def _minutes_to_contain(activity: list[dict]) -> int | None:
    """Minutes from the analyst's confirmation to containment (analyst time, not traffic time)."""
    from datetime import datetime
    start = next((a["at"] for a in activity if a.get("status") in ("confirmed", "investigating")), None)
    end = next((a["at"] for a in activity if a.get("status") == "contained"), None)
    if not start or not end:
        return None
    try:
        delta = datetime.fromisoformat(end.replace("Z", "+00:00")) - datetime.fromisoformat(start.replace("Z", "+00:00"))
    except ValueError:
        return None
    return max(0, round(delta.total_seconds() / 60))


def overview_text(rows, by_status, by_technique, top_sources, high, level, names) -> list[str]:
    """A few plain sentences written from the counts (deterministic; no LLM)."""
    if not rows:
        return ["No incidents matched the report's scope."]
    n = len(rows)
    span = f"between {min(r['first_seen'] for r in rows)} and {max(r['last_seen'] for r in rows)} (UTC)"
    out = [f"{n} incident{'s' if n != 1 else ''} {span}, from {len({r['source_ip'] for r in rows})} source "
           f"host{'s' if len({r['source_ip'] for r in rows}) != 1 else ''}."]
    top = by_technique.most_common(3)
    out.append("Most common techniques: " + ", ".join(f"{t} {nm} ({c})" for (t, nm), c in top) + ".")
    open_n = sum(by_status.get(s, 0) for s in OPEN)
    done = by_status.get("contained", 0) + by_status.get("closed", 0)
    out.append(f"{open_n} still open ({by_status.get('new', 0)} not yet triaged), {done} contained or closed, "
               f"{by_status.get('dismissed', 0)} dismissed as false alarms.")
    if high:
        out.append(f"{len(high)} open incident{'s are' if len(high) != 1 else ' is'} high-confidence "
                   f"(attack probability ≥ {level:.2f}).")
    if top_sources:
        s = top_sources[0]
        techs = ", ".join(f"{t} {names.get(t) or ''}".strip() for t in sorted(s["techniques"]))
        out.append(f"The most active source, {s['source_ip']}, appears in {s['incidents']} incident"
                   f"{'s' if s['incidents'] != 1 else ''} against {len(s['targets'])} host"
                   f"{'s' if len(s['targets']) != 1 else ''} ({techs}).")
    return out


def build_report(state, body, actor: str, detail_fn, summary_fn, wait_s: float = 25.0, kind: str | None = None,
                 version: int | None = None) -> dict:
    incidents_by_id = state.controller.state.incidents
    if body.incident_ids:
        missing = [i for i in body.incident_ids if i not in incidents_by_id]
        if missing:
            raise ReportError(404, f"No incident with ID {', '.join(missing[:5])}")
        chosen = [incidents_by_id[i] for i in dict.fromkeys(body.incident_ids)]
    elif body.type == "incident":
        raise ReportError(400, "An incident report needs incident_ids")
    else:
        chosen = list(incidents_by_id.values())
    if body.statuses:
        chosen = [i for i in chosen if i.status in set(body.statuses)]
    if body.type == "incident" and len(chosen) > MAX_INCIDENT_SECTIONS:
        raise ReportError(400, f"An incident report covers at most {MAX_INCIDENT_SECTIONS} incidents; "
                               "use a summary report for more")
    if not chosen:
        raise ReportError(400, "No incidents match the report's scope")

    replay = state.controller.state
    last = replay.last_window
    level = state.console.high_confidence if state.console else 0.8
    report = {
        "report_id": None, "type": body.type, "created_at": now_iso(), "created_by": actor,
        "model": state.primary_model, "threshold": state.detector.threshold, "high_confidence": level,
        "replay": {"window_start": iso(last),
                   "window_index": state.replay_data.window_position[last] + 1 if last is not None else 0,
                   "window_count": len(state.replay_data)},
        "incident_count": len(chosen), "incident_ids": [i.incident_id for i in chosen],
        "kind": kind or ("draft" if body.type == "incident" else None),
    }
    if version is not None:
        report["version"] = version
    if body.type == "incident":
        report["sections"] = [incident_section(state, i, detail_fn, wait_s) for i in chosen]
        default_title = (f"{chosen[0].incident_id} · {report['sections'][0]['technique_name'] or chosen[0].technique_id}"
                         if len(chosen) == 1 else f"Investigation of {len(chosen)} incidents")
    else:
        report["summary"] = summary_section(state, chosen, summary_fn, level)
        default_title = f"Summary of {len(chosen)} incident{'s' if len(chosen) != 1 else ''}"
    if kind == "final":
        default_title += " · final report" + (f" v{version}" if version and version > 1 else "")
    report["title"] = (body.title or "").strip() or default_title
    _fit(report)
    report["report_id"] = state.reports.next_id()
    state.reports.save(report)
    return report


def _fit(report: dict) -> None:
    """Keep the saved item under the store's size budget by shortening the bulkiest parts first."""
    def size() -> int:
        return len(json.dumps(report, ensure_ascii=False).encode())
    for section in report.get("sections", []):
        if size() <= MAX_REPORT_BYTES:
            return
        section["edges"] = section["edges"][:10]
        for e in section["evidence"]:
            e["text"] = e["text"][:250]
        section["chat"] = section["chat"][-6:]
        section["activity"] = section["activity"][-20:]
    if size() > MAX_REPORT_BYTES and "summary" in report:
        report["summary"]["incidents"] = report["summary"]["incidents"][:30]
        report["summary"]["incidents_listed"] = len(report["summary"]["incidents"])
    if size() > MAX_REPORT_BYTES:
        raise ReportError(400, "The report is too large to save; choose fewer incidents")


# ------------------------------------------------------------------ final reports
class FinalReports:
    """Writes the final report of an incident in the background when it is closed.

    view() answers GET /incidents/{id}/final-report: writing while it runs, then ready with the report ID (also kept
    on the incident as final_report_id), or error with a message (POST writes it again)."""

    def __init__(self, build):
        self.build = build                 # build(state, body, actor, kind=..., version=...) -> report
        self.jobs: dict[str, dict] = {}
        self.lock = threading.Lock()

    def view(self, incident) -> dict:
        job = self.jobs.get(incident.incident_id)
        if job:
            return dict(job)
        if incident.final_report_id:
            return {"status": "ready", "report_id": incident.final_report_id}
        return {"status": "none"}

    def start(self, state, incident, actor: str) -> None:
        with self.lock:
            if (self.jobs.get(incident.incident_id) or {}).get("status") == "writing":
                return
            self.jobs[incident.incident_id] = {"status": "writing"}
        threading.Thread(target=self._run, args=(state, incident, actor), daemon=True,
                         name=f"final-report-{incident.incident_id}").start()

    def _run(self, state, incident, actor: str) -> None:
        from app.schemas import ReportRequest
        iid = incident.incident_id
        try:
            earlier = [r for r in state.reports.reports.values()
                       if r.get("kind") == "final" and iid in (r.get("incident_ids") or [])]
            report = self.build(state, ReportRequest(type="incident", incident_ids=[iid]), actor,
                                kind="final", version=len(earlier) + 1)
            rid = report["report_id"]
            for old in earlier:
                if not old.get("superseded_by"):
                    old["superseded_by"] = rid
                    state.reports.save(old)
            with state.edit_lock:
                incident.final_report_id = rid
                incident.activity.append({"at": now_iso(), "actor": "system", "status": incident.status,
                                          "note": f"Final report {rid} written", "report_id": rid})
                if state.store is not None:
                    from app.store import analyst_state
                    state.store.save(state.detector.name, iid, analyst_state(incident))
            self.jobs[iid] = {"status": "ready", "report_id": rid}
        except Exception as exc:  # noqa: BLE001 - reported to the console, which offers to try again
            log.warning("Final report for %s failed (%s: %s)", iid, type(exc).__name__, exc)
            detail = getattr(exc, "detail", None) or f"{type(exc).__name__}: {exc}"
            self.jobs[iid] = {"status": "error", "message": f"The final report couldn't be written: {detail}"}
