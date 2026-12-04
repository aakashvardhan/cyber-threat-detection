"""Incident explanations: retrieval runs inline, the LLM runs in the background.

Providers (LLM_PROVIDER):
- groq:  Groq's OpenAI-compatible API (the Oct 6 demo default, openai/gpt-oss-20b)
- local: any OpenAI-compatible server (vLLM, Ollama, LM Studio) - this is where the fine-tuned
         LLM (Model 4) plugs in, via LLM_BASE_URL and LLM_MODEL
- none:  evidence-only mode; sentences are synthesised from the evidence (mode = "fallback")
"""
from __future__ import annotations

import copy
import json
import logging
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import requests

from app import citations
from app.behavior import BehaviorSearch, event_fields, incident_features
from app.store import explanation_state, fingerprint
from app.config import Settings
from app.incidents import Incident
from app.knowledge import KnowledgeBase
from app.timeutil import now_iso

log = logging.getLogger(__name__)

SYSTEM_PROMPT = (
    "You are a SOC analyst writing for another analyst. Use ONLY the incident record and the numbered evidence "
    "(the top retrieved sources). Return JSON with keys 'summary', 'sentences' and 'next_steps'. "
    "'summary': ONE sentence of at most 35 words saying what the source host did and why it is treated as an attack "
    "(the technique), for a list of incidents; no evidence IDs in it. "
    "'sentences': the longer version of the summary, one paragraph of 3 or 4 sentences as a list of "
    "{'text', 'citations'}: what the source host did (target_count hosts, ports, time span), why this matches the "
    "technique, and what similar documented activity shows. Every sentence that uses the evidence cites the IDs "
    "that support it, e.g. [\"E1\"]; cite an ID only when its text supports the sentence, and never write evidence "
    "IDs in the text itself. 'next_steps': 2 to 4 short imperative actions. "
    "Report the number of target hosts, not IP ranges or address lists. detector_attack_probability is the "
    "detector's confidence that the traffic is an attack. Do not invent actors, CVEs or facts that are not in the input."
)

# kept for scripts that compare against the earlier prompt (scripts/eval_*.py)
GRAPH_PROMPT = SYSTEM_PROMPT


IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")


class Redactor:
    """Replaces IPs with host-A, host-B, ... before text leaves the backend, and maps them back."""

    def __init__(self, ips: list[str], enabled: bool):
        self.enabled = enabled
        self.forward = {ip: f"host-{self._label(i)}" for i, ip in enumerate(dict.fromkeys(ips))} if enabled else {}
        self.backward = {alias: ip for ip, alias in self.forward.items()}

    @staticmethod
    def _label(i: int) -> str:
        label = ""
        i += 1
        while i:
            i, r = divmod(i - 1, 26)
            label = chr(65 + r) + label
        return label

    def _swap(self, text: str, mapping: dict[str, str], flags: int = 0) -> str:
        for old in sorted(mapping, key=len, reverse=True):
            text = re.sub(rf"(?<![\w.]){re.escape(old)}(?!\w|\.\d)", lambda _m, new=mapping[old]: new, text, flags=flags)
        return text

    def hide(self, text: str) -> str:
        """Replace the incident's IPs and every other IPv4 address in the text (e.g. IOCs quoted in evidence)."""
        if not self.enabled:
            return text
        for ip in IPV4.findall(text):
            if ip not in self.forward:
                alias = f"host-{self._label(len(self.forward))}"
                self.forward[ip], self.backward[alias] = alias, ip
        return self._swap(text, self.forward)

    def reveal(self, text: str) -> str:
        # the LLM capitalises aliases at the start of a sentence ("Host-A scanned ...")
        return self._swap(text, self.backward, re.IGNORECASE) if self.enabled else text


def _ip_key(ip: str):
    parts = ip.split(".")
    return tuple(int(p) for p in parts) if len(parts) == 4 and all(p.isdigit() for p in parts) else (999, ip)


def incident_brief(incident: Incident, kb: KnowledgeBase) -> dict:
    tactic, _ = incident.tactic(kb)
    targets = sorted({e.destination_ip for e in incident.edges}, key=_ip_key)
    services = sorted({e.service for e in incident.edges if e.service})
    ports = sorted({e.port for e in incident.edges if e.port is not None})
    return {
        "source_ip": incident.source_ip,
        "technique_id": incident.effective_technique,
        "technique_name": kb.technique_name(incident.effective_technique),
        "tactic": tactic,
        "edge_count": incident.edge_count,
        "targets": targets[:5],            # examples only; target_count is the number
        "target_count": len(targets),
        "services": services,
        "ports": ports[:20],
        "detector_attack_probability": round(max(e.attack_probability for e in incident.edges), 3),
        "first_seen": _seconds(incident.first_seen),
        "last_seen": _seconds(incident.last_seen),
    }


def _seconds(stamp: str | None) -> str | None:
    """2026-12-03T22:05:13.250Z -> 2026-12-03T22:05:13Z (the LLM and the analyst need no milliseconds)."""
    return re.sub(r"\.\d+Z$", "Z", stamp) if stamp else stamp


def time_span(brief: dict) -> str:
    first, last = brief.get("first_seen"), brief.get("last_seen")
    return f"at {first}" if first == last else f"between {first} and {last}"


def retrieval_query(brief: dict) -> str:
    return " ".join(str(x) for x in [brief["technique_id"], brief["technique_name"], brief["tactic"],
                                      " ".join(brief["services"]), " ".join(map(str, brief["ports"][:5])),
                                      f"{brief['target_count']} targets", f"{brief['edge_count']} connections"])


def fallback_explanation(brief: dict, evidence: list[dict], mitigations: list[dict]) -> dict:
    """Evidence-only explanation (no LLM): a one-sentence summary and a short paragraph built from the top-k chunks."""
    technique = f"{brief['technique_id']} {brief['technique_name']}"
    summary = (f"{brief['source_ip']} contacted {brief['target_count']} host(s) in {brief['edge_count']} connection(s), "
               f"a pattern that matches {technique} ({brief['tactic']}); attack probability "
               f"{min(0.99, brief['detector_attack_probability']):.2f}.")
    sentences = [{"text": (f"{brief['source_ip']} contacted {brief['target_count']} host(s) over {brief['edge_count']} "
                           f"connection record(s) {time_span(brief)}, and the detector rates it up to "
                           f"{brief['detector_attack_probability']:.0%} likely to be an attack."), "citations": []}]
    chunks = [e for e in evidence if e.get("cited", e.get("source") != "graph")]
    mitre = next((e for e in chunks if e["source"] == "mitre"), None)
    if mitre:
        sentences.append({"text": f"This matches MITRE ATT&CK {mitre['ref']} ({mitre['title']}) in the {brief['tactic']} "
                                  f"tactic: {_first_sentence(mitre['text'])}", "citations": [mitre["evidence_id"]]})
    others = [e for e in chunks if e["source"] != "mitre"]
    if others:
        sentences.append({"text": "Similar documented activity: " + "; ".join(
            f"{e['title']} - {_first_sentence(e['text'])}" for e in others[:2]),
            "citations": [e["evidence_id"] for e in others[:2]]})
    steps = [f"Confirm whether {brief['source_ip']} is an authorised scanner or admin host; if not, isolate or rate-limit it.",
             f"Review logs for {brief['source_ip']} {time_span(brief)}"
             + (f", focusing on {', '.join(brief['services'])}" if brief["services"] else "") + "."]
    steps += [f"Apply mitigation {m['mitigation_id']} ({m['name']})." for m in mitigations[:3]]
    return {"summary": summary, "sentences": sentences, "next_steps": steps}


def _first_sentence(text: str, limit: int = 220) -> str:
    text = re.sub(r"\s+", " ", text or "").strip()
    match = re.search(r"(.+?[.!?])(\s|$)", text)
    first = match.group(1) if match else text
    return first if len(first) <= limit else first[:limit].rsplit(" ", 1)[0] + "..."


def _first_json_object(text: str) -> dict:
    """The first complete JSON object in the reply (models sometimes add text or code fences around it)."""
    decoder = json.JSONDecoder()
    for match in re.finditer(r"\{", text or ""):
        try:
            obj, _ = decoder.raw_decode(text, match.start())
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and "sentences" in obj:
            return obj
    raise ValueError("LLM reply contained no complete JSON object with 'sentences' (cut off by max_tokens?)")


def parse_llm_json(text: str, valid_ids: set[str]) -> dict:
    payload = _first_json_object(text)
    sentences = []
    for item in payload.get("sentences", []):
        if isinstance(item, str):
            item = {"text": item, "citations": []}
        text_value = str(item.get("text", "")).strip()
        if text_value:
            sentences.append({"text": text_value,
                              "citations": [c for c in item.get("citations", []) if c in valid_ids]})
    if not sentences:
        raise ValueError("LLM reply had no sentences")
    summary = re.sub(r"\s*\[?\bE\d+\b\]?", "", str(payload.get("summary") or "")).strip() or sentences[0]["text"]
    return {"summary": summary, "sentences": sentences,
            "next_steps": [str(s) for s in payload.get("next_steps", []) if str(s).strip()]}


class LLMClient:
    def __init__(self, settings: Settings):
        self.settings = settings

    @property
    def enabled(self) -> bool:
        s = self.settings
        return s.llm_provider in {"groq", "local"} and bool(s.llm_model) and bool(s.llm_base_url)

    def chat(self, user_prompt: str, system_prompt: str = SYSTEM_PROMPT) -> str:
        s = self.settings
        headers = {"Content-Type": "application/json"}
        if s.llm_api_key:
            headers["Authorization"] = f"Bearer {s.llm_api_key}"
        body = {"model": s.llm_model, "temperature": 0.2, "max_tokens": s.llm_max_tokens,
                "messages": [{"role": "system", "content": system_prompt},
                             {"role": "user", "content": user_prompt}]}
        if s.llm_provider == "groq":
            body["response_format"] = {"type": "json_object"}       # Groq JSON mode: the reply is valid JSON
            if s.llm_model.startswith("openai/gpt-oss"):
                body["reasoning_effort"] = "low"                     # reasoning tokens count against max_tokens
        response = requests.post(f"{s.llm_base_url.rstrip('/')}/chat/completions", headers=headers,
                                 timeout=s.llm_timeout_s, json=body)
        if response.status_code == 400 and "response_format" in body:   # model without JSON mode: retry plain
            body.pop("response_format")
            response = requests.post(f"{s.llm_base_url.rstrip('/')}/chat/completions", headers=headers,
                                     timeout=s.llm_timeout_s, json=body)
        response.raise_for_status()
        return response.json()["choices"][0]["message"]["content"] or ""


class ExplanationManager:
    def __init__(self, settings: Settings, kb: KnowledgeBase, client: LLMClient | None = None, workers: int = 2,
                 behavior: BehaviorSearch | None = None, data=None, graph=None, history=None):
        self.settings = settings
        self.kb = kb
        self.behavior = behavior
        self.data = data          # ReplayData, for the traffic features of an incident's edges
        self.graph = graph        # GraphRetriever (GraphRAG); None = the text retriever
        self.history = history    # incident -> earlier incidents from the same source (the log context)
        self.client = client or LLMClient(settings)
        self.pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="explain")
        self.lock = threading.Lock()
        self.running: set[tuple] = set()          # (model, incident_id, fingerprint) of jobs in flight
        self.waiting: dict[tuple, list] = {}      # incidents re-created (Reset) while their job was running
        self.store = None            # incident store: ready explanations are saved there
        self.model_name = lambda: None
        self.limited_until = 0.0     # the LLM provider said 429 (rate limit): background summaries wait until then

    def _key(self, incident: Incident, model: str | None = None) -> tuple:
        return (model if model is not None else self.model_name(), incident.incident_id, fingerprint(incident))

    def view(self, incident: Incident, refresh: bool = False) -> dict:
        """Current explanation for the incident; starts a job on the first call or on refresh."""
        with self.lock:
            key = self._key(incident)
            busy = key in self.running
            if incident.explanation is None and busy:
                # the same incident was re-created by a Reset while its job runs: wait for that job, don't start another
                incident.explanation = {"status": "generating", "based_on_edge_count": incident.edge_count,
                                        "_technique": incident.effective_technique, "sentences": [], "next_steps": []}
                self.waiting.setdefault(key, []).append(incident)
            elif incident.explanation is None or (refresh and not busy):
                self._start(incident)
            explanation = dict(incident.explanation)
        technique = explanation.pop("_technique", None)
        explanation["stale"] = (explanation.get("based_on_edge_count") != incident.edge_count
                                or technique != incident.effective_technique)
        return explanation

    def _start(self, incident: Incident) -> None:
        brief = incident_brief(incident, self.kb)
        features = self._features(incident)
        event = event_fields(features) if features is not None else None
        check = None
        if features is not None and self.behavior is not None and self.behavior.enabled:
            check = self.behavior.check(features, brief["technique_id"])
            if check and check["agrees_with_detector"] is False:     # only a disagreement is worth a sentence
                brief["behavior_check"] = {k: check[k] for k in ("reading", "candidates", "agrees_with_detector")}
        if self.graph is not None:
            alternatives = ([c["technique_id"] for c in check["candidates"][:2]]
                            if check and check["agrees_with_detector"] is False else [])
            retrieval = self.graph.retrieve(brief["technique_id"], brief["tactic"], retrieval_query(brief),
                                            self.settings.retrieval_top_k, event=event, alternatives=alternatives,
                                            history=self._history(incident))
        else:
            retrieval = self.kb.retrieve(brief["technique_id"], brief["tactic"], retrieval_query(brief),
                                         self.settings.retrieval_top_k, self.settings.retrieval_min_score, event=event)
            retrieval.trace.setdefault("retriever", "vector" if self.kb.vector is not None else "token")
        k = self.settings.retrieval_top_k
        cited, facts, renamed = citations.select(retrieval.evidence, k, retrieval_query(brief), self._embed())
        trace = citations.remap_trace(dict(retrieval.trace), renamed)
        trace["top_k"] = k
        trace["cited"] = len(cited)
        if check:
            trace["behavior_check"] = check
        incident.evidence = [*cited, *facts]
        incident.retrieval_trace = trace
        incident.cve_status = retrieval.cve_status
        incident.explanation = {"status": "generating", "started_at": now_iso(),
                                "based_on_edge_count": incident.edge_count, "_technique": brief["technique_id"],
                                "sentences": [], "next_steps": []}
        key = self._key(incident)            # the model is captured now: a model switch must not relabel the result
        self.running.add(key)
        self.pool.submit(self._run, incident, brief, list(cited), key)

    def _embed(self):
        vector = getattr(self.kb, "vector", None)
        return getattr(vector, "embed", None) if vector is not None else None

    def _history(self, incident: Incident) -> list[dict]:
        """Earlier incidents from the same source (only ones that ended before this one started)."""
        if self.history is None:
            return []
        try:
            return [{"incident_id": i.incident_id, "technique_id": i.effective_technique,
                     "name": self.kb.technique_name(i.effective_technique), "first_seen": _seconds(i.first_seen),
                     "target_count": len({e.destination_ip for e in i.edges})} for i in self.history(incident)]
        except Exception:  # noqa: BLE001 - the history is optional context
            log.exception("Could not collect the history of %s", incident.incident_id)
            return []

    def _features(self, incident: Incident) -> dict | None:
        if self.data is None:
            return None
        try:
            return incident_features(self.data.frame.loc[[e.row for e in incident.edges]])
        except Exception:  # noqa: BLE001 - the behaviour check is optional
            log.exception("Could not compute traffic features for %s", incident.incident_id)
            return None

    def _run(self, incident: Incident, brief: dict, evidence: list[dict], key: tuple | None = None) -> None:
        key = key or self._key(incident)
        started = time.perf_counter()
        mitigations = self.kb.mitigations_for(brief["technique_id"])
        result, mode, model, message = None, "fallback", None, None
        try:
            if self.client.enabled:
                redactor = Redactor([brief["source_ip"], *brief["targets"]], self.settings.redact_ips)
                prompt = redactor.hide(json.dumps({
                    "incident": brief,
                    "evidence": [{k: e[k] for k in ("evidence_id", "source", "level", "ref", "title", "text")} for e in evidence],
                    "mitigations": mitigations[:5]}, ensure_ascii=False))
                try:
                    parsed = parse_llm_json(self.client.chat(prompt, SYSTEM_PROMPT), {e["evidence_id"] for e in evidence})
                    result = {"summary": redactor.reveal(parsed["summary"]),
                              "sentences": [{"text": redactor.reveal(s["text"]), "citations": s["citations"]}
                                            for s in parsed["sentences"]],
                              "next_steps": [redactor.reveal(s) for s in parsed["next_steps"]]}
                    mode, model = "llm", self.settings.llm_model
                except Exception as exc:  # noqa: BLE001 - keep the demo usable without the LLM
                    response = getattr(exc, "response", None)
                    if response is not None and response.status_code == 429:
                        try:
                            wait = float(response.headers.get("retry-after", 60))
                        except ValueError:
                            wait = 60.0
                        if time.time() >= self.limited_until:
                            log.warning("LLM rate limit (429): background summaries wait %.0f s", wait)
                        self.limited_until = max(self.limited_until, time.time() + max(wait, 10.0))
                    else:
                        log.warning("LLM explanation failed for %s: %s: %s", incident.incident_id, type(exc).__name__, exc)
                    message = f"LLM unavailable, used evidence-only fallback ({type(exc).__name__})"
            if result is None:
                result = fallback_explanation(brief, evidence, mitigations)
            sentences = result["sentences"]
            grounded = sum(1 for s in sentences if s["citations"]) / len(sentences) if sentences else 0.0
            update = {"status": "ready", "mode": mode, "model": model, "message": message,
                      "latency_ms": int((time.perf_counter() - started) * 1000),
                      "groundedness": round(grounded, 3), **result}
        except Exception as exc:  # noqa: BLE001
            log.exception("Explanation failed for %s", incident.incident_id)
            update = {"status": "error", "message": str(exc)}
        with self.lock:
            incident.explanation = {**incident.explanation, **update}
            incident.explanation.pop("started_at", None)
            self.running.discard(key)
            ready = incident.explanation.get("status") == "ready"
            # the snapshot is taken under the lock, so a refresh starting right after cannot be saved over it
            snapshot = explanation_state(incident)
            for other in self.waiting.pop(key, []):
                if other is not incident and fingerprint(other) == key[2]:
                    other.explanation = copy.deepcopy(snapshot["explanation"])
                    other.evidence = copy.deepcopy(snapshot["evidence"])
                    other.retrieval_trace = copy.deepcopy(snapshot["retrieval_trace"])
                    other.cve_status = snapshot["cve_status"]
        model = key[0]
        if ready and self.store is not None and model:
            self.store.save(model, incident.incident_id, snapshot)

    def rate_limit_wait(self) -> float:
        """Seconds to wait before the next background LLM call (0 = go)."""
        return max(0.0, self.limited_until - time.time())

    def wait_idle(self, timeout: float = 10.0) -> None:
        """Test helper: block until no explanation job is running."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            with self.lock:
                if not self.running:
                    return
            time.sleep(0.02)
