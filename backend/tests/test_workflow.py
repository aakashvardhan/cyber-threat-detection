"""The incident response workflow (app/workflow.py) and the final report written on close."""
from __future__ import annotations

import time

from fastapi.testclient import TestClient

from app.main import create_app
from conftest import API_KEY, window


def first_incident(client) -> str:
    client.post("/detect", json={"window_start": window(2).strftime("%Y-%m-%dT%H:%M:%SZ")})
    return client.get("/incidents").json()["incidents"][0]["incident_id"]


def patch(client, iid, **body):
    return client.patch(f"/incidents/{iid}", json=body)


def wait_final(client, iid, timeout=20.0) -> dict:
    deadline = time.monotonic() + timeout
    while True:
        r = client.get(f"/incidents/{iid}/final-report").json()
        if r["status"] != "writing" or time.monotonic() > deadline:
            return r
        time.sleep(0.2)


def test_each_step_needs_the_one_before(make_settings):
    with TestClient(create_app(make_settings(report_wait_s=2)), headers={"X-API-Key": API_KEY}) as c:
        iid = first_incident(c)
        assert c.get(f"/incidents/{iid}/final-report").json()["status"] == "none"
        # skipping ahead is refused with what is missing
        r = patch(c, iid, status="closed")
        assert r.status_code == 409 and "correction" in r.json()["detail"]
        assert patch(c, iid, status="investigating").json()["status"] == "investigating"       # confirm
        r = patch(c, iid, status="contained")
        assert r.status_code == 409 and "mitigation" in r.json()["detail"]
        patch(c, iid, custom_mitigations=["Block 143.88.2.10 at the firewall", " "])
        r = patch(c, iid, status="contained")
        assert r.status_code == 409 and "note" in r.json()["detail"]
        patch(c, iid, note="Blocked the source and checked the hosts")
        assert patch(c, iid, status="contained").json()["status"] == "contained"
        r = patch(c, iid, status="closed")
        assert r.status_code == 409 and "conclusion" in r.json()["detail"]
        closed = patch(c, iid, status="closed", conclusion="External scan; source blocked").json()
        assert closed["status"] == "closed" and closed["conclusion"] == "External scan; source blocked"
        assert closed["custom_mitigations"] == ["Block 143.88.2.10 at the firewall"]
        # the final report is written in the background
        final = wait_final(c, iid)
        assert final["status"] == "ready", final
        report = c.get(f"/reports/{final['report_id']}").json()
        assert report["kind"] == "final" and report["version"] == 1 and "final report" in report["title"]
        section = report["sections"][0]
        assert section["status"] == "closed" and section["conclusion"] == "External scan; source blocked"
        assert section["custom_mitigations"] == ["Block 143.88.2.10 at the firewall"]
        assert [t["status"] for t in section["timeline"]][-3:] == ["investigating", "contained", "closed"]
        assert section["traffic"] and section["window"]["ports"]
        detail = c.get(f"/incidents/{iid}").json()
        assert detail["final_report_id"] == final["report_id"]
        assert any(a.get("report_id") == final["report_id"] for a in detail["activity"])
        # reopen and close again: version 2, version 1 superseded
        assert patch(c, iid, status="investigating").json()["status"] == "investigating"
        patch(c, iid, status="contained")
        patch(c, iid, status="closed", conclusion="Confirmed again")
        second = wait_final(c, iid)
        assert second["status"] == "ready" and second["report_id"] != final["report_id"]
        assert c.get(f"/reports/{second['report_id']}").json()["version"] == 2
        assert c.get(f"/reports/{final['report_id']}").json()["superseded_by"] == second["report_id"]
        kinds = {r["report_id"]: r for r in c.get("/reports").json()["reports"]}
        assert kinds[second["report_id"]]["kind"] == "final"


def test_dismiss_needs_a_reason_and_corrections_are_marked(client):
    iid = first_incident(client)
    r = patch(client, iid, status="dismissed")
    assert r.status_code == 409 and "reason" in r.json()["detail"]
    out = patch(client, iid, status="dismissed", reason="Authorized test").json()
    assert out["status"] == "dismissed" and out["dismiss_reason"] == "Authorized test"
    assert patch(client, iid, status="new").json().get("dismiss_reason") is None        # reopened
    r = patch(client, iid, status="contained", correction=True)
    assert r.status_code == 409 and "reason" in r.json()["detail"]
    assert patch(client, iid, status="contained", correction=True, reason="Handled offline").status_code == 200
    last = client.get(f"/incidents/{iid}").json()["activity"][-1]
    assert last["correction"] is True and last["step"] == "correction" and last["reason"] == "Handled offline"


def test_a_draft_report_is_marked_draft(client):
    iid = first_incident(client)
    report = client.post("/reports", json={"type": "incident", "incident_ids": [iid]}).json()
    assert report["kind"] == "draft"
    summary = client.post("/reports", json={"type": "summary"}).json()
    assert "kind" not in summary or summary["kind"] is None
    assert summary["summary"]["by_day"] and "handled" in summary["summary"]
