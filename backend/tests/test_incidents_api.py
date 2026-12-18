"""Read endpoints the dashboard uses: /incidents, /incidents/{id}, /actions, /stats, /settings, and alerts that name their incident.

Incidents come from the real graph with a fake LLM (see test_approvals_api and test_scenarios_e2e).
"""

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import update

from app.db.investigation_models import Investigation
from app.db.session import SessionLocal
from app.schemas.approval import Review
from app.services.incident_views import stats, window_start
from tests.fakes import FakeProvider
from tests.test_approvals_api import make_service, saver, waiting  # noqa: F401  (saver is a fixture)
from tests.test_investigation_loop import ASK
from tests.test_investigation_queue import new_alert
from tests.test_scenarios_e2e import Run

API = "/api/v1"


def test_incident_list_newest_first_with_a_status_filter(client, saver) -> None:  # noqa: F811
    svc = make_service(saver)
    first, second = waiting(svc, "ws1"), waiting(svc, "ws2")
    svc.resume(first, Review(decision="reject", analyst="asha"))

    items = client.get(f"{API}/incidents").json()
    assert [i["id"] for i in items] == [str(second), str(first)]
    assert (items[0]["host"], items[0]["stage"], items[0]["status"]) == ("ws2", "human", "open")
    assert [i["id"] for i in client.get(f"{API}/incidents", params={"status": "rejected"}).json()] == [str(first)]
    assert client.get(f"{API}/incidents", params={"limit": 1}).json()[0]["id"] == str(second)
    assert client.get(f"{API}/incidents", params={"status": "nonsense"}).status_code == 422


def test_incident_detail_from_a_replayed_scenario(clean_db, api_client, saver, sigma_rules) -> None:  # noqa: F811
    run = Run("T1003.001", saver, sigma_rules)
    inc, alert = run.incidents()["T1003"]
    run.svc.resume(inc.id, Review(decision="approve", comment="dump", analyst="asha"))

    res = api_client.get(f"{API}/incidents/{inc.id}")
    assert res.status_code == 200, res.text
    d = res.json()
    assert (d["id"], d["host"], d["stage"], d["status"], d["decision"]) == (str(inc.id), alert.host, "closed", "approved", "human")
    assert d["alert"]["id"] == str(alert.id) and d["alert"]["incident_id"] == str(inc.id)
    assert d["verdict"]["technique_id"] == "T1003.001" and d["verdict"]["route"] == "gate" and d["verdict"]["provider"] == "fake"
    assert d["mitre_matches"][0]["technique_id"] == "T1003.001"
    b = d["confidence_breakdown"]
    assert b["profile"] == "sigma_precise" and round(b["confidence"], 4) == 0.7947 and b["decision"] == "human"
    assert set(b["signals"]) >= {"anomaly", "mitre", "llm"}
    assert d["related_events"] and {r["kind"] for r in d["related_events"]} <= {"event", "process_chain"}
    assert [(a["type"], a["executed_by"], a["success"]) for a in d["actions"]] == [("isolate_host", "analyst", True)]
    assert [(a["analyst"], a["decision"], a["comment"]) for a in d["approvals"]] == [("asha", "approve", "dump")]
    seqs = [a["seq"] for a in d["audit"] if a["seq"] is not None]  # None: written outside a graph run
    assert seqs and seqs == sorted(seqs) and len(set(seqs)) == len(seqs)
    events = [a["event"] for a in d["audit"]]
    assert {"mitre_retrieved", "verdict", "gate_decision"} <= set(events)
    assert all(a["incident_id"] == str(inc.id) for a in d["audit"])

    alerts = {a["id"]: a for a in api_client.get(f"{API}/alerts").json()}
    assert alerts[str(alert.id)]["incident_id"] == str(inc.id)
    assert api_client.get(f"{API}/alerts/{alert.id}").json()["incident_id"] == str(inc.id)


def test_context_requests_are_listed(client, saver) -> None:  # noqa: F811
    from app.agents.bouncer import respond
    from app.agents.confidence_gate import decide
    from app.agents.detective import Detective, HealthCheck, detective_node
    from app.agents.watcher import fetch_context, watch
    from app.orchestration.graph import build_graph
    from app.services.incident_service import IncidentService
    from tests.fakes import verdict
    from tests.test_investigation_loop import KNOWN, FakeRetriever

    provider = FakeProvider(ASK, verdict())
    graph = build_graph(watcher=watch, detective=detective_node(Detective(provider, KNOWN), FakeRetriever(), HealthCheck(provider)),
                        fetch_context=fetch_context, gate=decide, bouncer=respond, checkpointer=saver)
    svc = IncidentService(SessionLocal, graph)
    incident = svc.open(new_alert())
    svc.run(incident)

    (req,) = client.get(f"{API}/incidents/{incident}").json()["context_requests"]
    assert req["requested_by"] == "detective" and req["incident_id"] == str(incident)
    assert req["query"]["process"] == "rundll32.exe"


def test_a_queued_incident_has_no_verdict_or_breakdown_yet(client, saver) -> None:  # noqa: F811
    incident = make_service(saver).open(new_alert())
    d = client.get(f"{API}/incidents/{incident}").json()
    assert (d["verdict"], d["confidence_breakdown"], d["mitre_matches"], d["actions"], d["audit"]) == (None, None, [], [], [])
    assert d["alert"]["incident_id"] == str(incident)


def test_unknown_incident_is_404(client) -> None:
    assert client.get(f"{API}/incidents/{uuid.uuid4()}").status_code == 404
    assert client.get(f"{API}/incidents/not-a-uuid").status_code == 422


def test_stored_state_that_no_longer_fits_is_left_out_not_a_500(client, saver) -> None:  # noqa: F811
    svc = make_service(saver)
    incident = waiting(svc)
    with SessionLocal() as db:
        rec = db.get(Investigation, incident)
        rec.state = {**rec.state, "related_events": [{"kind": "mystery"}], "mitre_matches": [{"nope": 1}]}
        db.execute(update(Investigation).where(Investigation.id == incident).values(state=rec.state))
        db.commit()
    res = client.get(f"{API}/incidents/{incident}")
    assert res.status_code == 200
    assert (res.json()["related_events"], res.json()["mitre_matches"]) == ([], [])


def test_actions_newest_first_refused_ones_included(client, saver) -> None:  # noqa: F811
    svc = make_service(saver)
    first, second = waiting(svc, "ws1"), waiting(svc, "ws2")
    svc.resume(first, Review(decision="approve", analyst="asha"))
    svc.resume(second, Review(decision="approve", analyst="asha"))
    items = client.get(f"{API}/actions").json()
    assert [(a["incident_id"], a["target"], a["mode"]) for a in items] == [(str(second), "ws2", "simulated"), (str(first), "ws1", "simulated")]
    assert len(client.get(f"{API}/actions", params={"limit": 1}).json()) == 1


def test_window_start_follows_the_viewers_clock() -> None:
    now = datetime(2026, 12, 18, 10, 40, tzinfo=UTC)  # 16:10 in India (UTC+5:30, offset -330)
    assert window_start(now, 0) == datetime(2026, 12, 17, 11, 0, tzinfo=UTC)
    assert window_start(now, -330) == datetime(2026, 12, 17, 11, 30, tzinfo=UTC)  # 17:00 IST: 16:00 IST, 23 h back
    assert window_start(now, 300) == datetime(2026, 12, 17, 11, 0, tzinfo=UTC)  # whole-hour zones match UTC buckets


def test_stats_count_the_last_24_buckets(client, saver) -> None:  # noqa: F811
    svc = make_service(saver)
    first, second = waiting(svc, "ws1"), waiting(svc, "ws2")
    svc.resume(first, Review(decision="approve", analyst="asha"))
    old = waiting(svc, "ws3")
    with SessionLocal() as db:  # a day and a half ago: outside the window
        db.execute(update(Investigation).where(Investigation.id == old).values(created_at=datetime.now(UTC) - timedelta(hours=36)))
        db.commit()

    s = client.get(f"{API}/stats", params={"tz_offset_minutes": -330}).json()
    assert (s["threats_detected"], s["auto_blocked"], s["awaiting_approval"]) == (2, 0, 2)  # ws2 and the old ws3 still wait
    assert s["pipeline"]["detective"]["processed"] == 2 and s["pipeline"]["gate"]["processed"] == 2
    assert s["pipeline"]["human"] == {"processed": 2, "active": 2}
    assert s["pipeline"]["bouncer"]["processed"] == 1 and s["pipeline"]["watcher"]["processed"] == 3  # alerts are not back-dated
    hours = [datetime.fromisoformat(h["hour"]) for h in s["threats_24h"]]
    assert len(hours) == 24 and all(b - a == timedelta(hours=1) for a, b in zip(hours, hours[1:], strict=False))
    assert hours[0].minute == 30 and sum(h["count"] for h in s["threats_24h"]) == 2  # IST buckets start on the half hour
    assert client.get(f"{API}/stats", params={"tz_offset_minutes": 900}).status_code == 422

    with SessionLocal() as db:
        assert stats(db, now=datetime.now(UTC) + timedelta(days=3)).threats_detected == 0


def test_settings_report_what_the_server_runs_with(api_client) -> None:
    from app.core.config import get_settings

    s = get_settings()
    assert api_client.get(f"{API}/settings").json() == {"confidence_threshold": s.CONFIDENCE_THRESHOLD, "mitigation_mode": s.MITIGATION_MODE,
                                                          "real_allowed": s.MITIGATION_MODE == "real"}


def test_the_watcher_names_the_incident_on_later_hits(clean_db, saver, sigma_rules) -> None:  # noqa: F811
    run = Run("T1003.001", saver, sigma_rules)
    inc, _ = run.incidents()["T1003"]
    run.hub.sent.clear()
    run.replay()  # the host is not isolated yet (no one approved): the same alert grows
    sent = [m["data"] for m in run.hub.sent if m["type"] == "alert"]
    assert sent and all(a["incident_id"] == str(inc.id) for a in sent)
