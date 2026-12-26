"""Bouncer: where targets come from, the allowlist guard, the simulated actions, and that nothing real can happen."""

import socket
import subprocess
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError
from sqlalchemy import func, select

from app.agents.bouncer import after_bouncer, approved_by, respond
from app.core.config import Settings
from app.db.investigation_models import Action, BlockedIp, IsolatedHost, KilledProcess
from app.db.session import SessionLocal
from app.ingest.normalize import normalize_file
from app.mitigation.guard import refusal, same_host
from app.mitigation.planner import main_process, plan_action, process_id_of
from app.schemas.action import PlannedAction
from app.services.event_pipeline import REPLAY_DIR
from app.services.log_service import save_event
from app.services.sample_alerts import sample_alert
from tests.test_confidence_gate import add_incident

GUID = "{11111111-2222-3333-4444-555555555555}"
BLOCK = PlannedAction(type="block_ip", target="203.0.113.7", host="ws1", ip="203.0.113.7")
KILL = PlannedAction(type="kill_process", target=f"ws1 {GUID}", host="ws1", process_guid=GUID, image=r"C:\x\evil.exe")
ISOLATE = PlannedAction(type="isolate_host", target="ws1", host="ws1")


def settings(**kw) -> Settings:
    return Settings(_env_file=None, POSTGRES_USER="x", POSTGRES_PASSWORD="x", POSTGRES_DB="x_test", **kw)


def block(ip: str) -> PlannedAction:
    return PlannedAction(type="block_ip", target=ip, ip=ip)


def isolate(host: str) -> PlannedAction:
    return PlannedAction(type="isolate_host", target=host, host=host)


def run(action: PlannedAction | None, *, decision="auto", review=None, incident: uuid.UUID | None = None, **kw) -> dict:
    state = {"incident_id": str(incident or add_incident("WS1", "open")), "decision": decision, "review": review, "confidence": 0.91,
             "action": action.model_dump(mode="json") if action else None, "audit": [],
             "llm_verdict": {"technique_id": "T1003.001", "technique_name": "LSASS Memory"}}
    return {**state, **respond(state, settings=settings(**kw))}


def rows(model) -> list:
    with SessionLocal() as db:
        return list(db.scalars(select(model)))


# --- the guard ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("ip", ["127.0.0.1", "127.8.8.8", "::1", "0:0:0:0:0:0:0:1", "::ffff:127.0.0.1", "0.0.0.0", "255.255.255.255",
                                "224.0.0.251", "169.254.1.1", "fe80::1", "not-an-ip", "10.0.0.0/8"])
def test_these_are_never_blocked_even_with_an_empty_allowlist(ip) -> None:
    assert refusal(block(ip), settings())


def test_this_machine_is_always_protected() -> None:
    own = socket.gethostname()
    assert refusal(isolate(own), settings()) and refusal(isolate(own.upper() + ".corp.local"), settings()) and refusal(isolate("localhost"), settings())
    assert refusal(KILL.model_copy(update={"host": own}), settings())


def test_configured_ips_networks_and_hosts_are_protected() -> None:
    s = settings(IP_ALLOWLIST="10.0.0.1, 192.168.1.0/24,2001:db8::1", HOST_ALLOWLIST="dc1, Files.corp.local")
    for ip in ("10.0.0.1", "192.168.1.77", "2001:db8::1", "::ffff:10.0.0.1"):
        assert "allowlist" in refusal(block(ip), s), ip
    assert refusal(block("10.0.0.2"), s) is None and refusal(block("192.168.2.1"), s) is None
    for host in ("dc1", "DC1.corp.local", "files.corp.local", "files"):
        assert "allowlist" in refusal(isolate(host), s), host
    assert refusal(isolate("dc11"), s) is None and refusal(isolate("files.other.local"), s) is None
    assert "allowlist" in refusal(KILL.model_copy(update={"host": "dc1"}), s)  # killing a process there is an action on it too


def test_incomplete_actions_are_refused() -> None:
    assert refusal(PlannedAction(type="kill_process", target="x", host="ws1"), settings())
    assert refusal(PlannedAction(type="isolate_host", target="x"), settings()) and refusal(PlannedAction(type="block_ip", target="1.2.3.4"), settings())


def test_same_host() -> None:
    assert same_host("WS1", "ws1.corp.local") and same_host("ws1.corp.local.", "WS1.corp.local")
    assert not same_host("ws1.a.local", "ws1.b.local") and not same_host("ws1", "ws10")


def test_allowlists_come_from_the_environment_and_typos_stop_the_start(monkeypatch) -> None:
    monkeypatch.setenv("IP_ALLOWLIST", "127.0.0.1,::1, 10.0.0.1")
    monkeypatch.setenv("HOST_ALLOWLIST", "")
    s = settings()
    assert len(s.IP_ALLOWLIST) == 3 and s.HOST_ALLOWLIST == () and refusal(block("10.0.0.1"), s)
    monkeypatch.setenv("IP_ALLOWLIST", "10.0.0.l")  # a silently ignored typo would leave the gateway unprotected
    with pytest.raises(ValidationError):
        settings()


# --- the simulated actions ------------------------------------------------------------------------------


def test_block_ip(clean_db) -> None:
    out = run(BLOCK)
    (rec,) = rows(BlockedIp)
    assert rec.ip == "203.0.113.7" and rec.expires_at is None and "T1003.001" in rec.reason and str(rec.investigation_id) == out["incident_id"]
    (act,) = rows(Action)
    assert (act.type, act.target, act.mode, act.executed_by, act.success) == ("block_ip", "203.0.113.7", "simulated", "bouncer", True)
    assert out["action"]["result"]["status"] == "executed" and out["action"]["result"]["detail"].startswith("simulated")
    assert out["decision"] == "auto" and after_bouncer(out) == "end" and out["audit"][-1]["event"] == "action_executed"


def test_kill_process_and_isolate_host(clean_db) -> None:
    run(KILL), run(ISOLATE)
    (killed,), (isolated,) = rows(KilledProcess), rows(IsolatedHost)
    assert (killed.host, killed.process_guid, killed.image) == ("ws1", GUID, r"C:\x\evil.exe")
    assert isolated.host == "ws1" and isolated.released_at is None


def test_the_same_target_twice_is_harmless(clean_db) -> None:
    for action in (BLOCK, KILL, ISOLATE):
        assert run(action)["action"]["result"]["status"] == "executed" and run(action)["action"]["result"]["status"] == "executed"
    assert len(rows(BlockedIp)) == len(rows(KilledProcess)) == len(rows(IsolatedHost)) == 1
    assert len(rows(Action)) == 6  # two incidents each, both on the record


def test_a_step_that_runs_again_after_a_crash_records_one_action(clean_db) -> None:
    incident = add_incident("WS1", "open")
    run(ISOLATE, incident=incident), run(ISOLATE, incident=incident)
    assert len(rows(Action)) == 1


def test_expired_blocks_and_released_hosts_can_be_hit_again(clean_db) -> None:
    run(BLOCK), run(ISOLATE)
    past = datetime.now(UTC) - timedelta(minutes=1)
    with SessionLocal() as db:
        db.scalars(select(BlockedIp)).one().expires_at = past
        db.scalars(select(IsolatedHost)).one().released_at = past
        db.commit()
    run(BLOCK), run(ISOLATE)
    assert [b.expires_at for b in rows(BlockedIp)] == [None]
    assert sorted(h.released_at is None for h in rows(IsolatedHost)) == [False, True]  # the old one stays as history


# --- refusals ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("action", "kw"), [
    (BLOCK, {"IP_ALLOWLIST": "203.0.113.0/24"}), (KILL, {"HOST_ALLOWLIST": "ws1"}), (ISOLATE, {"HOST_ALLOWLIST": "ws1"}),
    (block("127.0.0.1"), {}), (ISOLATE, {"MITIGATION_MODE": "real"}),
])
@pytest.mark.parametrize("review", [None, {"decision": "approve", "analyst": "asha"}])
def test_a_refused_action_changes_nothing_is_recorded_and_goes_to_a_person(clean_db, action, kw, review) -> None:
    out = run(action, review=review, decision="human" if review else "auto", **kw)
    assert rows(BlockedIp) == rows(KilledProcess) == rows(IsolatedHost) == []
    (act,) = rows(Action)
    assert act.success is False and act.detail and act.executed_by == ("analyst" if review else "bouncer")
    assert out["audit"][-1]["event"] == "action_refused" and out["audit"][-1]["details"]["detail"] == act.detail
    assert out["decision"] == "human" and after_bouncer(out) == "human_review"


@pytest.mark.parametrize(("decision", "review"), [("human", None), ("dismiss", None), ("auto", {"decision": "reject"}), ("human", {"decision": "escalate"})])
def test_the_bouncer_does_not_act_on_an_unapproved_action(clean_db, decision, review) -> None:
    out = run(ISOLATE, decision=decision, review=review)
    assert approved_by(out) is None and rows(IsolatedHost) == [] and after_bouncer(out) == "human_review"


def test_no_action_goes_to_a_person_unless_a_person_approved_it_like_that(clean_db) -> None:
    out = run(None)
    assert out["decision"] == "human" and after_bouncer(out) == "human_review" and out["audit"][-1]["event"] == "no_action"
    assert after_bouncer(run(None, review={"decision": "approve"})) == "end" and rows(Action) == []


def test_nothing_real_is_ever_executed(clean_db, monkeypatch) -> None:
    import os

    def forbidden(*_a, **_k):
        raise AssertionError("a real command was started")

    for target, name in [(subprocess, "Popen"), (subprocess, "run"), (os, "system"), (os, "kill"), (os, "popen")]:
        monkeypatch.setattr(target, name, forbidden)
    for mode in ("simulated", "real"):
        for action in (BLOCK, KILL, ISOLATE):
            run(action, MITIGATION_MODE=mode)
    assert len(rows(Action)) == 6


# --- targets come from the evidence ---------------------------------------------------------------------------


def planned(scenario: str, kind: str, *, stored: bool = False, **verdict):
    sample = sample_alert(scenario)
    with SessionLocal() as db:
        if stored:
            for e in normalize_file(REPLAY_DIR / f"attacks/{scenario}.xml"):
                save_event(db, e)
        return sample, plan_action({"alert": sample.alert.model_dump(mode="json"), "events": sample.events,
                                    "llm_verdict": {"suggested_action": kind, **verdict}}, db)


def test_isolate_targets_the_alerts_host(clean_db) -> None:
    sample, (action, _) = planned("T1003.001", "isolate_host")
    assert action.type == "isolate_host" and action.host == sample.alert.host and refusal(action, settings()) is None


def test_kill_targets_a_process_from_the_alerts_events(clean_db) -> None:
    sample, (action, _) = planned("T1055", "kill_process")
    assert action.image.endswith("artifact_trickbot_ryuk.exe")  # 2 of the 3 events, not gpupdate.exe
    assert action.process_guid in {str(e["parsed"].get("SourceProcessGuid") or e["parsed"].get("SourceProcessGUID")).upper() for e in sample.events}
    assert action.target == f"{sample.alert.host} {action.process_guid}" and refusal(action, settings()) is None


def test_the_latest_process_wins_a_tie() -> None:
    events = [{"process": p, "parsed": {"ProcessGuid": g}} for p, g in (("a", "{A}"), ("b", "{B}"))]
    assert main_process(events) == ("{B}", "b") and main_process([{"parsed": {}}]) is None


def test_the_pid_comes_from_the_events_that_name_the_process() -> None:
    events = [{"parsed": {"ProcessGuid": "{AA}", "ProcessId": "10"}},
              {"parsed": {"SourceProcessGUID": "{BB}", "SourceProcessId": "20"}},
              {"parsed": {"ProcessGuid": "{aa}", "ProcessId": "11"}}, {"parsed": None}]
    assert process_id_of(events, "{aa}") == "11"  # the newest, case aside
    assert process_id_of(events, "{BB}") == "20"
    assert process_id_of(events, "{CC}") is None


def test_block_ip_targets_the_other_end_of_the_processs_connections(clean_db) -> None:
    _, (action, _) = planned("T1055", "block_ip", stored=True)
    assert action.ip == "34.218.235.219"  # what the injecting process called; not the host's own 10.0.1.14


def test_an_incoming_connection_is_blocked_at_its_source(clean_db) -> None:
    events = [{"event_id": 3, "src_ip": "198.51.100.9", "dst_ip": "10.0.1.14", "parsed": {"Initiated": "false"}}]
    with SessionLocal() as db:
        action, _ = plan_action({"alert": {"host": "ws1"}, "events": events, "llm_verdict": {"suggested_action": "block_ip"}}, db)
    assert action.ip == "198.51.100.9"


def test_no_evidence_no_target(clean_db) -> None:
    _, (action, why) = planned("T1021.002", "block_ip", stored=True)  # PsExec against localhost: there is no address
    assert action is None and "no logged network connection" in why
    _, (action, _) = planned("T1033", "none")
    assert action is None


def test_the_models_words_never_choose_the_target(clean_db) -> None:
    _, (action, _) = planned("T1003.001", "isolate_host", reasoning="isolate the host gateway01 and block 8.8.8.8",
                             context_query={"host": "gateway01"}, target="gateway01", ip="8.8.8.8")
    assert action.host == sample_alert("T1003.001").alert.host and action.ip is None
