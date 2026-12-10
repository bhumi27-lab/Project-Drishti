"""Response schemas: the live endpoints are wired to them, and the Phase 6 models validate."""

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from app.main import app
from app.schemas.action import ActionOut
from app.schemas.alert import AlertOut
from app.schemas.approval import ApprovalRequest
from app.schemas.incident import IncidentOut, ProposedAction
from app.schemas.log import LogPage
from app.schemas.settings import SettingsOut, SettingsUpdate
from app.schemas.stats import StatsOut

NOW = datetime.now(UTC)


def _ref(schema: dict) -> str:
    """Name of the component a response schema points at (directly or as an array of it)."""
    node = schema.get("items", schema)
    return node["$ref"].rsplit("/", 1)[1]


def test_logs_and_alerts_endpoints_declare_their_response_models() -> None:
    paths = app.openapi()["paths"]

    def ok(path: str) -> dict:
        return paths[path]["get"]["responses"]["200"]["content"]["application/json"]["schema"]

    assert _ref(ok("/api/v1/logs")) == LogPage.__name__
    assert _ref(ok("/api/v1/alerts")) == AlertOut.__name__
    assert ok("/api/v1/alerts")["type"] == "array"
    assert _ref(ok("/api/v1/alerts/{alert_id}")) == AlertOut.__name__


def test_log_item_leaves_raw_xml_out() -> None:
    item = app.openapi()["components"]["schemas"]["LogOut"]["properties"]
    assert "raw" not in item
    assert {"message", "alert_id", "parsed"} <= set(item)


def test_incident_accepts_open_and_closed_shapes() -> None:
    open_inc = IncidentOut(id="i1", alert_id="a1", host="h1", summary="s", severity="high", stage="detective", status="open", created_at=NOW)
    assert open_inc.confidence is None and open_inc.proposed_action is None
    closed = open_inc.model_copy(update={"stage": "closed", "status": "blocked", "closed_at": NOW})
    assert IncidentOut.model_validate(closed.model_dump()).status == "blocked"


@pytest.mark.parametrize(
    "bad",
    [{"stage": "nowhere"}, {"status": "weird"}, {"confidence": 1.5}, {"severity": "extreme"}, {"decision": "maybe"}],
)
def test_incident_rejects_values_outside_the_vocabulary(bad: dict) -> None:
    base = {"id": "i", "alert_id": "a", "host": "h", "summary": "s", "severity": "low", "stage": "gate", "status": "open", "created_at": NOW}
    with pytest.raises(ValidationError):
        IncidentOut(**{**base, **bad})


def test_actions_are_sysmon_era_actions() -> None:
    ProposedAction(type="isolate_host", target="win-dc-1")
    with pytest.raises(ValidationError):
        ProposedAction(type="rate_limit", target="x")  # an old mock-era action
    ActionOut(type="kill_process", target="h|{GUID}", id="x", incident_id="i", mode="simulated", executed_by="bouncer", success=True, created_at=NOW)


def test_approval_request_and_settings_validation() -> None:
    assert ApprovalRequest(decision="approve").comment is None
    with pytest.raises(ValidationError):
        ApprovalRequest(decision="maybe")  # type: ignore[arg-type]
    assert SettingsOut().confidence_threshold == 0.8 and SettingsOut().mitigation_mode == "simulated"
    assert SettingsUpdate().model_dump(exclude_none=True) == {}
    with pytest.raises(ValidationError):
        SettingsUpdate(confidence_threshold=80)  # a percentage, not 0-1


def test_stats_shape() -> None:
    stats = StatsOut(
        logs_processed=10,
        threats_detected=1,
        auto_blocked=0,
        awaiting_approval=1,
        pipeline={"watcher": {"processed": 10, "active": 0}, "human": {"processed": 1, "active": 1}},  # type: ignore[arg-type]
        threats_24h=[{"hour": NOW, "count": 1}],  # type: ignore[list-item]
    )
    assert stats.pipeline["human"].active == 1
    with pytest.raises(ValidationError):
        StatsOut(logs_processed=-1, threats_detected=0, auto_blocked=0, awaiting_approval=0, pipeline={}, threats_24h=[])
