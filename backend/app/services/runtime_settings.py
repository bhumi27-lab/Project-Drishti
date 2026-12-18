"""Settings the dashboard can change while the server runs (docs/PROJECT_PLAN.md 6.7): the gate's threshold
and the mitigation mode.

``.env`` gives the defaults and the limits. A change lasts until the server restarts (so a restart always
comes back to what ``.env`` says), and every change writes an audit entry.

Safety (CLAUDE.md): the dashboard can never go further than ``.env``. "real" mitigation is only accepted
when the server itself runs with ``MITIGATION_MODE=real``; with ``simulated`` there, the dashboard can only
choose ``simulated``. The allowlist guard still runs on every action either way.
"""

import threading
from typing import Any

from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.schemas.settings import SettingsOut, SettingsUpdate
from app.services import audit_service


class SettingRefused(ValueError):
    """The change is not allowed (e.g. real mode while the server runs simulated)."""


_lock = threading.Lock()
_overrides: dict[str, Any] = {}


def current_settings() -> Settings:
    """What the gate and the Bouncer run with right now: ``.env`` plus the dashboard's changes."""
    base = get_settings()
    with _lock:
        changes = dict(_overrides)
    return base.model_copy(update=changes) if changes else base


def settings_out(settings: Settings | None = None) -> SettingsOut:
    s = settings or current_settings()
    return SettingsOut(confidence_threshold=s.CONFIDENCE_THRESHOLD, mitigation_mode=s.MITIGATION_MODE,
                       real_allowed=get_settings().MITIGATION_MODE == "real")


def update_settings(patch: SettingsUpdate, session_factory: "sessionmaker[Session]", actor: str = "operator") -> SettingsOut:
    """Apply a change (only the fields sent). ``SettingRefused`` if it is not allowed; nothing changes then."""
    base = get_settings()
    with _lock:
        before = base.model_copy(update=_overrides) if _overrides else base
        changes: dict[str, Any] = {}
        if patch.confidence_threshold is not None:
            if patch.confidence_threshold < base.DISMISS_THRESHOLD:
                raise SettingRefused(f"the threshold cannot be below the dismiss threshold ({base.DISMISS_THRESHOLD:.2f})")
            changes["CONFIDENCE_THRESHOLD"] = round(patch.confidence_threshold, 4)
        if patch.mitigation_mode is not None:
            if patch.mitigation_mode == "real" and base.MITIGATION_MODE != "real":
                raise SettingRefused("real mitigation needs MITIGATION_MODE=real in the server's .env")
            changes["MITIGATION_MODE"] = patch.mitigation_mode
        changed = {k: v for k, v in changes.items() if getattr(before, k) != v}
        if not changed:
            return settings_out(before)
        with session_factory() as db:  # audited before it takes effect: no unrecorded change
            for key, value in changed.items():
                audit_service.record(db, actor, "settings_changed", input_summary=f"{key} {getattr(before, key)} -> {value}",
                                     result="saved", details={"setting": key, "from": getattr(before, key), "to": value})
            db.commit()
        _overrides.update(changed)
        after = base.model_copy(update=_overrides)
    return settings_out(after)


def reset_settings() -> None:
    """Back to ``.env`` (tests)."""
    with _lock:
        _overrides.clear()
