"""Take the answers out of the evidence before RAG and the Detective see it.

The recordings were made with an attack test tool (Atomic Red Team), and its paths, task names
and commands name the technique: ``C:\\AtomicRedTeam\\atomics\\T1003.001\\bin\\procdump.exe``.
``mask_text`` replaces only the tool's names and the technique ids with one neutral word, also
inside base64-encoded PowerShell. Real evidence (procdump.exe, lsass_dump.dmp, the command
itself) stays. The Watcher, the gate and the files on disk are not touched.

``leaks`` is the independent check: it reads the finished prompt, decodes what is encoded, and
reports anything that still names the tool, a technique or a label.
"""

import base64
import json
import re
from typing import Any

NEUTRAL = "project"

# The tool's names, longest first; the "o" is a zero in its demo password.
_TOOL = re.compile(r"at[o0]mic[ _-]?red[ _-]?team|at[o0]mic[ _-]?test[ _-]?harness(?:es)?|at[o0]mictest|at[o0]mics(?![A-Za-z])|at[o0]mic|(?<![A-Za-z0-9])atc(?=_execution)", re.I)
_TECHNIQUE = re.compile(r"(?<![A-Za-z0-9])T\d{4}(?:[._]\d{3})?(?!\d)")
_BASE64 = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")

# Anything that would give the answer away. Wider than what is masked, so it also catches a gap in the masking.
_FORBIDDEN = re.compile(r"t\d{4}(?:[._]\d{3})?(?!\d)|at[o0]mic|red ?team|expected[_ ](?:route|technique)|plan_route|\"(?:scenario|label)\"|uncertain", re.I)


def _decode(token: str) -> str | None:
    """PowerShell's -EncodedCommand text (UTF-16LE in base64), or None if it is not that."""
    body = token.rstrip("=")
    body = body[: len(body) - len(body) % 4] if len(body) % 4 == 1 else body
    try:
        raw = base64.b64decode(body + "=" * (-len(body) % 4))
    except ValueError:
        return None
    text = raw[: len(raw) - len(raw) % 2].decode("utf-16-le", "ignore")
    readable = sum(c.isascii() and (c.isprintable() or c in "\r\n\t") for c in text)
    return text if len(text) >= 8 and readable >= 0.95 * len(text) else None


def _plain(text: str) -> str:
    return _TECHNIQUE.sub(NEUTRAL, _TOOL.sub(NEUTRAL, text))


def mask_text(text: str) -> str:
    out, at = [], 0
    for m in _BASE64.finditer(text):
        decoded = _decode(m.group())
        if decoded is None:
            continue  # an ordinary long word: handled with the text around it
        masked = mask_text(decoded)  # commands can be encoded twice
        token = m.group() if masked == decoded else base64.b64encode(masked.encode("utf-16-le")).decode()
        out += [_plain(text[at:m.start()]), token]
        at = m.end()
    return "".join([*out, _plain(text[at:])])


def mask(value: Any) -> Any:
    """``value`` with every string inside it masked. Returns a copy."""
    if isinstance(value, str):
        return mask_text(value)
    if isinstance(value, dict):
        return {k: mask(v) for k, v in value.items()}
    if isinstance(value, list):
        return [mask(v) for v in value]
    return value


def decoded_parts(text: str) -> list[str]:
    """Every encoded command in the text, decoded (also ones inside another)."""
    found = []
    for m in _BASE64.finditer(text):
        if (d := _decode(m.group())) is not None:
            found += [d, *decoded_parts(d)]
    return found


def leaks(text: str) -> list[str]:
    """What in this text, or in an encoded command inside it, would give the answer away."""
    out = [m.group() for m in _FORBIDDEN.finditer(_BASE64.sub(" ", text))]
    out += [f"encoded: {m.group()}" for d in decoded_parts(text) for m in _FORBIDDEN.finditer(d)]
    return sorted(set(out))


def prompt_json(user_message: str) -> dict[str, Any]:
    """The data block of the Detective's user message."""
    m = re.search(r"<<<DATA (\w+)>>>\n(.*)\n<<<END DATA \1>>>", user_message, re.S)
    if m is None:
        raise ValueError("the prompt has no data block")
    return json.loads(m.group(2))


def prompt_leaks(user_message: str) -> list[str]:
    """Leaks in the evidence part of a prompt.

    Two parts may name techniques, because that is how Drishti works: the Sigma hint, and the
    candidates the MITRE search returned.
    """
    data = prompt_json(user_message)
    evidence = {k: v for k, v in data.items() if k not in ("sigma_hint", "mitre_matches")}
    return sorted({leak for s in _strings(evidence) for leak in leaks(s)})


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [f'"{k}"' for k in value] + [s for v in value.values() for s in _strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return []
