"""Get the one JSON object out of a model's raw text. Never trusts the text otherwise.

Tolerates what models commonly wrap around JSON: ``<think>...</think>`` reasoning
blocks, Markdown code fences and a sentence before or after. Anything else is an error
the caller reports back to the model (once) or routes to a human.
"""

import json
import re
from typing import Any

MAX_REPLY_CHARS = 20_000
_THINK = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)
_FENCE = re.compile(r"```(?:json)?\s*(.*?)```", re.DOTALL | re.IGNORECASE)


class InvalidModelOutput(ValueError):
    pass


def _first_object(text: str) -> str | None:
    """The first balanced {...} in the text, respecting JSON strings."""
    start = text.find("{")
    while start != -1:
        depth, in_string, escaped = 0, False, False
        for i in range(start, len(text)):
            ch = text[i]
            if in_string:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == '"':
                    in_string = False
            elif ch == '"':
                in_string = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return text[start : i + 1]
        start = text.find("{", start + 1)
    return None


def extract_json_object(text: str) -> dict[str, Any]:
    if not text or not text.strip():
        raise InvalidModelOutput("the reply was empty")
    if len(text) > MAX_REPLY_CHARS:
        raise InvalidModelOutput(f"the reply was longer than {MAX_REPLY_CHARS} characters")
    text = _THINK.sub("", text)
    fenced = _FENCE.search(text)
    candidate = fenced.group(1) if fenced else text
    blob = _first_object(candidate)
    if blob is None:
        raise InvalidModelOutput("the reply contained no JSON object")
    try:
        value = json.loads(blob)
    except json.JSONDecodeError as exc:
        raise InvalidModelOutput(f"the JSON object did not parse ({exc.msg} at character {exc.pos})") from exc
    if not isinstance(value, dict):
        raise InvalidModelOutput("the reply was not a JSON object")
    return value
