"""Run the real Detective on a scenario's sample alert and print each provider's verdict.

Manual and optional (the tests use a fake LLM). Per provider it checks health() first and
skips one that is not ready. MITRE matches come from ChromaDB if it is up. No database
is needed: if the model asks for more context, the request is printed, not fetched.

  ollama    local; needs: docker compose --profile local-llm up -d
            and once: docker compose exec ollama ollama pull llama3.2:3b
  nemotron  NVIDIA API; needs NVIDIA_API_KEY in .env. The alert text is sent to NVIDIA.

Run from the repo root:
  backend\\.venv\\Scripts\\python.exe scripts\\run_detective.py                       # both providers, T1003.001
  backend\\.venv\\Scripts\\python.exe scripts\\run_detective.py --provider ollama
  backend\\.venv\\Scripts\\python.exe scripts\\run_detective.py --scenario T1059 --show-prompt
"""

import argparse
import json
import logging
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.agents.detective import Detective, build_user_message, known_attack_techniques, prompt_data  # noqa: E402
from app.core.config import get_settings  # noqa: E402
from app.llm.nemotron_client import NemotronProvider  # noqa: E402
from app.llm.ollama_client import OllamaProvider  # noqa: E402
from app.schemas.alert import SigmaHint  # noqa: E402
from app.services.sample_alerts import SCENARIOS, sample_alert  # noqa: E402


def mitre_matches(hints: list[str], events: list[dict]) -> list[dict]:
    try:
        from app.rag.retriever import get_retriever

        result = get_retriever().retrieve(hints, events)
    except Exception as exc:  # ChromaDB down or no techniques ingested: run without matches
        print(f"(no MITRE matches: {exc})")
        return []
    return [m.model_dump(mode="json") for m in result.matches]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--provider", choices=["ollama", "nemotron", "both"], default="both")
    ap.add_argument("--scenario", choices=SCENARIOS, default="T1003.001")
    ap.add_argument("--show-prompt", action="store_true", help="print the user message sent to the model")
    args = ap.parse_args()
    logging.basicConfig(level=logging.WARNING)

    s = get_settings()
    sample = sample_alert(args.scenario)
    alert = sample.alert.model_dump(mode="json")
    hint = SigmaHint.from_alert(sample.alert).model_dump(mode="json")
    matches = mitre_matches(sample.alert.mitre_hints, sample.events)
    print(f"{args.scenario}: {sample.alert.rule_title} | {len(sample.events)} events on {sample.alert.host} | hint {hint['techniques']}")
    print("MITRE matches: " + (", ".join(f"{m['technique_id']} {m['similarity']:.2f}" for m in matches) or "none"))
    if args.show_prompt:
        print("\n--- user message ---\n" + build_user_message(prompt_data(alert, hint, sample.events, [], matches))[0])

    providers = {"ollama": OllamaProvider.from_settings(s), "nemotron": NemotronProvider.from_settings(s)}
    chosen = list(providers) if args.provider == "both" else [args.provider]
    for name in chosen:
        provider = providers[name]
        print(f"\n=== {name} ({provider.model}) ===")
        health = provider.health()
        if not health.ok:
            print(f"skipped: {health.detail}")
            continue
        if name == "nemotron":
            print("note: this sends the alert and its events to the NVIDIA API")
        out = Detective(provider, known_attack_techniques()).assess(alert, hint, sample.events, [], matches)
        print(f"route: {out.route} ({out.reason}); attempts {out.attempts}; {out.latency_ms} ms")
        for err in out.errors:
            print(f"  rejected reply: {err}")
        if out.verdict:
            print(json.dumps(out.verdict.model_dump(mode="json"), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
