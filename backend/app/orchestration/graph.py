"""LangGraph wiring (docs/PROJECT_PLAN.md 7.3).

watcher -> detective -> (needs context & requests < 2 -> fetch_context -> detective)
        -> gate -> bouncer | request_review -> human_review (pause) -> bouncer / end | dismiss
           bouncer could not act on its own -> request_review

``build_graph`` is the whole pipeline; with a checkpointer a paused incident survives a
restart. ``build_investigation_graph`` is the Detective part alone (no gate, no pause).
Nodes are passed in, so tests can swap any of them.
"""

from collections.abc import Callable
from functools import partial
from typing import TYPE_CHECKING, Any

from langgraph.graph import END, StateGraph

from app.orchestration.state import IncidentState

if TYPE_CHECKING:
    from langgraph.checkpoint.base import BaseCheckpointSaver

    from app.rag.retriever import Retrieval

Node = Callable[[IncidentState], Any]  # returns the changed keys (or the whole state)


def build_investigation_graph(detective: Node, fetch_context: Node) -> Any:
    """detective -> (context wanted and fewer than 2 requests -> fetch_context -> detective) -> END.

    ``llm_verdict["route"]`` says where the incident goes next ("gate" or "human").
    """
    from app.agents.detective import after_detective

    graph = StateGraph(IncidentState)
    graph.add_node("detective", detective)
    graph.add_node("fetch_context", fetch_context)
    graph.set_entry_point("detective")
    graph.add_conditional_edges("detective", after_detective, {"fetch_context": "fetch_context", "gate": END, "human": END})
    graph.add_edge("fetch_context", "detective")
    return graph.compile()


def build_graph(*, watcher: Node, detective: Node, fetch_context: Node, gate: Node, bouncer: Node,
                checkpointer: "BaseCheckpointSaver | None" = None) -> Any:
    """The full incident graph. ``human_review`` pauses it, which needs a checkpointer."""
    from app.agents.bouncer import after_bouncer
    from app.agents.confidence_gate import after_gate, dismiss
    from app.agents.detective import after_detective
    from app.agents.human_review import after_human, human_review, request_review

    graph = StateGraph(IncidentState)
    for name, node in {"watcher": watcher, "detective": detective, "fetch_context": fetch_context, "gate": gate,
                       "bouncer": bouncer, "request_review": request_review, "human_review": human_review,
                       "dismiss": dismiss}.items():
        graph.add_node(name, node)
    graph.set_entry_point("watcher")
    graph.add_edge("watcher", "detective")
    graph.add_conditional_edges(  # no usable verdict -> straight to a person, there is nothing to score
        "detective", after_detective, {"fetch_context": "fetch_context", "gate": "gate", "human": "request_review"})
    graph.add_edge("fetch_context", "detective")
    graph.add_conditional_edges("gate", after_gate, {"bouncer": "bouncer", "human_review": "request_review", "dismiss": "dismiss"})
    graph.add_conditional_edges("human_review", after_human, {"bouncer": "bouncer", "end": END})
    graph.add_conditional_edges("bouncer", after_bouncer, {"human_review": "request_review", "end": END})
    graph.add_edge("request_review", "human_review")
    graph.add_edge("dismiss", END)
    return graph.compile(checkpointer=checkpointer)


class _LazyRetriever:
    """Connects to ChromaDB per incident, so a graph built while it was down recovers. Failures are audited by the node."""

    def retrieve(self, hints: list[str], events: list[dict], k: int | None = None) -> "Retrieval":
        from app.rag.retriever import get_retriever

        retriever = get_retriever()
        return retriever.retrieve(hints, events) if k is None else retriever.retrieve(hints, events, k)


def _default_detective() -> Node:
    """The Detective on the configured LLM provider and the MITRE store."""
    from app.agents.detective import Detective, HealthCheck, detective_node, known_attack_techniques
    from app.llm.provider import get_provider

    provider = get_provider()
    return detective_node(Detective(provider, known_attack_techniques()), _LazyRetriever(), HealthCheck(provider))  # type: ignore[arg-type]


def default_investigation_graph(session_factory: Any = None) -> Any:
    """The Detective part, wired to the configured LLM provider, the MITRE store and PostgreSQL."""
    from app.agents.watcher import fetch_context

    return build_investigation_graph(_default_detective(), partial(fetch_context, session_factory=session_factory))


def default_graph(checkpointer: "BaseCheckpointSaver", session_factory: Any = None) -> Any:
    """The full graph as the app runs it."""
    from app.agents.bouncer import respond
    from app.agents.confidence_gate import decide
    from app.agents.watcher import fetch_context, watch

    return build_graph(
        watcher=partial(watch, session_factory=session_factory),
        detective=_default_detective(),
        fetch_context=partial(fetch_context, session_factory=session_factory),
        gate=partial(decide, session_factory=session_factory),
        bouncer=partial(respond, session_factory=session_factory),
        checkpointer=checkpointer,
    )
