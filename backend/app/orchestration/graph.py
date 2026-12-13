"""LangGraph wiring.

watcher -> detective -> (needs context & loops < 2 -> watcher.fetch_context -> detective)
        -> confidence_gate -> bouncer | human_review (pause) | dismiss

Phase 5 builds the investigation part (``build_investigation_graph``): the Detective and
its context-request loop with the Watcher. It ends at "gate" or "human"; Phase 6 adds
the Confidence Gate, the Bouncer and the human pause on top (``build_graph``).
"""

from collections.abc import Callable
from functools import partial
from typing import Any

from langgraph.graph import END, StateGraph

from app.orchestration.state import IncidentState

Node = Callable[[IncidentState], IncidentState]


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


def default_investigation_graph(session_factory: Any = None) -> Any:
    """Wired to the configured LLM provider, the MITRE store and PostgreSQL."""
    from app.agents.detective import Detective, detective_node, known_attack_techniques
    from app.agents.watcher import fetch_context
    from app.llm.provider import get_provider
    from app.rag.retriever import get_retriever

    try:
        retriever = get_retriever()
    except Exception:  # ChromaDB down: the Detective still runs, and the node audits the missing retrieval
        retriever = None
    detective = Detective(get_provider(), known_attack_techniques())
    return build_investigation_graph(detective_node(detective, retriever), partial(fetch_context, session_factory=session_factory))


def build_graph() -> Any:
    """Build and compile the full incident graph (Phase 6)."""
    # TODO: Confidence Gate, Bouncer, human_review with a checkpointer for the pause.
    raise NotImplementedError
