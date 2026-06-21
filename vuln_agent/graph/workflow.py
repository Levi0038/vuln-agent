from __future__ import annotations

from pathlib import Path
from collections.abc import Callable
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph

from vuln_agent.config import AppConfig
from vuln_agent.graph.nodes import run_node
from vuln_agent.graph.states import WORKFLOW_ORDER, WorkflowNode, WorkflowOptions, WorkflowState
from vuln_agent.memory import MemoryStore
from vuln_agent.safety.scope import Scope


class LangGraphWorkflowState(TypedDict):
    state: WorkflowState


WorkflowProgressCallback = Callable[[dict[str, Any]], None]


def run_workflow(
    *,
    run_id: str,
    target: str,
    run_dir: Path,
    store: MemoryStore,
    config: AppConfig,
    scope: Scope,
    options: WorkflowOptions | None = None,
    resume: bool = True,
    progress_callback: WorkflowProgressCallback | None = None,
) -> WorkflowState:
    state = WorkflowState(
        run_id=run_id,
        target=target,
        run_dir=run_dir,
        store=store,
        config=config,
        scope=scope,
        options=options or WorkflowOptions(),
        progress_callback=progress_callback,
    )
    start_index = next_node_index(store, run_id) if resume else 0
    graph = build_langgraph(WORKFLOW_ORDER[start_index:], progress_callback=progress_callback)
    if graph is None:
        return state
    result = graph.invoke({"state": state})
    state = result["state"]
    return state


def build_langgraph(
    nodes: tuple[WorkflowNode, ...] | list[WorkflowNode],
    progress_callback: WorkflowProgressCallback | None = None,
) -> Any | None:
    if not nodes:
        return None
    graph = StateGraph(LangGraphWorkflowState)
    for node in nodes:
        graph.add_node(node.value, make_graph_node(node, progress_callback=progress_callback))
    graph.add_node(
        WorkflowNode.ERROR_RECOVERY.value,
        make_error_recovery_graph_node(progress_callback=progress_callback),
    )
    graph.add_edge(START, nodes[0].value)
    for index, node in enumerate(nodes):
        next_node = nodes[index + 1].value if index + 1 < len(nodes) else END
        graph.add_conditional_edges(
            node.value,
            route_after_node,
            {
                "error": WorkflowNode.ERROR_RECOVERY.value,
                "next": next_node,
            },
        )
    graph.add_edge(WorkflowNode.ERROR_RECOVERY.value, END)
    return graph.compile()


def make_graph_node(
    node: WorkflowNode,
    progress_callback: WorkflowProgressCallback | None = None,
):
    def graph_node(raw_state: LangGraphWorkflowState) -> LangGraphWorkflowState:
        state = raw_state["state"]
        if state.error is not None:
            return {"state": state}
        state.current_node = node
        emit_workflow_progress(
            progress_callback,
            "workflow_node_started",
            run_id=state.run_id,
            node=node.value,
            message=f"开始执行工作流节点 {node.value}",
        )
        step_id = state.store.start_workflow_step(state.run_id, node.value, state.node_input(node))
        try:
            output = run_node(node, state)
        except Exception as exc:
            error = {"type": exc.__class__.__name__, "message": str(exc), "node": node.value}
            state.store.finish_workflow_step(step_id, "error", error_json=error)
            state.error = error
            emit_workflow_progress(
                progress_callback,
                "workflow_node_error",
                run_id=state.run_id,
                node=node.value,
                message=f"工作流节点 {node.value} 失败：{exc}",
                error=error,
            )
            return {"state": state}
        state.store.finish_workflow_step(step_id, "completed", output_json=output)
        state.completed_nodes.append(node.value)
        emit_workflow_progress(
            progress_callback,
            "workflow_node_finished",
            run_id=state.run_id,
            node=node.value,
            message=f"工作流节点 {node.value} 完成",
            output=summarize_node_output(output),
        )
        return {"state": state}

    return graph_node


def route_after_node(raw_state: LangGraphWorkflowState) -> str:
    return "error" if raw_state["state"].error is not None else "next"


def make_error_recovery_graph_node(
    progress_callback: WorkflowProgressCallback | None = None,
):
    def error_recovery_graph_node(raw_state: LangGraphWorkflowState) -> LangGraphWorkflowState:
        state = raw_state["state"]
        if state.error is not None:
            emit_workflow_progress(
                progress_callback,
                "workflow_error_recovery",
                run_id=state.run_id,
                node=WorkflowNode.ERROR_RECOVERY.value,
                message="进入工作流错误恢复节点",
                error=state.error,
            )
            enter_error_recovery(state, state.error)
        return {"state": state}

    return error_recovery_graph_node


def next_node_index(store: MemoryStore, run_id: str) -> int:
    completed = {
        str(row["node_name"])
        for row in store.list_workflow_steps(run_id)
        if row["status"] == "completed"
    }
    for index, node in enumerate(WORKFLOW_ORDER):
        if node.value not in completed:
            return index
    return len(WORKFLOW_ORDER)


def enter_error_recovery(state: WorkflowState, error: dict[str, Any]) -> None:
    step_id = state.store.start_workflow_step(
        state.run_id,
        WorkflowNode.ERROR_RECOVERY.value,
        {"failed_node": error.get("node")},
    )
    output = {
        "recovered": True,
        "failed_node": error.get("node"),
        "message": error.get("message"),
    }
    state.store.insert_observation(
        run_id=state.run_id,
        source_tool="workflow",
        observation_type="error_recovery",
        value=output,
        confidence=1.0,
    )
    state.store.update_run_status(state.run_id, "error_recovery")
    state.store.finish_workflow_step(step_id, "completed", output_json=output)


def emit_workflow_progress(
    callback: WorkflowProgressCallback | None,
    event_type: str,
    **payload: Any,
) -> None:
    if callback is None:
        return
    callback({"type": event_type, **payload})


def summarize_node_output(output: dict[str, Any]) -> dict[str, Any]:
    summary: dict[str, Any] = {}
    for key in (
        "status",
        "endpoint_count",
        "parameter_count",
        "selected_templates",
        "mode",
        "message",
    ):
        if key in output:
            summary[key] = output[key]
    tool_results = output.get("tool_results")
    if isinstance(tool_results, list):
        summary["tool_results"] = len(tool_results)
    return summary
