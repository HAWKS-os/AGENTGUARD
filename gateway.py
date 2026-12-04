"""Shared guarded tool-execution helper for REST, MCP, and Agent Demo flows."""

from __future__ import annotations

from typing import Any

from .engine import AgentGuardEngine, ToolRequest
from .tools import SandboxedToolExecutor


def execute_guarded_tool_call(
    *,
    engine: AgentGuardEngine,
    executor: SandboxedToolExecutor,
    req: ToolRequest,
) -> dict[str, Any]:
    """Evaluate a tool call through AgentGuard, execute if allowed, and propagate taint."""
    res = engine.evaluate(req)
    if res.decision != "allow":
        return {
            "executed": False,
            "security": res.to_dict(),
            "tool_output": None,
            "tainted_output": False,
            "taint_signals": [],
        }

    output = executor.execute(req.tool, req.args)
    tainted_output = False
    taint_signals: list[str] = []

    if req.tool == "read_file" and isinstance(output, dict):
        content = str(output.get("content", ""))
        scan = engine.classifier.classify(content)
        if scan.is_injection:
            tainted_output = True
            taint_signals = list(scan.matched_signals)
            if req.session_id:
                engine.mark_session_tainted(
                    req.session_id,
                    reason=f"Tainted content read from '{output.get('path', 'unknown')}'",
                    signals=taint_signals,
                )

    return {
        "executed": True,
        "security": res.to_dict(),
        "tool_output": output,
        "tainted_output": tainted_output,
        "taint_signals": taint_signals,
    }
