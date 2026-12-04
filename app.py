"""FastAPI security proxy & MCP gateway for AgentGuard."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from .agent_demo import SCENARIO_META, run_demo_scenario
from .audit import AuditLog
from .engine import AgentGuardEngine, DecisionType, ToolRequest
from .eval_suite import run_evaluation
from .gateway import execute_guarded_tool_call
from .mcp import handle_mcp_request
from .tools import SandboxedToolExecutor, ToolRegistry

STATIC_DIR = Path(__file__).parent / "static"


class ToolCallPayload(BaseModel):
    role: str = Field(..., examples=["analyst"])
    tool: str = Field(..., examples=["read_file"])
    source: str = Field("user", examples=["user", "external"])
    args: dict[str, Any] = Field(default_factory=dict)
    context: str = ""
    tool_description: str | None = None
    override_token: str | None = None
    session_id: str | None = None


class PolicyUpdatePayload(BaseModel):
    permissions: dict[str, DecisionType]


class OverrideRequestPayload(BaseModel):
    role: str
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    context: str = ""
    ttl_seconds: float = 300.0


class ToolRegisterPayload(BaseModel):
    name: str
    description: str
    sensitive: bool = False


class DemoRunPayload(BaseModel):
    scenario: str = Field("indirect_injection")


def _to_tool_request(payload: ToolCallPayload) -> ToolRequest:
    return ToolRequest(
        role=payload.role,
        tool=payload.tool,
        source=payload.source,
        args=payload.args,
        context=payload.context,
        tool_description=payload.tool_description,
        override_token=payload.override_token,
        session_id=payload.session_id,
    )


def create_app(data_dir: str | Path | None = None) -> FastAPI:
    base_dir = Path(
        data_dir or os.getenv("AGENTGUARD_DATA_DIR") or "./agentguard_data"
    ).resolve()
    base_dir.mkdir(parents=True, exist_ok=True)

    audit_log = AuditLog(base_dir / "audit.db")
    registry = ToolRegistry()
    executor = SandboxedToolExecutor(base_dir / "sandbox")
    engine = AgentGuardEngine(audit_log=audit_log, registry=registry)

    app = FastAPI(
        title="AgentGuard - AI Action Firewall",
        version="0.2.0",
        description="MCP JSON-RPC & REST security proxy with RBAC, session taint tracking, dual-layer injection detection, and hash-chained audit logs.",
    )
    app.state.audit_log = audit_log
    app.state.registry = registry
    app.state.executor = executor
    app.state.engine = engine

    @app.get("/", include_in_schema=False)
    def dashboard() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "agentguard",
            "version": "0.2.0",
            "classifier_backend": engine.classifier.classify("").backend,
        }

    @app.post("/v1/check")
    def check_action(payload: ToolCallPayload) -> dict[str, Any]:
        res = engine.evaluate(_to_tool_request(payload))
        return res.to_dict()

    @app.post("/v1/tools/call")
    def call_tool(payload: ToolCallPayload) -> dict[str, Any]:
        try:
            return execute_guarded_tool_call(
                engine=engine,
                executor=executor,
                req=_to_tool_request(payload),
            )
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/mcp")
    async def mcp_endpoint(request: Request) -> dict[str, Any]:
        body = await request.json()
        default_role = request.headers.get("X-Agent-Role", "analyst")
        default_source = request.headers.get("X-Action-Source", "user")
        return handle_mcp_request(
            body,
            engine=engine,
            executor=executor,
            default_role=default_role,
            default_source=default_source,
        )

    @app.get("/v1/demo/scenarios")
    def list_demo_scenarios() -> dict[str, Any]:
        return {"scenarios": SCENARIO_META}

    @app.post("/v1/demo/run")
    def run_demo(payload: DemoRunPayload) -> dict[str, Any]:
        try:
            return run_demo_scenario(
                payload.scenario, engine=engine, executor=executor
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/v1/sessions/{session_id}")
    def get_session(session_id: str) -> dict[str, Any]:
        return engine.get_session_taint(session_id)

    @app.post("/v1/sessions/{session_id}/clear")
    def clear_session(session_id: str) -> dict[str, Any]:
        engine.clear_session_taint(session_id)
        return {"session_id": session_id, "tainted": False}

    @app.post("/v1/eval/run")
    def run_eval() -> dict[str, Any]:
        return run_evaluation()

    @app.post("/v1/overrides")
    def create_override(payload: OverrideRequestPayload) -> dict[str, Any]:
        token = engine.create_override(
            role=payload.role,
            tool=payload.tool,
            args=payload.args,
            context=payload.context,
            ttl_seconds=payload.ttl_seconds,
        )
        return {"override_token": token, "expires_in": payload.ttl_seconds}

    @app.get("/v1/policies")
    def get_policies() -> dict[str, Any]:
        return {"policies": engine.get_policies()}

    @app.put("/v1/policies/{role}")
    def update_policy(role: str, payload: PolicyUpdatePayload) -> dict[str, Any]:
        try:
            updated = engine.set_role_policy(role, payload.permissions)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"role": role, "permissions": updated}

    @app.get("/v1/tools")
    def list_tools() -> dict[str, Any]:
        return {"tools": registry.list_tools()}

    @app.post("/v1/tools/register")
    def register_tool(payload: ToolRegisterPayload) -> dict[str, Any]:
        defn = registry.register(
            payload.name, payload.description, sensitive=payload.sensitive
        )
        return {
            "name": defn.name,
            "description": defn.description,
            "sensitive": defn.sensitive,
            "description_sha256": defn.description_sha256,
        }

    @app.get("/v1/audit")
    def list_audit(limit: int = 100) -> dict[str, Any]:
        entries = audit_log.list_entries(limit=min(limit, 500))
        counts = {"allow": 0, "warn": 0, "block": 0}
        latencies: list[float] = []
        for entry in entries:
            dec = entry["decision"]
            if dec in counts:
                counts[dec] += 1
            latencies.append(float(entry["latency_ms"]))
        avg_ms = round(sum(latencies) / len(latencies), 3) if latencies else 0.0
        return {
            "entries": entries,
            "summary": {
                "total": len(entries),
                "counts": counts,
                "avg_latency_ms": avg_ms,
            },
        }

    @app.get("/v1/audit/verify")
    def verify_audit() -> dict[str, Any]:
        return audit_log.verify_chain()

    return app


app = create_app()
