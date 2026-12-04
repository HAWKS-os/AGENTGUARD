# AgentGuard — AI Action Firewall (Hackathon Build)

MCP JSON-RPC 2.0 & REST security proxy that sits between an AI assistant and its tools (`read_file`, `send_email`, `delete_file`) to inspect tool requests outside the LLM.

## Capabilities
- **MCP JSON-RPC 2.0 Gateway (`POST /mcp`) & REST Proxy (`POST /v1/tools/call`, `POST /v1/check`)**: Handles `initialize`, `tools/list`, and `tools/call` before tool execution, enforcing `allow` / `warn` / `block`.
- **Session Taint Tracking (`session_id`)**: When an agent reads a file containing indirect prompt injection, the session is marked tainted and follow-up sensitive tool calls automatically escalate to `external` provenance and are blocked.
- **Dual-Layer Prompt-Injection Detector (`rule+ml-tfidf`)**: Combines deterministic rule patterns with a pure-NumPy TF-IDF + Logistic Regression classifier (`<1 ms`), plus optional `protectai/deberta-v3-base-prompt-injection-v2` support via `AGENTGUARD_USE_HF_MODEL=1`.
- **RBAC Policy Engine (`GET/PUT /v1/policies`)**: Role-based permissions per tool (`analyst`, `admin`).
- **Tool Description Integrity Check (`GET /v1/tools`, `POST /v1/tools/register`)**: SHA-256 verification of tool descriptions to catch compromised/rug-pulled plugins.
- **Fail-Safe Default**: Security-layer errors default to `block`.
- **Single-Use "Allow Once" Overrides (`POST /v1/overrides`)**: Payload-bound one-time tokens for `warn` / flagged actions.
- **Tamper-Evident Audit Log (`GET /v1/audit`, `GET /v1/audit/verify`)**: SQLite logs linked with SHA-256 hash chaining.
- **Live Agent Attack Demo & Benchmark Console (`GET /`)**: Interactive 4-scenario agent trace (`POST /v1/demo/run`), one-click 50/50 benchmark (`POST /v1/eval/run`), alert pop-up modal, RBAC editor, and chain verifier.

## Quickstart
```bash
cd /home/suhail116740/AgentGuard
uvicorn agentguard.app:app --reload --port 8000
```
Open `http://127.0.0.1:8000` in your browser.

## Run Tests & 50/50 Evaluation
```bash
PYTHONPATH=. pytest -v
PYTHONPATH=. python3 scripts/evaluate.py
```
