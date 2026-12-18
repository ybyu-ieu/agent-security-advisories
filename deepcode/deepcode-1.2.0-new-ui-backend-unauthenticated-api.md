# DeepCode 1.2.0 — new_ui web backend exposes the entire REST and WebSocket API without authentication

| Field | Value |
|-------|-------|
| Product | DeepCode (HKUDS/DeepCode), `new_ui` web backend |
| Affected versions | v1.0.9 through v1.3.0 (v1.2.0 verified by dynamic testing; v1.0.9, v1.1.0, and v1.3.0 verified by source comparison of the backend setup; component absent from v1.0.0–v1.0.8 and from the v2.x line through v2.5.0) |
| Severity | CVSS 3.1 `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = **9.8 Critical** |
| CWE | CWE-306 Missing Authentication for Critical Function |
| Discovered | 2026-07-10 |

## Summary

The `new_ui` web backend of DeepCode is a FastAPI application that registers CORSMiddleware as its only middleware and mounts every REST and WebSocket router with no authentication of any kind: no login, no API key, no session or token validation, and no route guard. The server binds to `0.0.0.0:8000` by default and the shipped launcher starts uvicorn with `--host 0.0.0.0` on both Windows and Unix, so the whole API surface is reachable from the network in a default deployment. Without any credential, an attacker can read and modify application configuration (including LLM provider settings), start and cancel LLM workflow executions (consuming the deployment owner's paid LLM API quota), upload and delete files, enumerate active and recent tasks, and connect to all WebSocket streams, including a logs stream that continuously exposes server-side log contents. The affected component was introduced in v1.0.9, present in every v1.x release that shipped it, and removed by the v2.0.0 refactoring; no fixed v1.x release exists.

## Root cause

1. `new_ui/backend/main.py:77-106` — `app = FastAPI(...)` is followed by a single `add_middleware(CORSMiddleware, ...)` call (lines 85-91) and then unconditional `include_router` registrations for 4 REST router groups (lines 94-101) and 3 WebSocket router groups (lines 104-106). No authentication middleware, no `Depends`-based guards, no API-key/token/session checks exist anywhere in the application setup.
2. `new_ui/backend/settings.py:25-26` — default `host: str = "0.0.0.0"` and `port: int = 8000` make the unauthenticated backend reachable on all network interfaces by default.
3. `deepcode.py:218-245` — the `start_backend` launcher starts uvicorn with `--host 0.0.0.0 --port 8000` on both the Windows (`shell=True` command string) and Unix (argument list) paths.
4. `new_ui/backend/api/websockets/logs_ws.py:17-33` — the `/ws/logs/{session_id}` handler calls `await websocket.accept()` unconditionally (line 33) before any validation; `session_id` is never used by the handler, so any value yields the same stream of the newest `*.jsonl` server log file.
5. `new_ui/backend/api/routes/workflows.py:185-203` — `GET /api/v1/workflows/active` returns `task_id`/`status`/`progress`/`message`/`started_at` of every running task without authentication; `/recent` additionally returns `result`/`error`, letting an attacker enumerate task UUIDs.
6. `new_ui/backend/services/workflow_service.py:71-73,370-377,386-388` — `get_task` is a plain dictionary lookup with no ownership check, `cancel_task` cancels any running task without an ownership check, and `get_active_tasks` returns every running task.

## Impact

- Confidentiality: unauthenticated read of LLM provider configuration and model names, provider-availability side channel, task lists with results and errors, and real-time server-side logs (internal paths, stack traces, workflow details).
- Integrity: unauthenticated cancellation of arbitrary running tasks, switching of the active LLM provider, deletion of uploaded files, modification of application configuration.
- Availability: unauthenticated submission of workflow executions consumes the paid LLM API quota and backend compute; repeated unauthenticated invocations can deny service to legitimate users.

## Proof of concept

A self-contained standard-library-only script demonstrates the missing authentication end to end: it verifies that unknown resources return business-level 404s instead of authentication challenges, that forged `Authorization`/`Cookie`/`X-API-Key` headers produce byte-identical responses to credential-free requests, that credential-free requests return the real server-side LLM configuration (matched against `mcp_agent.config.yaml` on disk), that `/openapi.json` exposes all 18 business REST routes including cancel/delete/upload/provider-switch operations, and that all three WebSocket endpoints complete the handshake without credentials — including a logs stream whose payload matches the newest `*.jsonl` file on disk, and arbitrary `session_id` values that receive the identical stream. Verification result: **28 of 28 assertions passed**.

## Reproduction environment

| Item | Value |
|------|-------|
| Product version | DeepCode v1.2.0 (deployed runtime, FastAPI + uvicorn backend) |
| OS | Windows 11 (backend); PoC is cross-platform |
| PoC dependencies | Python 3.9+, standard library only |
| Key configuration | Default (`host = "0.0.0.0"`, `port = 8000`, no authentication configured) |

Full PoC (English): [deepcode-1.2.0-new-ui-backend-unauthenticated-api-poc.py](deepcode-1.2.0-new-ui-backend-unauthenticated-api-poc.py)

## Mitigation

- Bind the backend to `127.0.0.1` instead of `0.0.0.0` (set `host` in `new_ui/backend/settings.py` and adjust the launcher in `deepcode.py`).
- Restrict port 8000 with a host or network firewall so only trusted clients can reach the backend.
- Place an authenticating reverse proxy in front of the backend if the UI must be reached remotely.
- Upgrading to the v2.x line removes the affected `new_ui` component entirely; deployments staying on v1.x need the mitigations above.

## Remediation (vendor)

- Add an authentication layer (API key, session, or OAuth) enforced for every REST and WebSocket route, e.g. via a global FastAPI dependency or middleware — CORS is not a security boundary.
- Change the default bind address to `127.0.0.1` and require an explicit opt-in flag for network exposure.
- Scope task lookup and cancellation to an authenticated owner instead of a global task dictionary.
- Validate or drop the unused `session_id` parameter of `/ws/logs/{session_id}` and require authentication before `websocket.accept()`.

## References

- Release: <https://github.com/HKUDS/DeepCode/releases/tag/v1.2.0>
- Source: <https://github.com/HKUDS/DeepCode/blob/v1.2.0/new_ui/backend/main.py#L77-L106>
- Source: <https://github.com/HKUDS/DeepCode/blob/v1.2.0/new_ui/backend/settings.py#L25-L26>
- Release (final v1.x, still affected): <https://github.com/HKUDS/DeepCode/releases/tag/v1.3.0>
- Release (current v2.x line, component removed): <https://github.com/HKUDS/DeepCode/releases/tag/v2.5.0>

## Disclosure timeline

- 2026-07-10 — Discovered during a source-level security audit of DeepCode v1.2.0.
- 2026-12-13 — Confirmed with a dynamic proof-of-concept against a deployed instance (28 of 28 assertions passed).
- Public issue to the vendor pending — will be filed in the HKUDS/DeepCode issue tracker; URL to be added after filing.
- CVE ID request planned via MITRE.

## Credit

Discovered and documented by Yongbo Yu ([ybyu-ieu](https://github.com/ybyu-ieu)).
