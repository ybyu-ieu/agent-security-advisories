# DeepCode (HKUDS/DeepCode) security advisories

Advisories for DeepCode, the open agentic coding platform ([HKUDS/DeepCode](https://github.com/HKUDS/DeepCode)). Findings were verified against version 1.2.0 (deployed runtime, FastAPI + uvicorn backend). The affected components are being reported to the vendor via public GitHub issues in the HKUDS/DeepCode issue tracker. CVE ID requests are planned via [MITRE CNA-LR](https://mitre.github.io/mitre-cve-roles/).

Each advisory is accompanied by an English proof-of-concept script in the same directory.

| Advisory | CWE | CVSS v3.1 | Affected versions |
|----------|:---:|:---------:|-------------------|
| [new_ui web backend exposes the entire REST and WebSocket API without authentication](deepcode-1.2.0-new-ui-backend-unauthenticated-api.md) | CWE-306 | 9.8 Critical | `>= 1.0.9, <= 1.3.0` (component removed in v2.0.0) |
| [command-executor MCP server executes caller-supplied commands via shell=True without sanitization](deepcode-1.2.0-command-executor-mcp-shell-command-injection.md) | CWE-78 | 9.8 Critical | `>= 1.0.0, <= 1.2.0` (fixed in v1.3.0) |
| [execute_bash tool gated by a trivial five-entry blocklist before a shell=True execution](deepcode-1.2.0-execute-bash-trivial-blocklist-bypass.md) | CWE-78, CWE-184 | 9.8 Critical | `>= 1.0.0, <= 1.2.0` (reworked in v1.3.0) |
| [execute_python tool runs arbitrary caller-supplied code with the interpreter process and no sandbox](deepcode-1.2.0-execute-python-unsandboxed-code-execution.md) | CWE-94 | 9.8 Critical | `>= 1.0.0, <= 1.2.0` (sandbox wrapper added in v1.3.0) |
| [nanobot ExecTool ships an eight-pattern deny list in front of an unrestricted shell with workspace restriction disabled](deepcode-1.2.0-nanobot-exectool-deny-list-bypass.md) | CWE-78, CWE-184 | 9.8 Critical | `1.2.0` only (component removed in v1.3.0) |
| [nanobot FileTools default to unrestricted filesystem access (allowed_dir=None, restrict_to_workspace=False)](deepcode-1.2.0-nanobot-filetools-unrestricted-filesystem.md) | CWE-73 | 9.8 Critical | `1.2.0` only (component removed in v1.3.0) |

## Severity summary

6 Critical (9.8). All vectors use CVSS v3.1; individual advisories document the scoring rationale.

## Credit

Discovered and documented by Yongbo Yu ([ybyu-ieu](https://github.com/ybyu-ieu)).
