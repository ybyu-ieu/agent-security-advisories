# DeepCode 1.2.0 — command-executor MCP server executes caller-supplied commands via shell=True without sanitization

| Field | Value |
|-------|-------|
| Product | DeepCode (HKUDS/DeepCode), `command-executor` MCP server (`tools/command_executor.py`) |
| Affected versions | v1.0.0 through v1.2.0 (`tools/command_executor.py` byte-identical, same git blob SHA, across v1.0.0/v1.0.9/v1.1.0/v1.2.0; v1.2.0 verified by dynamic testing); fixed in v1.3.0, which rewrote execution to an argument vector without a shell; the v2.x line retains that form |
| Severity | CVSS 3.1 `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = **9.8 Critical** |
| CWE | CWE-78 Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') |
| Discovered | 2026-07-10 |

## Summary

DeepCode ships a `command-executor` MCP server whose two tools — `execute_commands` (batch) and `execute_single_command` — pass caller-supplied command strings straight into `subprocess.run(..., shell=True)` with no validation, no escaping of shell metacharacters, and no restriction on executable programs. Any entity that can invoke the MCP tool can therefore have the operating-system shell (cmd.exe on Windows) interpret metacharacters such as `>`, `&`, `|`, and `%TEMP%`, executing arbitrary OS commands with the privileges of the MCP server process — far beyond the tool's intended "create a file tree" purpose. The server is registered in the default `mcp_agent.config.yaml`, is attached to the code-implementation workflow's `StructureGeneratorAgent`, and is reachable without any LLM key by a directly connected MCP client; in web deployments the unauthenticated workflow API (see the companion missing-authentication advisory) lets a network-reachable attacker drive the agent toward host command execution.

## Root cause

1. `tools/command_executor.py:116-190` — `execute_command_batch(commands, working_directory)` iterates over newline-split commands and runs each via `subprocess.run(command, shell=True, cwd=working_directory, capture_output=True, text=True, timeout=30)` (call block at lines 148-158, `shell=True` at line 153) with zero validation or escaping.
2. `tools/command_executor.py:193-236` — `execute_single_command(command, working_directory)` likewise calls `subprocess.run(command, shell=True, ...)` (call block at lines 210-218, `shell=True` at line 213).
3. `tools/command_executor.py:90-105` — `handle_call_tool`, the stdio MCP dispatch entry, forwards `arguments['commands']` / `arguments['command']` verbatim to the execution functions above: no allowlist, no sanitization.
4. `mcp_agent.config.yaml:75-80` — the default configuration registers `command-executor` (`command: python`, `args: [tools/command_executor.py]`, `PYTHONPATH: .`) with no disable switch, so the server starts with the agent by default.
5. `workflows/code_implementation_workflow.py:171-177` — `StructureGeneratorAgent` attaches the server via `server_names=["command-executor"]` (line 176); LLM-generated shell commands flow directly into the execution sink with only soft prompt-level constraints (from `prompts/code_prompts.py:751`) and no technical enforcement.

## Impact

- Arbitrary OS commands execute with the privileges of the MCP server process (RCE): file read/write, downloading and running further payloads, persistence, lateral movement.
- The capability is present in a default deployment (default config registration, no disable switch) and needs no HTTP service, LLM key, or Docker to trigger — a directly connected MCP client suffices.
- In web deployments, the unauthenticated workflow-execution API provides a remote path: an attacker can steer the LLM workflow into generating and executing attacker-shaped shell commands.

## Proof of concept

A self-contained driver demonstrates the injection end to end against a deployed runtime: it dynamically discovers the runtime, reads the package version (1.2.0), confirms the default config registration, then (1) verifies a benign command dispatched through the server's own MCP `call_tool` entry executes normally without creating artifacts, (2) invokes `execute_single_command` with `echo POC_EXECUTED > "%TEMP%\poc_marker.txt"` and shows the marker file is created by the target shell with the exact injected content, (3) repeats the injection through the batch `execute_commands` sink after cleanup, and (4) proves the standard MCP stdio protocol path by launching `tools/command_executor.py` as a real subprocess and completing `initialize` → `list_tools` → `call_tool` with the same payload. Verification result: **28 of 28 assertions passed**.

## Reproduction environment

| Item | Value |
|------|-------|
| Product version | DeepCode v1.2.0 (deployed runtime) |
| OS | Windows 10/11 (`shell=True` resolves to cmd.exe; POSIX shells behave equivalently) |
| Runtime dependencies | Python 3.13.5 venv with `mcp` 1.30.0 / mcp-agent installed (the script auto-switches to the deployment venv interpreter if the current one lacks `mcp`) |
| Key configuration | Default `mcp_agent.config.yaml` (`command-executor` registered, `PYTHONPATH: .`) |
| Network | Not required (in-process and stdio paths; no HTTP service, no LLM key, no Docker) |

Full PoC (English): [deepcode-1.2.0-command-executor-mcp-shell-command-injection-poc.py](deepcode-1.2.0-command-executor-mcp-shell-command-injection-poc.py)

## Mitigation

- Upgrade to v1.3.0 or any v2.x release, where the execution path passes an argument vector instead of a shell command string.
- On affected releases, remove or disable the `command-executor` server in `mcp_agent.config.yaml` if the code-implementation workflow is not needed.
- Run the MCP server under a low-privilege account or container with a restricted filesystem view.
- Do not expose workflow-execution APIs without authentication (see the companion missing-authentication advisory), since they provide a remote path into this tool.

## Remediation (vendor)

- Never pass caller-supplied strings to `shell=True`; parse commands into argument vectors and execute via `subprocess.run(argv, shell=False)` (as done in v1.3.0's rewritten path).
- If shell semantics are unavoidable, apply structural parsing with a strict allowlist of executables and arguments, not string matching.
- Execute MCP tools in a sandbox or low-privilege context by default, and document the trust boundary between the LLM workflow and host execution.

## References

- Release: <https://github.com/HKUDS/DeepCode/releases/tag/v1.2.0>
- Source: <https://github.com/HKUDS/DeepCode/blob/v1.2.0/tools/command_executor.py#L148-L158>
- Source: <https://github.com/HKUDS/DeepCode/blob/v1.2.0/tools/command_executor.py#L210-L218>
- Source (default registration): <https://github.com/HKUDS/DeepCode/blob/v1.2.0/mcp_agent.config.yaml#L75-L80>
- Release (fixed v1.x line): <https://github.com/HKUDS/DeepCode/releases/tag/v1.3.0>

## Disclosure timeline

- 2026-07-10 — Discovered during a source-level security audit of DeepCode v1.2.0.
- 2026-12-13 — Confirmed with a dynamic proof-of-concept against a deployed runtime, including the standard MCP stdio protocol path (28 of 28 assertions passed).
- Public issue to the vendor pending — will be filed in the HKUDS/DeepCode issue tracker; URL to be added after filing.
- CVE ID request planned via MITRE.

## Credit

Discovered and documented by Yongbo Yu ([ybyu-ieu](https://github.com/ybyu-ieu)).
