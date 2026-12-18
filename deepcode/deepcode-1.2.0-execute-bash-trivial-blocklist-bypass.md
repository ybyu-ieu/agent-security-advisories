# DeepCode 1.2.0 — execute_bash tool gated by a trivial five-entry blocklist before a shell=True execution

| Field | Value |
|-------|-------|
| Product | DeepCode (HKUDS/DeepCode), `code-implementation` MCP server (`tools/code_implementation_server.py`, `execute_bash` tool) |
| Affected versions | v1.0.0 through v1.2.0 (v1.2.0 verified by dynamic testing; v1.0.0 contains the same blocklist-plus-`shell=True` pattern; reworked from v1.3.0, which moved execution behind an argument-vector sandbox wrapper; v2.5.0 replaced the substring blocklist with token-based screening) |
| Severity | CVSS 3.1 `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = **9.8 Critical** |
| CWE | CWE-78 OS Command Injection / CWE-184 Incomplete List of Disallowed Inputs |
| Discovered | 2026-07-10 |

## Summary

The `execute_bash` tool of DeepCode's `code-implementation` MCP server screens commands against a blocklist of exactly five substrings — `["rm -rf", "sudo", "chmod 777", "mkfs", "dd if="]` — matched as lower-cased substrings, and then executes the raw command via `subprocess.run(command, shell=True)`. The screen stops only the literal spellings on the list: commands with equivalent destructive effect (`rm -r`, `rd /s /q`, `del /f`), arbitrary code execution (`python -c`), remote payload execution (`curl ... | sh`), and any command carrying shell metacharacters (`>`, `|`, `&`) all pass straight through to the system shell. Any entity able to invoke the MCP tool — an LLM agent, a prompt-injection-driven workflow, or a directly connected MCP client (no LLM key required) — can therefore execute arbitrary operating-system commands. The server ships registered in the default `mcp_agent.config.yaml`.

## Root cause

1. `tools/code_implementation_server.py:767-865` — `execute_bash(command, timeout)`:
   - lines 780-781: the entire "safety check" is a five-entry list, `dangerous_commands = ["rm -rf", "sudo", "chmod 777", "mkfs", "dd if="]`, matched with `any(dangerous in command.lower() ...)` — a substring test that misses alternate spellings, equivalent commands, and every shell metacharacter;
   - lines 796-804: on pass-through, `subprocess.run(command, shell=True, cwd=WORKSPACE_DIR, capture_output=True, ...)` executes the raw string in the system shell (cmd.exe on Windows) with no further validation.
2. `mcp_agent.config.yaml:59-67` — the `code-implementation` server is registered in the default configuration (`command: python`, `args: [tools/code_implementation_server.py]`, `PYTHONPATH: .`), so the tool is available as soon as the agent starts.
3. Bypass classes confirmed during testing: equivalent destructive commands (`rd /s /q` on Windows), interpreter invocation (`python -c`), remote payload execution (`curl | sh`), and shell redirection/injection (`echo ... > file`, pipes) — none are on the list.

## Impact

- Arbitrary OS command execution (RCE) with the MCP server process privileges: the blocklist provides no meaningful boundary because destructive intent can be expressed in infinitely many spellings outside the five entries.
- Combined with the companion missing-authentication advisory, a network-reachable attacker can drive the unauthenticated workflow API toward this tool and reach host command execution.
- Destructive operations bypassing the screen (recursive deletion via `rd /s /q`, `del /f`, etc.) are demonstrably not blocked.

## Proof of concept

A self-contained driver demonstrates both that the screen exists and that it fails: (1) baseline — `execute_bash("rm -rf test")` returns the blocked error response, proving the filter is active; (2) bypass with an equivalent command — a `poc_dir` tree is created under `%TEMP%` and `execute_bash("rd /s /q \"%TEMP%\\poc_dir\"")` deletes it, since neither `rd` nor `rmdir` appears on the list; (3) shell injection — `echo POC_EXECUTED > "%TEMP%\\poc_marker.txt"` passes the screen and the marker file is created by the target shell with the exact injected content; (4) cleanup restores the environment. Verification result: **35 of 35 assertions passed**.

## Reproduction environment

| Item | Value |
|------|-------|
| Product version | DeepCode v1.2.0 (deployed runtime) |
| OS | Windows 10/11 (`shell=True` resolves to cmd.exe) |
| Runtime dependencies | Python 3.13.5 venv with `mcp` installed (script auto-discovers the deployment venv interpreter) |
| Key configuration | Default `mcp_agent.config.yaml` (`code-implementation` registered) |
| Network | Not required for direct exploitation (in-process MCP tool invocation; no HTTP service, no LLM key, no Docker) |

Full PoC (English): [deepcode-1.2.0-execute-bash-trivial-blocklist-bypass-poc.py](deepcode-1.2.0-execute-bash-trivial-blocklist-bypass-poc.py)

## Mitigation

- Upgrade: release 1.3.0 moved execution behind a sandbox wrapper that passes an argument vector, and release 2.5.0 replaced the substring blocklist with token-based screening plus a workspace write-fence; both materially reduce this exposure.
- On affected releases, disable the `code-implementation` server in `mcp_agent.config.yaml` if paper-to-code reproduction is not needed.
- Run the MCP server under a low-privilege account or container with a restricted filesystem view.
- Do not expose workflow-execution APIs without authentication (companion advisory), which provide a remote path into this tool.

## Remediation (vendor)

- Replace substring blocklists with structural command screening (tokenize the command and match on argv, as done in the current 2.x `screen_command`), and treat any screening layer as defense-in-depth only — never the security boundary.
- Execute commands without a shell (`shell=False`, argument vectors) inside a real sandbox with a write fence; degrade closed, not open, when no sandbox backend is available.
- Apply the same treatment to `execute_python` (interpreter-level sandboxing rather than bare `sys.executable` execution).

## References

- Release: <https://github.com/HKUDS/DeepCode/releases/tag/v1.2.0>
- Source (blocklist): <https://github.com/HKUDS/DeepCode/blob/v1.2.0/tools/code_implementation_server.py#L780-L781>
- Source (shell=True sink): <https://github.com/HKUDS/DeepCode/blob/v1.2.0/tools/code_implementation_server.py#L796-L804>
- Source (default registration): <https://github.com/HKUDS/DeepCode/blob/v1.2.0/mcp_agent.config.yaml#L59-L67>
- Release (first release with the reworked execution path): <https://github.com/HKUDS/DeepCode/releases/tag/v1.3.0>

## Disclosure timeline

- 2026-07-10 — Discovered during a source-level security audit of DeepCode v1.2.0.
- 2026-12-13 — Confirmed with a dynamic proof-of-concept against a deployed runtime (35 of 35 assertions passed).
- Public issue to the vendor pending — will be filed in the HKUDS/DeepCode issue tracker; URL to be added after filing.
- CVE ID request planned via MITRE.

## Credit

Discovered and documented by Yongbo Yu ([ybyu-ieu](https://github.com/ybyu-ieu)).
