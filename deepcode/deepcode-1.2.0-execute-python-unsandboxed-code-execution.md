# DeepCode 1.2.0 — execute_python tool runs arbitrary LLM-supplied code with the interpreter process and no sandbox

| Field | Value |
|-------|-------|
| Product | DeepCode (HKUDS/DeepCode), `code-implementation` MCP server (`tools/code_implementation_server.py`, `execute_python` tool) |
| Affected versions | v1.0.0 through v1.2.0 (bare execution: no sandbox, no import restriction, no resource limit; v1.2.0 verified by dynamic testing; from v1.3.0 execution is wrapped in a sandbox wrapper that degrades to a bare run when no sandbox backend is available) |
| Severity | CVSS 3.1 `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = **9.8 Critical** (the tool takes Python source rather than a raw shell string, but `os.system` or the `subprocess` module inside a payload restores full shell capability, so the formula score for the vector is recorded) |
| CWE | CWE-94 Improper Control of Generation of Code ('Code Injection') |
| Discovered | 2026-07-10 |

## Summary

The `execute_python` tool of DeepCode's `code-implementation` MCP server writes caller-supplied Python code verbatim to a temporary file and runs it with `[sys.executable, temp_file]` under `subprocess.run` — with no sandbox, no import restrictions, and no resource limits. The supplied code runs with the full privileges of the server process; a single `os.system(...)` or `import subprocess` inside the payload restores arbitrary shell command execution, and the tool returns stdout, giving the caller a read/write/exec channel over the host. Any entity able to invoke the MCP tool — an LLM agent, a prompt-injection-driven workflow, or a directly connected MCP client (no LLM key required) — can supply the payload. The server ships registered in the default `mcp_agent.config.yaml`.

## Root cause

1. `tools/code_implementation_server.py:687-759` — `execute_python(code, timeout)`:
   - lines 700-704: the `code` argument is written verbatim into a temporary `.py` file;
   - lines 711-719: `subprocess.run([sys.executable, temp_file], cwd=WORKSPACE_DIR, capture_output=True, ...)` executes it with the interpreter's full privileges — no sandbox, no import restriction, no seccomp/resource limits, no user separation.
2. `mcp_agent.config.yaml:59-67` — the `code-implementation` server is registered in the default configuration, so the tool is available as soon as the agent starts.
3. `ensure_workspace_exists()` / `WORKSPACE_DIR = Path.cwd() / "generate_code"` — the working directory is a plain project subdirectory, not a security boundary; nothing prevents the payload from operating outside it (e.g. via `os.environ["TEMP"]` or absolute paths).

## Impact

- Arbitrary Python code executes with the server process privileges: read arbitrary files, write anywhere the account can write, and — via `os.system` / `subprocess` — full shell command execution (RCE).
- The tool returns the payload's stdout, giving the caller a direct output channel for exfiltration.
- Combined with the companion missing-authentication advisory, a network-reachable attacker can drive the unauthenticated workflow API toward this tool.

## Proof of concept

A self-contained driver demonstrates arbitrary code execution through the MCP tool: the payload both writes a marker file via Python (`open(...).write("POC_EXECUTED")` targeting `%TEMP%`) and invokes `os.system("echo SHELL_OK >> %TEMP%\\poc_shell.txt")`, proving shell capability is restored from inside the "Python execution" tool. The tool response reports `status == "success"` with the probe's stdout, and both artifacts on disk are created by the executed payload (not by the driver), with content verified. Verification result: **30 of 30 assertions passed**.

## Reproduction environment

| Item | Value |
|------|-------|
| Product version | DeepCode v1.2.0 (deployed runtime) |
| OS | Windows 10/11 (`os.system` resolves to cmd.exe) |
| Runtime dependencies | Python 3.13.5 venv with `mcp` installed (script auto-discovers the deployment venv interpreter) |
| Key configuration | Default `mcp_agent.config.yaml` (`code-implementation` registered) |
| Network | Not required for direct exploitation (in-process MCP tool invocation) |

Full PoC (English): [deepcode-1.2.0-execute-python-unsandboxed-code-execution-poc.py](deepcode-1.2.0-execute-python-unsandboxed-code-execution-poc.py)

## Mitigation

- Upgrade: release 1.3.0 wraps execution in a sandbox wrapper (`build_exec_command`) with a workspace write fence — noting it degrades to a bare run when no sandbox backend is available, so verify a backend is active.
- On affected releases, disable the `code-implementation` server in `mcp_agent.config.yaml` if paper-to-code reproduction is not needed.
- Run the MCP server under a dedicated low-privilege account with a restricted filesystem view.
- Do not expose workflow-execution APIs without authentication (companion advisory).

## Remediation (vendor)

- Execute untrusted code in a real isolation boundary (container, seccomp, or an OS-level sandbox) rather than the host interpreter; degrade closed when no sandbox backend is available.
- Restrict imports and syscalls, and cap CPU/memory/time.
- Consider an allowlist-based or human-approval flow for code execution tools driven by LLM output.

## References

- Release: <https://github.com/HKUDS/DeepCode/releases/tag/v1.2.0>
- Source (temp-file write + bare execution): <https://github.com/HKUDS/DeepCode/blob/v1.2.0/tools/code_implementation_server.py#L700-L719>
- Source (default registration): <https://github.com/HKUDS/DeepCode/blob/v1.2.0/mcp_agent.config.yaml#L59-L67>
- Release (first release with the sandbox wrapper): <https://github.com/HKUDS/DeepCode/releases/tag/v1.3.0>

## Disclosure timeline

- 2026-07-10 — Discovered during a source-level security audit of DeepCode v1.2.0.
- 2026-12-13 — Confirmed with a dynamic proof-of-concept against a deployed runtime (30 of 30 assertions passed).
- Public issue to the vendor pending — will be filed in the HKUDS/DeepCode issue tracker; URL to be added after filing.
- CVE ID request planned via MITRE.

## Credit

Discovered and documented by Yongbo Yu ([ybyu-ieu](https://github.com/ybyu-ieu)).
