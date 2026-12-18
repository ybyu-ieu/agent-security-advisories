# DeepCode 1.2.0 — nanobot ExecTool ships an eight-pattern deny list in front of an unrestricted shell with workspace restriction disabled

| Field | Value |
|-------|-------|
| Product | DeepCode (HKUDS/DeepCode), `nanobot` agent ExecTool (`nanobot/nanobot/agent/tools/shell.py`) |
| Affected versions | v1.2.0 only (the only release containing the `nanobot` component; introduced in v1.2.0 and removed by the v1.3.0 refactoring; verified against the full release list on 2026-12-15) |
| Severity | CVSS 3.1 `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = **9.8 Critical** (the network vector reflects the agent's chat-channel entry points; an in-process tool invocation suffices for direct exploitation) |
| CWE | CWE-78 OS Command Injection / CWE-184 Incomplete List of Disallowed Inputs |
| Discovered | 2026-07-10 |

## Summary

The ExecTool of DeepCode's `nanobot` agent guards shell commands with a deny list of exactly eight regular expressions and then executes the command with `asyncio.create_subprocess_shell`, with `restrict_to_workspace` defaulting to `False`. The eight patterns cover only literal destructive spellings (`rm -rf`, `del /f`, `format`/`mkfs`/`diskpart`, `dd if=`, raw disk writes, shutdown, fork bombs); equivalent or additional dangerous operations — `rd /s /q`, `curl ... | sh`, `python -c`, `node -e`, `bash -c`, `whoami`, environment manipulation — pass straight through to the system shell, and with workspace restriction disabled the command can touch any path on the host. Any entity that can drive the agent's tool calls — a chat-channel participant on any of the eight supported channels, or a direct in-process caller (no backend, no LLM key required) — can supply the command. Subagents inherit the same ExecTool configuration, so delegation does not reduce the exposure.

## Root cause

1. `nanobot/nanobot/agent/tools/shell.py:19-36` — `ExecTool.__init__` defaults `restrict_to_workspace: bool = False` (line 21, stored at line 36) and builds `deny_patterns` (line 25) from a fixed list of eight regexes covering only a handful of destructive spellings.
2. `nanobot/nanobot/agent/tools/shell.py:60-79` — `execute()` runs `_guard_command()` (line 62) and then `asyncio.create_subprocess_shell(command, ...)` (line 67), handing the raw command string to the system shell (cmd.exe on Windows).
3. `nanobot/nanobot/agent/tools/shell.py:105-135` — `_guard_command()` applies the eight deny patterns (line 110); the workspace path check exists only when `restrict_to_workspace=True` (line 118), which is not the default.
4. `nanobot/nanobot/agent/subagent.py:109-114` — spawned subagents register an ExecTool with `restrict_to_workspace=self.restrict_to_workspace`, inheriting the disabled restriction.
5. Bypass classes confirmed during testing: `rd /s /q` (Windows recursive delete), remote payload execution, interpreter invocation (`python -c`, `node -e`), and shell metacharacters (`>`, `|`, `&`) — none match the eight patterns.

## Impact

- Arbitrary OS command execution (RCE) with the agent process privileges; the deny list provides no meaningful boundary.
- With `restrict_to_workspace=False` (the default), commands can read or write any path on the host, not just the workspace.
- Reachability: the nanobot agent is wired to eight chat channels (Feishu and others) plus subagent delegation, so a chat participant can steer the LLM tool call; direct in-process invocation requires nothing but the package.

## Proof of concept

A self-contained driver instantiates the default ExecTool and proves both the screen and its failure: it dynamically asserts `len(tool.deny_patterns) == 8` and `tool.restrict_to_workspace is False`; the baseline `rm -rf` command is blocked by the safety guard (proving the screen is active); the equivalent Windows recursive delete `rd /s /q` deletes a test directory created by the driver (not on the deny list); and `echo POC_EXECUTED > "%TEMP%\poc_marker.txt"` writes the marker outside any workspace with the exact injected content; cleanup restores the environment. Verification result: **29 of 29 assertions passed**.

## Reproduction environment

| Item | Value |
|------|-------|
| Product version | DeepCode v1.2.0 (`nanobot` component, editable install) |
| OS | Windows 10/11 (`create_subprocess_shell` resolves to cmd.exe) |
| Runtime dependencies | Python 3.13.5 venv with `nanobot` importable (no backend, no LLM key, no Docker) |
| Key configuration | Default `ExecTool()` (`restrict_to_workspace=False`, 8 deny patterns) |

Full PoC (English): [deepcode-1.2.0-nanobot-exectool-deny-list-bypass-poc.py](deepcode-1.2.0-nanobot-exectool-deny-list-bypass-poc.py)

## Mitigation

- Upgrade to v1.3.0 or later: the `nanobot` component was removed by the v1.3.0 refactoring and is absent from the entire v2.x line.
- On v1.2.0, set `restrict_to_workspace=True` in the nanobot tool configuration and run the agent under a low-privilege account.
- Restrict chat-channel access to trusted users; treat agent tool calls as untrusted input.

## Remediation (vendor)

- Default `restrict_to_workspace=True` and enforce it; require an explicit opt-out with a warning.
- Replace deny-list screening with argument-vector execution (no shell) and structural screening as defense-in-depth only; dangerous operations require human confirmation.
- Execute agent tools in an OS-level sandbox by default.

## References

- Release: <https://github.com/HKUDS/DeepCode/releases/tag/v1.2.0>
- Source (defaults): <https://github.com/HKUDS/DeepCode/blob/v1.2.0/nanobot/nanobot/agent/tools/shell.py#L19-L36>
- Source (shell execution + guard): <https://github.com/HKUDS/DeepCode/blob/v1.2.0/nanobot/nanobot/agent/tools/shell.py#L60-L79>
- Source (subagent inheritance): <https://github.com/HKUDS/DeepCode/blob/v1.2.0/nanobot/nanobot/agent/subagent.py#L109-L114>
- Release (nanobot removed): <https://github.com/HKUDS/DeepCode/releases/tag/v1.3.0>

## Disclosure timeline

- 2026-07-10 — Discovered during a source-level security audit of DeepCode v1.2.0.
- 2026-12-13 — Confirmed with a dynamic proof-of-concept against the deployed runtime (29 of 29 assertions passed).
- Public issue to the vendor pending — will be filed in the HKUDS/DeepCode issue tracker; URL to be added after filing.
- CVE ID request planned via MITRE.

## Credit

Discovered and documented by Yongbo Yu ([ybyu-ieu](https://github.com/ybyu-ieu)).
