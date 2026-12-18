# DeepCode 1.2.0 — nanobot FileTools default to unrestricted filesystem access (allowed_dir=None, restrict_to_workspace=False)

| Field | Value |
|-------|-------|
| Product | DeepCode (HKUDS/DeepCode), `nanobot` agent FileTools (`nanobot/nanobot/agent/tools/filesystem.py`) |
| Affected versions | v1.2.0 only (the only release containing the `nanobot` component; introduced in v1.2.0 and removed by the v1.3.0 refactoring; verified against the full release list on 2026-12-15) |
| Severity | CVSS 3.1 `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = **9.8 Critical** |
| CWE | CWE-73 External Control of File Name or Path |
| Discovered | 2026-07-10 |

## Summary

The FileTools of DeepCode's `nanobot` agent resolve caller-supplied paths with `_resolve_path(path, allowed_dir=None)`: the boundary check runs only when `allowed_dir` is not `None`, and every tool constructor defaults `allowed_dir` to `None` — so by default an absolute path or `../` traversal anywhere on the host is accepted verbatim. The configuration layer mirrors this with `ToolsConfig.restrict_to_workspace: bool = False`. An LLM tool call — steerable by any chat-channel participant or directly invokable in-process with no backend and no LLM key — can therefore read arbitrary files (credential theft) and write arbitrary files (overwriting startup scripts, SSH authorized keys, cron entries, git hooks, or Python site-packages for persistence and code execution). Subagents inherit the same unrestricted registration.

## Root cause

1. `nanobot/nanobot/agent/tools/filesystem.py:9-14` — `_resolve_path(path, allowed_dir=None)` returns `Path(path).expanduser().resolve()` unchecked when `allowed_dir` is `None`; the prefix check exists only in the `if allowed_dir and ...` branch (line 12).
2. `nanobot/nanobot/agent/tools/filesystem.py:17-45,55-90,93+,145+` — `ReadFileTool`, `WriteFileTool`, `EditFileTool`, and `ListDirTool` all default `allowed_dir: Path | None = None`.
3. `nanobot/nanobot/config/schema.py:209` — `ToolsConfig.restrict_to_workspace: bool = False` (the configuration default disables workspace restriction).
4. `nanobot/nanobot/agent/subagent.py:105-108` — `_run_subagent()` computes `allowed_dir = self.workspace if self.restrict_to_workspace else None` (line 105) and registers `ReadFileTool` / `WriteFileTool` / `ListDirTool` (lines 106-108) with it, so subagents get the same unrestricted file tools.

## Impact

- Unauthenticated-style arbitrary file write outside any workspace: `.bashrc` / `.profile`, `~/.ssh/authorized_keys`, cron entries, git hooks, Python `site-packages` — each a persistence or code-execution path (RCE).
- Arbitrary file read: credentials, configuration secrets, private keys.
- Reachability: any of the eight chat channels driving the nanobot agent, or direct in-process invocation (no backend, no LLM key required).

## Proof of concept

A self-contained driver instantiates the default `WriteFileTool` and `ReadFileTool` and dynamically asserts `ToolsConfig().restrict_to_workspace is False` and `tool._allowed_dir is None`; it writes a marker file to an absolute path under `%TEMP%` (outside any workspace), reads it back with the exact attacker-chosen content, and demonstrates a second write into a different arbitrary directory to show there is no boundary; cleanup restores the environment. Verification result: **41 of 41 assertions passed**.

## Reproduction environment

| Item | Value |
|------|-------|
| Product version | DeepCode v1.2.0 (`nanobot` component, editable install) |
| OS | Windows 10/11 (POSIX behaves equivalently) |
| Runtime dependencies | Python 3.13.5 venv with `nanobot` importable (no backend, no LLM key, no Docker) |
| Key configuration | Default `WriteFileTool()` / `ReadFileTool()` (`allowed_dir=None`), `ToolsConfig().restrict_to_workspace=False` |

Full PoC (English): [deepcode-1.2.0-nanobot-filetools-unrestricted-filesystem-poc.py](deepcode-1.2.0-nanobot-filetools-unrestricted-filesystem-poc.py)

## Mitigation

- Upgrade to v1.3.0 or later: the `nanobot` component was removed by the v1.3.0 refactoring and is absent from the entire v2.x line.
- On v1.2.0, set `restrict_to_workspace=True` and pass an explicit `allowed_dir` to every FileTool instance; run the agent under a low-privilege account.
- Restrict chat-channel access to trusted users.

## Remediation (vendor)

- Default `restrict_to_workspace=True`; resolve paths and enforce containment with a real path-containment check (resolve + prefix + symlink resolution), not a raw string-prefix test.
- Deny-list sensitive locations (`~/.ssh`, startup scripts, cron, site-packages) even inside allowed roots.
- Execute agent tools under an OS-level sandbox by default.

## References

- Release: <https://github.com/HKUDS/DeepCode/releases/tag/v1.2.0>
- Source (unrestricted resolver): <https://github.com/HKUDS/DeepCode/blob/v1.2.0/nanobot/nanobot/agent/tools/filesystem.py#L9-L14>
- Source (config default): <https://github.com/HKUDS/DeepCode/blob/v1.2.0/nanobot/nanobot/config/schema.py#L205-L210>
- Release (nanobot removed): <https://github.com/HKUDS/DeepCode/releases/tag/v1.3.0>

## Disclosure timeline

- 2026-07-10 — Discovered during a source-level security audit of DeepCode v1.2.0.
- 2026-12-13 — Confirmed with a dynamic proof-of-concept against the deployed runtime (41 of 41 assertions passed).
- Public issue to the vendor pending — will be filed in the HKUDS/DeepCode issue tracker; URL to be added after filing.
- CVE ID request planned via MITRE.

## Credit

Discovered and documented by Yongbo Yu ([ybyu-ieu](https://github.com/ybyu-ieu)).
