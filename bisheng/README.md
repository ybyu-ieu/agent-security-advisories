# BiSheng (dataelement/bisheng) security advisories

Advisories for the BiSheng platform ([dataelement/bisheng](https://github.com/dataelement/bisheng)). All findings were verified against version v2.6.0-fix2 (commit `09b9b4d8`, GitHub Release 2026-08-11) and reported privately to the vendor through GitHub Security Advisories before publication. As of 2026-12-08, no substantive response had been received; the later waves' 10-business-day windows run to 2026-12-11. CVE assignment is being requested through VulDB. No patched release is available on the 2.6.x line at the time of writing; for the hard-coded gateway HMAC secret advisory, the fix first shipped in v3.0.0. Each advisory is accompanied by an English proof-of-concept script in the same directory.

| Advisory | CWE | CVSS v3.1 | Affected versions |
|----------|:---:|:---------:|-------------------|
| [Hard-coded default JWT signing key allows administrator impersonation](bisheng-2.6.0-fix2-jwt-hardcoded-default-secret.md) | CWE-321 | 9.8 Critical | 2.6.0-fix2 (2.6.x line unfixed; fixed in 3.0.0+) |
| [Hard-coded gateway HMAC secret allows login-sync JWT forgery](bisheng-2.6.0-fix2-gateway-hmac-default-secret.md) | CWE-798 | 9.1 Critical | 2.6.0-fix2 (2.6.x line unfixed; fixed in 3.0.0+) |
| [Unauthenticated Redis and pickle deserialization lead to backend RCE](bisheng-2.6.0-fix2-redis-pickle-deserialization.md) | CWE-502 | 8.8 High | 2.6.0-fix2 |
| [Unauthenticated workflow override leads to worker RCE](bisheng-2.6.0-fix2-workflow-invoke-override.md) | CWE-306 | 8.1 High | 2.6.0-fix2 |
| [Missing authentication on /api/v2 executes requests as root](bisheng-2.6.0-fix2-v2-openapi-no-auth.md) | CWE-306 | 9.1 Critical | 2.6.0-fix2 |
| [run_once CodeNode executes arbitrary Python](bisheng-2.6.0-fix2-run-once-codenode.md) | CWE-94 | 8.8 High | 2.6.0-fix2 |
| [MCP stdio command execution bypasses enable_stdio](bisheng-2.6.0-fix2-mcp-stdio-command.md) | CWE-78 | 8.8 High | 2.6.0-fix2 |
| [Knowledge batch-download filename traversal allows arbitrary write](bisheng-2.6.0-fix2-knowledge-filename-traversal.md) | CWE-22 | 8.8 High | 2.6.0-fix2 |
| [LLM-driven code interpreter executes on the host](bisheng-2.6.0-fix2-llm-code-interpreter.md) | CWE-94 | 8.8 High | 2.6.0-fix2 |
| [Unauthenticated /api/v2/filelib SSRF](bisheng-2.6.0-fix2-v2-filelib-ssrf.md) | CWE-918 | 8.6 High | 2.6.0-fix2 |
| [Unauthenticated report callback SSRF and object overwrite](bisheng-2.6.0-fix2-report-callback-ssrf.md) | CWE-918 | 8.2 High | 2.6.0-fix2 |
| [Calculator preset eval of LLM output](bisheng-2.6.0-fix2-calculator-preset-eval.md) | CWE-95 | 7.5 High | 2.6.0-fix2 |
| [Unauthenticated /api/v1/qa/chunk leaks cross-user recall data](bisheng-2.6.0-fix2-qa-chunk-cross-user-leak.md) | CWE-306 | 7.5 High | 2.6.0-fix2 |
| [file_download local path traversal allows arbitrary file read](bisheng-2.6.0-fix2-file-download-local-path.md) | CWE-22 | 6.5 Medium | 2.6.0-fix2 |
| [RAG retrieval ACL bypass via client-declared user identity (user_id)](bisheng-2.6.0-fix2-rag-kb-acl-bypass.md) | CWE-639 | 7.5 High | 2.6.0-fix2 |
| [Knowledge-space order_field SQL injection](bisheng-2.6.0-fix2-knowledge-order-field-sqli.md) | CWE-89 | 7.7 High | 2.6.0-fix2 |
| [Linsight file download IDOR](bisheng-2.6.0-fix2-linsight-object-idor.md) | CWE-639 | 6.5 Medium | 2.6.0-fix2 |
| [Knowledge file_bbox IDOR](bisheng-2.6.0-fix2-file-bbox-idor.md) | CWE-862 | 6.5 Medium | 2.6.0-fix2 |

## Severity summary

3 Critical (9.8, 9.1, 9.1), 12 High (8.8, 8.8, 8.8, 8.8, 8.8, 8.6, 8.2, 8.1, 7.7, 7.5, 7.5, 7.5), 3 Medium (6.5, 6.5, 6.5). All vectors use CVSS v3.1; individual advisories document the primary vector and any alternate-scoring rationale.

## Credit

Discovered and documented by Yongbo Yu ([ybyu-ieu](https://github.com/ybyu-ieu)).
