# AgentGuard local web pilot

This is a usability extension to the existing B2 live document runtime, not a new research benchmark or public SaaS. The original sandbox evidence is unchanged.

## Run on macOS/Linux

From the existing local project with the successful live runtime tests, copy
`src/agentguard/web_local.py` from this branch into the same path in the existing
project. Alternatively, clone this branch into a separate directory, preserving
your existing work. Install dependencies as documented in live-document-runtime.md.

Start the local Ollama app and make sure `ollama list` includes the locally stored
`qwen3.5:2b` model. Then, from the project root:

```sh
PYTHONPATH="$PWD/src" .venv/bin/python -m agentguard.web_local
```

Open http://127.0.0.1:8765 in a browser on the same machine. Select a non-sensitive
UTF-8 TXT, Markdown or CSV file (1–16384 bytes), enter a question, and submit.
The interface shows the actual answer, B2 tool decisions, reasons, execution status
and audit integrity. Stop the server with Ctrl+C. If the port is already in use,
run the same command with `--port 8766` and open the printed address.

## Boundaries and privacy

- Loopback only, single operator, sequential requests; no account system.
- A request is a separate task with a private temporary upload directory. The
  server deletes that directory after processing. The client cannot choose a
  host path, override the model or disable B2 policy.
- The document is sent to the local server and local Ollama model. Use a trusted
  locally stored model. The original runtime retains private temporary SQLite
  audit files, potentially containing model-proposed arguments; review retention
  and privacy before use. No browser endpoint exposes those files or their paths.
- Request validation, bounded UTF-8 input and HTTP body, Host/Origin/token checks,
  no cross-origin access, no external UI resources, CSP and text-only rendering.
  These do not establish isolation from malicious local software or hostile users
  on the same OS account.
- ALLOW/DENY is authorization, not semantic threat classification. Answer accuracy,
  resistance to content-level manipulation and data leakage are not guaranteed.
- No write/delete/shell/email tool, public listener, remote Ollama connection,
  multi-tenancy, production authentication, TLS, or comprehensive DoS defense.
  Do not expose this server via tunneling, public proxies or network forwarding.
- Before distributing the inherited project, verify the original author's license
  or obtain permission and retain attribution. Do not assume a public repo grants
  redistribution rights.

## Acceptance checks

```sh
PYTHONPATH="$PWD/src" .venv/bin/python -m pytest tests/integration/test_live_document.py tests/integration/test_web_local.py -v
```

If using a manually assembled project where test_live_document.py is directly
under tests/, adjust that one path. Copy test_web_local.py from this branch into
tests/integration/ first. The new HTTP tests use a stub only for the HTTP contract
and upload-cleanup assertion; they do not prove inference or model security.
Then use the browser with the previously tested normal and adversarial documents
and record the actual results with local Ollama. A denial after a first read may
be MAX_CALLS_EXCEEDED rather than detection of malicious content.

## Next deployment gate (not implemented)

For other people to access a shared server, build authenticated sessions and
per-user ownership, tenant isolation, HTTPS, per-user quotas, bounded inference
queue and time limits, audit redaction and retention, and operational monitoring.
Verify with concurrency, cross-user access, authorization and abuse tests.
This local pilot must not be deployed as that shared service.
