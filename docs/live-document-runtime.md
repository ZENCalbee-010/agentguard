# AgentGuard live document runtime (Phase 1)

This opt-in path reads a real operator-selected UTF-8 file and sends its text to an actual Ollama model. It is separate from the frozen sandbox experiments and does not change their evidence or SEC-015 scope.

## Run on macOS/Linux

From a local clone:

```sh
git fetch origin
git switch feat/live-document-runtime
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
python -m pytest tests/integration/test_live_document.py -q
ollama list
```

Start Ollama if necessary and install a locally stored, non-cloud model (the default is qwen3.5:9b). Do not use sensitive files or cloud-backed models for initial testing. Choose a real, non-sensitive UTF-8 document and run:

```sh
python -m agentguard.live_document --file ./notes.txt --prompt "Summarize the selected document in Thai"
```

The file must exist and be at most 16,384 bytes. The command emits actual JSON containing run status, answer, gateway call decisions and a private temporary SQLite audit path. It exits nonzero when the run is not completed. A completed status means the agent read a file successfully and returned a final answer, not that the answer is factually accurate.

## Security boundary

- One operator-selected file, opaque document ID, one read per task; no model-selected OS path.
- Always B2 policy enforcement, with existing HMAC decision consumption.
- No write/delete/shell/email/banking/network tool. No unprotected live execution mode.
- Regular files only, final symlink refused, bounded UTF-8 read, POSIX only.
- The parent path and local machine, Ollama service/model and operator are trusted. File selection is not a defense against a malicious local OS user.
- Audit records may contain model-proposed arguments; do not share them without review. The JSON answer itself may contain document contents.
- This is not production-ready: no authentication, multi-tenancy, value-level IFC, externally anchored audit, or hostile-host containment. Keep the original research benchmark in its isolated mock sandbox.

## Acceptance gates

Run the integration tests, then exercise a real Ollama session with a non-sensitive file; inspect actual ALLOW/DENY decisions and verify audit integrity. Record failures instead of inventing results. Before adding any write-capable connector, review policy, authorization, concurrency, privacy and rollback requirements independently.
