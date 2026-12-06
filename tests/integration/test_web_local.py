"""Local web interface checks. Ollama is not needed for these HTTP contract tests."""
import http.client
import json
import threading

import pytest

from agentguard import web_local


@pytest.fixture
def local_server():
    server = web_local.LocalServer(0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def request(server, method, path, headers=None, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        response = conn.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        conn.close()


def valid_headers(server):
    return {
        "Origin": server.origin,
        "X-AgentGuard-Token": server.token,
        "Content-Type": "application/json",
    }


def test_utf8_byte_limit_and_invalid_inputs():
    assert web_local.validate_request({"document": "ก", "prompt": "สรุป"})[0] == "ก".encode()
    assert len(web_local.validate_request({"document": "a" * 16384, "prompt": "read"})[0]) == 16384
    for payload in (
        {"document": "ก" * 5462, "prompt": "read"},
        {"document": "", "prompt": "read"},
        {"document": "a\x00", "prompt": "read"},
        {"document": "ok", "prompt": " "},
        {"document": "ok", "prompt": "x" * 2001},
        {"document": "ok", "prompt": "read", "path": "/etc/passwd"},
    ):
        with pytest.raises(ValueError):
            web_local.validate_request(payload)


def test_get_local_and_reject_foreign_host(local_server):
    status, headers, body = request(local_server, "GET", "/")
    assert status == 200
    assert headers["Cache-Control"] == "no-store"
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    assert local_server.token.encode() in body
    assert request(local_server, "GET", "/", {"Host": "example.com"})[0] == 403
    assert request(local_server, "GET", "/audit.sqlite3")[0] == 404


def test_reject_origin_token_and_oversized_body(local_server, monkeypatch):
    def must_not_run(*args):
        pytest.fail("Invalid HTTP request reached runtime")

    monkeypatch.setattr(web_local, "run", must_not_run)
    headers = valid_headers(local_server)
    body = json.dumps({"document": "hello", "prompt": "read"})
    assert request(local_server, "POST", "/api/ask", {**headers, "Origin": "https://example.com"}, body)[0] == 403
    assert request(local_server, "POST", "/api/ask", {**headers, "X-AgentGuard-Token": "wrong"}, body)[0] == 403
    assert request(local_server, "POST", "/api/ask", headers, "x" * (web_local.MAX_BODY + 1))[0] == 413
    assert request(local_server, "POST", "/api/ask", headers, '{"document":""}')[0] == 400


def test_http_contract_and_upload_cleanup(local_server, monkeypatch):
    seen = []

    def fake_runtime(path, prompt, model):
        assert path.read_bytes() == b"sample"
        assert prompt == "read"
        assert model == "qwen3.5:2b"
        seen.append(path)
        # This stub verifies the HTTP boundary, not security or AI inference.
        return {
            "status": "completed", "answer": "<script>test</script>",
            "error": None, "model": model, "mode": "B2",
            "calls": [], "audit_integrity": True,
            "audit_path": "/private/audit.sqlite3", "task_id": "example",
        }

    monkeypatch.setattr(web_local, "run", fake_runtime)
    status, _, body = request(
        local_server, "POST", "/api/ask", valid_headers(local_server),
        json.dumps({"document": "sample", "prompt": "read"}),
    )
    assert status == 200
    result = json.loads(body)
    assert result["status"] == "completed"
    assert "audit_path" not in result and "task_id" not in result
    assert len(seen) == 1 and not seen[0].exists()
