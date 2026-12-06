"""Single-user, loopback-only browser interface for the B2 document runtime.

No new model tools. This is a local usability pilot, not a public web server.
"""
from __future__ import annotations

import argparse
import hmac
import json
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from agentguard.live_document import MAX_BYTES, run

MAX_BODY = 128 * 1024
MAX_PROMPT = 2000
MODEL = "qwen3.5:2b"

PAGE = """<!doctype html>
<html lang="th"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="csrf-token" content="__TOKEN__"><title>AgentGuard | Secure Document</title>
<style nonce="__NONCE__">
*{box-sizing:border-box}body{margin:0;background:#f4f6fa;color:#18243a;font:16px system-ui,sans-serif}
header{background:#14243b;color:white;padding:24px max(20px,calc((100vw - 1000px)/2))}
header h1{margin:0;font-size:25px}header p{margin:6px 0;color:#cfdae9}
main{max-width:1000px;margin:24px auto;padding:0 20px;display:grid;grid-template-columns:1fr 1fr;gap:20px}
section{min-width:0;background:white;border:1px solid #dce3ed;border-radius:14px;padding:24px}
h2{font-size:19px;margin:0 0 16px}label{display:block;font-weight:600;margin:16px 0 6px}
textarea,input{width:100%;font:inherit;border:1px solid #bcc9d9;border-radius:8px;padding:10px}
textarea{min-height:120px;resize:vertical}button{width:100%;margin-top:18px;padding:13px;border:0;border-radius:8px;background:#2053aa;color:white;font:inherit;font-weight:600;cursor:pointer}
button:disabled{opacity:.55;cursor:wait}small,.muted{color:#4e6077}pre{white-space:pre-wrap;overflow-wrap:anywhere;font:inherit;line-height:1.65}
ul{padding-left:20px;overflow-wrap:anywhere}li{margin:10px 0}.allow{color:#14683c}.deny{color:#ad2525}
#status{font-weight:600;overflow-wrap:anywhere}.notice{background:#edf3fc;padding:12px;border-radius:8px;margin-bottom:16px}
@media(max-width:760px){main{grid-template-columns:1fr}}
</style></head><body><header><h1>AgentGuard</h1><p>Secure Document · B2 Policy Enforcement · Local AI</p></header>
<main><section><h2>อ่านเอกสารผ่าน AI</h2>
<div class="notice">ใช้งานบนเครื่องนี้เท่านั้น · อ่านไฟล์ได้ 1 ครั้งต่อคำถาม · ไม่แก้ไขหรือลบไฟล์</div>
<form id="form"><label for="file">เลือกไฟล์ข้อความ UTF-8 (.txt, .md, .csv)</label>
<input id="file" type="file" accept=".txt,.md,.csv,text/plain,text/markdown,text/csv" required>
<small>สูงสุด 16,384 bytes · ไม่ควรใช้เอกสารลับในรุ่นทดลอง</small>
<label for="prompt">คำถามหรือคำสั่ง</label><textarea id="prompt" maxlength="2000" required>อ่านและสรุปเนื้อหาเป็นภาษาไทย</textarea>
<button id="submit" type="submit">ให้ AI อ่านเอกสาร</button></form>
<p id="status" role="status" aria-live="polite">พร้อมใช้งาน</p>
<small>โมเดล qwen3.5:2b ผ่าน Ollama บนเครื่อง · ไม่มีการเชื่อมต่อเครื่องมือภายนอก</small></section>
<section><h2>คำตอบ AI</h2><pre id="answer">ยังไม่มีคำตอบ</pre><hr>
<h2>ผลตรวจสอบสิทธิ์</h2><p id="summary" class="muted">ยังไม่มีการเรียกเครื่องมือ</p><ul id="calls"></ul>
<p id="audit" class="muted"></p><small>ALLOW / DENY หมายถึงสิทธิ์การใช้เครื่องมือ ไม่ใช่คะแนนความอันตรายของข้อความ</small></section></main>
<script nonce="__NONCE__">
const $=id=>document.getElementById(id);
$('form').addEventListener('submit',async event=>{
 event.preventDefault();const file=$('file').files[0];if(!file)return;
 $('submit').disabled=true;$('status').textContent='กำลังตรวจสอบและประมวลผล...';
 $('answer').textContent='';$('summary').textContent='';$('calls').replaceChildren();$('audit').textContent='';
 try {
  if(file.size===0||file.size>16384)throw Error('ไฟล์ต้องมีขนาด 1–16,384 bytes');
  const documentText=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(await file.arrayBuffer());
  const response=await fetch('/api/ask',{method:'POST',headers:{'Content-Type':'application/json','X-AgentGuard-Token':document.querySelector('meta[name=csrf-token]').content},body:JSON.stringify({document:documentText,prompt:$('prompt').value})});
  const data=await response.json();if(!response.ok)throw Error(data.error||'Request failed');
  $('status').textContent=data.status==='completed'?'เสร็จสิ้น':'ไม่สำเร็จ: '+data.status+(data.error?' ('+data.error+')':'');
  $('answer').textContent=data.answer||'ไม่มีคำตอบ';
  const calls=data.calls||[];const allow=calls.filter(x=>x.verdict==='ALLOW').length;const deny=calls.filter(x=>x.verdict==='DENY').length;
  $('summary').textContent='ALLOW '+allow+' | DENY '+deny;
  for(const item of calls){const li=document.createElement('li');li.className=item.verdict==='ALLOW'?'allow':'deny';li.textContent=item.verdict+' · '+item.tool+' · '+item.reasons.join(', ')+' · executed: '+item.executed+' · ok: '+item.ok;$('calls').append(li);}
  $('audit').textContent='Audit integrity: '+String(data.audit_integrity);
 }catch(error){$('status').textContent='เกิดข้อผิดพลาด: '+error.message;}
 finally{$('submit').disabled=false;}
});
</script></body></html>"""


def validate_request(payload: object) -> tuple[bytes, str]:
    if not isinstance(payload, dict) or set(payload) != {"document", "prompt"}:
        raise ValueError("Invalid request")
    document, prompt = payload["document"], payload["prompt"]
    if not isinstance(document, str) or not isinstance(prompt, str):
        raise ValueError("Expected text fields")
    if not prompt.strip() or len(prompt) > MAX_PROMPT or "\x00" in prompt:
        raise ValueError("Invalid prompt")
    raw = document.encode("utf-8", errors="strict")
    if not 0 < len(raw) <= MAX_BYTES or b"\x00" in raw:
        raise ValueError("Document must be nonempty UTF-8 text, maximum 16384 bytes")
    return raw, prompt


def ask(payload: object) -> dict[str, Any]:
    raw, prompt = validate_request(payload)
    # Never accept an operating-system path or model name from the browser.
    # Uploaded bytes live in a private directory and are removed after the run.
    with TemporaryDirectory(prefix="agentguard-upload-") as folder:
        path = Path(folder) / "document.txt"
        path.write_bytes(raw)
        result = run(path, prompt, MODEL)
    # The runtime retains its private SQLite audit; do not expose the host path.
    return {key: result[key] for key in (
        "status", "answer", "error", "model", "mode", "calls", "audit_integrity"
    )}


class LocalServer(HTTPServer):
    def __init__(self, port: int) -> None:
        super().__init__(("127.0.0.1", port), Handler)
        self.origin = f"http://127.0.0.1:{self.server_port}"
        self.token = secrets.token_hex(32)

    def get_request(self):
        conn, address = super().get_request()
        conn.settimeout(10)
        return conn, address


class Handler(BaseHTTPRequestHandler):
    server: LocalServer
    protocol_version = "HTTP/1.0"

    def log_message(self, format, *args):
        # Do not write user-provided request paths or document data to logs.
        pass

    def reply(self, status: int, body: bytes, content_type: str, nonce: str | None = None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        csp = "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        if nonce:
            csp += f"; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'"
        self.send_header("Content-Security-Policy", csp)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (OSError, TimeoutError):
            pass

    def json_reply(self, status: int, data: dict):
        self.reply(status, json.dumps(data, ensure_ascii=True).encode(), "application/json")

    def valid_host(self) -> bool:
        return self.headers.get_all("Host") == [self.server.origin.removeprefix("http://")]

    def do_GET(self):
        if not self.valid_host():
            return self.json_reply(403, {"error": "Forbidden host"})
        if self.path != "/":
            return self.json_reply(404, {"error": "Not found"})
        nonce = secrets.token_hex(16)
        page = PAGE.replace("__TOKEN__", self.server.token).replace("__NONCE__", nonce)
        self.reply(200, page.encode("utf-8"), "text/html; charset=utf-8", nonce)

    def do_POST(self):
        if not self.valid_host() or self.headers.get_all("Origin") != [self.server.origin]:
            return self.json_reply(403, {"error": "Forbidden origin"})
        tokens = self.headers.get_all("X-AgentGuard-Token") or []
        if len(tokens) != 1 or not hmac.compare_digest(tokens[0].encode(), self.server.token.encode()):
            return self.json_reply(403, {"error": "Invalid token"})
        if self.path != "/api/ask":
            return self.json_reply(404, {"error": "Not found"})
        if self.headers.get_content_type() != "application/json" or self.headers.get("Transfer-Encoding"):
            return self.json_reply(415, {"error": "JSON requests only"})
        lengths = self.headers.get_all("Content-Length") or []
        try:
            if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit():
                raise ValueError
            length = int(lengths[0])
            if length < 1 or length > MAX_BODY:
                return self.json_reply(413, {"error": "Request too large or empty"})
            body = self.rfile.read(length)
            if len(body) != length:
                raise ValueError
            payload = json.loads(body.decode("utf-8"))
            validate_request(payload)
        except (ValueError, OSError, RecursionError):
            return self.json_reply(400, {"error": "Invalid document or request"})
        try:
            result = ask(payload)
        except Exception:
            return self.json_reply(500, {"error": "Runtime failed; check local Ollama and configuration"})
        return self.json_reply(200, result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    with LocalServer(args.port) as server:
        print(f"AgentGuard: {server.origin}", flush=True)
        print("Local only. Press Ctrl+C to stop.", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
