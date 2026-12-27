"""A stand-in for the Anthropic Messages API that plays a script. 127.0.0.1 only.

`scripts` maps a marker to a list of turns; a turn is a list of (tool, call id, input). A
conversation plays the script whose marker is in its first user message, so a subagent and
the main conversation run side by side. The next turn follows from the calls that the
conversation already holds, so a request that is sent twice gets the same answer twice.
A PowerShell turn is left out when Claude Code does not offer that tool.
Any other request (a title, a warm-up) gets the word "ok".
"""
import gzip, json, re, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def blocks(message):
    c = message.get("content")
    return [{"type": "text", "text": c}] if isinstance(c, str) else c or []


class Mock:
    def __init__(self, scripts):
        self.scripts, self.log, self.results, self.tools = scripts, [], {}, {}
        self.lock, self.count = threading.Lock(), 0
        mock = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a): pass

            def answer(self, status, body, kind="application/json"):
                self.send_response(status)
                self.send_header("content-type", kind)
                self.send_header("content-length", str(len(body)))
                self.send_header("request-id", f"req_e2e_{mock.count}")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def read(self):
                if "chunked" in self.headers.get("transfer-encoding", ""):
                    b = b""
                    while n := int(self.rfile.readline().split(b";")[0], 16):
                        b += self.rfile.read(n)
                        self.rfile.readline()
                    self.rfile.readline()
                else:
                    b = self.rfile.read(int(self.headers.get("content-length") or 0))
                return gzip.decompress(b) if self.headers.get("content-encoding") == "gzip" else b

            def do_GET(self):
                mock.note(self.command, self.path, "")
                if self.path.startswith("/v1/models"):
                    return self.answer(200, b'{"data":[],"has_more":false,"first_id":null,"last_id":null}')
                self.answer(200 if self.path == "/" else 404, b"{}")

            do_HEAD = do_GET

            def do_POST(self):
                raw = self.read()
                path = self.path.split("?")[0]
                if path == "/v1/messages/count_tokens":
                    mock.note("POST", path, "")
                    return self.answer(200, b'{"input_tokens":100}')
                if path != "/v1/messages":
                    mock.note("POST", path, "404")
                    return self.answer(404, b'{"type":"error","error":{"type":"not_found_error","message":"not in the mock"}}')
                req = json.loads(raw)
                content, what = mock.reply(req)
                mock.note("POST", path, what)
                msg = {"id": f"msg_e2e_{mock.count}", "type": "message", "role": "assistant", "model": req["model"],
                       "content": content, "stop_reason": "tool_use" if content[-1]["type"] == "tool_use" else "end_turn",
                       "stop_sequence": None, "usage": {"input_tokens": 100, "output_tokens": 7,
                                                        "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}}
                if req.get("stream"):
                    self.answer(200, sse(msg), "text/event-stream; charset=utf-8")
                else:
                    self.answer(200, json.dumps(msg).encode())

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def note(self, method, path, what):
        with self.lock:
            self.count += 1
            self.log.append(f"{time.time():.3f} {method} {path} {what}")

    def reply(self, req):
        said = [{"type": "text", "text": "ok"}]
        messages = req["messages"]
        first = " ".join(b.get("text", "") for b in blocks(next((m for m in messages if m["role"] == "user"), {})))
        marker = next((k for k in self.scripts if re.search(rf"\b{k}\b", first)), None)
        if not marker or not req.get("tools"):
            return said, "aside"
        made = set()
        with self.lock:
            self.tools[marker] = sorted(t["name"] for t in req["tools"])
            for m in messages:
                for b in blocks(m):
                    if b["type"] == "tool_use":
                        made.add(b["id"])
                    elif b["type"] == "tool_result":
                        c = b.get("content") or ""
                        text = c if isinstance(c, str) else "\n".join(x.get("text", "") for x in c)
                        self.results[b["tool_use_id"]] = (bool(b.get("is_error")), text)
        for n, turn in enumerate(self.scripts[marker]):
            if turn[0][0] == "PowerShell" and "PowerShell" not in self.tools[marker]:
                continue
            if turn[0][1] not in made:
                return [{"type": "tool_use", "id": i, "name": t, "input": a} for t, i, a in turn], f"{marker} turn {n + 1}"
        return [{"type": "text", "text": f"{marker} finished."}], f"{marker} end"

    def close(self):
        self.server.shutdown()


def sse(msg):
    out = []

    def ev(kind, **d):
        out.append(f"event: {kind}\ndata: {json.dumps({'type': kind, **d})}\n\n")

    ev("message_start", message={**msg, "content": [], "stop_reason": None, "usage": {**msg["usage"], "output_tokens": 1}})
    for i, b in enumerate(msg["content"]):
        if b["type"] == "text":
            ev("content_block_start", index=i, content_block={"type": "text", "text": ""})
            ev("content_block_delta", index=i, delta={"type": "text_delta", "text": b["text"]})
        else:
            ev("content_block_start", index=i, content_block={**b, "input": {}})
            ev("content_block_delta", index=i, delta={"type": "input_json_delta", "partial_json": json.dumps(b["input"])})
        ev("content_block_stop", index=i)
    ev("message_delta", delta={"stop_reason": msg["stop_reason"], "stop_sequence": None}, usage={"output_tokens": msg["usage"]["output_tokens"]})
    ev("message_stop")
    return "".join(out).encode()
