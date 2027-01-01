"""Run python server.py, then open http://127.0.0.1:8010."""

import argparse
import json
import multiprocessing
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from lab import Lab

ROOT = Path(__file__).resolve().parent
FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/static/style.css": ("static/style.css", "text/css; charset=utf-8"),
    "/static/app.js": ("static/app.js", "text/javascript; charset=utf-8"),
    "/design_report.md": ("design_report.md", "text/plain; charset=utf-8"),
    "/sample_trace.log": ("sample_trace.log", "text/plain; charset=utf-8"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def send_body(self, status, body, content_type):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, status, data):
        self.send_body(status, json.dumps(data, ensure_ascii=False).encode("utf-8"),
                       "application/json; charset=utf-8")

    def do_GET(self):
        if self.path == "/api/state":
            self.send_json(200, self.server.lab.state())
        elif self.path == "/api/log":
            events = self.server.lab.log.snapshot()
            body = "\n".join(f"{e['time']:.3f}s [{e['source']}] {e['text']}" for e in events)
            self.send_body(200, body.encode("utf-8"), "text/plain; charset=utf-8")
        elif self.path in FILES:
            filename, content_type = FILES[self.path]
            self.send_body(200, (ROOT / filename).read_bytes(), content_type)
        else:
            self.send_json(404, {"message": "Không tìm thấy trang."})

    def do_POST(self):
        if self.path != "/api/action":
            self.send_json(404, {"message": "Không tìm thấy API."})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 4096:
                raise ValueError("Kích thước yêu cầu không hợp lệ.")
            data = json.loads(self.rfile.read(length).decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("Dữ liệu phải là JSON object.")
            action, lab = data.get("action"), self.server.lab
            if action in ("join", "leave"):
                result = lab.membership(data.get("member"), action == "join")
                message = f"{result['operation']} {result['member']}: {result['block_count']} block rekey, giới hạn {result['bound']}."
            elif action == "publish":
                result = lab.publish(data.get("sender"), data.get("text"), data.get("time"), data.get("policy_action", "multicast"))
                message = f"ALLOW: đã gửi M{result['message_id']}." if result["allowed"] else "DENY: chính sách ABAC không cho gửi."
            elif action == "verify":
                result = lab.verify(data.get("member"), data.get("message_id"))
                message = f"{result['member']}: {'giải mã được' if result['success'] else 'không giải mã được'} M{result['message_id']}."
            elif action == "demo":
                result = lab.demo()
                message = "Demo hoàn tất: kiểm chứng Join và Leave đều đạt." if result["passed"] else "Kiểm chứng chưa đạt."
            elif action == "reset":
                lab.reset()
                message = "Đã tạo lại Key Server và 8 client; C3 ban đầu ở ngoài nhóm."
            else:
                raise ValueError("Thao tác không hợp lệ.")
            self.send_json(200, {"message": message, "state": lab.state()})
        except (ValueError, TypeError) as error:
            self.send_json(400, {"message": str(error)})
        except OSError:
            self.send_json(409, {"message": "Mất kết nối tiến trình. Hãy đặt lại demo."})


def create_server(host="127.0.0.1", port=8010, console=False):
    server = HTTPServer((host, port), Handler)
    try:
        server.lab = Lab(console)
    except Exception:
        server.server_close()
        raise
    return server


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8010)
    args = parser.parse_args()
    server = create_server(args.host, args.port, console=True)
    print(f"Demo: http://{args.host}:{server.server_port}", flush=True)
    print("1 Key Server + 8 client processes, persistent TCP listeners. Ctrl+C to stop.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.lab.close()
        server.server_close()


if __name__ == "__main__":
    multiprocessing.freeze_support()
    main()
