import json
import os
import secrets
import shutil
import stat
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

sys.dont_write_bytecode = True
BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE / "scanner"))
sys.path.insert(0, str(BASE / "harness"))

import review
import scan as scanner

PORT = 8004
UI = (BASE / "frontend").resolve()
LEGACY = BASE / "legacy"
REFERENCE = BASE / "reference" / "legacy"
RECORDS = BASE / "records" / "review_record.json"
DELAY = float(os.environ.get("SCAN_STEP_DELAY", "0.2"))
USERS = {"demo_customer_1": "demo-pass-1", "demo_customer_2": "demo-pass-2"}
SESSIONS = {}
LOCK = threading.Lock()
OWASP = [
    "A01:2025 Broken Access Control", "A02:2025 Security Misconfiguration", "A03:2025 Software Supply Chain Failures",
    "A04:2025 Cryptographic Failures", "A05:2025 Injection", "A06:2025 Insecure Design",
    "A07:2025 Authentication Failures", "A08:2025 Software or Data Integrity Failures",
    "A09:2025 Security Logging and Alerting Failures", "A10:2025 Mishandling of Exceptional Conditions",
]

state = {}


def fresh_state():
    state.clear()
    state.update(runs=[], ids={}, scan={"state": "idle", "progress": None, "log": []},
                 assessments={}, probes={}, decisions={}, applied=[])


fresh_state()


def key_of(f):
    return f"{f['rule']}|{f['file']}|{f['function']}"


def clean(text):
    base = str(BASE)
    for form in (base, base.replace("\\", "\\\\"), BASE.as_posix()):
        text = str(text).replace(form, "<project folder>")
    return text


def save_record():
    try:
        write_record()
    except OSError:
        pass


def write_record():
    RECORDS.parent.mkdir(parents=True, exist_ok=True)
    latest = state["runs"][-1]["findings"] if state["runs"] else []
    by_key = {key_of(f): f for f in latest}
    RECORDS.write_text(json.dumps({
        "assessments": [{**a, "finding": by_key.get(k, {}).get("function")} for k, a in state["assessments"].items()],
                "scans": [{"findings": len(r["findings"]), "at": r["at"]} for r in state["runs"]],
    }, indent=2))


def run_scan():
    with LOCK:
        state["scan"] = {"state": "running", "progress": None, "log": []}

    def progress(**p):
        with LOCK:
            state["scan"]["progress"] = p
            if p["rule"]:
                state["scan"]["log"].append(f"{p['file']}  {p['rule']}  {p['rule_name']}")

    try:
        result = scanner.scan(BASE, base=BASE, progress=progress, delay=DELAY)
        with LOCK:
            for f in result["findings"]:
                state["ids"].setdefault(key_of(f), f"F-{len(state['ids']) + 1:02d}")
                f["id"], f["key"] = state["ids"][key_of(f)], key_of(f)
                f["probe"] = review.PROBE_MAP.get((f["rule"], f["function"]))
            state["runs"].append({"findings": result["findings"], "files": result["files"], "at": time.strftime("%H:%M:%S")})
            state["scan"]["state"] = "done"
        save_record()
    except Exception as e:
        with LOCK:
            state["scan"]["state"] = "error"
            state["scan"]["log"].append(clean(f"{type(e).__name__}: {e}"))


def latest_findings():
    return state["runs"][-1]["findings"] if state["runs"] else []


def known_findings():
    seen = {}
    for run in state["runs"]:
        for f in run["findings"]:
            seen[f["id"]] = f
    return seen


def find(fid):
    return known_findings().get(fid)


def compare():
    if len(state["runs"]) < 2:
        return {"available": False}
    prev = {f["key"]: f for f in state["runs"][-2]["findings"]}
    cur = {f["key"]: f for f in state["runs"][-1]["findings"]}
    brief = lambda f: {"id": f["id"], "rule": f["rule"], "function": f["function"]}
    return {"available": True, "previous": len(prev), "current": len(cur),
            "resolved": [brief(prev[k]) for k in prev if k not in cur],
            "new": [brief(cur[k]) for k in cur if k not in prev],
            "unchanged": [brief(cur[k]) for k in cur if k in prev]}


def reset_all():
    touched = set(state.get("touched", ()))
    for source in REFERENCE.glob("*.py"):
        target = LEGACY / source.name
        data = source.read_bytes()
        try:
            same = target.exists() and target.read_bytes() == data
        except OSError:
            same = source.name not in touched
        if same:
            continue
        try:
            if target.exists():
                os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
            target.write_bytes(data)
        except OSError:
            raise ValueError(f"legacy/{source.name} is locked. Close it in your editor, pause OneDrive sync, then click Reset Demo again.")
    fresh_state()
    try:
        RECORDS.unlink()
    except OSError:
        pass


def finding_text(f):
    return (f"Rule: {f['rule']} - {f['title']}\nSeverity: {f['severity']}   {f['cwe']}\n"
            f"Location: {f['file']}:{f['line']} (function {f['function']})\nScanner message: {f['message']}")


TYPES = {".html": "text/html", ".js": "text/javascript", ".css": "text/css"}


class Handler(BaseHTTPRequestHandler):
    def send_bytes(self, code, data, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, code, body):
        self.send_bytes(code, json.dumps(body).encode(), "application/json")

    def signed_in(self):
        return self.headers.get("Authorization", "").removeprefix("Bearer ") in SESSIONS

    def do_GET(self):
        url = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        if not url.path.startswith("/api/"):
            rel = "index.html" if url.path == "/" else url.path.lstrip("/")
            target = (UI / rel).resolve()
            if UI in target.parents and target.suffix in TYPES and target.is_file():
                return self.send_bytes(200, target.read_bytes(), TYPES[target.suffix] + "; charset=utf-8")
            return self.send_json(404, {"error": "not found"})
        if not self.signed_in():
            return self.send_json(401, {"error": "Not signed in"})
        try:
            self.route_get(url.path, q)
        except Exception as e:
            self.send_json(500, {"error": clean(f"{type(e).__name__}: {e}")})

    def route_get(self, path, q):
        if path == "/api/config":
            cfg = scanner.load_config(BASE)
            rules = [{"id": r, **scanner.RULES[r]} for r in cfg["rules"]]
            return self.send_json(200, {"config": cfg, "rules": rules, "owasp": OWASP,
                                        "files": sorted(f"legacy/{p.name}" for p in LEGACY.glob("*.py") if p.name != "__init__.py")})
        if path == "/api/file":
            rel = q.get("path", "")
            target = (BASE / rel).resolve()
            if LEGACY.resolve() not in target.parents or target.suffix != ".py":
                return self.send_json(400, {"error": "Only files under legacy/ can be shown"})
            return self.send_json(200, {"path": rel, "lines": target.read_text().splitlines()})
        if path == "/api/scan/status":
            with LOCK:
                s = state["scan"]
                body = {"state": s["state"], "progress": s["progress"], "log": s["log"][-40:],
                        "findings": latest_findings() if s["state"] == "done" else [], "runs": len(state["runs"])}
            return self.send_json(200, body)
        if path == "/api/findings":
            return self.send_json(200, {"findings": latest_findings(), "runs": len(state["runs"])})
        if path == "/api/scan/compare":
            return self.send_json(200, compare())
        if path == "/api/trace":
            f = find(q.get("finding", ""))
            if not f:
                return self.send_json(404, {"error": "Unknown finding"})
            root = BASE
            return self.send_json(200, {"steps": review.trace(root, f["file"], f["function"], f["line"])})
        if path == "/api/assessments":
            return self.send_json(200, {"assessments": state["assessments"], "decisions": state["decisions"]})
        self.send_json(404, {"error": "not found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length) or b"{}")
        if self.path == "/api/login":
            user = body.get("username")
            if user in USERS and USERS[user] == body.get("password"):
                token = secrets.token_hex(8)
                SESSIONS[token] = user
                return self.send_json(200, {"token": token, "customer": user})
            return self.send_json(401, {"error": "Invalid username or password"})
        if not self.signed_in():
            return self.send_json(401, {"error": "Not signed in"})
        try:
            self.route_post(self.path, body)
        except ValueError as e:
            self.send_json(409, {"error": clean(e)})
        except Exception as e:
            self.send_json(500, {"error": clean(f"{type(e).__name__}: {e}")})

    def route_post(self, path, body):
        if path == "/api/scan/start":
            if state["scan"]["state"] == "running":
                return self.send_json(409, {"error": "A scan is already running"})
            threading.Thread(target=run_scan, daemon=True).start()
            return self.send_json(200, {"started": True})
        if path == "/api/probe":
            f = find(body.get("finding", ""))
            if not f or not f["probe"]:
                return self.send_json(404, {"error": "No behavior probe for this finding"})
            result = review.run_probe(BASE, f["probe"])
            state["probes"][f["key"]] = result["summary"]
            return self.send_json(200, result)
        if path == "/api/assess":
            f = find(body.get("finding", ""))
            if not f or body.get("classification") not in ("true_positive", "false_positive"):
                return self.send_json(400, {"error": "Choose a finding and a classification"})
            state["assessments"][f["key"]] = {
                "finding_id": f["id"], "rule": f["rule"], "function": f["function"], "file": f["file"], "line": f["line"],
                "classification": body["classification"], "owasp": body.get("owasp", ""), "note": body.get("note", "").strip(),
                "behavior_evidence": state["probes"].get(f["key"], "")}
            save_record()
            return self.send_json(200, {"saved": True})
        if path == "/api/reset":
            if state["scan"]["state"] == "running":
                return self.send_json(409, {"error": "Wait for the scan to finish before resetting"})
            reset_all()
            return self.send_json(200, {"reset": True})
        self.send_json(404, {"error": "not found"})

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    print(f"Course 7 Demo 1 running (build 3) - open http://127.0.0.1:{PORT}  (Ctrl+C to stop)")
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
