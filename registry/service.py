"""Read-only TRQP endpoint backed by atomically activated, reviewed mock snapshots."""
import base64
import hashlib
import json
import threading
from http.server import BaseHTTPRequestHandler

from .credential import instant, require


class Registry:
    def __init__(self, authority, owners, resources, clock):
        self.authority = authority
        self.owners = owners
        self.resources = resources
        self.clock = clock
        self._snapshot = None
        self._lock = threading.Lock()

    def activate(self, document, *, bootstrap=False):
        raw = document.read_bytes()
        snapshot = json.loads(raw)
        require(snapshot["authority_id"] == self.authority, "wrong snapshot authority")
        records = {}
        for record in snapshot["records"]:
            key = (record["entity_id"], record["action"], record["resource"])
            require(key not in records and key[1:] in self.resources, "duplicate or unrecognized scope")
            history = record["status_history"]
            require(history, "empty history")
            previous = None
            for event in history:
                effective = instant(event["effective_at"])
                require(previous is None or previous < effective, "unordered history")
                require(event["status"] in {"authorized", "suspended", "withdrawn"}, "unknown transition")
                require(event["approved_by"] in self.owners and event["review"], "missing authority review")
                receipt = {k: v for k, v in event.items() if k != "approval_signature"}
                approval = [self.authority, *key, receipt]
                self.owners[event["approved_by"]].verify(
                    base64.b64decode(event["approval_signature"], validate=True),
                    json.dumps(approval, sort_keys=True, separators=(",", ":")).encode(),
                )
                instant(event["approved_at"])
                previous = effective
            records[key] = history
        with self._lock:
            require(bootstrap == (self._snapshot is None), "explicit bootstrap or existing predecessor required")
            if self._snapshot:
                prior, revision = self._snapshot
                require(snapshot["predecessor"] == revision, "wrong predecessor")
                for key, history in prior.items():
                    require(records.get(key, [])[:len(history)] == history, "history rewrite")
            self._snapshot = records, hashlib.sha256(raw).hexdigest()
            return self._snapshot[1]

    def answer(self, query):
        require(query["authority_id"] == self.authority, "unknown authority")
        key = (query["entity_id"], query["action"], query["resource"])
        require(key[1:] in self.resources, "unknown action or resource")
        now = self.clock()
        at = instant(query["context"]["time"]) if "time" in query.get("context", {}) else now
        with self._lock:
            records, revision = self._snapshot
        effective = [item for item in records.get(key, []) if instant(item["effective_at"]) <= at]
        return {**{k: query[k] for k in ("authority_id", "entity_id", "action", "resource")},
                "authorized": bool(effective and effective[-1]["status"] == "authorized"),
                "time_evaluated": now.isoformat(), "message": revision}


def handler(registry):
    class AuthorizationHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            if self.path != "/authorization":
                self.send_error(404)
                return
            try:
                size = int(self.headers["Content-Length"])
                require(0 < size <= 16384, "invalid request size")
                answer = registry.answer(json.loads(self.rfile.read(size)))
            except (ValueError, TypeError, KeyError):
                self.send_error(400)
                return
            body = json.dumps(answer).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return AuthorizationHandler
