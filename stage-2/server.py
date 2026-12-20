import hashlib
import json
import os
import re
import sqlite3
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock
from urllib.parse import parse_qs, unquote, urlsplit

from model import Fleet, Failure, ID, conflict, ecosystem, fields, matches, missing, require
from model import validate_body, validate_reset


ROUTES = {
    "GET": [
        (re.compile(r"/advisories/([^/]+)"), "advisory", ("ops",)),
        (re.compile(r"/deployments/([^/]+)"), "deployment", ("ops", "team")),
        (re.compile(r"/exposures"), "exposures", ("ops", "team")),
        (re.compile(r"/summary"), "summary", ("ops",)),
    ],
    "POST": [
        (re.compile(r"/releases"), "release", ("feed",)),
        (re.compile(r"/yanks"), "yank", ("feed",)),
        (re.compile(r"/freezes"), "freeze", ("ops", "team")),
        (re.compile(r"/advisories"), "publish", ("feed",)),
        (re.compile(r"/advisories/([^/]+)/exploited"), "exploited", ("feed",)),
        (re.compile(r"/deployments/([^/]+)/scans"), "scan", ("scanner",)),
        (re.compile(r"/deployments/([^/]+)/changes"), "change", ("ops",)),
        (re.compile(r"/tokens"), "token", ("ops",)),
        (re.compile(r"/plans"), "plan", ("ops",)),
    ],
}
ASSETS = {
    "/dashboard": ("dashboard.html", "text/html; charset=utf-8"),
    "/dashboard.css": ("dashboard.css", "text/css; charset=utf-8"),
    "/dashboard.js": ("dashboard.js", "text/javascript; charset=utf-8"),
}


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate object field")
        result[key] = value
    return result


def invalid_constant(value):
    raise ValueError(f"Unexpected constant {value}")


def parse(raw):
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                          parse_constant=invalid_constant)
    except (UnicodeError, ValueError, RecursionError):
        raise Failure(422, "validation_failed", "Expected a valid JSON body.") from None


def route(method, path):
    for pattern, action, roles in ROUTES.get(method, ()):
        matching = pattern.fullmatch(path)
        if matching:
            return action, (matching[1] if matching.groups() else None), roles
    missing()


def path_resource(fleet, action, ident, caller):
    if action in ("advisory", "exploited") and ident not in fleet.advisories:
        missing()
    if action in ("deployment", "scan", "change"):
        fleet.deployment(ident, caller)


def apply_event(fleet, caller, action, ident, body, saved=None):
    try:
        return fleet.apply(action, ident, body, saved, caller)
    except Failure as error:
        return error.status, error.response


def legacy_response(value):
    if type(value) is dict:
        return {key: legacy_response(item) for key, item in value.items() if key != "ecosystem"}
    if type(value) is list:
        return [legacy_response(item) for item in value]
    return value


def replay(config, events):
    if config is not None:
        validate_reset(config)
    fleet = Fleet(config)
    require(type(events) is list, "Invalid event history.")
    for event in events:
        fields(event, ("caller", "path", "key", "body", "status", "response"), ("legacy",))
        identity, path, key, body = (event[field] for field in ("caller", "path", "key", "body"))
        legacy = event.get("legacy", False)
        require(type(legacy) is bool, "Invalid event origin.")
        require(type(identity) is list and len(identity) == 2 and
                all(type(part) is str for part in identity), "Invalid event caller.")
        caller = tuple(identity)
        require(type(path) is str and type(key) is str and 1 <= len(key) <= 200, "Invalid event key.")
        action, ident, roles = route("POST", path)
        require(caller in fleet.current_tokens and caller[0] in roles, "Invalid caller for event.")
        path_resource(fleet, action, ident, caller)
        validate_body(action, body)
        require((caller, key) not in fleet.retries, "Duplicate event key.")
        saved = event["response"]["plan"]["upgrades"] if action == "plan" and event["status"] == 201 else None
        if legacy and saved is not None:
            saved = [{**upgrade, "ecosystem": "plain"} for upgrade in saved]
        status, response = apply_event(fleet, caller, action, ident, body, saved)
        if legacy:
            response = legacy_response(response)
        require(status == event["status"] and response == event["response"], "Invalid event response.")
        fleet.retries[caller, key] = (path, encode(body), status, response)
    return fleet


def digest(document):
    return hashlib.sha256(encode(document).encode("ascii")).hexdigest()


class Store:
    def __init__(self, filename):
        self.lock = Lock()
        self.db = sqlite3.connect(filename, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode = WAL")
        self.db.execute("PRAGMA synchronous = FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS config (id INTEGER PRIMARY KEY, data TEXT NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, data TEXT NOT NULL)")
        self.db.commit()
        self.reload()

    def reload(self):
        row = self.db.execute("SELECT data FROM config WHERE id = 1").fetchone()
        self.config = json.loads(row[0]) if row else None
        self.events = [json.loads(row[0]) for row in self.db.execute("SELECT data FROM events ORDER BY id")]
        self.fleet = replay(self.config, self.events)

    def replace(self, config, events, fleet):
        with self.db:
            self.db.execute("DELETE FROM events")
            self.db.executemany("INSERT INTO events(data) VALUES (?)",
                                ((encode(event),) for event in events))
            self.db.execute("INSERT OR REPLACE INTO config(id, data) VALUES (1, ?)", (encode(config),))
        self.config, self.events, self.fleet = config, events, fleet

    def export(self):
        document = {"format": "exposure-stage-2", "config": self.config, "events": list(self.events)}
        return {**document, "checksum": digest(document)}

    def import_state(self, incoming):
        try:
            fields(incoming, ("format", "config", "events", "checksum"))
            document = {key: value for key, value in incoming.items() if key != "checksum"}
            require(document["format"] in ("exposure-stage-1", "exposure-stage-2")
                    and incoming["checksum"] == digest(document),
                    "Invalid export format or checksum.")
            config, events = document["config"], document["events"]
            if document["format"] == "exposure-stage-1":
                require(type(events) is list, "Invalid stage 1 event history.")
                events = [{**event, "legacy": True} for event in events]
            fleet = replay(config, events)
        except (Failure, KeyError, TypeError, ValueError, RecursionError):
            raise Failure(422, "validation_failed", "Expected a valid Exposure export.") from None
        self.replace(config, events, fleet)

    def handle(self, method, path, query, headers, raw):
        with self.lock:
            try:
                if method == "GET" and path == "/health":
                    return 200, {"status": "ok"}
                if method == "POST" and path == "/_test/reset":
                    body = parse(raw)
                    validate_reset(body)
                    self.replace(body, [], Fleet(body))
                    return 204, None
                if method == "GET" and path == "/_test/export":
                    return 200, self.export()
                if method == "POST" and path == "/_test/import":
                    self.import_state(parse(raw))
                    return 204, None
                return self.authenticated(method, path, query, headers, raw)
            except Failure as error:
                return error.status, error.response

    def authenticated(self, method, path, query, headers, raw):
        fleet = self.fleet
        authorization = headers.get_all("Authorization", [])
        caller = None
        if len(authorization) == 1:
            scheme, _, value = authorization[0].partition(" ")
            if scheme.lower() == "bearer":
                caller = fleet.tokens.get(value)
        if caller is None:
            raise Failure(401, "unauthenticated", "A known bearer token is required.")
        action, ident, roles = route(method, path)
        if caller[0] not in roles:
            raise Failure(403, "forbidden", "This caller cannot perform the requested operation.")
        path_resource(fleet, action, ident, caller)
        if method == "GET":
            return 200, self.read(action, ident, caller, query)
        body = parse(raw)
        validate_body(action, body)
        keys = headers.get_all("Idempotency-Key", [])
        require(len(keys) == 1 and 1 <= len(keys[0]) <= 200, "A valid Idempotency-Key is required.")
        key = keys[0]
        canonical = encode(body)
        previous = fleet.retries.get((caller, key))
        if previous is not None:
            previous_path, previous_body, status, response = previous
            if (previous_path, previous_body) != (path, canonical):
                conflict("idempotency_key_reuse", "The key was used for a different request.")
            return status, response
        status, response = apply_event(fleet, caller, action, ident, body)
        event = {"caller": list(caller), "path": path, "key": key, "body": body,
                 "status": status, "response": response}
        try:
            with self.db:
                self.db.execute("INSERT INTO events(data) VALUES (?)", (encode(event),))
        except sqlite3.Error:
            self.reload()
            raise
        self.events.append(event)
        fleet.retries[caller, key] = (path, canonical, status, response)
        return status, response

    def read(self, action, ident, caller, query):
        if action == "advisory":
            return {"advisory": self.fleet.advisories[ident]}
        if action == "deployment":
            return {"deployment": self.fleet.deployments[ident]}
        if action == "summary":
            return self.fleet.summary()
        parameters = parse_qs(query, keep_blank_values=True)
        deployment = parameters.get("deployment_id", [None])[0]
        if deployment is not None:
            self.fleet.deployment(deployment, caller)
        require(all(len(values) == 1 for values in parameters.values()), "Query parameters must be unique.")
        limit = parameters.get("limit", ["100"])[0]
        require(re.fullmatch(r"[0-9]+", limit) and 1 <= int(limit) <= 500, "Invalid exposure limit.")
        after = ("", "")
        if "after" in parameters:
            values = parameters["after"][0].split("/")
            require(len(values) == 2, "Invalid exposure cursor.")
            for value in values:
                matches(value, ID)
            after = tuple(values)
        selected = ecosystem({"ecosystem": parameters["ecosystem"][0]}) if "ecosystem" in parameters else None
        return self.fleet.exposures(caller, deployment, after, int(limit), selected)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.dispatch()

    def do_POST(self):
        self.dispatch()

    def dispatch(self):
        content_type = "application/json"
        try:
            url = urlsplit(self.path)
            if self.command == "GET" and url.path in ASSETS:
                content_type, payload = self.server.assets[url.path]
                self.respond(200, payload, content_type)
                return
            transfer = self.headers.get("Transfer-Encoding", "").lower()
            if transfer == "chunked":
                raw = self.read_chunked()
            else:
                size = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(size) if size > 0 else b""
            status, response = self.server.store.handle(self.command, unquote(url.path), url.query,
                                                        self.headers, raw)
            payload = b"" if response is None else encode(response).encode("ascii")
        except (ValueError, UnicodeError):
            self.close_connection = True
            status = 422
            payload = b'{"error":{"code":"validation_failed","message":"Invalid HTTP request."}}'
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            self.close_connection = True
            return
        self.respond(status, payload, content_type)

    def respond(self, status, payload, content_type):
        self.send_response(status)
        if payload:
            self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        try:
            if payload:
                self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True

    def read_chunked(self):
        chunks = []
        while True:
            line = self.rfile.readline(8192)
            if not line.endswith(b"\r\n"):
                raise ValueError("Invalid chunk header")
            size = int(line.split(b";", 1)[0].strip(), 16)
            if size < 0:
                raise ValueError("Invalid chunk size")
            if size == 0:
                while self.rfile.readline(8192) not in (b"\r\n", b""):
                    pass
                return b"".join(chunks)
            chunks.append(self.rfile.read(size))
            if self.rfile.read(2) != b"\r\n":
                raise ValueError("Invalid chunk delimiter")

    def log_message(self, _format, *_args):
        pass


class Server(ThreadingHTTPServer):
    request_queue_size = 128


if __name__ == "__main__":
    sys.set_int_max_str_digits(0)
    filename = Path(os.environ.get("EXPOSURE_DB", "exposure.sqlite3"))
    filename.parent.mkdir(parents=True, exist_ok=True)
    with Server(("0.0.0.0", int(os.environ.get("PORT", "8080"))), Handler) as server:
        server.store = Store(filename)
        root = Path(__file__).resolve().parent
        server.assets = {path: (content_type, (root / filename).read_bytes())
                         for path, (filename, content_type) in ASSETS.items()}
        server.serve_forever()
