"""
Filtering proxy between the PyGoat web app and the Docker daemon.

Only the API calls the app needs are forwarded. Containers it creates are
labelled as managed, cannot be privileged or mount host paths, and are the
only containers the app can see, change or remove.
"""
import http.client
import json
import os
import re
import socket
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlencode, urlsplit

DOCKER_SOCKET = os.environ.get("DOCKER_SOCKET", "/var/run/docker.sock")
LISTEN_PORT = int(os.environ.get("DOCKER_PROXY_PORT", "2375"))
MANAGED_LABEL = "pygoat.managed"
ALLOWED_NETWORKS = {
    n.strip() for n in os.environ.get("DOCKER_PROXY_ALLOWED_NETWORKS", "my_network").split(",") if n.strip()
}
IMAGE_PATTERN = re.compile(
    os.environ.get("DOCKER_PROXY_IMAGE_PATTERN", r"[A-Za-z0-9_-]+|rupak2001/do-it-fast")
)
PULL_PATTERN = re.compile(os.environ.get("DOCKER_PROXY_PULL_PATTERN", r"rupak2001/do-it-fast"))
MAX_BODY = 1024 * 1024 * 1024

# HostConfig settings the app is allowed to set. Every other HostConfig key
# (Privileged, Binds, Mounts, Devices, CapAdd, PidMode, SecurityOpt, ...)
# must be absent or empty.
ALLOWED_HOST_CONFIG = {"Memory", "NetworkMode", "PortBindings"}
ALLOWED_BUILD_PARAMS = {"t", "q", "nocache", "rm", "forcerm", "pull", "dockerfile", "labels"}

VERSION_PREFIX = re.compile(r"^/v\d+(\.\d+)?(?=/)")
CONTAINER_ACTION = re.compile(r"^/containers/([^/]+)/(json|start|stop|archive)$")
CONTAINER = re.compile(r"^/containers/([^/]+)$")
IMAGE_INSPECT = re.compile(r"^/images/(.+)/json$")


class Denied(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout=None):
        super().__init__("localhost", timeout=timeout)
        self.socket_path = path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.socket_path)
        self.sock = sock


def _upstream(method, path, body=None, headers=None):
    conn = UnixHTTPConnection(DOCKER_SOCKET)
    conn.request(method, path, body=body, headers=headers or {})
    return conn, conn.getresponse()


def _split_image(ref):
    name, _, tag = ref.rpartition(":") if ":" in ref.rsplit("/", 1)[-1] else (ref, "", "")
    return name, tag


def check_image(ref, pattern=IMAGE_PATTERN):
    name, tag = _split_image(ref or "")
    if tag not in ("", "latest") or not pattern.fullmatch(name):
        raise Denied(403, f"image not allowed: {ref}")


def _is_empty(value):
    return value in (None, False, 0, "", [], {})


def check_network(name):
    if name not in ALLOWED_NETWORKS:
        raise Denied(403, f"network not allowed: {name}")


def validate_create(body):
    """Validate a POST /containers/create body and return it with the managed label added."""
    try:
        spec = json.loads(body or b"{}")
    except ValueError:
        raise Denied(400, "invalid JSON body")
    if not isinstance(spec, dict):
        raise Denied(400, "invalid JSON body")
    check_image(spec.get("Image"))

    host_config = spec.get("HostConfig") or {}
    if not isinstance(host_config, dict):
        raise Denied(400, "invalid HostConfig")
    for key, value in host_config.items():
        if key not in ALLOWED_HOST_CONFIG and not _is_empty(value):
            raise Denied(403, f"HostConfig.{key} not allowed")
    network_mode = host_config.get("NetworkMode")
    if network_mode not in (None, "", "default", "bridge"):
        check_network(network_mode)
    for bindings in (host_config.get("PortBindings") or {}).values():
        for binding in bindings or []:
            if (binding or {}).get("HostPort"):
                raise Denied(403, "fixed host ports not allowed")

    endpoints = (spec.get("NetworkingConfig") or {}).get("EndpointsConfig") or {}
    for name in endpoints:
        check_network(name)

    labels = spec.get("Labels") or {}
    labels[MANAGED_LABEL] = "true"
    spec["Labels"] = labels
    return json.dumps(spec).encode()


def managed_list_query(query):
    params = parse_qs(query, keep_blank_values=True)
    try:
        filters = json.loads(params.get("filters", ["{}"])[0])
    except ValueError:
        raise Denied(400, "invalid filters")
    label = f"{MANAGED_LABEL}=true"
    existing = filters.get("label", [])
    if isinstance(existing, dict):
        existing = dict(existing, **{label: True})
    else:
        existing = list(existing) + [label]
    filters["label"] = existing
    params["filters"] = [json.dumps(filters)]
    return urlencode(params, doseq=True)


def check_build_query(query):
    params = parse_qs(query, keep_blank_values=True)
    for key in params:
        if key not in ALLOWED_BUILD_PARAMS:
            raise Denied(403, f"build option not allowed: {key}")
    for tag in params.get("t", []):
        check_image(tag)


def check_pull_query(query):
    params = parse_qs(query, keep_blank_values=True)
    if set(params) - {"fromImage", "tag"}:
        raise Denied(403, "pull option not allowed")
    image = params.get("fromImage", [""])[0]
    tag = params.get("tag", [""])[0]
    check_image(f"{image}:{tag}" if tag else image, PULL_PATTERN)


def is_managed(container_id):
    conn, resp = _upstream("GET", f"/containers/{quote(container_id, safe='')}/json")
    try:
        if resp.status != 200:
            return False
        labels = (json.loads(resp.read()).get("Config") or {}).get("Labels") or {}
        return labels.get(MANAGED_LABEL) == "true"
    finally:
        conn.close()


def require_managed(container_id):
    if not is_managed(container_id):
        raise Denied(404, f"No such container: {container_id}")


def authorize(method, path, query, body):
    """Return (query, body) to forward, or raise Denied."""
    path = VERSION_PREFIX.sub("", path)
    if path in ("/_ping", "/version") and method in ("GET", "HEAD"):
        return query, body
    if path == "/containers/json" and method == "GET":
        return managed_list_query(query), body
    if path == "/containers/create" and method == "POST":
        return query, validate_create(body)
    if path == "/build" and method == "POST":
        check_build_query(query)
        return query, body
    if path == "/images/create" and method == "POST":
        check_pull_query(query)
        return query, body
    match = IMAGE_INSPECT.match(path)
    if match and method == "GET":
        return query, body
    match = CONTAINER_ACTION.match(path)
    if match:
        action = match.group(2)
        allowed = {"json": "GET", "start": "POST", "stop": "POST", "archive": "PUT"}[action]
        if method == allowed:
            require_managed(match.group(1))
            return query, body
    match = CONTAINER.match(path)
    if match and method == "DELETE":
        require_managed(match.group(1))
        return query, body
    raise Denied(403, f"{method} {path} is not allowed by the Docker API proxy")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def _read_body(self):
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            chunks = []
            total = 0
            while True:
                size = int(self.rfile.readline().split(b";")[0].strip(), 16)
                if size == 0:
                    while self.rfile.readline() not in (b"\r\n", b"\n", b""):
                        pass
                    break
                total += size
                if total > MAX_BODY:
                    raise Denied(413, "request body too large")
                chunks.append(self.rfile.read(size))
                self.rfile.readline()
            return b"".join(chunks)
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            raise Denied(413, "request body too large")
        return self.rfile.read(length) if length else None

    def _send_json(self, status, message):
        data = json.dumps({"message": message}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle(self):
        url = urlsplit(self.path)
        try:
            body = self._read_body()
            query, body = authorize(self.command, url.path, url.query, body)
        except Denied as exc:
            self.log_message("denied %s %s: %s", self.command, url.path, exc)
            self._send_json(exc.status, str(exc))
            return
        headers = {
            k: v for k, v in self.headers.items()
            if k.lower() not in ("host", "connection", "content-length", "transfer-encoding")
        }
        if body is not None:
            headers["Content-Length"] = str(len(body))
        target = url.path + (f"?{query}" if query else "")
        conn, resp = _upstream(self.command, target, body=body, headers=headers)
        try:
            self.send_response(resp.status, resp.reason)
            for key, value in resp.getheaders():
                if key.lower() not in ("connection", "transfer-encoding", "content-length"):
                    self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                while True:
                    chunk = resp.read1(65536)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    self.wfile.flush()
        finally:
            conn.close()

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = _handle


def main():
    server = ThreadingHTTPServer(("0.0.0.0", LISTEN_PORT), Handler)
    print(f"Docker API proxy listening on :{LISTEN_PORT}", file=sys.stderr)
    server.serve_forever()


if __name__ == "__main__":
    main()
