from flask import Flask, render_template, request, redirect, url_for, flash
import ipaddress
import os
import socket
from urllib.parse import urlsplit

import certifi
import urllib3

app = Flask(__name__)
app.secret_key = "your_secret_key_here"  # Required for flash messages


@app.route("/")
def index():
    return render_template("index.html")


# Lab 1: File Reading SSRF
@app.route("/lab1", methods=["GET", "POST"])
def lab1():
    if request.method == "POST":
        file = request.form.get("blog")
        try:
            # Vulnerable implementation - allows directory traversal
            file_path = os.path.join(os.path.dirname(__file__), file)
            with open(file_path, "r") as f:
                blog_content = f.read()
            flash("Success! Keep exploring...", "success")
            return render_template("lab1.html", blog=blog_content)
        except:
            return render_template("lab1.html", blog="No blog found")
    return render_template("lab1.html", blog="Read Blog About SSRF")


ALLOWED_SCHEMES = {"http": 80, "https": 443}
FETCH_TIMEOUT = urllib3.Timeout(connect=5, read=10)
MAX_RESPONSE_BYTES = 1024 * 1024


class UnsafeURLError(ValueError):
    pass


def _is_public_ip(ip):
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


def resolve_public_url(url):
    """Validate a user URL and return (scheme, host, port, path, public_ip)."""
    parts = urlsplit((url or "").strip())
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise UnsafeURLError("Only http and https URLs are allowed")
    if parts.username or parts.password:
        raise UnsafeURLError("Credentials in URLs are not allowed")
    host = parts.hostname
    if not host:
        raise UnsafeURLError("URL must include a host")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise UnsafeURLError("Invalid host")
    try:
        port = parts.port or ALLOWED_SCHEMES[scheme]
    except ValueError:
        raise UnsafeURLError("Invalid port")

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise UnsafeURLError("Host could not be resolved")
    addresses = {ipaddress.ip_address(info[4][0].split("%")[0]) for info in infos}
    if not addresses or not all(_is_public_ip(ip) for ip in addresses):
        raise UnsafeURLError("Requests to internal addresses are not allowed")

    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return scheme, host, port, path, str(min(addresses, key=lambda ip: (ip.version, str(ip))))


def fetch_public_url(url):
    scheme, host, port, path, ip = resolve_public_url(url)
    host_header = f"[{host}]" if ":" in host else host
    if port != ALLOWED_SCHEMES[scheme]:
        host_header += f":{port}"

    # Connect to the already-validated IP so DNS cannot be re-resolved to an
    # internal address; keep the hostname for the Host header, SNI and TLS checks.
    if scheme == "https":
        pool = urllib3.HTTPSConnectionPool(
            ip,
            port,
            server_hostname=host,
            assert_hostname=host,
            cert_reqs="CERT_REQUIRED",
            ca_certs=certifi.where(),
            timeout=FETCH_TIMEOUT,
            retries=False,
        )
    else:
        pool = urllib3.HTTPConnectionPool(
            ip, port, timeout=FETCH_TIMEOUT, retries=False
        )
    try:
        response = pool.urlopen(
            "GET",
            path,
            headers={"Host": host_header},
            redirect=False,
            preload_content=False,
            assert_same_host=False,
        )
        try:
            body = response.read(MAX_RESPONSE_BYTES, decode_content=True)
        finally:
            response.release_conn()
    finally:
        pool.close()
    return body.decode("utf-8", errors="replace")


# Lab 2: URL SSRF
@app.route("/lab2", methods=["GET", "POST"])
def lab2():
    if request.method == "POST":
        url = request.form.get("url")
        try:
            body = fetch_public_url(url)
        except UnsafeURLError as exc:
            return render_template("lab2.html", error=str(exc))
        except Exception:
            return render_template("lab2.html", error="Invalid URL")
        flash("Successfully fetched URL!", "success")
        return render_template("lab2.html", response=body)
    return render_template("lab2.html")


def get_client_ip(request):
    """Get client IP from request"""
    if "X-Forwarded-For" in request.headers:
        return request.headers.get("X-Forwarded-For").split(",")[0]
    return request.remote_addr


# Internal endpoint for Lab 2
@app.route("/internal")
def internal():
    client_ip = get_client_ip(request)
    if client_ip == "127.0.0.1":
        return render_template("internal.html")
    return render_template("internal.html", access_denied=True)

@app.route("/health")
def health_check():
    return "OK", 200

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
