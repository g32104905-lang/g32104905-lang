import ipaddress
import re
import socket
import ssl
import time
from datetime import datetime, timezone
from urllib.parse import urlparse
from urllib.request import Request, build_opener, HTTPRedirectHandler
from flask import Flask, render_template, request, jsonify

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
LAST_SCAN = {}
COMMON_PORTS = [80, 443, 8080, 8443]

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def validate_domain(raw):
    raw = (raw or "").strip().lower()
    raw = re.sub(r"^https?://", "", raw)
    raw = raw.split("/")[0].split(":")[0].strip(".")
    if not raw or len(raw) > 253 or not re.fullmatch(r"[a-z0-9.-]+", raw):
        raise ValueError("دامنه معتبر وارد کنید؛ مانند example.com")
    if "." not in raw or ".." in raw or raw.startswith(".") or raw.endswith("."):
        raise ValueError("لطفاً یک نام دامنه کامل وارد کنید.")
    try:
        infos = socket.getaddrinfo(raw, None, type=socket.SOCK_STREAM)
        ips = sorted({item[4][0] for item in infos})
    except socket.gaierror:
        raise ValueError("دامنه resolve نشد؛ DNS دامنه را بررسی کنید.")
    if not ips:
        raise ValueError("برای این دامنه IP پیدا نشد.")
    for value in ips:
        ip = ipaddress.ip_address(value)
        if not ip.is_global:
            raise ValueError("برای ایمنی، آدرس‌های خصوصی یا غیرعمومی قابل بررسی نیستند.")
    return raw, ips

def dns_check(domain, ips):
    records = {"A/AAAA": ips}
    try:
        records["MX"] = sorted({x[0] for x in socket.getaddrinfo(domain, 25, type=socket.SOCK_STREAM)})[:4]
    except Exception:
        records["MX"] = []
    return records

def tls_check(domain):
    result = {"available": False}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
        not_after = cert.get("notAfter")
        expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days = (expiry - datetime.now(timezone.utc)).days
        result = {
            "available": True,
            "issuer": dict(x[0] for x in cert.get("issuer", [])).get("organizationName", "نامشخص"),
            "expires": expiry.strftime("%Y-%m-%d"),
            "days_left": days,
            "secure": days >= 0
        }
    except Exception as exc:
        result = {"available": False, "error": "اتصال TLS برقرار نشد یا گواهی قابل خواندن نبود."}
    return result

def header_check(domain):
    opener = build_opener(NoRedirect)
    req = Request("https://" + domain + "/", headers={"User-Agent": "666-IG-SECURITY-Audit/1.0"})
    try:
        with opener.open(req, timeout=7) as response:
            headers = {k.lower(): v for k, v in response.headers.items()}
    except Exception:
        req = Request("http://" + domain + "/", headers={"User-Agent": "666-IG-SECURITY-Audit/1.0"})
        try:
            with opener.open(req, timeout=7) as response:
                headers = {k.lower(): v for k, v in response.headers.items()}
        except Exception:
            return {"error": "پاسخ HTTP دریافت نشد."}
    wanted = {
        "strict-transport-security": "HSTS",
        "content-security-policy": "Content-Security-Policy",
        "x-content-type-options": "X-Content-Type-Options",
        "x-frame-options": "X-Frame-Options",
        "referrer-policy": "Referrer-Policy",
        "permissions-policy": "Permissions-Policy"
    }
    return {label: (key in headers) for key, label in wanted.items()}

def port_check(domain):
    found = []
    for port in COMMON_PORTS:
        try:
            with socket.create_connection((domain, port), timeout=1.5):
                found.append({"port": port, "status": "open"})
        except Exception:
            found.append({"port": port, "status": "closed_or_filtered"})
    return found

@app.get("/")
def home():
    return render_template("index.html")

@app.post("/api/audit")
def audit():
    data = request.get_json(silent=True) or {}
    if data.get("authorized") is not True:
        return jsonify(error="برای ادامه باید مالکیت یا مجوز بررسی دامنه را تأیید کنید."), 400
    try:
        domain, ips = validate_domain(data.get("domain"))
    except ValueError as exc:
        return jsonify(error=str(exc)), 400

    now = time.time()
    previous = LAST_SCAN.get(domain, 0)
    if now - previous < 30:
        return jsonify(error="برای همین دامنه، ۳۰ ثانیه بعد دوباره تلاش کنید."), 429
    LAST_SCAN[domain] = now

    result = {
        "domain": domain,
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "dns": dns_check(domain, ips),
        "tls": tls_check(domain),
        "headers": header_check(domain),
        "ports": port_check(domain),
        "notice": "این بررسی محدود و غیرمخرب است؛ نتیجه، ممیزی کامل امنیتی یا تضمین نبود آسیب‌پذیری نیست."
    }
    return jsonify(result)

@app.get("/health")
def health():
    return {"status": "ok"}

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=10000)
