from flask import Flask, request, jsonify
import requests
import ssl
import socket
from datetime import datetime
import re

app = Flask(__name__)

def check_ssl_expiry(hostname):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                expiry = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                return expiry.strftime('%Y-%m-%d')
    except Exception:
        return "Unknown"

def check_security_headers(headers):
    important_headers = [
        "Content-Security-Policy",
        "Strict-Transport-Security",
        "X-Content-Type-Options",
        "X-Frame-Options",
        "Referrer-Policy",
        "Permissions-Policy",
    ]
    missing = [h for h in important_headers if h not in headers]
    return missing

def check_csp_sanity(csp_header):
    if not csp_header:
        return False
    directives = ["default-src", "script-src", "style-src", "img-src", "connect-src"]
    return any(directive in csp_header for directive in directives)

def check_csp_report_uri(csp_header):
    if not csp_header:
        return False
    # Simple check for report-uri or report-to directive presence
    return "report-uri" in csp_header or "report-to" in csp_header

def check_insecure_cookies_from_headers(headers):
    insecure = []
    if "Set-Cookie" in headers:
        raw = headers.get('Set-Cookie')
        parts = re.split(r', (?=[^ ;]+=)', raw)
        set_cookies = parts
    else:
        set_cookies = []

    for c in set_cookies:
        flags = []
        c_lower = c.lower()
        if "secure" not in c_lower:
            flags.append("Secure missing")
        if "httponly" not in c_lower:
            flags.append("HttpOnly missing")
        if "samesite" not in c_lower:
            flags.append("SameSite missing")
        if flags:
            name_match = re.match(r"([^=]+)=", c)
            name = name_match.group(1) if name_match else "Unknown"
            insecure.append({name: flags})
    return insecure

def detect_trackers(text):
    tracker_domains = [
        "googletagmanager.com",
        "google-analytics.com",
        "facebook.net",
        "doubleclick.net",
        "mixpanel.com",
        "hotjar.com",
        "segment.com",
        "adservice.google.com",
        "twitter.com",
    ]
    found = []
    for domain in tracker_domains:
        if domain in text:
            found.append(domain)
    return list(set(found))

def check_sri(resp_text):
    # Look for <script> or <link> tags with integrity attribute
    scripts = re.findall(r'<script[^>]+integrity=["\']([^"\']+)["\']', resp_text, re.IGNORECASE)
    links = re.findall(r'<link[^>]+integrity=["\']([^"\']+)["\']', resp_text, re.IGNORECASE)
    return len(scripts) + len(links) > 0

@app.route("/scan", methods=["POST"])
def scan_site():
    data = request.get_json()
    url = data.get("url")
    if not url:
        return jsonify({"error": "No URL provided"}), 400

    hostname = url.split("/")[2] if url.startswith("http") else url

    try:
        session = requests.Session()
        resp = session.get(url, timeout=10, allow_redirects=True)
    except Exception as e:
        return jsonify({"error": f"Request failed: {e}"}), 500

    ssl_expiry = check_ssl_expiry(hostname)
    http_status = resp.status_code
    headers = resp.headers

    missing_security_headers = check_security_headers(headers)

    csp_header = headers.get("Content-Security-Policy", "")
    csp_ok = check_csp_sanity(csp_header)
    csp_report_uri = check_csp_report_uri(csp_header)

    insecure_cookies = check_insecure_cookies_from_headers(headers)

    trackers_detected = detect_trackers(resp.text)

    hsts = headers.get("Strict-Transport-Security", "")
    hsts_enabled = False
    if hsts:
        match = re.search(r"max-age=(\d+)", hsts)
        if match and int(match.group(1)) >= 15768000:
            hsts_enabled = True

    redirects = len(resp.history)

    mixed_content = bool(re.search(r'(?i)<script[^>]+src="http://', resp.text))

    x_content_type_options = headers.get("X-Content-Type-Options", "").lower() == "nosniff"
    x_frame_options = headers.get("X-Frame-Options", "").lower() in ("deny", "sameorigin")

    permissions_policy_present = "Permissions-Policy" in headers

    sri_present = check_sri(resp.text)

    # Check if initial request was HTTPS and if any redirects are to HTTP (downgrade)
    downgrade_redirects = False
    if resp.history:
        for r in resp.history:
            if r.url.startswith("https://") and r.headers.get("Location", "").startswith("http://"):
                downgrade_redirects = True
                break

    results = {
        "ssl_certificate_valid_until": ssl_expiry,
        "http_status": http_status,
        "missing_security_headers": missing_security_headers,
        "csp_ok": csp_ok,
        "csp_report_uri_present": csp_report_uri,
        "insecure_cookies": insecure_cookies,
        "trackers_detected": trackers_detected,
        "hsts_enabled": hsts_enabled,
        "redirects": redirects,
        "mixed_content": mixed_content,
        "x_content_type_options": x_content_type_options,
        "x_frame_options": x_frame_options,
        "permissions_policy_present": permissions_policy_present,
        "sri_present": sri_present,
        "downgrade_redirects": downgrade_redirects,
    }

    return jsonify({"report": results})

if __name__ == "__main__":
    app.run(port=5000)
