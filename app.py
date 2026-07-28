"""
IP Reputation Aggregator
-------------------------
Flask app that queries multiple threat-intel sources for a given IP
and returns a combined report.

Run:
    pip install -r requirements.txt
    cp .env.example .env   # then fill in whatever API keys you have
    python app.py
Then open http://127.0.0.1:5000
"""

import os
import re
import ipaddress
import concurrent.futures

import requests
from flask import Flask, render_template, request, jsonify
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)

APP_USERNAME = os.getenv("APP_USERNAME", "").strip()
APP_PASSWORD = os.getenv("APP_PASSWORD", "").strip()


@app.before_request
def require_login():
    """If APP_USERNAME/APP_PASSWORD are set, gate the whole app behind
    a basic auth prompt. Leave both blank to keep the app open (fine for
    local/office-only use, not recommended once the URL is public)."""
    if not APP_USERNAME or not APP_PASSWORD:
        return  # no credentials configured -> app stays open
    auth = request.authorization
    if not auth or auth.username != APP_USERNAME or auth.password != APP_PASSWORD:
        return ("Login required", 401, {"WWW-Authenticate": 'Basic realm="IP Recon"'})

ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_KEY", "").strip()
VIRUSTOTAL_KEY = os.getenv("VIRUSTOTAL_KEY", "").strip()
GREYNOISE_KEY = os.getenv("GREYNOISE_KEY", "").strip()
SHODAN_KEY = os.getenv("SHODAN_KEY", "").strip()
IPQS_KEY = os.getenv("IPQS_KEY", "").strip()  # optional, IPQualityScore

TIMEOUT = 8  # seconds per outbound request, so one slow source can't hang the page


def is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def not_configured(source):
    return {"source": source, "status": "not_configured",
            "message": "No API key configured for this source."}


def error_result(source, message):
    return {"source": source, "status": "error", "message": message}


# ---------------------------------------------------------------------------
# Individual source lookups. Each returns a plain dict; nothing raises past
# this point so one failing source never breaks the others.
# ---------------------------------------------------------------------------

def check_abuseipdb(ip):
    if not ABUSEIPDB_KEY:
        return not_configured("AbuseIPDB")
    try:
        r = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": ""},
            timeout=TIMEOUT,
        )
        if r.status_code == 401:
            return error_result("AbuseIPDB", "Invalid API key.")
        r.raise_for_status()
        d = r.json().get("data", {})
        return {
            "source": "AbuseIPDB",
            "status": "ok",
            "abuse_confidence_score": d.get("abuseConfidenceScore"),
            "total_reports": d.get("totalReports"),
            "distinct_reporters": d.get("numDistinctUsers"),
            "isp": d.get("isp"),
            "usage_type": d.get("usageType"),
            "domain": d.get("domain"),
            "country": d.get("countryCode"),
            "is_tor": d.get("isTor"),
            "is_whitelisted": d.get("isWhitelisted"),
            "last_reported_at": d.get("lastReportedAt"),
            "link": f"https://www.abuseipdb.com/check/{ip}",
        }
    except requests.RequestException as e:
        return error_result("AbuseIPDB", str(e))


def check_virustotal(ip):
    if not VIRUSTOTAL_KEY:
        return not_configured("VirusTotal")
    try:
        r = requests.get(
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            headers={"x-apikey": VIRUSTOTAL_KEY},
            timeout=TIMEOUT,
        )
        if r.status_code == 401:
            return error_result("VirusTotal", "Invalid API key.")
        r.raise_for_status()
        attrs = r.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        return {
            "source": "VirusTotal",
            "status": "ok",
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "reputation_score": attrs.get("reputation"),
            "asn": attrs.get("asn"),
            "as_owner": attrs.get("as_owner"),
            "country": attrs.get("country"),
            "link": f"https://www.virustotal.com/gui/ip-address/{ip}",
        }
    except requests.RequestException as e:
        return error_result("VirusTotal", str(e))


def check_greynoise(ip):
    if not GREYNOISE_KEY:
        return not_configured("GreyNoise")
    try:
        r = requests.get(
            f"https://api.greynoise.io/v3/community/{ip}",
            headers={"key": GREYNOISE_KEY, "Accept": "application/json"},
            timeout=TIMEOUT,
        )
        if r.status_code == 401:
            return error_result("GreyNoise", "Invalid API key.")
        if r.status_code == 404:
            return {"source": "GreyNoise", "status": "ok", "noise": False,
                     "message": "No record — IP not seen scanning the internet.",
                     "link": f"https://viz.greynoise.io/ip/{ip}"}
        r.raise_for_status()
        d = r.json()
        return {
            "source": "GreyNoise",
            "status": "ok",
            "noise": d.get("noise"),
            "riot": d.get("riot"),
            "classification": d.get("classification"),
            "name": d.get("name"),
            "message": d.get("message"),
            "link": f"https://viz.greynoise.io/ip/{ip}",
        }
    except requests.RequestException as e:
        return error_result("GreyNoise", str(e))


def check_shodan(ip):
    if not SHODAN_KEY:
        return not_configured("Shodan")
    try:
        r = requests.get(
            f"https://api.shodan.io/shodan/host/{ip}",
            params={"key": SHODAN_KEY},
            timeout=TIMEOUT,
        )
        if r.status_code == 404:
            return {"source": "Shodan", "status": "ok", "message": "No data on file for this IP.",
                     "link": f"https://www.shodan.io/host/{ip}"}
        if r.status_code == 401:
            return error_result("Shodan", "Invalid API key.")
        r.raise_for_status()
        d = r.json()
        return {
            "source": "Shodan",
            "status": "ok",
            "org": d.get("org"),
            "os": d.get("os"),
            "open_ports": sorted(d.get("ports", [])),
            "hostnames": d.get("hostnames", []),
            "vulns": sorted(d.get("vulns", [])) if d.get("vulns") else [],
            "tags": d.get("tags", []),
            "link": f"https://www.shodan.io/host/{ip}",
        }
    except requests.RequestException as e:
        return error_result("Shodan", str(e))


def check_ipqs(ip):
    if not IPQS_KEY:
        return not_configured("IPQualityScore")
    try:
        r = requests.get(
            f"https://ipqualityscore.com/api/json/ip/{IPQS_KEY}/{ip}",
            timeout=TIMEOUT,
        )
        r.raise_for_status()
        d = r.json()
        return {
            "source": "IPQualityScore",
            "status": "ok",
            "fraud_score": d.get("fraud_score"),
            "vpn": d.get("vpn"),
            "tor": d.get("tor"),
            "proxy": d.get("proxy"),
            "recent_abuse": d.get("recent_abuse"),
            "bot_status": d.get("bot_status"),
            "isp": d.get("ISP"),
            "link": f"https://www.ipqualityscore.com/free-ip-lookup-proxy-vpn-test/lookup/{ip}",
        }
    except requests.RequestException as e:
        return error_result("IPQualityScore", str(e))


def check_rdap(ip):
    """WHOIS-equivalent via RDAP — no API key required."""
    try:
        r = requests.get(f"https://rdap.org/ip/{ip}", timeout=TIMEOUT,
                          headers={"Accept": "application/rdap+json"})
        r.raise_for_status()
        d = r.json()
        entities = d.get("entities", [])
        org_name = None
        for e in entities:
            vcard = e.get("vcardArray")
            if vcard and len(vcard) > 1:
                for field in vcard[1]:
                    if field[0] == "fn":
                        org_name = field[3]
                        break
            if org_name:
                break
        return {
            "source": "RDAP / WHOIS",
            "status": "ok",
            "network_name": d.get("name"),
            "handle": d.get("handle"),
            "org": org_name,
            "country": d.get("country"),
            "start_address": d.get("startAddress"),
            "end_address": d.get("endAddress"),
            "type": d.get("type"),
            "link": f"https://www.whois.com/whois/{ip}",
        }
    except requests.RequestException as e:
        return error_result("RDAP / WHOIS", str(e))


def check_geolocation(ip):
    """Free, keyless geolocation + hosting/proxy signal from ip-api.com."""
    try:
        r = requests.get(
            f"http://ip-api.com/json/{ip}",
            params={"fields": "status,message,country,regionName,city,isp,org,as,proxy,hosting,query"},
            timeout=TIMEOUT,
        )
        r.raise_for_status()
        d = r.json()
        if d.get("status") != "success":
            return error_result("Geolocation (ip-api.com)", d.get("message", "lookup failed"))
        return {
            "source": "Geolocation (ip-api.com)",
            "status": "ok",
            "country": d.get("country"),
            "region": d.get("regionName"),
            "city": d.get("city"),
            "isp": d.get("isp"),
            "org": d.get("org"),
            "asn": d.get("as"),
            "is_proxy_or_vpn": d.get("proxy"),
            "is_hosting_provider": d.get("hosting"),
        }
    except requests.RequestException as e:
        return error_result("Geolocation (ip-api.com)", str(e))


SOURCES = [
    check_abuseipdb,
    check_virustotal,
    check_greynoise,
    check_shodan,
    check_ipqs,
    check_rdap,
    check_geolocation,
]


def compute_verdict(results):
    """Very simple heuristic summary across whatever sources returned data."""
    flags = []
    score_bits = []

    abuse = next((r for r in results if r["source"] == "AbuseIPDB" and r["status"] == "ok"), None)
    if abuse and abuse.get("abuse_confidence_score") is not None:
        score_bits.append(abuse["abuse_confidence_score"])
        if abuse["abuse_confidence_score"] >= 50:
            flags.append(f"AbuseIPDB confidence score {abuse['abuse_confidence_score']}%")

    vt = next((r for r in results if r["source"] == "VirusTotal" and r["status"] == "ok"), None)
    if vt and vt.get("malicious", 0) > 0:
        flags.append(f"{vt['malicious']} VirusTotal vendors flag this IP as malicious")

    gn = next((r for r in results if r["source"] == "GreyNoise" and r["status"] == "ok"), None)
    if gn and gn.get("classification") == "malicious":
        flags.append("GreyNoise classifies this IP as malicious internet scanning activity")

    ipqs = next((r for r in results if r["source"] == "IPQualityScore" and r["status"] == "ok"), None)
    if ipqs and ipqs.get("fraud_score") is not None and ipqs["fraud_score"] >= 75:
        flags.append(f"IPQualityScore fraud score {ipqs['fraud_score']}/100")

    if flags:
        level = "high" if len(flags) >= 2 else "medium"
    else:
        level = "low" if any(r["status"] == "ok" for r in results) else "unknown"

    return {"level": level, "flags": flags}


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/lookup")
def lookup():
    ip = request.args.get("ip", "").strip()
    if not ip or not is_valid_ip(ip):
        return jsonify({"error": "Enter a valid IPv4 or IPv6 address."}), 400

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(SOURCES)) as pool:
        results = list(pool.map(lambda fn: fn(ip), SOURCES))

    return jsonify({
        "ip": ip,
        "verdict": compute_verdict(results),
        "results": results,
    })


@app.route("/api/config-status")
def config_status():
    return jsonify({
        "AbuseIPDB": bool(ABUSEIPDB_KEY),
        "VirusTotal": bool(VIRUSTOTAL_KEY),
        "GreyNoise": bool(GREYNOISE_KEY),
        "Shodan": bool(SHODAN_KEY),
        "IPQualityScore": bool(IPQS_KEY),
    })


if __name__ == "__main__":
    port = int(os.getenv("PORT", 5000))
    debug = os.getenv("FLASK_DEBUG", "false").lower() == "true"
    app.run(debug=debug, host="0.0.0.0", port=port)
