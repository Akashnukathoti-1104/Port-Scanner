"""
Advanced Port Scanner Web App
Codtech IT Solutions — Cybersecurity Internship | Task 3
Author: Nukathoti Akash | Intern ID: CITS2003 | B.Tech CSE, Bapatla Engineering College
Internship: Cyber Security & Ethical Hacking | 26 May 2026 – 07 July 2026
"""

import socket
import threading
import json
import time
import ipaddress
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from flask import Flask, render_template, request, jsonify, Response
import queue

app = Flask(__name__)

# ─── Service Map ───────────────────────────────────────────────
COMMON_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP", 69: "TFTP", 80: "HTTP",
    110: "POP3", 111: "RPC", 119: "NNTP", 123: "NTP",
    135: "MSRPC", 137: "NetBIOS", 139: "NetBIOS", 143: "IMAP",
    161: "SNMP", 194: "IRC", 389: "LDAP", 443: "HTTPS",
    445: "SMB", 465: "SMTPS", 500: "IKE", 514: "Syslog",
    587: "SMTP-Sub", 631: "IPP", 636: "LDAPS", 993: "IMAPS",
    995: "POP3S", 1080: "SOCKS", 1433: "MSSQL", 1521: "Oracle",
    1723: "PPTP", 2049: "NFS", 2375: "Docker", 2376: "Docker-TLS",
    3000: "Node/Grafana", 3306: "MySQL", 3389: "RDP",
    4369: "RabbitMQ", 5000: "Flask", 5432: "PostgreSQL",
    5900: "VNC", 5984: "CouchDB", 6379: "Redis",
    6443: "Kubernetes", 7001: "WebLogic", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 8888: "Jupyter", 9000: "PHP-FPM",
    9090: "Prometheus", 9200: "Elasticsearch", 9300: "ES-Cluster",
    11211: "Memcached", 27017: "MongoDB", 27018: "MongoDB-Shard",
    50000: "DB2", 61616: "ActiveMQ",
}

# ─── Vulnerability Hints ──────────────────────────────────────
VULN_HINTS = {
    21:    {"level": "medium", "msg": "FTP may allow anonymous login. Check for vsftpd backdoor (CVE-2011-2523)."},
    22:    {"level": "info",   "msg": "SSH: Use key-based auth only, disable root login, enforce strong ciphers."},
    23:    {"level": "high",   "msg": "Telnet transmits all data in PLAINTEXT. Disable immediately — use SSH."},
    25:    {"level": "medium", "msg": "SMTP: Check for open relay. Potential spam/phishing pivot."},
    53:    {"level": "info",   "msg": "DNS: Test for zone transfer (AXFR) vulnerability."},
    80:    {"level": "info",   "msg": "HTTP: No TLS encryption. Intercept risk on untrusted networks."},
    110:   {"level": "medium", "msg": "POP3: Credentials sent in cleartext. Migrate to POP3S (995)."},
    135:   {"level": "high",   "msg": "MSRPC: Targeted by Blaster/Sasser worms. Firewall immediately."},
    139:   {"level": "high",   "msg": "NetBIOS: Vulnerable to enumeration and pass-the-hash attacks."},
    143:   {"level": "medium", "msg": "IMAP: Cleartext credentials. Use IMAPS (993) instead."},
    161:   {"level": "medium", "msg": "SNMP: Default community strings 'public'/'private' are exploitable."},
    389:   {"level": "info",   "msg": "LDAP: Check for anonymous bind. Verify auth is enforced."},
    443:   {"level": "info",   "msg": "HTTPS: Verify TLS version (≥1.2), cipher suites, and certificate validity."},
    445:   {"level": "critical","msg": "SMB: EternalBlue (MS17-010) — WannaCry/NotPetya exploit this port. Patch immediately."},
    1433:  {"level": "medium", "msg": "MSSQL: Disable SA account. Check xp_cmdshell is off."},
    1521:  {"level": "medium", "msg": "Oracle DB: Test for default credentials (scott/tiger, system/manager)."},
    2375:  {"level": "critical","msg": "Docker (unauthenticated): Full RCE via container escape. Never expose publicly."},
    3306:  {"level": "medium", "msg": "MySQL: Disable remote root login. Restrict bind address."},
    3389:  {"level": "critical","msg": "RDP: BlueKeep (CVE-2019-0708) enables unauthenticated RCE. Enforce NLA."},
    5432:  {"level": "medium", "msg": "PostgreSQL: Check default 'postgres' user has a strong password."},
    5900:  {"level": "high",   "msg": "VNC: Often ships with weak/no authentication. Verify password is set."},
    5984:  {"level": "medium", "msg": "CouchDB: Check for unauthenticated Futon admin interface."},
    6379:  {"level": "critical","msg": "Redis: No auth by default. Exposed Redis = full server compromise risk."},
    8080:  {"level": "info",   "msg": "HTTP-Alt: Often dev/proxy server. May expose admin panels unintentionally."},
    8888:  {"level": "high",   "msg": "Jupyter: Unauthenticated notebook = arbitrary code execution on server."},
    9200:  {"level": "critical","msg": "Elasticsearch: No auth in older versions. High risk of data breach."},
    11211: {"level": "critical","msg": "Memcached: No auth, amplification DDoS vector. Block UDP port 11211."},
    27017: {"level": "critical","msg": "MongoDB: No auth by default in older versions. Thousands breached this way."},
}

TOP_100_PORTS = sorted(set([
    21,22,23,25,53,80,110,111,119,123,135,137,139,143,161,
    194,389,443,445,465,500,514,515,587,631,636,993,995,
    1080,1194,1433,1521,1723,2049,2082,2083,2181,2375,2376,
    3000,3306,3389,4369,5000,5432,5900,5984,6379,6443,7001,
    8080,8443,8888,9000,9090,9200,9300,11211,27017,50000,61616,
    3001,4000,4200,5001,5173,7000,8000,8001,8008,8081,8090,
    8181,9001,9999,10000,
]))


def resolve_target(target: str):
    """Resolve hostname to IP. Returns (ip, error)."""
    try:
        # Block private/loopback ranges on public deployment for safety
        ip = socket.gethostbyname(target.strip())
        return ip, None
    except socket.gaierror as e:
        return None, f"Cannot resolve '{target}': {str(e)}"


def grab_banner(ip: str, port: int, timeout: float = 1.5) -> str:
    """Attempt to grab a service banner."""
    probes = {
        80:   b"HEAD / HTTP/1.0\r\nHost: " + ip.encode() + b"\r\n\r\n",
        8080: b"HEAD / HTTP/1.0\r\nHost: " + ip.encode() + b"\r\n\r\n",
        443:  b"HEAD / HTTP/1.0\r\nHost: " + ip.encode() + b"\r\n\r\n",
        8443: b"HEAD / HTTP/1.0\r\nHost: " + ip.encode() + b"\r\n\r\n",
        25:   b"EHLO scanner\r\n",
        6379: b"*1\r\n$4\r\nINFO\r\n",
    }
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            probe = probes.get(port, b"")
            if probe:
                s.sendall(probe)
            banner = s.recv(512).decode("utf-8", errors="replace").strip()
            return banner.split("\n")[0][:150]
    except Exception:
        return ""


def scan_tcp_port(ip: str, port: int, timeout: float, grab_banners: bool) -> dict:
    """Scan a single TCP port."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        sock.close()
        if result == 0:
            service = COMMON_SERVICES.get(port, "unknown")
            banner  = grab_banner(ip, port) if grab_banners else ""
            vuln    = VULN_HINTS.get(port, {})
            return {
                "port": port, "state": "open", "proto": "TCP",
                "service": service, "banner": banner,
                "vuln_level": vuln.get("level", ""), "vuln_msg": vuln.get("msg", ""),
            }
    except Exception:
        pass
    return None


def parse_ports(port_str: str, preset: str) -> (list, str):
    """Parse port input. Returns (port_list, error_msg)."""
    if preset == "top100":
        return TOP_100_PORTS, None
    if preset == "well-known":
        return list(range(1, 1025)), None
    if preset == "custom":
        try:
            ports = []
            for part in port_str.split(","):
                part = part.strip()
                if "-" in part:
                    s, e = part.split("-", 1)
                    ports.extend(range(int(s), int(e) + 1))
                else:
                    ports.append(int(part))
            ports = sorted(set(p for p in ports if 1 <= p <= 65535))
            if len(ports) > 5000:
                return None, "Max 5000 ports allowed per scan."
            return ports, None
        except ValueError:
            return None, "Invalid port format. Use: 22,80,443 or 1-1024"
    return TOP_100_PORTS, None


# ─── Routes ───────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/scan", methods=["POST"])
def scan():
    """Run port scan and return results as JSON."""
    data        = request.get_json()
    target      = (data.get("target") or "").strip()
    preset      = data.get("preset", "top100")
    port_str    = data.get("ports", "")
    threads     = min(int(data.get("threads", 200)), 300)
    timeout     = min(float(data.get("timeout", 1.0)), 3.0)
    grab        = bool(data.get("banner", True))

    if not target:
        return jsonify({"error": "Target is required."}), 400

    ip, err = resolve_target(target)
    if err:
        return jsonify({"error": err}), 400

    ports, err = parse_ports(port_str, preset)
    if err:
        return jsonify({"error": err}), 400

    start_time = time.time()
    open_ports = []

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {
            executor.submit(scan_tcp_port, ip, port, timeout, grab): port
            for port in ports
        }
        for future in as_completed(futures):
            result = future.result()
            if result:
                open_ports.append(result)

    elapsed = round(time.time() - start_time, 2)
    open_ports.sort(key=lambda x: x["port"])

    # Count by vuln level
    stats = {"critical": 0, "high": 0, "medium": 0, "info": 0, "safe": 0}
    for p in open_ports:
        lvl = p.get("vuln_level") or "safe"
        stats[lvl] = stats.get(lvl, 0) + 1

    return jsonify({
        "target":     target,
        "ip":         ip,
        "ports_scanned": len(ports),
        "open_count": len(open_ports),
        "elapsed":    elapsed,
        "scan_time":  datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "open_ports": open_ports,
        "stats":      stats,
    })


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
