#!/usr/bin/env python3
"""VPN Control Panel — vpn.sharif.bd
Implements the "VPS Sharif Dashboard" design with real OpenVPN data:
users (create/suspend/remove/download), connection logs, usage accounting,
server metrics (CPU/RAM/network), config export.
"""
import hashlib
import io
import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import threading
import time
import zipfile
from datetime import datetime, date
from functools import wraps

from flask import (Flask, jsonify, redirect, render_template_string, request,
                   send_file, session, url_for)

BASE = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE, "config.json")
DB_PATH = os.path.join(BASE, "usage.db")
PROFILES_DIR = os.path.join(BASE, "profiles")
STATUS_LOG = "/var/log/openvpn/status.log"
INDEX_TXT = "/etc/openvpn/server/easy-rsa/pki/index.txt"
ISSUED_DIR = "/etc/openvpn/server/easy-rsa/pki/issued"
CCD_DIR = "/etc/openvpn/server/ccd"
MGMT_SOCK = "/var/run/openvpn-server/server.sock"
OVPN_SCRIPT = "/root/openvpn-install.sh"
NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$")

with open(CONFIG_PATH) as f:
    CONFIG = json.load(f)

app = Flask(__name__)
app.secret_key = CONFIG["secret_key"]

os.makedirs(PROFILES_DIR, exist_ok=True)


# ---------------------------------------------------------------- database
def db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS usage ("
                 "name TEXT PRIMARY KEY, rx INTEGER DEFAULT 0, tx INTEGER DEFAULT 0)")
    conn.execute("CREATE TABLE IF NOT EXISTS clients_meta ("
                 "name TEXT PRIMARY KEY, seq INTEGER, created_ts INTEGER)")
    conn.execute("CREATE TABLE IF NOT EXISTS logs ("
                 "id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, "
                 "action TEXT, ts INTEGER, ip TEXT)")
    conn.execute("CREATE TABLE IF NOT EXISTS metrics ("
                 "ts INTEGER, cpu REAL, ram REAL, mbps REAL)")
    conn.execute("CREATE TABLE IF NOT EXISTS daily ("
                 "day TEXT PRIMARY KEY, bytes INTEGER DEFAULT 0)")
    return conn


# ------------------------------------------------------------ client certs
def list_cert_clients():
    """Valid (non-revoked) client CNs from easy-rsa index."""
    out = []
    seen = set()
    try:
        with open(INDEX_TXT) as f:
            for line in f:
                parts = line.strip().split("\t")
                if len(parts) < 6 or parts[0] != "V":
                    continue
                m = re.search(r"/CN=(.+)$", parts[-1])
                if not m:
                    continue
                cn = m.group(1)
                if cn.startswith("server_") or cn in seen:
                    continue
                seen.add(cn)
                out.append(cn)
    except OSError:
        pass
    return out


def cert_created_ts(name):
    try:
        r = subprocess.run(
            ["openssl", "x509", "-startdate", "-noout", "-in",
             os.path.join(ISSUED_DIR, name + ".crt")],
            capture_output=True, text=True, timeout=10)
        val = r.stdout.strip().split("=", 1)[1]
        return int(datetime.strptime(val, "%b %d %H:%M:%S %Y %Z").timestamp())
    except Exception:
        return int(time.time())


def ensure_meta(names):
    """Assign stable VPN-#### ids and creation dates for new certs."""
    conn = db()
    known = {r[0] for r in conn.execute("SELECT name FROM clients_meta")}
    new = [n for n in names if n not in known]
    if new:
        cur = conn.execute("SELECT COALESCE(MAX(seq),0) FROM clients_meta").fetchone()[0]
        new.sort(key=cert_created_ts)
        for n in new:
            cur += 1
            conn.execute("INSERT INTO clients_meta(name,seq,created_ts) VALUES(?,?,?)",
                         (n, cur, cert_created_ts(n)))
        conn.commit()
    meta = {r[0]: (r[1], r[2]) for r in
            conn.execute("SELECT name,seq,created_ts FROM clients_meta")}
    conn.close()
    return meta


def is_suspended(name):
    p = os.path.join(CCD_DIR, name)
    try:
        with open(p) as f:
            return "disable" in f.read()
    except OSError:
        return False


def set_suspended(name, suspended):
    p = os.path.join(CCD_DIR, name)
    if suspended:
        with open(p, "w") as f:
            f.write("disable\n")
        mgmt_kill(name)
    else:
        if os.path.exists(p):
            os.remove(p)


def mgmt_kill(cn):
    """Disconnect a live client via the OpenVPN management socket."""
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(3)
        s.connect(MGMT_SOCK)
        s.recv(4096)
        s.sendall(("kill %s\n" % cn).encode())
        time.sleep(0.2)
        s.recv(4096)
        s.close()
    except OSError:
        pass


def run_script(*args):
    return subprocess.run(
        ["bash", OVPN_SCRIPT] + list(args),
        capture_output=True, text=True, timeout=180,
        env={**os.environ, "HOME": "/root", "TERM": "dumb"})


def profile_path(name, materialize=True):
    p = os.path.join(PROFILES_DIR, name + ".ovpn")
    if not os.path.exists(p) and materialize:
        alt = os.path.join("/root", name + ".ovpn")
        if os.path.exists(alt):
            shutil.copy(alt, p)
    return p if os.path.exists(p) else None


# ------------------------------------------------------- background sampler
online = {}            # cn -> {real, since, rx, tx}
online_lock = threading.Lock()
_last_seen = {}        # session key -> (rx, tx)
_prev_keys = None      # session keys from previous poll (None = first run)
_prev_cpu = None       # (busy, total)
_prev_net = None       # (bytes_total, ts)
_last_metric_insert = 0
cur_metrics = {"cpu": 0.0, "ram": 0.0, "mbps": 0.0}


def parse_status():
    clients = []
    try:
        with open(STATUS_LOG) as f:
            lines = f.read().splitlines()
    except OSError:
        return clients
    in_list = False
    for line in lines:
        if line.startswith("Common Name,Real Address"):
            in_list = True
            continue
        if line.startswith("ROUTING TABLE") or line.startswith("GLOBAL STATS"):
            in_list = False
            continue
        if in_list:
            parts = line.split(",")
            if len(parts) >= 5:
                clients.append({"cn": parts[0], "real": parts[1],
                                "rx": int(parts[2]), "tx": int(parts[3]),
                                "since": parts[4]})
    return clients


def default_iface():
    try:
        r = subprocess.run(["ip", "route", "show", "default"],
                           capture_output=True, text=True, timeout=5)
        return r.stdout.split(" dev ")[1].split()[0]
    except Exception:
        return "eth0"


IFACE = default_iface()


def read_cpu():
    with open("/proc/stat") as f:
        parts = f.readline().split()[1:]
    vals = [int(x) for x in parts]
    idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
    total = sum(vals)
    return idle, total


def read_ram():
    info = {}
    with open("/proc/meminfo") as f:
        for line in f:
            k, v = line.split(":", 1)
            info[k] = int(v.strip().split()[0])
    total = info.get("MemTotal", 1)
    avail = info.get("MemAvailable", 0)
    return 100.0 * (total - avail) / total


def read_net_bytes():
    with open("/proc/net/dev") as f:
        for line in f:
            if line.strip().startswith(IFACE + ":"):
                cols = line.split(":", 1)[1].split()
                return int(cols[0]) + int(cols[8])
    return 0


def sample_metrics(conn):
    global _prev_cpu, _prev_net, _last_metric_insert
    now = time.time()
    idle, total = read_cpu()
    if _prev_cpu:
        dt = total - _prev_cpu[1]
        di = idle - _prev_cpu[0]
        cur_metrics["cpu"] = max(0.0, min(100.0, 100.0 * (dt - di) / dt)) if dt > 0 else 0.0
    _prev_cpu = (idle, total)
    cur_metrics["ram"] = read_ram()
    nb = read_net_bytes()
    if _prev_net:
        d_bytes = max(0, nb - _prev_net[0])
        d_t = now - _prev_net[1]
        if d_t > 0:
            cur_metrics["mbps"] = d_bytes * 8 / d_t / 1e6
        conn.execute("INSERT INTO daily(day,bytes) VALUES(?,?) "
                     "ON CONFLICT(day) DO UPDATE SET bytes=bytes+?",
                     (date.today().isoformat(), d_bytes, d_bytes))
    _prev_net = (nb, now)
    if now - _last_metric_insert >= 60:
        _last_metric_insert = now
        conn.execute("INSERT INTO metrics(ts,cpu,ram,mbps) VALUES(?,?,?,?)",
                     (int(now), cur_metrics["cpu"], cur_metrics["ram"],
                      cur_metrics["mbps"]))
        conn.execute("DELETE FROM metrics WHERE ts < ?", (int(now) - 13 * 3600,))


def sampler_loop():
    global _last_seen, _prev_keys
    while True:
        try:
            conn = db()
            clients = parse_status()
            seen, deltas = {}, {}
            keys = set()
            for c in clients:
                key = (c["cn"], c["real"], c["since"])
                keys.add(key)
                last_rx, last_tx = _last_seen.get(key, (0, 0))
                d_rx = c["rx"] - last_rx if c["rx"] >= last_rx else c["rx"]
                d_tx = c["tx"] - last_tx if c["tx"] >= last_tx else c["tx"]
                seen[key] = (c["rx"], c["tx"])
                if d_rx or d_tx:
                    acc = deltas.setdefault(c["cn"], [0, 0])
                    acc[0] += d_rx
                    acc[1] += d_tx
            _last_seen = seen
            for cn, (d_rx, d_tx) in deltas.items():
                conn.execute("INSERT INTO usage(name,rx,tx) VALUES(?,?,?) "
                             "ON CONFLICT(name) DO UPDATE SET rx=rx+?, tx=tx+?",
                             (cn, d_rx, d_tx, d_rx, d_tx))
            # connect / disconnect events
            if _prev_keys is not None:
                now = int(time.time())
                for k in keys - _prev_keys:
                    conn.execute("INSERT INTO logs(username,action,ts,ip) "
                                 "VALUES(?,?,?,?)",
                                 (k[0], "Connected", now, k[1].rsplit(":", 1)[0]))
                for k in _prev_keys - keys:
                    conn.execute("INSERT INTO logs(username,action,ts,ip) "
                                 "VALUES(?,?,?,?)",
                                 (k[0], "Disconnected", now, k[1].rsplit(":", 1)[0]))
                conn.execute("DELETE FROM logs WHERE id NOT IN "
                             "(SELECT id FROM logs ORDER BY id DESC LIMIT 500)")
            _prev_keys = keys
            sample_metrics(conn)
            conn.commit()
            conn.close()
            with online_lock:
                online.clear()
                for c in clients:
                    online[c["cn"]] = c
        except Exception:
            pass
        time.sleep(10)


# -------------------------------------------------------------- formatting
def fmt_bytes(n):
    gb = n / 1073741824.0
    if gb >= 100:
        return "%.0f GB" % gb
    if gb >= 1:
        return "%.1f GB" % gb
    mb = n / 1048576.0
    if mb >= 1:
        return "%.0f MB" % mb
    return "%.0f KB" % max(0, n / 1024.0)


def fmt_when(ts):
    d = datetime.fromtimestamp(ts)
    t = d.strftime("%I:%M %p").lstrip("0")
    today = date.today()
    if d.date() == today:
        return "Today, " + t
    if (today - d.date()).days == 1:
        return "Yesterday, " + t
    return d.strftime("%b %d") + ", " + t


def fmt_ago(ts):
    s = int(time.time()) - ts
    if s < 60:
        return "just now"
    if s < 3600:
        return "%d min ago" % (s // 60)
    if s < 86400:
        return "%d hr ago" % (s // 3600)
    return "%d d ago" % (s // 86400)


def uptime_short():
    with open("/proc/uptime") as f:
        s = float(f.read().split()[0])
    return "%dd %dh" % (s // 86400, (s % 86400) // 3600)


def chart_series(rows, n=12, span=12 * 3600):
    """Bucket (ts, value) rows into n averages over the last `span` seconds."""
    now = time.time()
    buckets = [[] for _ in range(n)]
    for ts, v in rows:
        i = int((ts - (now - span)) / (span / n))
        if 0 <= i < n:
            buckets[i].append(v)
    out, prev = [], None
    for b in buckets:
        if b:
            prev = sum(b) / len(b)
        out.append(prev)
    # back-fill leading gaps with first known value
    first = next((v for v in out if v is not None), 0.0)
    return [round(v if v is not None else first, 1) for v in out]


# ------------------------------------------------------------------- auth
def check_login(user, password):
    h = hashlib.sha256(password.encode()).hexdigest()
    return user == CONFIG["admin_user"] and h == CONFIG["admin_pass_sha256"]


def login_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if not session.get("auth"):
            return redirect(url_for("login"))
        return fn(*a, **kw)
    return wrapper


def api_auth(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if not session.get("auth"):
            return jsonify({"error": "unauthorized"}), 401
        return fn(*a, **kw)
    return wrapper


# -------------------------------------------------------------- state API
def build_state():
    names = list_cert_clients()
    meta = ensure_meta(names)
    conn = db()
    totals = {r[0]: r[1] + r[2] for r in conn.execute("SELECT name,rx,tx FROM usage")}
    log_rows = conn.execute(
        "SELECT username,action,ts,ip FROM logs ORDER BY id DESC LIMIT 100").fetchall()
    mrows = conn.execute("SELECT ts,cpu,ram,mbps FROM metrics ORDER BY ts").fetchall()
    today_bytes = conn.execute("SELECT bytes FROM daily WHERE day=?",
                               (date.today().isoformat(),)).fetchone()
    conn.close()

    with online_lock:
        live = set(online.keys())

    users = []
    total_usage = 0
    for n in names:
        seq, cts = meta.get(n, (0, int(time.time())))
        b = totals.get(n, 0)
        total_usage += b
        users.append({
            "id": "VPN-%04d" % seq,
            "username": n,
            "created": datetime.fromtimestamp(cts).strftime("%b %d, %Y"),
            "createdTs": cts,
            "usageBytes": b,
            "usageLabel": fmt_bytes(b),
            "status": "suspended" if is_suspended(n) else "active",
            "online": n in live,
        })

    logs = [{"username": u, "action": a, "timestamp": fmt_when(ts), "ip": ip}
            for u, a, ts, ip in log_rows]
    notifications = [{"text": "%s %s" % (u, a.lower()),
                      "time": fmt_ago(ts),
                      "kind": "green" if a == "Connected" else "red"}
                     for u, a, ts, ip in log_rows[:3]] or \
                    [{"text": "No activity yet", "time": "", "kind": "accent"}]

    cores = os.cpu_count() or 1
    load_pct = min(100, round(os.getloadavg()[0] / cores * 100))
    return {
        "users": users,
        "logs": logs,
        "notifications": notifications,
        "stats": {
            "onlineCount": len(live),
            "activeAccounts": sum(1 for u in users if u["status"] == "active"),
            "totalUsers": len(users),
            "totalUsage": fmt_bytes(total_usage),
            "cpu": {"current": round(cur_metrics["cpu"]),
                    "points": chart_series([(r[0], r[1]) for r in mrows])},
            "ram": {"current": round(cur_metrics["ram"]),
                    "points": chart_series([(r[0], r[2]) for r in mrows])},
            "net": chart_series([(r[0], r[3]) for r in mrows]),
            "uptime": uptime_short(),
            "load": "%d%%" % load_pct,
            "bandwidthToday": fmt_bytes(today_bytes[0] if today_bytes else 0),
        },
        "admin": CONFIG["admin_user"],
    }


@app.route("/api/state")
@api_auth
def api_state():
    return jsonify(build_state())


@app.route("/api/profile", methods=["POST"])
@api_auth
def api_profile():
    d = request.get_json(silent=True) or {}
    cur = d.get("current_password", "")
    if hashlib.sha256(cur.encode()).hexdigest() != CONFIG["admin_pass_sha256"]:
        return jsonify({"error": "Current password is incorrect"}), 403
    new_user = (d.get("username") or "").strip()
    new_pass = d.get("new_password") or ""
    if new_user and new_user != CONFIG["admin_user"]:
        if not re.match(r"^[a-zA-Z0-9_.-]{3,32}$", new_user):
            return jsonify({"error": "Username must be 3-32 chars: letters, numbers, . _ -"}), 400
        CONFIG["admin_user"] = new_user
    if new_pass:
        if len(new_pass) < 6:
            return jsonify({"error": "New password must be at least 6 characters"}), 400
        CONFIG["admin_pass_sha256"] = hashlib.sha256(new_pass.encode()).hexdigest()
    with open(CONFIG_PATH, "w") as f:
        json.dump(CONFIG, f, indent=2)
    os.chmod(CONFIG_PATH, 0o600)
    return jsonify({"ok": True, "admin": CONFIG["admin_user"]})


@app.route("/api/users", methods=["POST"])
@api_auth
def api_create():
    name = (request.get_json(silent=True) or {}).get("name", "").strip()
    if not NAME_RE.match(name):
        return jsonify({"error": "Invalid name: use letters, numbers, _ and -"}), 400
    if name in list_cert_clients():
        return jsonify({"error": "User already exists"}), 409
    try:
        r = run_script("client", "add", name)
    except subprocess.TimeoutExpired:
        return jsonify({"error": "Timed out creating profile"}), 500
    src = os.path.join("/root", name + ".ovpn")
    if r.returncode != 0 or not os.path.exists(src):
        return jsonify({"error": ("Create failed: " + (r.stderr or r.stdout))[-300:]}), 500
    shutil.move(src, os.path.join(PROFILES_DIR, name + ".ovpn"))
    ensure_meta([name])
    return jsonify({"ok": True})


@app.route("/api/users/<name>/toggle", methods=["POST"])
@api_auth
def api_toggle(name):
    if not NAME_RE.match(name) or name not in list_cert_clients():
        return jsonify({"error": "Unknown user"}), 404
    now_suspended = not is_suspended(name)
    set_suspended(name, now_suspended)
    return jsonify({"ok": True,
                    "status": "suspended" if now_suspended else "active"})


@app.route("/api/users/<name>", methods=["DELETE"])
@api_auth
def api_remove(name):
    if not NAME_RE.match(name) or name not in list_cert_clients():
        return jsonify({"error": "Unknown user"}), 404
    try:
        r = run_script("client", "revoke", name, "--force")
    except subprocess.TimeoutExpired:
        return jsonify({"error": "Timed out revoking"}), 500
    if r.returncode != 0:
        return jsonify({"error": ("Revoke failed: " + (r.stderr or r.stdout))[-300:]}), 500
    mgmt_kill(name)
    set_suspended(name, False)
    p = os.path.join(PROFILES_DIR, name + ".ovpn")
    if os.path.exists(p):
        os.remove(p)
    return jsonify({"ok": True})


@app.route("/download/<name>")
@login_required
def download(name):
    if not NAME_RE.match(name) or name not in list_cert_clients():
        return "not found", 404
    p = profile_path(name)
    if not p:
        return "profile file not found", 404
    return send_file(p, as_attachment=True, attachment_filename=name + ".ovpn")


@app.route("/download-all")
@login_required
def download_all():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for n in list_cert_clients():
            p = profile_path(n)
            if p:
                z.write(p, n + ".ovpn")
    buf.seek(0)
    return send_file(buf, mimetype="application/zip", as_attachment=True,
                     attachment_filename="vpn-configs.zip")


# -------------------------------------------------------------- templates
LOGIN_HTML = """
<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>VPN Control Panel — Login</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=Oswald:wght@500;600&display=swap" rel="stylesheet">
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Inter',sans-serif;background:#F1F3F5;color:#1A1D21;
 display:flex;align-items:center;justify-content:center;min-height:100vh}
.card{background:#FFFFFF;border:1px solid #E9ECEF;padding:40px;border-radius:16px;
 width:380px;box-shadow:0 4px 16px rgba(0,0,0,0.06)}
.logo{display:flex;align-items:center;gap:10px;margin-bottom:24px}
.logo-badge{width:36px;height:36px;border-radius:8px;background:rgba(216,16,35,0.1);
 color:#D81023;display:flex;align-items:center;justify-content:center}
h1{font-family:'Oswald',sans-serif;font-size:17px;font-weight:600;
 text-transform:uppercase;letter-spacing:0.01em}
.sub{font-size:11px;color:#9CA3AF;margin-top:1px}
label{display:block;font-size:12.5px;font-weight:600;color:#6B7280;margin:14px 0 6px}
input{width:100%;padding:10px 12px;border-radius:8px;border:1px solid #E9ECEF;
 background:#F8F9FA;color:#1A1D21;font-size:14px;font-family:inherit;outline:none}
input:focus{border-color:#D81023}
button{width:100%;margin-top:22px;padding:11px;border:none;border-radius:8px;
 background:#D81023;color:#fff;font-size:13.5px;font-weight:600;cursor:pointer;font-family:inherit}
button:hover{background:#B90D1E}
.err{background:rgba(216,16,35,0.08);color:#D81023;padding:10px 14px;
 border-radius:8px;font-size:13px;margin-bottom:6px}
</style></head><body><div class="card">
<div class="logo"><div class="logo-badge">
<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="7" rx="1.5"/><rect x="2" y="14" width="20" height="7" rx="1.5"/><circle cx="6.5" cy="6.5" r="0.8" fill="currentColor" stroke="none"/><circle cx="6.5" cy="17.5" r="0.8" fill="currentColor" stroke="none"/></svg>
</div><div><h1>{{ host or 'VPN Panel' }}</h1><div class="sub">VPN Control Panel</div></div></div>
{% with msgs = get_flashed_messages() %}{% for m in msgs %}
<div class="err">{{ m }}</div>{% endfor %}{% endwith %}
<form method="post">
<label>Username</label><input name="username" autofocus required>
<label>Password</label><input name="password" type="password" required>
<button>Log In</button></form></div></body></html>
"""

APP_HTML = r"""
<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>VPN Control Panel</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=Oswald:wght@500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
:root{--bg:#FFFFFF;--surface:#F8F9FA;--surface-alt:#F1F3F5;--border:#E9ECEF;
 --text:#1A1D21;--muted:#6B7280;--faint:#9CA3AF;--accent:#D81023;
 --accent-bg:rgba(216,16,35,0.10);--accent-bg-soft:rgba(216,16,35,0.07);
 --green:#10B981;--green-bg:rgba(16,185,129,0.10);--red:#D81023;
 --red-bg:rgba(216,16,35,0.10);--shadow:0 4px 16px rgba(0,0,0,0.06);
 --grid-line:rgba(0,0,0,0.06)}
*{box-sizing:border-box;margin:0;padding:0}
html,body{height:100%}
::-webkit-scrollbar{width:8px;height:8px}
::-webkit-scrollbar-thumb{background:rgba(128,128,128,0.35);border-radius:8px}
::-webkit-scrollbar-track{background:transparent}
input,button{font-family:inherit}
@keyframes toastIn{from{opacity:0;transform:translateX(-50%) translateY(8px)}to{opacity:1;transform:translateX(-50%) translateY(0)}}
body{position:fixed;inset:0;display:flex;background:var(--bg);color:var(--text);
 font-family:'Inter',sans-serif;overflow:hidden}
.oswald{font-family:'Oswald',sans-serif;letter-spacing:0.01em;text-transform:uppercase}
.mono{font-family:'JetBrains Mono',monospace}
/* sidebar */
.sidebar{width:240px;flex-shrink:0;background:var(--surface);border-right:1px solid var(--border);
 display:flex;flex-direction:column;padding:20px 14px}
.logo-row{display:flex;align-items:center;gap:10px;padding:4px 8px 28px 8px}
.logo-badge{width:32px;height:32px;border-radius:8px;background:var(--accent-bg);color:var(--accent);
 display:flex;align-items:center;justify-content:center;flex-shrink:0}
.logo-title{font-family:'Oswald',sans-serif;font-size:16px;font-weight:600;text-transform:uppercase}
.logo-sub{font-size:11px;color:var(--faint);margin-top:1px}
nav{display:flex;flex-direction:column;gap:2px;flex:1}
.nav-item{display:flex;align-items:center;gap:12px;padding:10px 12px;border-radius:8px;
 cursor:pointer;font-size:13.5px;font-weight:500;color:var(--muted);
 transition:background .15s,color .15s}
.nav-item:hover{background:var(--surface-alt)}
.nav-item.active{background:var(--accent-bg);color:var(--accent);font-weight:600}
.sidebar-foot{margin-top:auto;padding:12px 8px 4px 8px;font-size:12px;color:var(--faint);
 display:flex;align-items:center;gap:8px;border-top:1px solid var(--border)}
.server-dot{width:7px;height:7px;border-radius:50%;background:var(--green);
 box-shadow:0 0 0 3px var(--green-bg)}
/* main */
.main{flex:1;min-width:0;display:flex;flex-direction:column;height:100%}
header{height:64px;flex-shrink:0;display:flex;align-items:center;justify-content:space-between;
 padding:0 28px;border-bottom:1px solid var(--border);background:var(--bg)}
.view-title{font-family:'Oswald',sans-serif;font-size:20px;font-weight:600;text-transform:uppercase}
.hdr-right{display:flex;align-items:center;gap:8px;position:relative}
.icon-btn{width:36px;height:36px;border-radius:8px;border:1px solid var(--border);
 background:var(--surface);color:var(--muted);display:flex;align-items:center;
 justify-content:center;cursor:pointer;position:relative}
.notif-dot{position:absolute;top:7px;right:7px;width:6px;height:6px;border-radius:50%;background:var(--red)}
.dropdown{position:absolute;top:44px;right:0;width:280px;background:var(--surface);
 border:1px solid var(--border);border-radius:12px;box-shadow:var(--shadow);z-index:20;overflow:hidden}
.dropdown-hd{padding:12px 16px;font-size:13px;font-weight:700;border-bottom:1px solid var(--border)}
.notif-row{display:flex;gap:10px;padding:12px 16px;border-bottom:1px solid var(--border)}
.notif-row:last-child{border-bottom:none}
.notif-b{width:8px;height:8px;border-radius:50%;margin-top:5px;flex-shrink:0}
.notif-text{font-size:13px;line-height:1.4}
.notif-time{font-size:11.5px;color:var(--faint);margin-top:2px}
.avatar-btn{display:flex;align-items:center;gap:8px;padding:5px 10px 5px 6px;border-radius:100px;
 border:1px solid var(--border);background:var(--surface);cursor:pointer;color:var(--text)}
.avatar-circle{width:26px;height:26px;border-radius:50%;background:var(--accent);color:#fff;
 font-size:12px;font-weight:700;display:flex;align-items:center;justify-content:center}
.avatar-name{font-size:13px;font-weight:600}
.avatar-dd{position:absolute;top:44px;right:0;width:180px;background:var(--surface);
 border:1px solid var(--border);border-radius:12px;box-shadow:var(--shadow);z-index:20;padding:6px}
.menu-item{padding:9px 10px;border-radius:7px;font-size:13.5px;cursor:pointer}
.menu-item:hover{background:var(--surface-alt)}
.menu-item.danger{color:var(--red)}
.menu-div{height:1px;background:var(--border);margin:4px 2px}
main{flex:1;overflow-y:auto;padding:28px;display:flex;flex-direction:column;gap:20px}
/* cards */
.qa-grid{display:grid;grid-template-columns:1.4fr 1fr 1fr;gap:16px}
.qa-primary{background:var(--accent);color:#fff;border-radius:14px;padding:20px;display:flex;
 align-items:center;gap:14px;cursor:pointer;box-shadow:var(--shadow)}
.qa-primary .ic{width:44px;height:44px;border-radius:10px;background:rgba(255,255,255,0.18);
 display:flex;align-items:center;justify-content:center;flex-shrink:0}
.qa-t{font-family:'Oswald',sans-serif;font-size:16.5px;font-weight:600;text-transform:none}
.qa-s{font-size:12.5px;opacity:.85;margin-top:2px}
.qa-card{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:20px;
 display:flex;align-items:center;gap:14px;cursor:pointer}
.qa-card .ic{width:40px;height:40px;border-radius:10px;background:var(--accent-bg-soft);
 color:var(--accent);display:flex;align-items:center;justify-content:center;flex-shrink:0}
.qa-card .qa-t{font-size:15.5px}
.qa-card .qa-s{color:var(--muted);opacity:1}
.stats-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:16px}
.stat-card{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:18px 20px}
.stat-label{font-size:12.5px;font-weight:600;color:var(--muted);text-transform:uppercase;letter-spacing:.03em}
.stat-value{font-size:28px;font-weight:800;letter-spacing:-.02em;margin-top:6px}
.stat-foot{font-size:12px;color:var(--faint);margin-top:4px}
.chart-value{font-size:15px;font-weight:700}
.two-col{display:grid;grid-template-columns:1.4fr 1fr;gap:16px;align-items:stretch}
.panel{background:var(--surface);border:1px solid var(--border);border-radius:14px;overflow:hidden;
 display:flex;flex-direction:column}
.panel-hd{padding:18px 20px;border-bottom:1px solid var(--border);display:flex;align-items:center;
 justify-content:space-between;gap:12px}
.panel-title{font-family:'Oswald',sans-serif;font-size:16.5px;font-weight:600;text-transform:none;letter-spacing:.01em}
.panel-sub{font-size:12.5px;color:var(--faint);margin-top:2px}
.search{display:flex;align-items:center;gap:8px;background:var(--surface-alt);
 border:1px solid var(--border);border-radius:8px;padding:7px 10px;color:var(--faint);min-width:200px}
.search input{border:none;outline:none;background:transparent;color:var(--text);font-size:13.5px;width:100%}
.btn-primary{background:var(--accent);color:#fff;border:none;border-radius:8px;padding:9px 16px;
 font-size:13.5px;font-weight:600;cursor:pointer;white-space:nowrap}
.btn-primary:hover{background:#B90D1E}
/* users table */
.tbl-hd{display:flex;padding:0 16px;border-bottom:1px solid var(--border)}
.tbl-hc{padding:11px 0;font-size:11px;font-weight:700;text-transform:uppercase;
 letter-spacing:.03em;color:var(--faint)}
.tbl-hc.sortable{cursor:pointer;user-select:none}
.tbl-body{flex:1;overflow-y:auto}
.tbl-row{display:flex;align-items:center;padding:0 16px;border-bottom:1px solid var(--border)}
.tbl-row:last-child{border-bottom:none}
.cell{padding:13px 16px 13px 0}
.cell-id{font-size:12.5px;color:var(--faint);font-family:'JetBrains Mono',monospace}
.cell-user{font-size:13.5px;font-weight:600}
.cell-muted{font-size:13px;color:var(--muted)}
.st-dot{width:7px;height:7px;border-radius:50%;flex-shrink:0}
.st-text{font-size:13px;font-weight:600}
.act-btn{width:28px;height:28px;border-radius:7px;border:1px solid var(--border);background:transparent;
 color:var(--muted);display:flex;align-items:center;justify-content:center;cursor:pointer;flex-shrink:0}
.act-btn:hover{background:var(--surface-alt)}
.act-btn.danger{color:var(--red)}
.empty{padding:40px 16px;text-align:center;font-size:13.5px;color:var(--faint)}
/* logs */
.log-scroll{flex:1;overflow-y:auto;padding:6px 8px;max-height:420px}
.log-row{display:flex;align-items:center;gap:10px;padding:10px 12px;border-radius:8px}
.log-ic{width:22px;height:22px;border-radius:6px;display:flex;align-items:center;
 justify-content:center;flex-shrink:0}
.log-user{font-size:13.5px;font-weight:600}
.log-meta{font-size:12px;color:var(--faint);margin-top:1px}
.logtbl-wrap{padding:4px 8px 12px 8px;max-height:560px;overflow-y:auto}
.logtbl-hd{display:flex;padding:12px 16px;font-size:11.5px;font-weight:700;text-transform:uppercase;
 letter-spacing:.03em;color:var(--faint);position:sticky;top:0;background:var(--surface)}
.logtbl-row{display:flex;align-items:center;padding:12px 16px;border-top:1px solid var(--border)}
.pill{display:inline-block;padding:3px 10px;border-radius:100px;font-size:12px;font-weight:600}
/* server status */
.bigchart{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:20px 24px;flex:1}
.bars{display:flex;align-items:flex-end;gap:10px;height:160px;padding:20px}
.bar-col{flex:1;display:flex;flex-direction:column;align-items:center;justify-content:flex-end;height:100%;gap:8px}
.bar{width:100%;background:var(--accent);border-radius:4px 4px 0 0}
.bar-label{font-size:11px;color:var(--faint)}
/* download configs */
.cfg-grid{display:grid;grid-template-columns:repeat(2,1fr);gap:12px;padding:20px}
.cfg-card{display:flex;align-items:center;gap:12px;background:var(--surface-alt);
 border:1px solid var(--border);border-radius:10px;padding:12px 14px}
.cfg-avatar{width:36px;height:36px;border-radius:8px;background:var(--accent-bg);color:var(--accent);
 font-weight:700;font-size:14px;display:flex;align-items:center;justify-content:center;flex-shrink:0}
.cfg-user{font-size:13.5px;font-weight:600}
.cfg-id{font-size:11.5px;color:var(--faint);font-family:'JetBrains Mono',monospace;margin-top:1px}
.cfg-dl{width:32px;height:32px;border-radius:8px;border:1px solid var(--border);background:var(--surface);
 color:var(--muted);display:flex;align-items:center;justify-content:center;cursor:pointer;flex-shrink:0}
/* modal / toast */
.modal-overlay{position:fixed;inset:0;background:rgba(0,0,0,0.5);display:flex;align-items:center;
 justify-content:center;z-index:50}
.modal-card{width:420px;background:var(--surface);border:1px solid var(--border);border-radius:16px;
 box-shadow:var(--shadow);padding:24px}
.modal-title{font-family:'Oswald',sans-serif;font-size:18px;font-weight:600;letter-spacing:.01em}
.modal-x{width:28px;height:28px;border-radius:8px;border:1px solid var(--border);background:transparent;
 color:var(--muted);display:flex;align-items:center;justify-content:center;cursor:pointer}
.modal-label{font-size:12.5px;font-weight:600;color:var(--muted);margin-bottom:6px}
.modal-input{width:100%;border:1px solid var(--border);background:var(--surface-alt);border-radius:8px;
 padding:10px 12px;font-size:14px;color:var(--text);outline:none}
.modal-hint{font-size:12px;color:var(--faint);margin-top:8px;line-height:1.5}
.modal-cancel{flex:1;padding:10px;border-radius:8px;border:1px solid var(--border);background:transparent;
 color:var(--text);font-size:13.5px;font-weight:600;cursor:pointer}
.modal-submit{flex:1;padding:10px;border-radius:8px;border:none;background:var(--accent);color:#fff;
 font-size:13.5px;font-weight:600;cursor:pointer}
.toast{position:fixed;bottom:28px;left:50%;transform:translateX(-50%);background:var(--text);
 color:var(--bg);padding:12px 20px;border-radius:10px;font-size:13.5px;font-weight:600;
 box-shadow:var(--shadow);z-index:60;animation:toastIn .2s ease-out}
.hide{display:none!important}
body.compact .cell{padding:8px 16px 8px 0}
.swatch-row{display:flex;gap:10px;margin-top:8px}
.swatch{width:36px;height:36px;border-radius:10px;cursor:pointer;border:2px solid transparent;
 display:flex;align-items:center;justify-content:center;color:#fff}
.swatch.sel{border-color:var(--text)}
.seg{display:flex;gap:0;margin-top:8px;border:1px solid var(--border);border-radius:8px;overflow:hidden;width:fit-content}
.seg div{padding:8px 16px;font-size:13px;font-weight:600;cursor:pointer;color:var(--muted);background:var(--surface-alt)}
.seg div.sel{background:var(--accent);color:#fff}
</style></head><body>

<aside class="sidebar">
  <div class="logo-row">
    <div class="logo-badge"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="7" rx="1.5"/><rect x="2" y="14" width="20" height="7" rx="1.5"/><circle cx="6.5" cy="6.5" r="0.8" fill="currentColor" stroke="none"/><circle cx="6.5" cy="17.5" r="0.8" fill="currentColor" stroke="none"/></svg></div>
    <div><div class="logo-title" id="logoTitle">VPN Panel</div><div class="logo-sub">VPN Control Panel</div></div>
  </div>
  <nav id="nav">
    <div class="nav-item" data-view="dashboard"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/></svg><span>Dashboard</span></div>
    <div class="nav-item" data-action="create"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><line x1="19" y1="8" x2="19" y2="14"/><line x1="16" y1="11" x2="22" y2="11"/></svg><span>Create User</span></div>
    <div class="nav-item" data-view="manage"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg><span>Manage Users</span></div>
    <div class="nav-item" data-view="connections"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15.5 14"/></svg><span>Connections Log</span></div>
    <div class="nav-item" data-view="server"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="6" rx="1.2"/><rect x="2" y="15" width="20" height="6" rx="1.2"/><line x1="6" y1="6" x2="6" y2="6"/><line x1="6" y1="18" x2="6" y2="18"/><line x1="10" y1="6" x2="17" y2="6"/><line x1="10" y1="18" x2="17" y2="18"/></svg><span>Server Status</span></div>
    <div class="nav-item" data-view="downloads"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg><span>Download Configs</span></div>
  </nav>
  <div class="sidebar-foot"><div class="server-dot"></div><span>Server online &middot; <span id="uptimeShort">—</span></span></div>
</aside>

<div class="main">
  <header>
    <div class="view-title" id="viewTitle">Dashboard</div>
    <div class="hdr-right">
      <div style="position:relative">
        <button class="icon-btn" id="notifBtn" title="Notifications">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.7 21a2 2 0 0 1-3.4 0"/></svg>
          <div class="notif-dot"></div>
        </button>
        <div class="dropdown hide" id="notifDD"><div class="dropdown-hd">Notifications</div><div id="notifList"></div></div>
      </div>
      <div style="position:relative">
        <button class="avatar-btn" id="avatarBtn">
          <div class="avatar-circle" id="avatarInitial">A</div>
          <span class="avatar-name" id="avatarName">Admin</span>
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"/></svg>
        </button>
        <div class="avatar-dd hide" id="avatarDD">
          <div class="menu-item" onclick="openProfile()">Profile</div>
          <div class="menu-item" onclick="openSettings()">Settings</div>
          <div class="menu-div"></div>
          <div class="menu-item danger" onclick="location.href='/logout'">Log out</div>
        </div>
      </div>
    </div>
  </header>
  <main id="content"></main>
</div>

<div class="modal-overlay hide" id="modal">
  <div class="modal-card" id="modalCard">
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:20px">
      <div class="modal-title">Create New VPN User</div>
      <button class="modal-x" onclick="closeModal()"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button>
    </div>
    <div class="modal-label">Username</div>
    <input class="modal-input" id="newUsername" placeholder="e.g. arif_rahman">
    <div class="modal-hint">A unique .ovpn profile will be generated for this user automatically.</div>
    <div style="display:flex;gap:10px;margin-top:24px">
      <button class="modal-cancel" onclick="closeModal()">Cancel</button>
      <button class="modal-submit" id="modalSubmit" onclick="submitCreate()">Create User</button>
    </div>
  </div>
</div>
<div class="modal-overlay hide" id="profileModal">
  <div class="modal-card">
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:20px">
      <div class="modal-title">Profile</div>
      <button class="modal-x" onclick="closeProfile()"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button>
    </div>
    <div class="modal-label">Admin username</div>
    <input class="modal-input" id="pfUsername">
    <div class="modal-label" style="margin-top:14px">New password <span style="font-weight:400;color:var(--faint)">(leave blank to keep current)</span></div>
    <input class="modal-input" id="pfNewPass" type="password" placeholder="••••••••">
    <div class="modal-label" style="margin-top:14px">Current password <span style="color:var(--red)">*</span></div>
    <input class="modal-input" id="pfCurPass" type="password" placeholder="Required to save changes">
    <div class="modal-hint">Changes take effect immediately. You stay logged in on this device.</div>
    <div style="display:flex;gap:10px;margin-top:24px">
      <button class="modal-cancel" onclick="closeProfile()">Cancel</button>
      <button class="modal-submit" id="pfSubmit" onclick="submitProfile()">Save Changes</button>
    </div>
  </div>
</div>

<div class="modal-overlay hide" id="settingsModal">
  <div class="modal-card">
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:20px">
      <div class="modal-title">Settings</div>
      <button class="modal-x" onclick="closeSettings()"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button>
    </div>
    <div class="modal-label">Accent color</div>
    <div class="swatch-row" id="swatches"></div>
    <div class="modal-label" style="margin-top:20px">Table density</div>
    <div class="seg" id="densitySeg">
      <div data-d="comfortable">Comfortable</div>
      <div data-d="compact">Compact</div>
    </div>
    <div class="modal-hint">Preferences are saved in this browser.</div>
    <div style="display:flex;gap:10px;margin-top:24px">
      <button class="modal-submit" onclick="closeSettings()">Done</button>
    </div>
  </div>
</div>
<div class="toast hide" id="toast"></div>

<script>
var S = { view:(new URLSearchParams(location.search).get('view')||'dashboard'),
          q:'', sortKey:'username', sortDir:'asc', data:null };
if (location.hostname) document.getElementById('logoTitle').textContent = location.hostname;
var TITLES = { dashboard:'Dashboard', manage:'Manage Users', connections:'Connections Log',
               server:'Server Status', downloads:'Download Configs' };

var ICONS = {
  download:'<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>',
  pause:'<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="6" y="4" width="4" height="16" rx="1"/><rect x="14" y="4" width="4" height="16" rx="1"/></svg>',
  play:'<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="6 4 20 12 6 20 6 4"/></svg>',
  trash:'<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/><path d="M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/></svg>',
  up:'<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="18 15 12 9 6 15"/></svg>',
  down:'<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"/></svg>',
  search:'<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>',
  userPlus:'<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><line x1="19" y1="8" x2="19" y2="14"/><line x1="16" y1="11" x2="22" y2="11"/></svg>',
  clock:'<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15.5 14"/></svg>',
  dl19:'<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>'
};

function $(id){ return document.getElementById(id); }
function esc(s){ return String(s).replace(/[&<>"']/g, function(c){
  return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]; }); }

var toastTimer;
function toast(msg){
  var t = $('toast'); t.textContent = msg; t.classList.remove('hide');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(function(){ t.classList.add('hide'); }, 2600);
}

/* ---- data ---- */
function refresh(cb){
  fetch('/api/state').then(function(r){
    if (r.status === 401){ location.href = '/login'; return null; }
    return r.json();
  }).then(function(d){
    if (!d) return;
    S.data = d;
    $('uptimeShort').textContent = d.stats.uptime;
    $('avatarName').textContent = d.admin;
    $('avatarInitial').textContent = d.admin.charAt(0).toUpperCase();
    renderNotifs();
    render();
    if (cb) cb();
  }).catch(function(){});
}

function filteredUsers(){
  var q = S.q.trim().toLowerCase();
  var list = S.data.users.filter(function(u){
    return u.username.toLowerCase().indexOf(q) >= 0 || u.id.toLowerCase().indexOf(q) >= 0;
  });
  var k = S.sortKey, dir = S.sortDir === 'asc' ? 1 : -1;
  list.sort(function(a,b){
    var av, bv;
    if (k === 'dataUsage'){ av = a.usageBytes; bv = b.usageBytes; }
    else if (k === 'created'){ av = a.createdTs; bv = b.createdTs; }
    else if (k === 'online'){ av = a.online ? 1 : 0; bv = b.online ? 1 : 0; }
    else { av = String(a[k]).toLowerCase(); bv = String(b[k]).toLowerCase(); }
    return av < bv ? -dir : av > bv ? dir : 0;
  });
  return list;
}

/* ---- charts ---- */
function linePoints(data, w, h, pad){
  var max = Math.max.apply(null, data.concat([1])) * 1.15;
  var n = data.length;
  return data.map(function(v,i){
    var x = (i/(n-1))*w;
    var y = h - pad - (v/max)*(h - pad*2);
    return x.toFixed(1)+','+y.toFixed(1);
  }).join(' ');
}
function chartSvg(data, w, h, color, fill, grid){
  var lp = linePoints(data, w, h, w > 300 ? 8 : 4);
  var g = '';
  if (grid){ g = [40,80,120].map(function(y){
    return '<line x1="0" y1="'+y+'" x2="'+w+'" y2="'+y+'" stroke="var(--grid-line)" stroke-width="1"/>'; }).join(''); }
  return '<svg viewBox="0 0 '+w+' '+h+'" width="100%" height="'+h+'" preserveAspectRatio="none" style="margin-top:'+(grid?14:8)+'px">'+
    g+'<polygon points="'+lp+' '+w+','+h+' 0,'+h+'" fill="'+fill+'" stroke="none"/>'+
    '<polyline points="'+lp+'" fill="none" stroke="'+color+'" stroke-width="'+(grid?2.5:2)+'" stroke-linecap="round" stroke-linejoin="round"/></svg>';
}

/* ---- renderers ---- */
function arrow(k){ return S.sortKey === k ? (S.sortDir === 'asc' ? ' ↑' : ' ↓') : ''; }

function searchBox(){
  return '<div class="search">'+ICONS.search+
    '<input id="searchInput" placeholder="Search users..." value="'+esc(S.q)+'" oninput="onSearch(this.value)"></div>';
}

function usersTable(){
  var rows = filteredUsers();
  var h = '<div class="tbl-hd">'+
    '<div class="tbl-hc" style="flex:1.1">User ID</div>'+
    '<div class="tbl-hc sortable" style="flex:1.5" onclick="sortBy(\'username\')">Username'+arrow('username')+'</div>'+
    '<div class="tbl-hc sortable" style="flex:1.3" onclick="sortBy(\'created\')">Creation Date'+arrow('created')+'</div>'+
    '<div class="tbl-hc sortable" style="flex:1.2" onclick="sortBy(\'dataUsage\')">Data Usage'+arrow('dataUsage')+'</div>'+
    '<div class="tbl-hc sortable" style="flex:1.0" onclick="sortBy(\'online\')">Status'+arrow('online')+'</div>'+
    '<div class="tbl-hc sortable" style="flex:1.1" onclick="sortBy(\'status\')">Account'+arrow('status')+'</div>'+
    '<div class="tbl-hc" style="flex:1.3;text-align:right">Actions</div></div><div class="tbl-body">';
  if (!rows.length) h += '<div class="empty">No users match your search.</div>';
  rows.forEach(function(u){
    var active = u.status === 'active';
    var col = active ? 'var(--green)' : 'var(--red)';
    var onCol = u.online ? 'var(--green)' : 'var(--faint)';
    h += '<div class="tbl-row">'+
      '<div class="cell cell-id" style="flex:1.1">'+esc(u.id)+'</div>'+
      '<div class="cell cell-user" style="flex:1.5">'+esc(u.username)+'</div>'+
      '<div class="cell cell-muted" style="flex:1.3">'+esc(u.created)+'</div>'+
      '<div class="cell cell-muted" style="flex:1.2">'+esc(u.usageLabel)+'</div>'+
      '<div style="flex:1.0;display:flex;align-items:center;gap:7px">'+
        '<div class="st-dot" style="background:'+onCol+'"></div>'+
        '<span class="st-text" style="color:'+onCol+'">'+(u.online?'Online':'Offline')+'</span></div>'+
      '<div style="flex:1.1;display:flex;align-items:center;gap:7px">'+
        '<div class="st-dot" style="background:'+col+'"></div>'+
        '<span class="st-text" style="color:'+col+'">'+(active?'Active':'Suspended')+'</span></div>'+
      '<div style="flex:1.3;display:flex;align-items:center;justify-content:flex-end;gap:6px">'+
        '<button class="act-btn" title="Download OVPN" onclick="downloadCfg(\''+u.username+'\')">'+ICONS.download+'</button>'+
        '<button class="act-btn" title="'+(active?'Suspend':'Activate')+'" onclick="toggleUser(\''+u.username+'\')">'+
          (active?ICONS.pause:ICONS.play)+'</button>'+
        '<button class="act-btn danger" title="Remove" onclick="removeUser(\''+u.username+'\')">'+ICONS.trash+'</button>'+
      '</div></div>';
  });
  return h + '</div>';
}

function viewDashboard(){
  var st = S.data.stats;
  return '<div class="qa-grid">'+
    '<div class="qa-primary" onclick="openModal()"><div class="ic">'+ICONS.userPlus+'</div>'+
      '<div><div class="qa-t">Create New VPN User</div><div class="qa-s">Provision an OpenVPN profile in seconds</div></div></div>'+
    '<div class="qa-card" onclick="setView(\'connections\')"><div class="ic">'+ICONS.clock+'</div>'+
      '<div><div class="qa-t">View Active Connections</div><div class="qa-s">'+st.onlineCount+' users online now</div></div></div>'+
    '<div class="qa-card" onclick="downloadAll()"><div class="ic">'+ICONS.dl19+'</div>'+
      '<div><div class="qa-t">Download All Configs</div><div class="qa-s">Export .ovpn archive for all users</div></div></div>'+
  '</div>'+
  '<div class="stats-grid">'+
    '<div class="stat-card"><div class="stat-label">Active Users</div><div class="stat-value">'+st.activeAccounts+'</div>'+
      '<div class="stat-foot">of '+st.totalUsers+' total accounts</div></div>'+
    '<div class="stat-card"><div class="stat-label">Server Data Usage</div><div class="stat-value">'+esc(st.totalUsage)+'</div>'+
      '<div class="stat-foot">all time, all users</div></div>'+
    '<div class="stat-card"><div style="display:flex;align-items:center;justify-content:space-between">'+
      '<div class="stat-label">CPU Usage</div><div class="chart-value">'+st.cpu.current+'%</div></div>'+
      chartSvg(st.cpu.points,240,56,'var(--accent)','rgba(216,16,35,0.12)')+'</div>'+
    '<div class="stat-card"><div style="display:flex;align-items:center;justify-content:space-between">'+
      '<div class="stat-label">RAM Usage</div><div class="chart-value">'+st.ram.current+'%</div></div>'+
      chartSvg(st.ram.points,240,56,'var(--green)','rgba(16,185,129,0.12)')+'</div>'+
  '</div>'+
  '<div class="two-col">'+
    '<div class="panel"><div class="panel-hd"><div class="panel-title">User Management</div>'+searchBox()+'</div>'+usersTable()+'</div>'+
    '<div class="panel"><div class="panel-hd"><div class="panel-title">Recent Activity</div></div>'+
      '<div class="log-scroll">'+recentLogs()+'</div></div>'+
  '</div>';
}

function recentLogs(){
  var logs = S.data.logs.slice(0,8);
  if (!logs.length) return '<div class="empty">No activity yet.</div>';
  return logs.map(function(l){
    var con = l.action === 'Connected';
    return '<div class="log-row">'+
      '<div class="log-ic" style="background:'+(con?'var(--green-bg)':'var(--red-bg)')+';color:'+(con?'var(--green)':'var(--red)')+'">'+
        (con?ICONS.up:ICONS.down)+'</div>'+
      '<div style="flex:1;min-width:0"><div class="log-user">'+esc(l.username)+
        ' <span style="color:'+(con?'var(--green)':'var(--faint)')+';font-weight:600">'+l.action+'</span></div>'+
      '<div class="log-meta">'+esc(l.timestamp)+' &middot; '+esc(l.ip)+'</div></div></div>';
  }).join('');
}

function viewManage(){
  return '<div class="panel"><div class="panel-hd">'+
    '<div><div class="panel-title">All VPN Users</div><div class="panel-sub">'+S.data.stats.totalUsers+' accounts total</div></div>'+
    '<div style="display:flex;align-items:center;gap:10px">'+searchBox()+
    '<button class="btn-primary" onclick="openModal()">+ New User</button></div></div>'+
    usersTable()+'</div>';
}

function viewConnections(){
  var logs = S.data.logs;
  var rows = logs.length ? logs.map(function(l){
    var con = l.action === 'Connected';
    return '<div class="logtbl-row">'+
      '<div style="flex:1.4;font-size:13.5px;font-weight:600">'+esc(l.username)+'</div>'+
      '<div style="flex:1"><span class="pill" style="background:'+(con?'var(--green-bg)':'var(--surface-alt)')+
        ';color:'+(con?'var(--green)':'var(--muted)')+'">'+l.action+'</span></div>'+
      '<div style="flex:1.4;font-size:13px;color:var(--muted)">'+esc(l.timestamp)+'</div>'+
      '<div style="flex:1.2;font-size:12.5px;color:var(--muted)" class="mono">'+esc(l.ip)+'</div></div>';
  }).join('') : '<div class="empty">No connections logged yet.</div>';
  return '<div class="panel"><div class="panel-hd">'+
    '<div><div class="panel-title">Connections Log</div>'+
    '<div class="panel-sub">Live connect / disconnect activity across all users</div></div></div>'+
    '<div class="logtbl-wrap"><div class="logtbl-hd">'+
    '<div style="flex:1.4">Username</div><div style="flex:1">Action</div>'+
    '<div style="flex:1.4">Timestamp</div><div style="flex:1.2">IP Address</div></div>'+rows+'</div></div>';
}

function viewServer(){
  var st = S.data.stats;
  var maxBar = Math.max.apply(null, st.net.concat([1]));
  var bars = st.net.map(function(v,i){
    return '<div class="bar-col"><div class="bar" style="height:'+Math.max(6,(v/maxBar)*100)+'%" title="'+v+' Mbps"></div>'+
      '<div class="bar-label">'+(11-i)+'h</div></div>';
  }).join('');
  return '<div class="stats-grid">'+
    '<div class="stat-card"><div class="stat-label">Uptime</div><div class="stat-value">'+esc(st.uptime)+'</div>'+
      '<div class="stat-foot">no restarts detected</div></div>'+
    '<div class="stat-card"><div class="stat-label">Active Users</div><div class="stat-value">'+st.activeAccounts+'</div>'+
      '<div class="stat-foot">of '+st.totalUsers+' total accounts</div></div>'+
    '<div class="stat-card"><div class="stat-label">Server Load</div><div class="stat-value">'+esc(st.load)+'</div>'+
      '<div class="stat-foot">average across cores</div></div>'+
    '<div class="stat-card"><div class="stat-label">Bandwidth Today</div><div class="stat-value">'+esc(st.bandwidthToday)+'</div>'+
      '<div class="stat-foot">up / down combined</div></div>'+
  '</div>'+
  '<div class="two-col">'+
    '<div class="bigchart"><div class="stat-label">CPU Usage &middot; last 12h</div>'+
      chartSvg(st.cpu.points,480,160,'var(--accent)','rgba(216,16,35,0.12)',true)+'</div>'+
    '<div class="bigchart"><div class="stat-label">RAM Usage &middot; last 12h</div>'+
      chartSvg(st.ram.points,480,160,'var(--green)','rgba(16,185,129,0.12)',true)+'</div>'+
  '</div>'+
  '<div class="panel"><div class="panel-hd"><div class="panel-title">Network Throughput &middot; last 12h (Mbps)</div></div>'+
    '<div class="bars">'+bars+'</div></div>';
}

function viewDownloads(){
  var rows = filteredUsers();
  var cards = rows.length ? rows.map(function(u){
    return '<div class="cfg-card"><div class="cfg-avatar">'+esc(u.username.charAt(0).toUpperCase())+'</div>'+
      '<div style="flex:1;min-width:0"><div class="cfg-user">'+esc(u.username)+'</div>'+
      '<div class="cfg-id">'+esc(u.id)+'</div></div>'+
      '<button class="cfg-dl" onclick="downloadCfg(\''+u.username+'\')">'+ICONS.download+'</button></div>';
  }).join('') : '<div class="empty" style="grid-column:1/-1">No users match your search.</div>';
  return '<div class="panel"><div class="panel-hd">'+
    '<div><div class="panel-title">Download Configs</div>'+
    '<div class="panel-sub">Export .ovpn profiles for individual users or all at once</div></div>'+
    '<div style="display:flex;align-items:center;gap:10px">'+searchBox()+
    '<button class="btn-primary" onclick="downloadAll()">Download All</button></div></div>'+
    '<div class="cfg-grid">'+cards+'</div></div>';
}

function render(){
  if (!S.data) return;
  var focused = document.activeElement && document.activeElement.id === 'searchInput';
  var pos = focused ? document.activeElement.selectionStart : 0;
  var views = { dashboard:viewDashboard, manage:viewManage, connections:viewConnections,
                server:viewServer, downloads:viewDownloads };
  if (!views[S.view]) S.view = 'dashboard';
  $('content').innerHTML = views[S.view]();
  $('viewTitle').textContent = TITLES[S.view];
  document.querySelectorAll('#nav .nav-item').forEach(function(el){
    el.classList.toggle('active', el.getAttribute('data-view') === S.view);
  });
  if (focused){
    var inp = $('searchInput');
    if (inp){ inp.focus(); inp.setSelectionRange(pos, pos); }
  }
}

function renderNotifs(){
  $('notifList').innerHTML = S.data.notifications.map(function(n){
    var col = n.kind === 'green' ? 'var(--green)' : n.kind === 'red' ? 'var(--red)' : 'var(--accent)';
    return '<div class="notif-row"><div class="notif-b" style="background:'+col+'"></div>'+
      '<div><div class="notif-text">'+esc(n.text)+'</div><div class="notif-time">'+esc(n.time)+'</div></div></div>';
  }).join('');
}

/* ---- interactions ---- */
function setView(v){ S.view = v; S.q = ''; render(); closeDD(); }
function onSearch(v){ S.q = v; render(); }
function sortBy(k){
  if (S.sortKey === k) S.sortDir = S.sortDir === 'asc' ? 'desc' : 'asc';
  else { S.sortKey = k; S.sortDir = 'asc'; }
  render();
}

function openModal(){ $('modal').classList.remove('hide'); $('newUsername').value=''; $('newUsername').focus(); closeDD(); }
function closeModal(){ $('modal').classList.add('hide'); }
function submitCreate(){
  var name = $('newUsername').value.trim();
  if (!name) return;
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$/.test(name)){
    toast('Invalid name: use letters, numbers, _ and -'); return;
  }
  var btn = $('modalSubmit');
  btn.disabled = true; btn.textContent = 'Creating...';
  fetch('/api/users', { method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({name:name}) })
  .then(function(r){ return r.json().then(function(d){ return {ok:r.ok, d:d}; }); })
  .then(function(res){
    btn.disabled = false; btn.textContent = 'Create User';
    if (res.ok){ closeModal(); toast(name+' created successfully'); refresh(); }
    else toast(res.d.error || 'Failed to create user');
  })
  .catch(function(){ btn.disabled=false; btn.textContent='Create User'; toast('Network error'); });
}

function toggleUser(name){
  fetch('/api/users/'+encodeURIComponent(name)+'/toggle', {method:'POST'})
  .then(function(r){ return r.json(); })
  .then(function(d){
    if (d.ok){ toast(name+' '+(d.status === 'suspended' ? 'suspended' : 'activated')); refresh(); }
    else toast(d.error || 'Failed');
  });
}

function removeUser(name){
  if (!confirm('Remove user "'+name+'"? Their certificate will be revoked permanently.')) return;
  fetch('/api/users/'+encodeURIComponent(name), {method:'DELETE'})
  .then(function(r){ return r.json(); })
  .then(function(d){
    if (d.ok){ toast(name+' removed'); refresh(); }
    else toast(d.error || 'Failed');
  });
}

function downloadCfg(name){
  toast('Downloading '+name+'.ovpn...');
  location.href = '/download/'+encodeURIComponent(name);
}
function downloadAll(){
  toast('Preparing archive for '+S.data.stats.totalUsers+' users...');
  location.href = '/download-all';
}

/* ---- profile ---- */
function openProfile(){
  closeDD();
  $('pfUsername').value = S.data ? S.data.admin : '';
  $('pfNewPass').value = ''; $('pfCurPass').value = '';
  $('profileModal').classList.remove('hide');
  $('pfUsername').focus();
}
function closeProfile(){ $('profileModal').classList.add('hide'); }
function submitProfile(){
  var cur = $('pfCurPass').value;
  if (!cur){ toast('Enter your current password to save'); return; }
  var body = { current_password: cur, username: $('pfUsername').value.trim(),
               new_password: $('pfNewPass').value };
  var btn = $('pfSubmit');
  btn.disabled = true; btn.textContent = 'Saving...';
  fetch('/api/profile', { method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify(body) })
  .then(function(r){ return r.json().then(function(d){ return {ok:r.ok, d:d}; }); })
  .then(function(res){
    btn.disabled = false; btn.textContent = 'Save Changes';
    if (res.ok){
      closeProfile(); toast('Profile updated');
      $('avatarName').textContent = res.d.admin;
      $('avatarInitial').textContent = res.d.admin.charAt(0).toUpperCase();
      refresh();
    } else toast(res.d.error || 'Failed to update profile');
  })
  .catch(function(){ btn.disabled=false; btn.textContent='Save Changes'; toast('Network error'); });
}

/* ---- settings ---- */
var ACCENTS = { crimson:'#D81023', blue:'#3B82F6', violet:'#8B5CF6', teal:'#14B8A6' };
function prefs(){
  try { return JSON.parse(localStorage.getItem('vpnPanelPrefs')) || {}; }
  catch(e){ return {}; }
}
function savePrefs(p){ localStorage.setItem('vpnPanelPrefs', JSON.stringify(p)); }
function hexRgb(h){
  return parseInt(h.slice(1,3),16)+','+parseInt(h.slice(3,5),16)+','+parseInt(h.slice(5,7),16);
}
function applyPrefs(){
  var p = prefs();
  var hex = ACCENTS[p.accent] || ACCENTS.crimson;
  var rgb = hexRgb(hex);
  var rs = document.documentElement.style;
  rs.setProperty('--accent', hex);
  rs.setProperty('--accent-bg', 'rgba('+rgb+',0.10)');
  rs.setProperty('--accent-bg-soft', 'rgba('+rgb+',0.07)');
  document.body.classList.toggle('compact', p.density === 'compact');
}
function renderSettings(){
  var p = prefs();
  var acc = p.accent || 'crimson';
  $('swatches').innerHTML = Object.keys(ACCENTS).map(function(k){
    return '<div class="swatch'+(k===acc?' sel':'')+'" style="background:'+ACCENTS[k]+'" title="'+k+'" onclick="setAccent(\''+k+'\')">'+
      (k===acc?'<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>':'')+'</div>';
  }).join('');
  var d = p.density === 'compact' ? 'compact' : 'comfortable';
  document.querySelectorAll('#densitySeg div').forEach(function(el){
    el.classList.toggle('sel', el.getAttribute('data-d') === d);
  });
}
function setAccent(k){
  var p = prefs(); p.accent = k; savePrefs(p); applyPrefs(); renderSettings(); render();
}
function setDensity(d){
  var p = prefs(); p.density = d; savePrefs(p); applyPrefs(); renderSettings();
}
function openSettings(){ closeDD(); renderSettings(); $('settingsModal').classList.remove('hide'); }
function closeSettings(){ $('settingsModal').classList.add('hide'); }
document.querySelectorAll('#densitySeg div').forEach(function(el){
  el.onclick = function(){ setDensity(el.getAttribute('data-d')); };
});
applyPrefs();

/* dropdowns */
function closeDD(){ $('notifDD').classList.add('hide'); $('avatarDD').classList.add('hide'); }
$('notifBtn').onclick = function(e){ e.stopPropagation();
  $('avatarDD').classList.add('hide'); $('notifDD').classList.toggle('hide'); };
$('avatarBtn').onclick = function(e){ e.stopPropagation();
  $('notifDD').classList.add('hide'); $('avatarDD').classList.toggle('hide'); };
document.addEventListener('click', function(e){
  if (!e.target.closest('.dropdown') && !e.target.closest('.avatar-dd')) closeDD();
});
$('modal').addEventListener('click', function(e){ if (e.target === this) closeModal(); });
$('profileModal').addEventListener('click', function(e){ if (e.target === this) closeProfile(); });
$('settingsModal').addEventListener('click', function(e){ if (e.target === this) closeSettings(); });
$('newUsername').addEventListener('keydown', function(e){ if (e.key === 'Enter') submitCreate(); });
$('pfCurPass').addEventListener('keydown', function(e){ if (e.key === 'Enter') submitProfile(); });
document.addEventListener('keydown', function(e){
  if (e.key === 'Escape'){ closeModal(); closeProfile(); closeSettings(); closeDD(); } });

/* nav */
document.querySelectorAll('#nav .nav-item').forEach(function(el){
  el.onclick = function(){
    if (el.getAttribute('data-action') === 'create') openModal();
    else setView(el.getAttribute('data-view'));
  };
});

refresh();
setInterval(function(){
  if (!document.querySelector('.modal-overlay:not(.hide)') &&
      !(document.activeElement && document.activeElement.id === 'searchInput')) refresh();
}, 10000);
</script>
</body></html>
"""


# ------------------------------------------------------------------ routes
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        if check_login(request.form.get("username", ""),
                       request.form.get("password", "")):
            session["auth"] = True
            session.permanent = True
            return redirect(url_for("dashboard"))
        from flask import flash
        flash("Invalid username or password")
        time.sleep(1)
    return render_template_string(LOGIN_HTML, host=request.host.split(":")[0])


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def dashboard():
    return APP_HTML


if __name__ == "__main__":
    os.makedirs(CCD_DIR, exist_ok=True)
    t = threading.Thread(target=sampler_loop, daemon=True)
    t.start()
    app.run(host="127.0.0.1", port=8085, threaded=True)
