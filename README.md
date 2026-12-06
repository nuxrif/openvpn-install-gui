<div align="center">

# 🛡️ OpenVPN Installer with GUI

**One command. A full OpenVPN server with a beautiful web control panel.**

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Ubuntu%2020.04%2B%20%7C%20Debian%2011%2B-orange.svg)](#requirements)
[![Made with Python](https://img.shields.io/badge/Backend-Python%20%2B%20Flask-blue.svg)](#)
[![OpenVPN](https://img.shields.io/badge/VPN-OpenVPN-EA7E20.svg)](#)

Create VPN users, download `.ovpn` profiles, suspend accounts, watch live
connections and server health — all from your browser.

![Dashboard](screenshots/dashboard.png)

</div>

---

## ✨ Features

| | |
|---|---|
| 👤 **User management** | Create / suspend / activate / remove VPN users from the browser. Searchable, sortable table with live **Online/Offline** status and **Active/Suspended** account state. |
| ⛔ **Real suspend** | Suspended users are blocked by OpenVPN itself (`ccd` disable) and any live session is killed instantly. Re-activate with one click. |
| 📥 **Config downloads** | Download any user's `.ovpn` with one click, or export **all profiles as a single ZIP**. |
| 📊 **Usage accounting** | Per-user upload/download tracked every 10 seconds — survives reconnects and reboots. |
| 🕐 **Connections log** | Automatic connect / disconnect history with timestamps and IP addresses. |
| 📈 **Server monitoring** | Live CPU, RAM and network-throughput charts (12-hour history), uptime, load, bandwidth today. |
| 🔐 **Secure by default** | Login-protected panel, automatic **HTTPS via Let's Encrypt** when you use a domain, passwords stored as sha256. |
| 🎨 **Themes** | 4 accent colors and table density options, changeable from Settings. |

## 🚀 Quick Install

On a **fresh Ubuntu 20.04+ / Debian 11+** VPS, run:

```bash
git clone https://github.com/nuxrif/openvpn-install-gui.git
cd openvpn-install-gui
sudo bash install.sh
```

The installer asks just three questions:

| Question | What happens |
|---|---|
| 🌐 **Domain** | Have a domain? Point its **A record** to the server first and you get automatic HTTPS. No domain? Just press Enter — the panel runs on the server IP. |
| 👤 **Admin username** | Panel login name (default: `admin`) |
| 🔑 **Admin password** | Leave empty to auto-generate a strong one — it's shown at the end |

That's it. In a few minutes you'll see:

```
==============================================
        INSTALLATION COMPLETE!
==============================================

  Panel URL : https://vpn.example.com
  Username  : admin
  Password  : ****************

  OpenVPN   : UDP port 1194
```

<details>
<summary>⚙️ Non-interactive install (for automation)</summary>

```bash
sudo DOMAIN=vpn.example.com PANEL_USER=admin PANEL_PASS='S3cret!' bash install.sh
```

Leave `DOMAIN` unset (or empty) to use the server IP.

</details>

## 📸 Screenshots

<table>
  <tr>
    <td align="center"><b>Manage Users</b><br><img src="screenshots/manage.png"></td>
    <td align="center"><b>Server Status</b><br><img src="screenshots/server.png"></td>
  </tr>
  <tr>
    <td align="center"><b>Connections Log</b><br><img src="screenshots/connections.png"></td>
    <td align="center"><b>Download Configs</b><br><img src="screenshots/downloads.png"></td>
  </tr>
</table>

<div align="center">
  <img src="screenshots/login.png" width="420" alt="Login page">
</div>

## 📱 Connecting devices

1. Log in to the panel → **Create User**
2. Click the **download** button next to the user
3. Import the `.ovpn` file into any OpenVPN client:
   - **Windows / macOS / Linux:** [OpenVPN Connect](https://openvpn.net/client/)
   - **Android / iOS:** OpenVPN Connect app

## 🧰 What gets installed

| Component | Detail |
|---|---|
| OpenVPN server | UDP 1194, AES-GCM, via the battle-tested [angristan/openvpn-install](https://github.com/angristan/openvpn-install) |
| Web panel | Flask app at `/opt/vpn-panel/`, systemd service `vpn-panel`, bound to `127.0.0.1:8085` |
| Reverse proxy | nginx (an existing Apache is detected and reused automatically) |
| SSL | Let's Encrypt via certbot (domain installs only) |
| Data | SQLite at `/opt/vpn-panel/usage.db` — usage, logs, metrics |

## 🔧 Managing

```bash
systemctl status vpn-panel               # panel service
journalctl -u vpn-panel -f               # panel logs
systemctl status openvpn-server@server   # VPN service
```

| Path | Purpose |
|---|---|
| `/opt/vpn-panel/config.json` | admin credentials (sha256) + secret key |
| `/opt/vpn-panel/profiles/` | generated `.ovpn` files |
| `/etc/openvpn/server/ccd/` | per-user suspend flags |
| `/root/openvpn-install.sh` | OpenVPN management script used by the panel |

**Forgot the password?** Re-run `sudo bash install.sh` — it keeps the existing
OpenVPN setup and simply rewrites the panel credentials you enter.
You can also change username/password anytime from **Profile** inside the panel.

## ⬆️ Updating

```bash
cd openvpn-install-gui && git pull
sudo cp app.py /opt/vpn-panel/app.py
sudo systemctl restart vpn-panel
```

## 🗑️ Uninstall

```bash
sudo bash /root/openvpn-install.sh uninstall   # removes OpenVPN
sudo systemctl disable --now vpn-panel
sudo rm -rf /opt/vpn-panel /etc/systemd/system/vpn-panel.service
sudo rm -f /etc/nginx/sites-enabled/vpn-panel /etc/nginx/sites-available/vpn-panel
sudo systemctl reload nginx
```

## 🔒 Security notes

- The Flask app is only reachable through the reverse proxy; its port is bound to `127.0.0.1`.
- Always prefer a **domain + HTTPS** for production use.
- `config.json` stores a sha256 hash of the password (never plaintext) with `600` permissions.
- The panel runs as root because it manages OpenVPN certificates and system services — keep your admin password strong.

## ⚙️ Under the hood

The GUI panel, installer, usage accounting, suspend system and monitoring are
all built in this project. For the low-level OpenVPN setup (certificates,
encryption, firewall rules) it uses the widely trusted
[openvpn-install](https://github.com/angristan/openvpn-install) script,
so your VPN core follows proven, community-audited defaults.

## 📄 License

[MIT](LICENSE) © 2026 Sharif Ahammed

---

Built by **[Sharif Ahammed](https://sharif.bd/)** (nuxrif), software engineer from Dhaka, Bangladesh. Project page: [sharif.bd/projects/openvpn-install-gui](https://sharif.bd/projects/openvpn-install-gui/)
