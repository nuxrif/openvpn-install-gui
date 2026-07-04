#!/usr/bin/env bash
#
# VPN Panel — one-command installer
# Installs and configures: OpenVPN server + web control panel
# Supported: fresh Ubuntu 20.04+ / Debian 11+ VPS (run as root)
#
set -euo pipefail

C_GREEN='\033[0;32m'; C_RED='\033[0;31m'; C_CYAN='\033[0;36m'
C_YELLOW='\033[1;33m'; C_BOLD='\033[1m'; C_RESET='\033[0m'
info() { echo -e "${C_CYAN}[*]${C_RESET} $1"; }
ok()   { echo -e "${C_GREEN}[+]${C_RESET} $1"; }
warn() { echo -e "${C_YELLOW}[!]${C_RESET} $1"; }
die()  { echo -e "${C_RED}[x]${C_RESET} $1" >&2; exit 1; }

PANEL_DIR=/opt/vpn-panel
PANEL_PORT=8085
OVPN_SCRIPT=/root/openvpn-install.sh
OVPN_SCRIPT_URL="https://raw.githubusercontent.com/angristan/openvpn-install/master/openvpn-install.sh"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || echo .)"

echo -e "${C_BOLD}"
echo "=============================================="
echo "       OPENVPN INSTALLER WITH GUI"
echo "   OpenVPN server + Web control panel"
echo "=============================================="
echo -e "${C_RESET}"

# ------------------------------------------------------------ preflight
[ "$(id -u)" -eq 0 ] || die "Please run as root:  sudo bash install.sh"
command -v apt-get >/dev/null || die "This installer supports Debian/Ubuntu (apt) only."
[ -f "$SCRIPT_DIR/app.py" ] || die "app.py not found next to install.sh — clone the full repository first."

# ------------------------------------------------------------ questions
DOMAIN="${DOMAIN-}"
PANEL_USER="${PANEL_USER-}"
PANEL_PASS="${PANEL_PASS-}"

if [ -t 0 ]; then
    if [ -z "$DOMAIN" ]; then
        echo -e "If you have a domain, point its ${C_BOLD}A record${C_RESET} to this server's IP first."
        read -rp "Domain for the panel (leave EMPTY to use the server IP): " DOMAIN
    fi
    if [ -z "$PANEL_USER" ]; then
        read -rp "Panel admin username [admin]: " PANEL_USER
    fi
    if [ -z "$PANEL_PASS" ]; then
        read -rsp "Panel admin password (leave empty to auto-generate): " PANEL_PASS
        echo
    fi
fi
PANEL_USER="${PANEL_USER:-admin}"
[[ "$PANEL_USER" =~ ^[a-zA-Z0-9._-]{3,32}$ ]] || die "Username must be 3-32 chars: letters, numbers, . _ -"
GENERATED_PASS=""
if [ -z "$PANEL_PASS" ]; then
    PANEL_PASS="$(openssl rand -hex 8 2>/dev/null || head -c16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    GENERATED_PASS=1
fi

# ------------------------------------------------------------ public IP
info "Detecting public IP..."
PUBLIC_IP="$(curl -4fsS --max-time 10 https://ifconfig.me 2>/dev/null \
          || curl -4fsS --max-time 10 https://api.ipify.org 2>/dev/null \
          || hostname -I | awk '{print $1}')"
[ -n "$PUBLIC_IP" ] || die "Could not detect the server's public IP."
ok "Public IP: $PUBLIC_IP"

VPN_ENDPOINT="$PUBLIC_IP"
if [ -n "$DOMAIN" ]; then
    RESOLVED="$(getent ahostsv4 "$DOMAIN" 2>/dev/null | awk '{print $1; exit}' || true)"
    if [ "$RESOLVED" = "$PUBLIC_IP" ]; then
        ok "Domain $DOMAIN resolves to this server."
        VPN_ENDPOINT="$DOMAIN"
    else
        warn "Domain $DOMAIN resolves to '${RESOLVED:-nothing}' (this server is $PUBLIC_IP)."
        warn "SSL certificate issuance will fail until the A record points here."
    fi
fi

# ------------------------------------------------------------ packages
info "Installing packages (this may take a minute)..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -y >/dev/null 2>&1 || warn "apt update reported errors, continuing..."
apt-get install -y curl ca-certificates openssl python3 >/dev/null
if ! python3 -c "import flask" 2>/dev/null; then
    apt-get install -y python3-flask >/dev/null 2>&1 \
        || { apt-get install -y python3-pip >/dev/null && pip3 install flask >/dev/null; }
fi
ok "Base packages installed."

# ------------------------------------------------------------ OpenVPN
if [ ! -e /etc/openvpn/server/server.conf ]; then
    info "Installing OpenVPN server (endpoint: $VPN_ENDPOINT, UDP 1194)..."
    curl -fsSL "$OVPN_SCRIPT_URL" -o "$OVPN_SCRIPT"
    chmod +x "$OVPN_SCRIPT"
    bash "$OVPN_SCRIPT" install --endpoint "$VPN_ENDPOINT" --port 1194 \
        --protocol udp --dns cloudflare
    ok "OpenVPN installed."
else
    ok "OpenVPN already installed — keeping existing setup."
    if [ ! -f "$OVPN_SCRIPT" ]; then
        curl -fsSL "$OVPN_SCRIPT_URL" -o "$OVPN_SCRIPT" && chmod +x "$OVPN_SCRIPT"
    fi
fi

# suspend support: per-client config dir with "disable" flag
if ! grep -q "^client-config-dir" /etc/openvpn/server/server.conf; then
    info "Enabling per-client config dir (suspend support)..."
    mkdir -p /etc/openvpn/server/ccd
    echo "client-config-dir ccd" >> /etc/openvpn/server/server.conf
    systemctl restart openvpn-server@server
fi
mkdir -p /etc/openvpn/server/ccd
ok "Suspend support enabled."

# ------------------------------------------------------------ panel app
info "Installing panel to $PANEL_DIR ..."
mkdir -p "$PANEL_DIR/profiles"
cp "$SCRIPT_DIR/app.py" "$PANEL_DIR/app.py"

PASS_HASH="$(printf '%s' "$PANEL_PASS" | sha256sum | cut -d' ' -f1)"
SECRET="$(openssl rand -hex 24)"
cat > "$PANEL_DIR/config.json" <<EOF
{
  "admin_user": "$PANEL_USER",
  "admin_pass_sha256": "$PASS_HASH",
  "secret_key": "$SECRET"
}
EOF
chmod 600 "$PANEL_DIR/config.json"

# pick up any profiles created before the panel existed
cp -n /root/*.ovpn "$PANEL_DIR/profiles/" 2>/dev/null || true

cat > /etc/systemd/system/vpn-panel.service <<EOF
[Unit]
Description=VPN Panel (web control panel)
After=network.target openvpn-server@server.service

[Service]
Type=simple
WorkingDirectory=$PANEL_DIR
ExecStart=/usr/bin/python3 $PANEL_DIR/app.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable vpn-panel >/dev/null 2>&1
systemctl restart vpn-panel
sleep 2
systemctl is-active --quiet vpn-panel || die "vpn-panel service failed to start. Check: journalctl -u vpn-panel"
ok "Panel service is running."

# ------------------------------------------------------------ web server
SERVER_NAME="${DOMAIN:-_}"
SSL_OK=""

if systemctl is-active --quiet apache2; then
    info "Apache detected — adding reverse-proxy vhost..."
    a2enmod proxy proxy_http >/dev/null 2>&1 || true
    cat > /etc/apache2/sites-available/vpn-panel.conf <<EOF
<VirtualHost *:80>
    ServerName ${DOMAIN:-$PUBLIC_IP}
    ProxyPreserveHost On
    ProxyPass / http://127.0.0.1:$PANEL_PORT/
    ProxyPassReverse / http://127.0.0.1:$PANEL_PORT/
</VirtualHost>
EOF
    a2ensite vpn-panel >/dev/null
    systemctl reload apache2
    if [ -n "$DOMAIN" ]; then
        info "Requesting Let's Encrypt certificate..."
        apt-get install -y certbot python3-certbot-apache >/dev/null 2>&1 || true
        if certbot --apache -d "$DOMAIN" --non-interactive --agree-tos \
             --register-unsafely-without-email --redirect; then
            SSL_OK=1
        else
            warn "SSL issuance failed — panel stays on plain HTTP for now."
        fi
    fi
else
    info "Installing nginx reverse proxy..."
    apt-get install -y nginx >/dev/null
    cat > /etc/nginx/sites-available/vpn-panel <<EOF
server {
    listen 80;
    listen [::]:80;
    server_name $SERVER_NAME;

    location / {
        proxy_pass http://127.0.0.1:$PANEL_PORT;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
}
EOF
    rm -f /etc/nginx/sites-enabled/default
    ln -sf /etc/nginx/sites-available/vpn-panel /etc/nginx/sites-enabled/vpn-panel
    nginx -t >/dev/null
    systemctl enable nginx >/dev/null 2>&1
    systemctl restart nginx
    if [ -n "$DOMAIN" ]; then
        info "Requesting Let's Encrypt certificate..."
        apt-get install -y certbot python3-certbot-nginx >/dev/null 2>&1 || true
        if certbot --nginx -d "$DOMAIN" --non-interactive --agree-tos \
             --register-unsafely-without-email --redirect; then
            SSL_OK=1
        else
            warn "SSL issuance failed — panel stays on plain HTTP for now."
        fi
    fi
fi
ok "Web server configured."

# ------------------------------------------------------------ firewall
if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
    info "Opening firewall ports (ufw)..."
    ufw allow 80/tcp  >/dev/null || true
    ufw allow 443/tcp >/dev/null || true
    ufw allow 1194/udp >/dev/null || true
    ok "Firewall rules added."
fi

# ------------------------------------------------------------ summary
if [ -n "$DOMAIN" ] && [ -n "$SSL_OK" ]; then
    PANEL_URL="https://$DOMAIN"
elif [ -n "$DOMAIN" ]; then
    PANEL_URL="http://$DOMAIN"
else
    PANEL_URL="http://$PUBLIC_IP"
fi

echo
echo -e "${C_GREEN}${C_BOLD}=============================================="
echo "        INSTALLATION COMPLETE!"
echo -e "==============================================${C_RESET}"
echo
echo -e "  Panel URL : ${C_BOLD}$PANEL_URL${C_RESET}"
echo -e "  Username  : ${C_BOLD}$PANEL_USER${C_RESET}"
echo -e "  Password  : ${C_BOLD}$PANEL_PASS${C_RESET}"
[ -n "$GENERATED_PASS" ] && echo -e "  ${C_YELLOW}(auto-generated — you can change it from Profile in the panel)${C_RESET}"
echo
echo "  OpenVPN   : UDP port 1194 (endpoint: $VPN_ENDPOINT)"
echo "  Service   : systemctl status vpn-panel"
echo "  Logs      : journalctl -u vpn-panel -f"
echo
echo "  Log in to the panel to create VPN users and"
echo "  download their .ovpn profiles."
echo
