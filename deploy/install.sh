#!/bin/sh
# Install or upgrade IP Manager on Debian or Ubuntu, e.g. inside a Proxmox LXC.
# Run as root from a checkout of the repository:   ./deploy/install.sh
# Re-run it after `git pull` to upgrade; config and data are kept.
set -eu

APP_USER=ip-manager
PREFIX=/opt/ip-manager
CONF_DIR=/etc/ip-manager
DATA_DIR=/var/lib/ip-manager
SRC=$(cd "$(dirname "$0")/.." && pwd)

if [ "$(id -u)" -ne 0 ]; then
    echo "Run this as root." >&2
    exit 1
fi

if command -v apt-get >/dev/null 2>&1; then
    echo "Installing system packages..."
    apt-get update -qq
    apt-get install -y -qq python3 python3-venv openssh-client git >/dev/null
fi
if ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then
    echo "IP Manager needs Python 3.11 or newer." >&2
    exit 1
fi

if ! id "$APP_USER" >/dev/null 2>&1; then
    useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin "$APP_USER"
fi
install -d -m 0700 -o "$APP_USER" -g "$APP_USER" "$DATA_DIR" "$DATA_DIR/ssh"
install -d -m 0755 "$CONF_DIR"

# Uptime checks ping without root or capabilities, through ICMP echo sockets, which the kernel
# allows to the groups in net.ipv4.ping_group_range. Where that is closed ("1 0", as in an
# unprivileged LXC), open it to the service's group only; a wider range is left alone.
PING_CONF=/etc/sysctl.d/60-ip-manager-ping.conf
read -r PING_LOW PING_HIGH </proc/sys/net/ipv4/ping_group_range || true
if [ -f "$PING_CONF" ] || [ "${PING_LOW:-1}" -gt "${PING_HIGH:-0}" ]; then
    APP_GID=$(id -g "$APP_USER")
    echo "net.ipv4.ping_group_range = $APP_GID $APP_GID" >"$PING_CONF"
    sysctl -q -p "$PING_CONF" ||
        echo "Could not allow ping for $APP_USER: uptime checks can still use TCP ports (docs/uptime.md)." >&2
fi

echo "Installing the app into $PREFIX/venv..."
python3 -m venv "$PREFIX/venv"
"$PREFIX/venv/bin/pip" install --quiet --upgrade pip
# The constraints pin the dependency versions the tests ran with (exported from uv.lock).
"$PREFIX/venv/bin/pip" install --quiet --upgrade --constraint "$SRC/deploy/requirements.txt" "$SRC"

# The command runs as the service user, so files it creates stay readable by the service.
cat > /usr/local/bin/ip-manager <<EOT
#!/bin/sh
export IPM_CONFIG=\${IPM_CONFIG:-$CONF_DIR/config.yaml}
if [ -r $CONF_DIR/env ]; then set -a; . $CONF_DIR/env; set +a; fi
if [ "\$(id -u)" -eq 0 ]; then
    exec runuser -u $APP_USER -- $PREFIX/venv/bin/ip-manager "\$@"
fi
exec $PREFIX/venv/bin/ip-manager "\$@"
EOT
chmod 0755 /usr/local/bin/ip-manager

if [ ! -f "$CONF_DIR/config.yaml" ]; then
    install -m 0640 -g "$APP_USER" "$SRC/config.example.yaml" "$CONF_DIR/config.yaml"
fi
if [ ! -f "$DATA_DIR/ssh/id_ed25519" ]; then
    runuser -u "$APP_USER" -- ssh-keygen -q -t ed25519 -N '' -C "ip-manager@$(hostname)" -f "$DATA_DIR/ssh/id_ed25519"
fi

install -m 0644 "$SRC/deploy/ip-manager.service" /etc/systemd/system/ip-manager.service
systemctl daemon-reload
systemctl enable ip-manager >/dev/null 2>&1
systemctl restart ip-manager
sleep 2
systemctl --no-pager --lines=0 status ip-manager || true

echo
echo "Done. Next steps:"
echo "  1. Edit $CONF_DIR/config.yaml (listen address, trusted_proxies), then: systemctl restart ip-manager"
echo "  2. On the router (LuCI > System > Administration > SSH-Keys), add this key:"
echo "     $(cat "$DATA_DIR/ssh/id_ed25519.pub")"
if [ -f "$DATA_DIR/setup-code" ]; then
    echo "  3. Open the app and create the admin account with setup code: $(cat "$DATA_DIR/setup-code")"
fi
