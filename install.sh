#!/usr/bin/env bash
# Install lane for the invoking user. Run from the repository root:
#   sudo ./install.sh
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
    echo "install.sh: re-running with sudo"
    exec sudo -E "$0" "$@"
fi

cd "$(dirname "$0")"

LANE_USER="${LANE_USER:-${SUDO_USER:-}}"
if [[ -z "${LANE_USER}" || "${LANE_USER}" == "root" ]]; then
    echo "install.sh: set LANE_USER=<your user> (or run via sudo from your user)" >&2
    exit 1
fi

USER_HOME="$(getent passwd "${LANE_USER}" | cut -d: -f6)"
if [[ -z "${USER_HOME}" ]]; then
    echo "install.sh: user ${LANE_USER} not found" >&2
    exit 1
fi

echo "== building =="
if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
    sudo -u "${SUDO_USER}" -H bash -lc "cd \"${PWD}\" && cargo build --release"
else
    bash -lc "cd \"${PWD}\" && cargo build --release"
fi

echo "== installing binaries =="
install -Dm755 target/release/lane /usr/local/bin/lane
install -Dm755 target/release/laned /usr/local/libexec/laned
install -Dm644 systemd/laned.service /etc/systemd/system/laned.service
install -Dm644 README.md /usr/local/share/doc/lane/README.md

echo "== group and config =="
if ! getent group lane >/dev/null; then
    groupadd --system lane
fi
usermod -aG lane "${LANE_USER}"

mkdir -p /etc/lane
if [[ ! -f /etc/lane/config.toml ]]; then
    cat >/etc/lane/config.toml <<EOF
# Root-owned lane config. See ${PWD}/config/lane.toml.example.
user = "${LANE_USER}"
socks = "127.0.0.1:10808"
xray_bin = "${USER_HOME}/.local/share/v2rayN/bin/xray/xray"
redirect_port = 12346
openvpn_dev = "auto"
direct_dev = "auto"
socket = "/run/lane/laned.sock"
run_dir = "/run/lane"
EOF
    echo "wrote /etc/lane/config.toml"
else
    echo "kept existing /etc/lane/config.toml"
fi
chown root:root /etc/lane/config.toml
chmod 0644 /etc/lane/config.toml

echo "== service =="
systemctl daemon-reload
systemctl enable laned >/dev/null
systemctl restart laned
sleep 1
systemctl --no-pager --full status laned | head -20

cat <<EOF

installed.

The 'lane' group was updated; open a new login (or use \`sg lane -c '...'\`)
before running the CLI as ${LANE_USER}.

Next:
  lane status
  lane run direct  -- curl -4 -s https://api.ipify.org
  lane run openvpn -- curl -4 -s https://api.ipify.org
  lane run v2ray   -- curl -4 -s https://api.ipify.org
  lane reset
EOF
