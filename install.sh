#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "install.sh must be run as root (e.g. sudo ./install.sh)" >&2
  exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Always build fresh into a private root-owned directory: never install
# prebuilt binaries from the (user-writable) build/ tree, which may be stale
# or planted.
BUILD_DIR="$(mktemp -d /tmp/asudo-build.XXXXXXXX)"
trap 'rm -rf "${BUILD_DIR}"' EXIT
echo "Building asudo-prompt and asudo-fprint..."
make -C "${ROOT_DIR}" BUILD="${BUILD_DIR}" all

echo "Installing asudo library to /usr/local/lib/asudo..."
rm -rf /usr/local/lib/asudo
install -d -m 0755 /usr/local/lib/asudo/asudo
install -m 0644 "${ROOT_DIR}"/src/asudo/*.py /usr/local/lib/asudo/asudo/

echo "Installing executables..."
install -d -m 0755 /usr/local/bin /usr/local/libexec
install -m 0755 "${ROOT_DIR}/bin/asudo" /usr/local/bin/asudo
install -m 0755 "${ROOT_DIR}/bin/asudo-daemon" /usr/local/libexec/asudo-daemon
install -m 0755 "${BUILD_DIR}/asudo-prompt" /usr/local/libexec/asudo-prompt
install -m 0755 "${BUILD_DIR}/asudo-fprint" /usr/local/libexec/asudo-fprint

echo "Installing Polkit policy..."
install -d -m 0755 /usr/share/polkit-1/actions
install -m 0644 "${ROOT_DIR}/polkit/local.asudo.policy" /usr/share/polkit-1/actions/local.asudo.policy

echo "Installing PAM service..."
install -d -m 0755 /etc/pam.d
install -m 0644 "${ROOT_DIR}/pam/asudo" /etc/pam.d/asudo

echo "Installing systemd socket and service..."
install -m 0644 "${ROOT_DIR}/systemd/asudo.socket" /etc/systemd/system/asudo.socket
install -m 0644 "${ROOT_DIR}/systemd/asudo.service" /etc/systemd/system/asudo.service

systemctl daemon-reload
systemctl enable --now asudo.socket
# Recreate the listening socket so upgrades pick up the new SocketMode/SocketGroup.
if systemctl is-active --quiet asudo.service; then
  # Defer briefly in a separate unit so self-upgrading via asudo exits cleanly.
  systemd-run --quiet --no-block --collect /bin/sh -c \
    'sleep 0.2; systemctl stop asudo.service && systemctl restart asudo.socket'
else
  systemctl restart asudo.socket
fi

echo "asudo installed successfully."
echo "Test with: asudo --reason 'Verify fingerprint elevation' -- id"
