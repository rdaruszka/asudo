#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "uninstall.sh must be run as root (e.g. sudo ./uninstall.sh)" >&2
  exit 1
fi

systemctl disable --now asudo.socket 2>/dev/null || true
systemctl stop asudo.service 2>/dev/null || true

rm -f /etc/systemd/system/asudo.socket
rm -f /etc/systemd/system/asudo.service
rm -f /usr/share/polkit-1/actions/local.asudo.policy
rm -f /etc/pam.d/asudo
rm -f /usr/local/bin/asudo
rm -f /usr/local/libexec/asudo-daemon
rm -f /usr/local/libexec/asudo-prompt
rm -f /usr/local/libexec/asudo-fprint
rm -rf /usr/local/lib/asudo

systemctl daemon-reload
echo "asudo uninstalled."
