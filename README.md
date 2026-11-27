# asudo

Polkit-backed privilege elevation broker for coding agents on Linux.

`asudo` gives coding agents (Claude Code, Codex, Antigravity, etc.) a clean way
to run commands as `root` without passing passwords through chat tools or
altering your regular terminal `sudo`:

- **Native Wayland HUD + fingerprint/password auth:** shows a compact
  top-center Wayland layer-shell overlay (`asudo-prompt`, Qt6 + LayerShellQt)
  following your system palette with the top-level T3 thread title, distinct
  command block, reason, and an inline password field + fingerprint indicator.
  `asudo-daemon` verifies fingerprint (`fprintd`) and password (`PAM`)
  concurrently, with automatic Polkit fallback when headless.
- **Per-agent grace period:** after approval, follow-up commands from the same
  agent scope reuse a sliding 5-minute lease (15-minute hard cap) without
  re-prompting. Other agents running in parallel stay isolated.
- **Visible follow-ups:** each cached follow-up execution triggers a desktop
  notification (`notify-send`) showing the command and remaining lease time.
- **Socket-activated & auditable:** runs on demand via `systemd` socket
  activation on `/run/asudo/sock`, exits cleanly when idle, and logs every
  request to `journalctl -u asudo.service`.

## Requirements

- Linux with `systemd`, `polkit`, Python 3.11+, and `python-dbus`
- A running Polkit authentication agent in your desktop session
- Optional: `pam_fprintd` configured in `/etc/pam.d/polkit-1` for fingerprint auth
- Optional: `notify-send` (`libnotify`) for follow-up lease notifications

## Install

```bash
sudo ./install.sh
```

Uninstall with:

```bash
sudo ./uninstall.sh
```

## Usage

```bash
# Run a command as root (prompts via Polkit on first call for this agent scope)
asudo --reason "Restart nginx after config update" -- systemctl restart nginx

# Force a fresh Polkit prompt without granting or extending a lease
asudo --once -- pacman -Syu

# Check remaining lease time for the current agent scope
asudo --status

# Revoke lease for the current agent scope, or all leases for your user
asudo --revoke
asudo --revoke-all
```

Tip: bind `asudo --revoke-all` to your screen locker (`swayidle` / `hypridle`)
to drop all active agent leases immediately when locking your session.

## Configuration

Override defaults via a systemd drop-in (`systemctl edit asudo.service`):

- `ASUDO_LEASE_TTL` — sliding lease duration in seconds (default: `300`)
- `ASUDO_MAX_LEASE_TTL` — hard upper bound per grant in seconds (default: `900`)
- `ASUDO_IDLE_TIMEOUT` — seconds idle (with no active leases) before daemon exits (default: `60`)

## Development & Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```
