# asudo

Privilege elevation broker for coding agents on Linux.

`asudo` gives coding agents (Claude Code, Codex, Antigravity, etc.) a clean way
to run commands as `root` without passing passwords through chat tools or
altering your regular terminal `sudo`:

- **Native Wayland HUD + fingerprint/password auth:** shows a compact
  top-center Wayland layer-shell overlay (`asudo-prompt`, Qt6 + LayerShellQt)
  displaying caller provenance (with optional T3 Code thread title when running
  inside T3 Code), the full escaped command, pinned working directory, reason,
  grant scope (lease vs. one-shot), prefetched/live stdin preview with overflow
  and truncation notices, and an inline password field + fingerprint indicator.
  `asudo-daemon` verifies fingerprint (`fprintd`) and password (`PAM`)
  concurrently, with automatic Polkit fallback when headless or on compositors
  without `zwlr_layer_shell_v1`.
- **Per-agent grace period:** after approval, follow-up commands from the same
  agent scope reuse a sliding 5-minute lease (15-minute hard cap) without
  re-prompting. Parallel agents and threads stay isolated.
- **Visible follow-ups:** each cached follow-up execution triggers a desktop
  notification (`notify-send`) showing the command and remaining lease time.
- **Socket-activated & auditable:** runs on demand via `systemd` socket
  activation on `/run/asudo/sock` (`0660 root:wheel`), exits cleanly when idle,
  and logs every request to `journalctl -u asudo.service`.

## Requirements

### Runtime
- Linux with `systemd` (`systemd-logind`), `polkit`, `PAM`, Python 3.11+, and `python-dbus`
- Membership in the `wheel` group (on distributions that use `sudo` instead of `wheel`, override `SocketGroup=sudo` via `systemctl edit asudo.socket`)
- A Wayland compositor supporting `zwlr_layer_shell_v1` (e.g., `niri`, `sway`, `Hyprland`, `kwin_wayland`) for the native HUD, and/or a running Polkit authentication agent for fallback

### Build (used by `install.sh`)
- `g++` (C++20), `make`, and `pkg-config`
- Qt6 development packages (`Qt6Widgets`, `Qt6Gui`, `Qt6Core`, `Qt6DBus`, and `moc`)
- `layer-shell-qt` (`libLayerShellQtInterface`) and `libwayland-client`

### Optional
- `fprintd` for native HUD fingerprint authentication (and `pam_fprintd` in `/etc/pam.d/polkit-1` for fingerprint auth on the Polkit fallback path)
- `notify-send` (`libnotify`) for cached follow-up lease notifications
- T3 Code — completely optional; when running inside T3 Code, `asudo` scopes leases per T3 thread and performs a privilege-dropped, read-only lookup of `~/.t3/userdata/statev2.sqlite` to display the root thread title as advisory metadata

## Install

`install.sh` compiles `asudo-prompt` and `asudo-fprint` in a temporary
root-owned directory (with PIE, full RELRO, and stack-protector flags),
installs the daemon, binaries, Polkit policy, `/etc/pam.d/asudo`, and systemd
units, and restarts `asudo.socket`:

```bash
sudo ./install.sh
```

Uninstall with:

```bash
sudo ./uninstall.sh
```

## Usage

```bash
# Run a command as root (prompts via the Wayland HUD or Polkit fallback on first call for this scope)
asudo --reason "Restart nginx after config update" -- systemctl restart nginx

# Force a fresh prompt without granting or extending a lease
asudo --once -- pacman -Syu

# Check remaining lease time for the current agent scope
asudo --status

# Revoke lease for the current agent scope, or all leases for your user
asudo --revoke
asudo --revoke-all
```

Tip: bind `asudo --revoke-all` to your screen locker (`swayidle` / `hypridle`)
to drop all active agent leases immediately when locking your session.

## Security Notes

- **Wayland & prompt isolation:** `asudo-daemon` does not read
  `WAYLAND_DISPLAY` or Qt theme/config variables from the caller's environment.
  It locates the active local Wayland session via `systemd-logind`, checks the
  compositor socket peer via `SO_PEERCRED`, and passes the connected socket FD
  to `asudo-prompt` via `WAYLAND_SOCKET`. `asudo-prompt` runs with `HOME`,
  `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, and `XDG_CACHE_HOME` set to `/nonexistent`
  (using Qt's built-in defaults and system fonts rather than user-writable
  themes/fonts), session D-Bus and AT-SPI disabled, mode `0711`,
  `PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`, and a fixed-size password buffer
  (`SecureLineEdit`) wiped with `explicit_bzero` when submitted or dismissed.
- **Session & PAM gating:** interactive authorization is serialized per UID and
  checks that `systemd-logind` reports an active, local, unlocked session (your
  screen locker should set `LockedHint`). Fingerprint auth is armed only after
  the HUD reports its window is exposed, and password verification uses the
  dedicated password-only `/etc/pam.d/asudo` stack (with optional
  `pam_faillock`).
- **Execution boundary:** `/run/asudo/sock` is `0660 root:wheel` with an early
  admin-group check before `/proc`, `cwd`, or SQLite inspection. The caller's
  `cwd` is opened as a directory FD before authorization rather than
  re-resolving the pathname afterward, the root environment is built from a
  small allowlist (dropping proxies and other caller variables), and
  client-supplied lease TTL overrides are ignored.
- **Limits:** like `sudo`, `asudo` cannot defend against a compromised Wayland
  compositor or root, executed commands are logged to `journald` and visible in
  `/proc/<pid>/cmdline`, and existing leases persist across screen lock unless
  you hook `asudo --revoke-all` to your locker.

## Configuration

Override defaults via a systemd drop-in (`systemctl edit asudo.service`):

- `ASUDO_LEASE_TTL` — sliding lease duration in seconds (default: `300`)
- `ASUDO_MAX_LEASE_TTL` — hard upper bound per grant in seconds (default: `900`)
- `ASUDO_IDLE_TIMEOUT` — seconds idle (with no active leases) before daemon exits (default: `60`)
- `ASUDO_PAM_SERVICE` — override the PAM service name used for HUD password verification (default: `asudo`, requiring `/etc/pam.d/asudo`)

## Development & Tests

Build the C++ helpers first, then run the test suite:

```bash
make all && make test
```
