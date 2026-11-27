"""asudo: Polkit-backed privilege elevation broker for coding agents."""

__version__ = "0.1.0"

DEFAULT_SOCKET_PATH = "/run/asudo/sock"
DEFAULT_LEASE_TTL = 300        # 5 minutes sliding window
DEFAULT_MAX_LEASE_TTL = 900    # 15 minutes hard cap per grant
DEFAULT_IDLE_TIMEOUT = 60      # Exit socket-activated daemon after 60s idle
DEFAULT_AUTH_TIMEOUT = 120     # Seconds to wait for Polkit approval
POLKIT_ACTION_ID = "local.asudo.exec"
