"""Direct libpam password authentication + admin group checks (root only)."""

from __future__ import annotations

import ctypes
import ctypes.util
import grp
import logging
import os
import pwd
import threading

PAM_SUCCESS = 0
PAM_BUF_ERR = 5
PAM_CONV_ERR = 19
PAM_PROMPT_ECHO_OFF = 1
PAM_PROMPT_ECHO_ON = 2
PAM_ERROR_MSG = 3
PAM_TEXT_INFO = 4
PAM_SILENT = 0x8000

DEFAULT_PAM_SERVICE = "asudo"
PAM_CONFIG_DIR = "/etc/pam.d"

LOG = logging.getLogger("asudo.pam_auth")

ADMIN_GROUPS = frozenset({"wheel", "sudo", "root"})


class _PamMessage(ctypes.Structure):
    _fields_ = [
        ("msg_style", ctypes.c_int),
        ("msg", ctypes.c_char_p),
    ]


class _PamResponse(ctypes.Structure):
    _fields_ = [
        ("resp", ctypes.c_void_p),
        ("resp_retcode", ctypes.c_int),
    ]


_CONV_FUNC = ctypes.CFUNCTYPE(
    ctypes.c_int,
    ctypes.c_int,
    ctypes.POINTER(ctypes.POINTER(_PamMessage)),
    ctypes.POINTER(ctypes.POINTER(_PamResponse)),
    ctypes.c_void_p,
)


class _PamConv(ctypes.Structure):
    _fields_ = [
        ("conv", _CONV_FUNC),
        ("appdata_ptr", ctypes.c_void_p),
    ]


def is_admin_user(username: str, uid: int) -> bool:
    """Verify the caller belongs to an admin group (wheel/sudo/root)."""
    if uid == 0:
        return True
    try:
        pw = pwd.getpwuid(uid)
        primary_gid = pw.pw_gid
    except KeyError:
        return False

    for gname in ADMIN_GROUPS:
        try:
            g = grp.getgrnam(gname)
        except KeyError:
            continue
        if g.gr_gid == primary_gid or username in g.gr_mem:
            return True
    return False


def default_pam_service(config_dir: str = PAM_CONFIG_DIR) -> str | None:
    """Return the dedicated "asudo" PAM service, or None if it is not installed.

    There is no automatic fallback: generic stacks such as system-auth may include
    fingerprint/U2F modules, so password verification fails closed instead.
    """
    if os.path.isfile(os.path.join(config_dir, DEFAULT_PAM_SERVICE)):
        return DEFAULT_PAM_SERVICE
    return None


def configured_pam_service() -> str | None:
    """PAM service verify_pam_password() uses by default: $ASUDO_PAM_SERVICE or "asudo"."""
    return os.environ.get("ASUDO_PAM_SERVICE") or default_pam_service()


class _PamLib:
    """libpam/libc handles and prototypes, loaded once."""

    def __init__(self) -> None:
        libpam = ctypes.CDLL(ctypes.util.find_library("pam") or "libpam.so.0")
        libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6")

        self.calloc = libc.calloc
        self.calloc.restype = ctypes.c_void_p
        self.calloc.argtypes = [ctypes.c_size_t, ctypes.c_size_t]

        self.strdup = libc.strdup
        self.strdup.restype = ctypes.c_void_p
        self.strdup.argtypes = [ctypes.c_char_p]

        self.free = libc.free
        self.free.restype = None
        self.free.argtypes = [ctypes.c_void_p]

        self.pam_start = libpam.pam_start
        self.pam_start.restype = ctypes.c_int
        self.pam_start.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.POINTER(_PamConv),
            ctypes.POINTER(ctypes.c_void_p),
        ]

        self.pam_authenticate = libpam.pam_authenticate
        self.pam_authenticate.restype = ctypes.c_int
        self.pam_authenticate.argtypes = [ctypes.c_void_p, ctypes.c_int]

        self.pam_acct_mgmt = libpam.pam_acct_mgmt
        self.pam_acct_mgmt.restype = ctypes.c_int
        self.pam_acct_mgmt.argtypes = [ctypes.c_void_p, ctypes.c_int]

        self.pam_end = libpam.pam_end
        self.pam_end.restype = ctypes.c_int
        self.pam_end.argtypes = [ctypes.c_void_p, ctypes.c_int]


# Serializes every libpam transaction in this process (and guards lazy loading).
_PAM_LOCK = threading.Lock()
_PAM_LIB: _PamLib | None = None


def _make_conv(lib: _PamLib, pw_bytes: bytes):
    """Build a conversation that answers exactly one PAM_PROMPT_ECHO_OFF with the password.

    Echo-on prompts (usernames, OTP codes, "press Enter" style modules), a second
    password prompt, or unknown message styles fail the conversation with PAM_CONV_ERR.
    """
    state = {"answered": False}

    def _conv(num_msg, msg_ptr, resp_ptr, _appdata):
        try:
            if num_msg <= 0:
                return PAM_CONV_ERR
            styles = [msg_ptr[idx].contents.msg_style for idx in range(num_msg)]
            prompts = [s for s in styles if s == PAM_PROMPT_ECHO_OFF]
            for style in styles:
                if style not in (PAM_PROMPT_ECHO_OFF, PAM_ERROR_MSG, PAM_TEXT_INFO):
                    return PAM_CONV_ERR
            if len(prompts) > 1 or (prompts and state["answered"]):
                return PAM_CONV_ERR

            buf = lib.calloc(num_msg, ctypes.sizeof(_PamResponse))
            if not buf:
                return PAM_BUF_ERR
            responses = ctypes.cast(buf, ctypes.POINTER(_PamResponse))
            for idx, style in enumerate(styles):
                if style == PAM_PROMPT_ECHO_OFF:
                    dup = lib.strdup(pw_bytes)
                    if not dup:
                        lib.free(buf)
                        return PAM_BUF_ERR
                    responses[idx].resp = dup
                    state["answered"] = True
            resp_ptr[0] = responses
            return PAM_SUCCESS
        except Exception:
            return PAM_CONV_ERR

    return _CONV_FUNC(_conv)


def verify_pam_password(username: str, password: str, service: str | None = None) -> bool:
    """Verify username + password directly via libpam (password-only conversation)."""
    global _PAM_LIB
    if not password or "\x00" in password or "\x00" in username:
        return False
    pw_bytes = password.encode("utf-8")
    svc = service or configured_pam_service()
    if not svc:
        LOG.warning(
            "PAM service %r is not installed in %s and ASUDO_PAM_SERVICE is unset; "
            "refusing password authentication",
            DEFAULT_PAM_SERVICE,
            PAM_CONFIG_DIR,
        )
        return False

    with _PAM_LOCK:
        if _PAM_LIB is None:
            _PAM_LIB = _PamLib()
        lib = _PAM_LIB

        conv_cb = _make_conv(lib, pw_bytes)
        conv = _PamConv(conv_cb, None)
        handle = ctypes.c_void_p()
        rc = lib.pam_start(svc.encode("utf-8"), username.encode("utf-8"), ctypes.byref(conv), ctypes.byref(handle))
        if rc != PAM_SUCCESS:
            return False

        try:
            rc = lib.pam_authenticate(handle, PAM_SILENT)
            if rc != PAM_SUCCESS:
                return False
            rc = lib.pam_acct_mgmt(handle, PAM_SILENT)
            return rc == PAM_SUCCESS
        finally:
            lib.pam_end(handle, rc)
