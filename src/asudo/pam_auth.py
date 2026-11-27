"""Direct libpam password authentication + admin group checks (root only)."""

from __future__ import annotations

import ctypes
import ctypes.util
import grp
import pwd

PAM_SUCCESS = 0
PAM_PROMPT_ECHO_OFF = 1
PAM_PROMPT_ECHO_ON = 2
PAM_SILENT = 0x8000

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


def verify_pam_password(username: str, password: str, service: str = "system-auth") -> bool:
    """Verify username + password directly via libpam (system-auth, password only)."""
    pam_path = ctypes.util.find_library("pam") or "libpam.so.0"
    libc_path = ctypes.util.find_library("c") or "libc.so.6"

    libpam = ctypes.CDLL(pam_path)
    libc = ctypes.CDLL(libc_path)

    calloc = libc.calloc
    calloc.restype = ctypes.c_void_p
    calloc.argtypes = [ctypes.c_size_t, ctypes.c_size_t]

    strdup = libc.strdup
    strdup.restype = ctypes.c_void_p
    strdup.argtypes = [ctypes.c_char_p]

    pam_start = libpam.pam_start
    pam_start.restype = ctypes.c_int
    pam_start.argtypes = [
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.POINTER(_PamConv),
        ctypes.POINTER(ctypes.c_void_p),
    ]

    pam_authenticate = libpam.pam_authenticate
    pam_authenticate.restype = ctypes.c_int
    pam_authenticate.argtypes = [ctypes.c_void_p, ctypes.c_int]

    pam_acct_mgmt = libpam.pam_acct_mgmt
    pam_acct_mgmt.restype = ctypes.c_int
    pam_acct_mgmt.argtypes = [ctypes.c_void_p, ctypes.c_int]

    pam_end = libpam.pam_end
    pam_end.restype = ctypes.c_int
    pam_end.argtypes = [ctypes.c_void_p, ctypes.c_int]

    pw_bytes = password.encode("utf-8")

    @_CONV_FUNC
    def _conv(num_msg, msg_ptr, resp_ptr, _appdata):
        if num_msg <= 0:
            return 19  # PAM_CONV_ERR
        buf = calloc(num_msg, ctypes.sizeof(_PamResponse))
        if not buf:
            return 12  # PAM_BUF_ERR
        responses = ctypes.cast(buf, ctypes.POINTER(_PamResponse))
        for idx in range(num_msg):
            style = msg_ptr[idx].contents.msg_style
            if style in (PAM_PROMPT_ECHO_OFF, PAM_PROMPT_ECHO_ON):
                responses[idx].resp = strdup(pw_bytes)
                responses[idx].resp_retcode = 0
            else:
                responses[idx].resp = None
                responses[idx].resp_retcode = 0
        resp_ptr[0] = responses
        return PAM_SUCCESS

    conv = _PamConv(_conv, None)
    handle = ctypes.c_void_p()
    rc = pam_start(service.encode("utf-8"), username.encode("utf-8"), ctypes.byref(conv), ctypes.byref(handle))
    if rc != PAM_SUCCESS:
        return False

    try:
        rc = pam_authenticate(handle, PAM_SILENT)
        if rc != PAM_SUCCESS:
            return False
        rc = pam_acct_mgmt(handle, PAM_SILENT)
        return rc == PAM_SUCCESS
    finally:
        pam_end(handle, rc)
