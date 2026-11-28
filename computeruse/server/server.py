#!/usr/bin/env python3
"""computeruse: local MCP server (stdio) for operating approved desktop apps on Windows.

THIS IS NOT A SANDBOX. It is a set of checks inside one process running with your normal user
rights. It narrows what Claude can do through this server; it does not stop other software.

Consent model (enforced here, in the running process, not in the skill text):
  * A session starts ONLY when the user confirms it in the control panel. Claude may *propose*
    apps with `request_session`; a proposal changes nothing until the user presses Approve.
  * The panel shows the exact resolved program paths before the user confirms.
  * Pause (Take over) can only be ended by the user (Give back). STOP revokes everything,
    discards pending input, and locks proposals until the user presses "Allow requests".
  * Nothing is persisted: a new server instance always starts with no permissions.
  * Desktop tools stay locked until the panel is running and responsive. If the panel is
    closed the session is revoked and the process exits. If the server runs elevated, it refuses.

Per-action checks: session active/not paused, foreground window belongs to an approved program
path (full path, not just a name), program is not on the deny list, not elevated (UIPI), is not
this server's own window, equals the window Claude targeted, the window under a click point is
that same window, and the screenshot matches window, geometry and session generation.

Nothing is logged: no screenshots, field values, typed text or clipboard (never used).
COMPUTERUSE_AUDIT=1 writes only tool names to stderr.
"""
import base64, ctypes, hashlib, json, os, shutil, struct, subprocess, sys, threading, time, zlib
from ctypes import wintypes as wt

if sys.platform != "win32":
    sys.stderr.write("computeruse only works on Windows\n")
    sys.exit(1)

sys.stdin.reconfigure(encoding="utf-8", newline="\n")
sys.stdout.reconfigure(encoding="utf-8", newline="\n")

# DPI awareness must be set before any window exists (screenshot/input coordinates must match)
try:
    ctypes.windll.user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
except Exception:
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except Exception:
        ctypes.windll.user32.SetProcessDPIAware()

user32 = ctypes.WinDLL("user32", use_last_error=True)
gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

AUDIT = os.environ.get("COMPUTERUSE_AUDIT") == "1"
DISABLE_PANEL = os.environ.get("COMPUTERUSE_DISABLE_PANEL") == "1"  # test hook: panel never starts => stays locked
MAX_TYPE = 2000
MAX_SHOT_SIDE = 1568
MAX_WINDOW_SIDE = 8000
HEARTBEAT_TIMEOUT = 5.0
OWN_PID = os.getpid()

# Programs that can never be put into a session (same spirit as the host's view-only / click-only
# tiers). Checked on the resolved program of every proposal, every manual selection, and every window.
DENY_APPS = {
    "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe", "iexplore.exe",
    "cmd.exe", "powershell.exe", "pwsh.exe", "windowsterminal.exe", "wt.exe", "conhost.exe", "mintty.exe",
    "bash.exe", "wsl.exe", "python.exe", "pythonw.exe", "node.exe", "claude.exe",
    "code.exe", "devenv.exe", "idea64.exe", "pycharm64.exe", "webstorm64.exe", "rider64.exe",
    "regedit.exe", "taskmgr.exe", "mmc.exe", "control.exe", "systemsettings.exe", "explorer.exe",
    "mstsc.exe", "consent.exe", "lockapp.exe", "logonui.exe", "securityhealthsystray.exe",
    "1password.exe", "keepass.exe", "keepassxc.exe", "bitwarden.exe",
}

# Claude-proposed programs must live in a system install location. The user may pick any other
# program by hand in the panel (the deny list still applies).
TRUSTED_ROOTS = [os.path.normcase(os.path.realpath(p)) for p in (
    os.environ.get("SystemRoot"), os.environ.get("ProgramFiles"),
    os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramW6432")) if p]


def audit(msg):
    if AUDIT:
        sys.stderr.write("[computeruse] " + msg + "\n")
        sys.stderr.flush()


def norm(p):
    return os.path.normcase(os.path.realpath(p))


def sanitize(s, n=200):
    return "".join(ch for ch in str(s) if ch.isprintable())[:n]


# ----------------------------------------------------------------- Session state
class Stopped(Exception):
    pass


PANEL_READY = threading.Event()
PANEL_BEAT = [0.0]


class Session:
    def __init__(self):
        self.lock = threading.RLock()
        self.active = False
        self.paused = False
        self.locked = False  # set by STOP; only the panel clears it
        self.fatal = None  # server must refuse everything (e.g. runs elevated)
        self.allowed = {}  # normalized program path -> sha256 at approval time
        self.generation = 0
        self.held = set()
        self.shot = None
        self.target = None  # (hwnd, generation) last window Claude focused/captured
        self.allow_values = False  # panel checkbox: UIA field values may be returned
        self.proposal = None

    # -- mutations that grant permission: panel (main thread) only
    def _require_panel_thread(self):
        if threading.current_thread() is not threading.main_thread():
            raise PermissionError("Permissions can only be granted from the control panel.")

    def grant(self, paths, replace):
        self._require_panel_thread()
        with self.lock:
            if replace or not self.active:
                self.allowed = {}
            for p in paths:
                self.allowed[p] = file_hash(p)
            self.generation += 1
            self.active, self.paused, self.locked = True, False, False
            self.shot = self.target = None

    def stop(self, by_user=False):
        with self.lock:
            self.active = False
            self.paused = False
            if by_user:
                self.locked = True
            self.allowed = {}
            self.allow_values = False
            if self.proposal and self.proposal["result"] is None:
                self.proposal["result"] = "cancelled"
                self.proposal["event"].set()
            self.generation += 1  # invalidates pending and half-typed input
            self.shot = self.target = None
        release_all()

    def set_paused(self, p):
        self._require_panel_thread()
        with self.lock:
            if self.active:
                self.paused = p
                self.generation += 1
                self.shot = self.target = None
        if p:
            release_all()

    def unlock_requests(self):
        self._require_panel_thread()
        with self.lock:
            self.locked = False

    def status(self):
        with self.lock:
            if self.fatal:
                return "refused: " + self.fatal
            if self.locked:
                return "stopped by user (locked)"
            if not self.active:
                return "inactive"
            return "paused (user has control)" if self.paused else "active"

    def check(self, gen):
        with self.lock:
            if self.fatal:
                raise Stopped("Server refuses desktop control: " + self.fatal)
            if time.time() - PANEL_BEAT[0] > HEARTBEAT_TIMEOUT:
                raise Stopped("Control panel is not responding; desktop tools are locked.")
            if not self.active or self.paused or gen != self.generation:
                raise Stopped("Session was stopped or paused; input discarded.")


S = Session()


def file_hash(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ----------------------------------------------------------------- Win32 helpers
user32.GetForegroundWindow.restype = wt.HWND
user32.GetWindowTextW.argtypes = [wt.HWND, wt.LPWSTR, ctypes.c_int]
user32.GetWindowRect.argtypes = [wt.HWND, ctypes.POINTER(wt.RECT)]
user32.GetWindowThreadProcessId.argtypes = [wt.HWND, ctypes.POINTER(wt.DWORD)]
user32.IsWindowVisible.argtypes = [wt.HWND]
user32.IsIconic.argtypes = [wt.HWND]
user32.IsWindow.argtypes = [wt.HWND]
user32.SetForegroundWindow.argtypes = [wt.HWND]
user32.BringWindowToTop.argtypes = [wt.HWND]
user32.AttachThreadInput.argtypes = [wt.DWORD, wt.DWORD, wt.BOOL]
kernel32.GetCurrentThreadId.restype = wt.DWORD
user32.ShowWindow.argtypes = [wt.HWND, ctypes.c_int]
user32.WindowFromPoint.argtypes = [wt.POINT]
user32.WindowFromPoint.restype = wt.HWND
user32.GetAncestor.argtypes = [wt.HWND, wt.UINT]
user32.GetAncestor.restype = wt.HWND
user32.PrintWindow.argtypes = [wt.HWND, wt.HDC, wt.UINT]
user32.GetDC.argtypes = [wt.HWND]
user32.GetDC.restype = wt.HDC
user32.ReleaseDC.argtypes = [wt.HWND, wt.HDC]
gdi32.CreateCompatibleDC.argtypes = [wt.HDC]
gdi32.CreateCompatibleDC.restype = wt.HDC
gdi32.CreateCompatibleBitmap.argtypes = [wt.HDC, ctypes.c_int, ctypes.c_int]
gdi32.CreateCompatibleBitmap.restype = wt.HBITMAP
gdi32.SelectObject.argtypes = [wt.HDC, wt.HGDIOBJ]
gdi32.SelectObject.restype = wt.HGDIOBJ
gdi32.DeleteObject.argtypes = [wt.HGDIOBJ]
gdi32.DeleteDC.argtypes = [wt.HDC]
gdi32.StretchBlt.argtypes = [wt.HDC, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                             wt.HDC, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wt.DWORD]
gdi32.SetStretchBltMode.argtypes = [wt.HDC, ctypes.c_int]
gdi32.GetDIBits.argtypes = [wt.HDC, wt.HBITMAP, wt.UINT, wt.UINT, ctypes.c_void_p, ctypes.c_void_p, wt.UINT]
kernel32.OpenProcess.restype = wt.HANDLE
kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
kernel32.CloseHandle.argtypes = [wt.HANDLE]
kernel32.QueryFullProcessImageNameW.argtypes = [wt.HANDLE, wt.DWORD, wt.LPWSTR, ctypes.POINTER(wt.DWORD)]
advapi32.OpenProcessToken.argtypes = [wt.HANDLE, wt.DWORD, ctypes.POINTER(wt.HANDLE)]
advapi32.GetTokenInformation.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD)]

PROCESS_QUERY_LIMITED = 0x1000
TOKEN_QUERY = 0x8


def win_title(h):
    buf = ctypes.create_unicode_buffer(512)
    user32.GetWindowTextW(h, buf, 512)
    return buf.value


def win_rect(h):
    r = wt.RECT()
    user32.GetWindowRect(h, ctypes.byref(r))
    return r.left, r.top, r.right, r.bottom


def win_pid(h):
    pid = wt.DWORD()
    user32.GetWindowThreadProcessId(h, ctypes.byref(pid))
    return pid.value


def proc_info(pid):
    """(normalized full program path, elevated?) ; None where it cannot be determined."""
    hp = kernel32.OpenProcess(PROCESS_QUERY_LIMITED, False, pid)
    if not hp:
        return None, None
    try:
        buf = ctypes.create_unicode_buffer(2048)
        n = wt.DWORD(2048)
        path = None
        if kernel32.QueryFullProcessImageNameW(hp, 0, buf, ctypes.byref(n)):
            path = norm(buf.value)
        elev = None
        tok = wt.HANDLE()
        if advapi32.OpenProcessToken(hp, TOKEN_QUERY, ctypes.byref(tok)):
            val = wt.DWORD()
            ret = wt.DWORD()
            if advapi32.GetTokenInformation(tok, 20, ctypes.byref(val), 4, ctypes.byref(ret)):
                elev = bool(val.value)
            kernel32.CloseHandle(tok)
        return path, elev
    finally:
        kernel32.CloseHandle(hp)


def self_elevated():
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def allowed_windows():
    """Visible windows of approved programs (never this server's own windows)."""
    out = []
    WNDENUM = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)

    def cb(h, _):
        if user32.IsWindowVisible(h) and win_title(h) and win_pid(h) != OWN_PID:
            path, elev = proc_info(win_pid(h))
            if path in S.allowed:
                out.append((h, path, elev))
        return True

    user32.EnumWindows(WNDENUM(cb), 0)
    return out


def guard_window(h, gen):
    """Session check + the window's PROCESS (full path) is approved, allowed, non-elevated."""
    S.check(gen)
    if not h or not user32.IsWindow(h):
        raise ValueError("Window does not exist.")
    if win_pid(h) == OWN_PID:
        raise PermissionError("The control panel is never an automation target.")
    path, elev = proc_info(win_pid(h))
    if path is None or path not in S.allowed:
        raise PermissionError("Window does not belong to an approved program (%s)." % (os.path.basename(path) if path else "unknown process"))
    if os.path.basename(path) in DENY_APPS:
        raise PermissionError("Program is on the deny list.")
    if elev or (elev is None and not self_elevated()):
        raise PermissionError("Window runs with higher privileges (UIPI); input would be silently dropped. "
                              "Host-level block; the server never elevates itself.")
    return path


def guard_foreground(gen):
    h = user32.GetForegroundWindow()
    guard_window(h, gen)
    return h


def require_target(h, gen):
    """The window Claude last focused/captured must still be the foreground window."""
    t = S.target
    if not t or t[0] != h or t[1] != gen:
        raise PermissionError("Focus or target changed; call focus_window and screenshot again.")


def set_target(h, gen):
    with S.lock:
        S.target = (h, gen)


# ----------------------------------------------------------------- Screenshot (window content only)
class BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [("biSize", wt.DWORD), ("biWidth", wt.LONG), ("biHeight", wt.LONG), ("biPlanes", wt.WORD),
                ("biBitCount", wt.WORD), ("biCompression", wt.DWORD), ("biSizeImage", wt.DWORD),
                ("biXPelsPerMeter", wt.LONG), ("biYPelsPerMeter", wt.LONG), ("biClrUsed", wt.DWORD),
                ("biClrImportant", wt.DWORD)]


def png_bytes(w, h, rgb):
    raw = bytearray()
    stride = w * 3
    for y in range(h):
        raw.append(0)
        raw += rgb[y * stride:(y + 1) * stride]

    def chunk(t, d):
        c = struct.pack(">I", len(d)) + t + d
        return c + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) +
            chunk(b"IDAT", zlib.compress(bytes(raw), 6)) + chunk(b"IEND", b""))


def capture_window(hwnd, w, h, out_w, out_h):
    """Render the window's OWN content with PrintWindow. No screen-region fallback: another window
    covering the target can never end up in the image. Raises if the window cannot render itself."""
    ref = user32.GetDC(None)
    src = gdi32.CreateCompatibleDC(ref)
    bmp = gdi32.CreateCompatibleBitmap(ref, w, h)
    old = gdi32.SelectObject(src, bmp)
    dst = bmp2 = old2 = None
    try:
        if not user32.PrintWindow(hwnd, src, 2):  # PW_RENDERFULLCONTENT
            raise OSError("This window cannot be captured safely (PrintWindow failed). "
                          "No screen-region fallback is used; ask the user to describe it or use window_state.")
        if (out_w, out_h) != (w, h):
            dst = gdi32.CreateCompatibleDC(ref)
            bmp2 = gdi32.CreateCompatibleBitmap(ref, out_w, out_h)
            old2 = gdi32.SelectObject(dst, bmp2)
            gdi32.SetStretchBltMode(dst, 4)  # HALFTONE
            if not gdi32.StretchBlt(dst, 0, 0, out_w, out_h, src, 0, 0, w, h, 0x00CC0020):
                raise OSError("StretchBlt failed")
            read_dc, read_bmp = dst, bmp2
        else:
            read_dc, read_bmp = src, bmp
        bi = BITMAPINFOHEADER(ctypes.sizeof(BITMAPINFOHEADER), out_w, -out_h, 1, 32, 0)
        buf = (ctypes.c_ubyte * (out_w * out_h * 4))()
        if not gdi32.GetDIBits(read_dc, read_bmp, 0, out_h, buf, ctypes.byref(bi), 0):
            raise OSError("GetDIBits failed")
        b = bytes(buf)
    finally:
        if dst:
            gdi32.SelectObject(dst, old2)
            gdi32.DeleteObject(bmp2)
            gdi32.DeleteDC(dst)
        gdi32.SelectObject(src, old)
        gdi32.DeleteObject(bmp)
        gdi32.DeleteDC(src)
        user32.ReleaseDC(None, ref)
    if not (max(b[0::4]) or max(b[1::4]) or max(b[2::4])):
        raise OSError("The window rendered an empty (black) image, so it cannot be captured safely. "
                      "No screen-region fallback is used.")
    rgb = bytearray(out_w * out_h * 3)
    rgb[0::3] = b[2::4]
    rgb[1::3] = b[1::4]
    rgb[2::3] = b[0::4]
    return png_bytes(out_w, out_h, rgb)


# ----------------------------------------------------------------- Input (serialized, checked at send time)
class MOUSEINPUT(ctypes.Structure):
    _fields_ = [("dx", wt.LONG), ("dy", wt.LONG), ("mouseData", wt.DWORD), ("dwFlags", wt.DWORD),
                ("time", wt.DWORD), ("dwExtraInfo", ctypes.c_size_t)]


class KEYBDINPUT(ctypes.Structure):
    _fields_ = [("wVk", wt.WORD), ("wScan", wt.WORD), ("dwFlags", wt.DWORD), ("time", wt.DWORD),
                ("dwExtraInfo", ctypes.c_size_t)]


class _U(ctypes.Union):
    _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT)]


class INPUT(ctypes.Structure):
    _anonymous_ = ("u",)
    _fields_ = [("type", wt.DWORD), ("u", _U)]


user32.SendInput.argtypes = [wt.UINT, ctypes.POINTER(INPUT), ctypes.c_int]

# Only one input tool runs at a time. A second request waits here, then re-checks the generation.
INPUT_LOCK = threading.RLock()


def _send(*inputs):
    arr = (INPUT * len(inputs))(*inputs)
    if user32.SendInput(len(inputs), arr, ctypes.sizeof(INPUT)) != len(inputs):
        raise OSError("SendInput failed (possibly blocked by the host/UIPI)")


def send_checked(gen, target, *inputs, before=None):
    """The last check and the SendInput call happen under the same lock that STOP / Take over take
    to bump the generation. Once STOP has returned, no further ordinary input can leave here.
    Residual risk: Windows gives no atomic 'send to this window only' for global input, so the
    foreground window could still change in the microseconds between this check and delivery."""
    with S.lock:
        S.check(gen)
        if user32.GetForegroundWindow() != target:
            raise Stopped("Focus changed away from the target window; remaining input discarded.")
        if before:
            before()
        _send(*inputs)


def _key(vk=0, scan=0, flags=0):
    i = INPUT(type=1)
    i.ki = KEYBDINPUT(vk, scan, flags, 0, 0)
    return i


def _mouse(flags, data=0):
    i = INPUT(type=0)
    i.mi = MOUSEINPUT(0, 0, data, flags, 0, 0)
    return i


VK = {"ctrl": 0x11, "control": 0x11, "shift": 0x10, "alt": 0x12, "enter": 0x0D, "return": 0x0D, "tab": 0x09,
      "esc": 0x1B, "escape": 0x1B, "space": 0x20, "backspace": 0x08, "delete": 0x2E, "del": 0x2E,
      "home": 0x24, "end": 0x23, "pageup": 0x21, "pagedown": 0x22, "left": 0x25, "up": 0x26,
      "right": 0x27, "down": 0x28, "insert": 0x2D}
for _i in range(1, 13):
    VK["f%d" % _i] = 0x6F + _i
EXT = {0x25, 0x26, 0x27, 0x28, 0x2D, 0x2E, 0x24, 0x23, 0x21, 0x22}
BLOCKED_KEYS = {"win", "windows", "meta", "super", "cmd", "lwin", "rwin"}


def parse_combo(combo):
    parts = [p.strip().lower() for p in combo.replace(" ", "").split("+") if p.strip()]
    if not parts:
        raise ValueError("Empty key combination.")
    codes = []
    for p in parts:
        if p in BLOCKED_KEYS:
            raise PermissionError("The Windows key is blocked.")
        if p in VK:
            codes.append(VK[p])
        elif len(p) == 1:
            r = user32.VkKeyScanW(ord(p)) & 0xFF
            if r == 0xFF:
                raise ValueError("Unknown key: " + p)
            codes.append(r)
        else:
            raise ValueError("Unknown key: " + p)
    if {0x11, 0x12} <= set(codes) and 0x2E in codes:
        raise PermissionError("Ctrl+Alt+Del is blocked.")
    return codes


def release_all():
    """Key-UP events for keys THIS SERVER pressed and still holds. This releases state; it is not new
    input (no key-down, no characters). It is sent even after STOP so no key stays stuck."""
    with S.lock:
        held = list(S.held)
        S.held.clear()
    for vk in held:
        try:
            _send(_key(vk, 0, 2 | (1 if vk in EXT else 0)))
        except Exception:
            pass


def press_combo(codes, gen, target):
    try:
        for c in codes:
            send_checked(gen, target, _key(c, 0, 1 if c in EXT else 0), before=lambda c=c: S.held.add(c))
        time.sleep(0.03)
    finally:
        release_all()


def type_unicode(text, gen, target, progress):
    for ch in text:
        if ch == "\n":
            press_combo([0x0D], gen, target)
        else:
            data = ch.encode("utf-16-le")
            for u in struct.unpack("<%dH" % (len(data) // 2), data):
                send_checked(gen, target, _key(0, u, 4), _key(0, u, 4 | 2))
        progress[0] += 1
        time.sleep(0.004)


def root_at(x, y):
    h = user32.WindowFromPoint(wt.POINT(int(x), int(y)))
    return user32.GetAncestor(h, 2) if h else None  # GA_ROOT


def covering_info(x, y):
    """Short description of the window at a point; details only for approved programs or this panel."""
    h = root_at(x, y)
    if not h:
        return "no window"
    if win_pid(h) == OWN_PID:
        return "the control panel"
    path, _ = proc_info(win_pid(h))
    if path in S.allowed:
        return "%s '%s'" % (os.path.basename(path), sanitize(win_title(h), 40))
    return "a window of another program"


def point_action(gen, target, sx, sy, inputs_list, delay=0.05):
    """Move the pointer and send mouse input, verifying under the lock that the window at the real
    point is the target (no overlap) before the move AND before each click."""
    for inputs in inputs_list:
        with S.lock:
            S.check(gen)
            if user32.GetForegroundWindow() != target:
                raise Stopped("Focus changed away from the target window; action discarded.")
            if root_at(sx, sy) != target:
                raise PermissionError("Another window covers the target point (%s); refusing to click/scroll."
                                      % covering_info(sx, sy))
            user32.SetCursorPos(int(sx), int(sy))
            if root_at(sx, sy) != target:
                raise PermissionError("Another window covers the target point (%s); refusing to click/scroll."
                                      % covering_info(sx, sy))
            _send(*inputs)
        time.sleep(delay)


# ----------------------------------------------------------------- Program resolution
def resolve_program(spec, trusted_only):
    spec = str(spec).strip().strip('"')
    if not spec or any(c in spec for c in '<>|*?"\n\r\x00'):
        raise ValueError("Invalid program: %r" % sanitize(spec, 60))
    if os.path.isabs(spec):
        path = spec
    else:
        if os.sep in spec or "/" in spec:
            raise ValueError("Use a bare program name (e.g. notepad.exe) or an absolute path.")
        path = shutil.which(spec)
        if not path:
            raise FileNotFoundError("Program not found: " + sanitize(spec, 60))
    path = norm(path)
    if not path.endswith(".exe") or not os.path.isfile(path):
        raise FileNotFoundError("Not an existing .exe file: " + sanitize(path, 120))
    if os.path.basename(path) in DENY_APPS:
        raise PermissionError("Not allowed for automation (browsers, terminals, IDEs, system tools, password "
                              "managers): " + os.path.basename(path))
    if trusted_only and not any(path == r or path.startswith(r + os.sep) for r in TRUSTED_ROOTS):
        raise PermissionError("Programs proposed by Claude must be in the Windows or Program Files folders; "
                              "the user can pick other programs by hand in the panel.")
    return path


# ----------------------------------------------------------------- Tools
def pick_window(args, gen):
    """Find an approved window by hwnd / title_contains / app; default: foreground."""
    if args.get("hwnd"):
        h = int(args["hwnd"])
        guard_window(h, gen)
        return h
    q = str(args.get("title_contains") or "").lower()
    app = str(args.get("app") or "").lower()
    if q or app:
        S.check(gen)
        for h, path, _ in allowed_windows():
            if (not app or os.path.basename(path) == app or path == norm(app)) and (not q or q in win_title(h).lower()):
                guard_window(h, gen)
                return h
        raise LookupError("No approved window matches.")
    return guard_foreground(gen)


def _fg_summary():
    h = user32.GetForegroundWindow()
    path, _ = proc_info(win_pid(h)) if h else (None, None)
    if S.active and path in S.allowed and win_pid(h) != OWN_PID:
        return {"hwnd": int(h), "program": path, "title": win_title(h)}
    return {"program": "(not an approved program)"}


def _proposal_view():
    p = S.proposal
    if not p:
        return None
    return {"id": p["id"], "status": p["result"] or "pending", "programs": p["paths"], "reason": p["reason"]}


def t_status(a, gen):
    return {"session": S.status(), "panel_ready": PANEL_READY.is_set(), "approved_programs": sorted(S.allowed),
            "proposal": _proposal_view(), "field_values_allowed": S.allow_values,
            "foreground": _fg_summary(), "server_elevated": self_elevated()}


_prop_seq = [0]


def t_request(a, gen):
    if S.locked:
        raise PermissionError("The user pressed STOP. Do not retry; the user must press 'Allow requests' in the panel.")
    apps = a.get("apps")
    if not isinstance(apps, list) or not apps or len(apps) > 8:
        raise ValueError("apps must list 1-8 program names or absolute paths.")
    paths = []
    for x in apps:
        p = resolve_program(x, trusted_only=True)
        if p not in paths:
            paths.append(p)
    with S.lock:
        if S.proposal and S.proposal["result"] is None:
            S.proposal["result"] = "superseded"
            S.proposal["event"].set()
        _prop_seq[0] += 1
        prop = {"id": _prop_seq[0], "paths": paths, "reason": sanitize(a.get("reason", ""), 200),
                "result": None, "event": threading.Event(), "gen": S.generation}
        S.proposal = prop
    wait = max(0, min(int(a.get("wait_seconds", 0)), 120))
    prop["event"].wait(wait)
    return {"status": prop["result"] or "pending",
            "note": "Nothing is granted until the user presses Approve in the control panel. "
                    "Poll session_status or call request_session with wait_seconds."}


def t_end(a, gen):
    S.stop(by_user=False)
    return {"ok": True}


def t_list_windows(a, gen):
    S.check(gen)
    return [{"hwnd": int(h), "program": p, "title": win_title(h), "rect": win_rect(h), "elevated": bool(el)}
            for h, p, el in allowed_windows()]


def t_open_app(a, gen):
    S.check(gen)
    want = str(a["app"]).strip().lower()
    cands = [p for p in S.allowed if p == norm(want) or os.path.basename(p) == want]
    if len(cands) != 1:
        raise PermissionError("%s does not match exactly one approved program." % sanitize(want, 60))
    path = cands[0]
    if not os.path.isfile(path) or file_hash(path) != S.allowed[path]:
        raise PermissionError("The program file changed since you approved it; refusing to start it.")
    subprocess.Popen([path], close_fds=True)  # exact approved path, no model-supplied arguments, no shell
    for _ in range(40):
        time.sleep(0.25)
        S.check(gen)
        w = [x for x in allowed_windows() if x[1] == path]
        if w:
            return {"ok": True, "windows": [{"hwnd": int(h), "title": win_title(h)} for h, _, _ in w]}
    return {"ok": False, "error": "No window appeared within 10 s."}


def bring_to_front(h):
    """SetForegroundWindow is refused for processes without recent input. Temporarily sharing the input
    state of the current foreground thread (AttachThreadInput) is the documented-in-practice way to get
    permission; it sends no keystrokes and the link is removed immediately."""
    cur = kernel32.GetCurrentThreadId()
    fg = user32.GetForegroundWindow()
    threads = {user32.GetWindowThreadProcessId(w, None) for w in (fg, h) if w}
    attached = [t for t in threads if t and t != cur and user32.AttachThreadInput(cur, t, True)]
    try:
        user32.BringWindowToTop(h)
        user32.SetForegroundWindow(h)
    finally:
        for t in attached:
            user32.AttachThreadInput(cur, t, False)


def t_focus(a, gen):
    h = pick_window(a, gen)
    if user32.IsIconic(h):
        user32.ShowWindow(h, 9)
    bring_to_front(h)
    time.sleep(0.25)
    ok = user32.GetForegroundWindow() == h
    with S.lock:
        S.check(gen)
        S.shot = None  # focus change invalidates any earlier screenshot
        S.target = (h, gen) if ok else None
    return {"ok": ok, "hwnd": int(h), "title": win_title(h),
            "note": None if ok else "Windows refused to bring the window forward; ask the user to click it."}


def t_screenshot(a, gen):
    h = pick_window(a, gen)
    if user32.GetForegroundWindow() != h:
        raise PermissionError("Window is not in the foreground; call focus_window first.")
    if user32.IsIconic(h):
        raise ValueError("Window is minimized.")
    rect = win_rect(h)
    w, hh = rect[2] - rect[0], rect[3] - rect[1]
    if not (8 <= w <= MAX_WINDOW_SIDE and 8 <= hh <= MAX_WINDOW_SIDE):
        raise ValueError("Window size is unsuitable for capture (%dx%d)." % (w, hh))
    sc = min(1.0, MAX_SHOT_SIDE / max(w, hh))
    ow, oh = max(1, int(w * sc)), max(1, int(hh * sc))
    S.check(gen)
    png = capture_window(h, w, hh, ow, oh)
    with S.lock:
        S.check(gen)
        if win_rect(h) != rect or user32.GetForegroundWindow() != h:
            raise Stopped("Window moved or lost focus while capturing; take a new screenshot.")
        path, _ = proc_info(win_pid(h))
        S.shot = {"hwnd": h, "rect": rect, "scale": sc, "w": ow, "h": oh, "gen": gen, "path": path}
        S.target = (h, gen)
    meta = {"hwnd": int(h), "title": win_title(h), "width": ow, "height": oh, "scale": sc,
            "coordinates": "x,y are pixels of this screenshot (window content only)"}
    return ("image", png, meta)


def _map_point(a, gen):
    h = guard_foreground(gen)
    require_target(h, gen)
    ls = S.shot
    if not ls or ls["hwnd"] != h or ls["gen"] != gen:
        raise PermissionError("No current screenshot of the target window; call screenshot first.")
    if win_rect(h) != ls["rect"]:
        raise PermissionError("Window moved or resized since the screenshot; take a new screenshot.")
    path, _ = proc_info(win_pid(h))
    if path != ls["path"]:
        raise PermissionError("Window's program changed since the screenshot; take a new screenshot.")
    x, y = float(a["x"]), float(a["y"])
    if not (0 <= x < ls["w"] and 0 <= y < ls["h"]):
        raise ValueError("Coordinates outside the screenshot (%dx%d)." % (ls["w"], ls["h"]))
    return h, ls["rect"][0] + x / ls["scale"], ls["rect"][1] + y / ls["scale"]


def t_click(a, gen):
    with INPUT_LOCK:
        h, sx, sy = _map_point(a, gen)
        down, up = {"left": (2, 4), "right": (8, 16), "middle": (0x20, 0x40)}[a.get("button", "left")]
        n = 2 if a.get("double") else 1
        point_action(gen, h, sx, sy, [(_mouse(down), _mouse(up))] * n)
    return {"ok": True, "note": "Read the window state again and verify the result."}


def t_type(a, gen):
    text = str(a["text"])
    if len(text) > MAX_TYPE:
        raise ValueError("Text is longer than %d characters." % MAX_TYPE)
    with INPUT_LOCK:
        h = guard_foreground(gen)
        require_target(h, gen)
        progress = [0]
        try:
            type_unicode(text, gen, h, progress)
        except Stopped as e:
            raise Stopped("%s Sent %d of %d characters." % (e, progress[0], len(text)))
    return {"ok": True, "characters": len(text)}


def t_key(a, gen):
    with INPUT_LOCK:
        h = guard_foreground(gen)
        require_target(h, gen)
        press_combo(parse_combo(str(a["combo"])), gen, h)
    return {"ok": True}


def t_scroll(a, gen):
    with INPUT_LOCK:
        h, sx, sy = _map_point(a, gen)
        delta = -120 if a.get("direction", "down") == "down" else 120
        n = min(abs(int(a.get("clicks", 3))), 50)
        point_action(gen, h, sx, sy, [(_mouse(0x800, delta & 0xFFFFFFFF),)] * n, delay=0.03)
    return {"ok": True}


# Static script: the window handle, the element limit and the value flag reach PowerShell only as
# environment variables (data), never interpolated into the script text. Values are read only when
# CU_VALUES=1, and never for password fields.
UIA_PS = r"""
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
$h=[IntPtr][int64]$env:CU_HWND; $max=[int]$env:CU_MAX; $vals=($env:CU_VALUES -eq '1')
$root=[System.Windows.Automation.AutomationElement]::FromHandle($h)
$w=[System.Windows.Automation.TreeWalker]::ControlViewWalker
$out=New-Object System.Collections.ArrayList
function Walk($e,$d){
  if($script:out.Count -ge $max -or $d -gt 12){return}
  $c=$e.Current; $r=$c.BoundingRectangle
  $v=$null
  if($vals -and -not $c.IsPassword){
    try{ $p=$null; if($e.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern,[ref]$p)){ $v=$p.Current.Value; if($v.Length -gt 500){$v=$v.Substring(0,500)} } }catch{}
  }
  [void]$script:out.Add([ordered]@{type=$c.ControlType.ProgrammaticName.Replace('ControlType.','');name=$c.Name;id=$c.AutomationId;value=$v;enabled=$c.IsEnabled;focus=$c.HasKeyboardFocus;password=$c.IsPassword;rect=@([int]$r.Left,[int]$r.Top,[int]$r.Right,[int]$r.Bottom);depth=$d})
  $ch=$w.GetFirstChild($e)
  while($ch -ne $null){ Walk $ch ($d+1); $ch=$w.GetNextSibling($ch) }
}
Walk $root 0
[Console]::OutputEncoding=[System.Text.Encoding]::UTF8
ConvertTo-Json -InputObject @($out) -Depth 4 -Compress
"""


CONTENT_TYPES = {"Edit", "Document", "Pane"}


def t_window_state(a, gen):
    h = pick_window(a, gen)
    mx = max(1, min(int(a.get("max_elements", 120)), 400))
    want_values = bool(a.get("include_values"))
    values_on = want_values and S.allow_values
    env = dict(os.environ, CU_HWND=str(int(h)), CU_MAX=str(mx), CU_VALUES="1" if values_on else "0")
    p = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", UIA_PS],
                       capture_output=True, env=env, timeout=25)
    S.check(gen)
    if p.returncode != 0:
        raise RuntimeError("UI Automation failed: " + p.stderr.decode("utf-8", "replace").strip()[:300])
    out = p.stdout.decode("utf-8", "replace").strip()
    els = json.loads(out) if out else []
    for e in els:
        # never a value for a password field; no values at all without the user's consent
        if e.get("password") or not values_on:
            e["value"] = None
        # Some apps (classic Notepad) expose the document text as the NAME of an Edit/Document/Pane
        # element. Without consent those names are redacted, and any other name is capped.
        if e.get("password") or (not values_on and e.get("type") in CONTENT_TYPES):
            e["name"] = None
            e["redacted"] = True
        elif not values_on and isinstance(e.get("name"), str) and len(e["name"]) > 120:
            e["name"] = e["name"][:120] + "..."
    note = "Element rects are screen coordinates; use screenshot coordinates for click."
    if want_values and not values_on:
        note += " Field values were NOT returned: the user has not enabled 'Allow reading field values' in the panel."
    return {"hwnd": int(h), "title": win_title(h), "rect": list(win_rect(h)),
            "foreground": user32.GetForegroundWindow() == h, "values_included": values_on,
            "elements": els, "note": note}


def t_wait(a, gen):
    end = time.time() + min(float(a.get("seconds", 1)), 10)
    while time.time() < end:
        S.check(gen)
        time.sleep(0.1)
    return {"ok": True}


def _obj(props, req=()):
    return {"type": "object", "properties": props, "required": list(req)}


WIN_SEL = {"hwnd": {"type": "integer"}, "title_contains": {"type": "string"}, "app": {"type": "string"}}
PT = {"x": {"type": "number"}, "y": {"type": "number"}}
# name: (description, schema, handler, needs_active_session)
TOOLS = {
    "session_status": ("Session state, approved programs, pending proposal and the foreground window. Always available.",
                       _obj({}), t_status, False),
    "request_session": ("PROPOSE programs (names or absolute paths) for a session. Grants nothing: the user must press "
                        "Approve in the control panel, which shows the exact paths. Refused after STOP, for browsers, "
                        "terminals, IDEs, system tools and programs outside Windows/Program Files.",
                        _obj({"apps": {"type": "array", "items": {"type": "string"}}, "reason": {"type": "string"},
                              "wait_seconds": {"type": "integer"}}, ["apps"]), t_request, False),
    "end_session": ("End the session and revoke all permissions when the task is done.", _obj({}), t_end, True),
    "list_windows": ("List windows of approved programs.", _obj({}), t_list_windows, True),
    "open_app": ("Start an approved program (exact approved path; no arguments).",
                 _obj({"app": {"type": "string"}}, ["app"]), t_open_app, True),
    "focus_window": ("Bring an approved window to the foreground and make it the target.", _obj(WIN_SEL), t_focus, True),
    "window_state": ("Named UI elements of a window (UI Automation). Field values only if include_values is set AND "
                     "the user enabled it in the panel; password fields never.",
                     _obj(dict(WIN_SEL, max_elements={"type": "integer"}, include_values={"type": "boolean"})), t_window_state, True),
    "screenshot": ("Screenshot of the approved foreground window's own content; click/scroll coordinates are pixels "
                   "of this image. Fails rather than capturing screen regions.", _obj(WIN_SEL), t_screenshot, True),
    "click": ("Click at pixels of the latest screenshot (needs a current screenshot of the focused target).",
              _obj(dict(PT, button={"type": "string", "enum": ["left", "right", "middle"]}, double={"type": "boolean"}), ["x", "y"]), t_click, True),
    "type_text": ("Type text into the focused target window.", _obj({"text": {"type": "string"}}, ["text"]), t_type, True),
    "press_key": ("Key combination such as ctrl+s or enter (Windows key blocked).", _obj({"combo": {"type": "string"}}, ["combo"]), t_key, True),
    "scroll": ("Mouse-wheel scroll at a point of the latest screenshot.",
               _obj(dict(PT, direction={"type": "string", "enum": ["up", "down"]}, clicks={"type": "integer"}), ["x", "y"]), t_scroll, True),
    "wait": ("Wait up to 10 s; interrupted by STOP.", _obj({"seconds": {"type": "number"}}), t_wait, True),
}


def call_tool(name, args):
    if name not in TOOLS:
        raise KeyError("Unknown tool " + str(name))
    desc, schema, handler, needs_session = TOOLS[name]
    args = args or {}
    extra = set(args) - set(schema["properties"])
    if extra:
        raise ValueError("Unexpected argument(s): " + ", ".join(sorted(sanitize(x, 30) for x in extra)))
    if name != "session_status":
        if S.fatal:
            raise PermissionError("Server refuses desktop control: " + S.fatal)
        if not PANEL_READY.is_set() or time.time() - PANEL_BEAT[0] > HEARTBEAT_TIMEOUT:
            raise PermissionError("Control panel is not ready or not responding; desktop tools are locked.")
        if needs_session and not S.active:
            raise PermissionError("The user pressed STOP. Do not continue." if S.locked else
                                  "No active session. Call request_session; the user must approve it in the panel.")
    with S.lock:
        gen = S.generation
    audit("tool " + name)
    return handler(args, gen)


# ----------------------------------------------------------------- MCP stdio
_out_lock = threading.Lock()


def send(msg):
    with _out_lock:
        sys.stdout.write(json.dumps(msg, ensure_ascii=False) + "\n")
        sys.stdout.flush()


def handle(m):
    mid, method = m.get("id"), m.get("method")
    if method == "initialize":
        pv = (m.get("params") or {}).get("protocolVersion", "2025-06-18")
        send({"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": pv, "capabilities": {"tools": {}},
            "serverInfo": {"name": "computeruse-desktop", "version": "0.3.0"},
            "instructions": "Call request_session to propose programs; the user approves in the panel. "
                            "This server is not a sandbox."}})
    elif method == "tools/list":
        send({"jsonrpc": "2.0", "id": mid, "result": {"tools": [
            {"name": n, "description": t[0], "inputSchema": t[1]} for n, t in TOOLS.items()]}})
    elif method == "tools/call":
        p = m.get("params") or {}
        try:
            res = call_tool(p.get("name"), p.get("arguments"))
            if isinstance(res, tuple) and res[0] == "image":
                content = [{"type": "image", "data": base64.b64encode(res[1]).decode(), "mimeType": "image/png"},
                           {"type": "text", "text": json.dumps(res[2], ensure_ascii=False)}]
            else:
                content = [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}]
            send({"jsonrpc": "2.0", "id": mid, "result": {"content": content, "isError": False}})
        except Exception as e:  # errors are returned as tool results
            send({"jsonrpc": "2.0", "id": mid, "result": {
                "content": [{"type": "text", "text": "%s: %s" % (type(e).__name__, e)}], "isError": True}})
    elif method == "ping":
        send({"jsonrpc": "2.0", "id": mid, "result": {}})
    elif mid is not None:
        send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "Method not found"}})


def stdio_loop():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            m = json.loads(line)
        except ValueError:
            continue
        # one thread per call so STOP / ping are never blocked by a long action
        threading.Thread(target=handle, args=(m,), daemon=True).start()
    S.stop()
    os._exit(0)


# ----------------------------------------------------------------- Panel
def run_panel():
    import tkinter as tk
    from tkinter import messagebox
    root = tk.Tk()
    root.title("Computer Use - control panel")
    root.attributes("-topmost", True)
    root.resizable(False, False)
    pad = {"padx": 8, "pady": 3}
    st = tk.Label(root, text="", font=("Segoe UI", 12, "bold"), width=60, anchor="w")
    st.pack(**pad)
    tg = tk.Label(root, text="", anchor="w", justify="left", width=78, wraplength=620)
    tg.pack(**pad)

    pf = tk.LabelFrame(root, text="Claude's request (grants nothing until you approve)")
    pf.pack(fill="x", **pad)
    pl = tk.Label(pf, text="(none)", anchor="w", justify="left", width=78, wraplength=620)
    pl.pack(**pad)
    pb = tk.Frame(pf)
    pb.pack(**pad)

    def do_approve():
        p = S.proposal
        if not p or p["result"] is not None:
            return
        S.grant(p["paths"], replace=False)
        p["result"] = "approved"
        p["event"].set()
        update(once=True)

    def do_reject():
        p = S.proposal
        if p and p["result"] is None:
            p["result"] = "rejected"
            p["event"].set()
        update(once=True)

    b_ok = tk.Button(pb, text="Approve", command=do_approve, width=14)
    b_no = tk.Button(pb, text="Reject", command=do_reject, width=14)
    b_ok.pack(side="left", padx=4)
    b_no.pack(side="left", padx=4)

    tk.Label(root, text="Or choose programs yourself (names or full paths, comma-separated):", anchor="w").pack(fill="x", **pad)
    ent = tk.Entry(root, width=80)
    ent.insert(0, os.environ.get("COMPUTERUSE_APPS_PREFILL", ""))
    ent.pack(**pad)

    def do_manual():
        specs = [x.strip() for x in ent.get().split(",") if x.strip()]
        try:
            paths = [resolve_program(x, trusted_only=False) for x in specs]
        except Exception as e:
            messagebox.showerror("Cannot start", str(e), parent=root)
            return
        if not paths:
            return
        if messagebox.askokcancel("Start session?", "Claude may operate exactly these programs:\n\n" +
                                  "\n".join(paths), parent=root):
            S.grant(paths, replace=True)
        update(once=True)

    val_var = tk.BooleanVar(value=False)

    def on_val():
        with S.lock:
            S.allow_values = bool(val_var.get())

    tk.Checkbutton(root, text="Allow Claude to read field values (UI Automation; never password fields)",
                   variable=val_var, command=on_val).pack(anchor="w", **pad)

    fr = tk.Frame(root)
    fr.pack(**pad)

    def do_stop():
        S.stop(by_user=True)
        val_var.set(False)
        update(once=True)

    def do_pause():
        S.set_paused(not S.paused)
        update(once=True)

    def do_unlock():
        S.unlock_requests()
        update(once=True)

    b_start = tk.Button(fr, text="Start with chosen programs", command=do_manual, width=24)
    b_pause = tk.Button(fr, text="Take over", command=do_pause, width=12)
    b_stop = tk.Button(fr, text="STOP", command=do_stop, width=8, bg="#c62828", fg="white")
    b_unl = tk.Button(fr, text="Allow requests", command=do_unlock, width=14)
    for b in (b_start, b_pause, b_stop, b_unl):
        b.pack(side="left", padx=4)

    def update(once=False):
        PANEL_BEAT[0] = time.time()
        s = S.status()
        st.config(text="Session: " + s, fg="#2e7d32" if s == "active" else ("#555" if s == "inactive" else "#b71c1c"))
        if S.active:
            fg = _fg_summary()
            tg.config(text="Target: %s | window: %s\nApproved programs: %s" % (
                os.path.basename(fg.get("program", "")), fg.get("title", "")[:40], "; ".join(sorted(S.allowed))))
        elif S.locked:
            tg.config(text="Locked after STOP: Claude's requests are refused until you press 'Allow requests'.")
        else:
            tg.config(text="No session. Claude has no permissions.")
        p = S.proposal
        pending = bool(p and p["result"] is None)
        if pending:
            pl.config(text="%s\nReason given by Claude (untrusted text): %s" % ("\n".join(p["paths"]), p["reason"] or "-"))
        else:
            pl.config(text="(none)" if not p else "Last request %s." % p["result"])
        b_ok.config(state="normal" if pending else "disabled")
        b_no.config(state="normal" if pending else "disabled")
        b_pause.config(text="Give back" if S.paused else "Take over")
        if not once:
            root.after(500, update)

    def on_close():
        S.stop()
        os._exit(0)

    root.protocol("WM_DELETE_WINDOW", on_close)
    update()
    # bottom-right corner: an always-on-top panel in the middle of the screen would cover target windows
    root.update_idletasks()
    root.geometry("+%d+%d" % (max(0, root.winfo_screenwidth() - root.winfo_width() - 12),
                              max(0, root.winfo_screenheight() - root.winfo_height() - 70)))
    PANEL_READY.set()
    root.mainloop()


def main():
    if self_elevated():
        S.fatal = "the server is running elevated (administrator); it will not control the desktop"
    threading.Thread(target=stdio_loop, daemon=True).start()
    if DISABLE_PANEL:  # fail closed: without a panel there is no consent, no STOP
        threading.Event().wait()
    try:
        run_panel()
    except Exception as e:
        sys.stderr.write("Panel failed (%s); session revoked.\n" % type(e).__name__)
    S.stop()
    os._exit(1)  # panel closed or crashed: revoke everything and exit


if __name__ == "__main__":
    main()
