#!/usr/bin/env python3
"""computeruse: local MCP server (stdio) for operating approved desktop apps on Windows.

Security model:
  * A session must be started before any input/screenshot tool works. Default
    (autonomous) mode: Claude calls `start_session` with the apps it needs; the
    host (Claude Desktop) asks you to approve the tool call. Set
    COMPUTERUSE_MANUAL_START=1 to require a human click on "Start" in the panel.
  * The control panel (Tk window, main thread) always shows status and target app,
    and has Take over / Give back / STOP.
  * STOP revokes the session, bumps a generation counter (pending and half-typed
    input is discarded), releases held keys and LOCKS the server: Claude cannot
    start a new session until the user clicks "Allow again" in the panel.
  * Before EVERY action the server checks: session active and not paused, the
    foreground window belongs to an approved app, the process is not elevated
    (UIPI), the server's own windows are never targets, coordinates are inside the
    latest screenshot and the window has not moved.
  * Nothing is logged: no screenshots, typed text or clipboard (never used).
    COMPUTERUSE_AUDIT=1 writes only tool names to stderr.
  * No background service, no autostart, no elevation.
"""
import base64, ctypes, json, os, shutil, struct, subprocess, sys, threading, time, zlib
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
MANUAL_START = os.environ.get("COMPUTERUSE_MANUAL_START") == "1"
MAX_TYPE = 2000
MAX_SHOT_SIDE = 1568
OWN_PID = os.getpid()

# Apps Claude may not put into a session on its own (same spirit as the host's
# view-only / click-only tiers: browsers, terminals, IDEs, system tools, password managers).
DENY_APPS = {
    "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe", "iexplore.exe",
    "cmd.exe", "powershell.exe", "pwsh.exe", "windowsterminal.exe", "wt.exe", "conhost.exe", "mintty.exe",
    "bash.exe", "wsl.exe", "python.exe", "pythonw.exe", "node.exe", "claude.exe",
    "code.exe", "devenv.exe", "idea64.exe", "pycharm64.exe", "webstorm64.exe", "rider64.exe",
    "regedit.exe", "taskmgr.exe", "mmc.exe", "control.exe", "systemsettings.exe", "explorer.exe",
    "mstsc.exe", "consent.exe", "lockapp.exe", "logonui.exe", "securityhealthsystray.exe",
    "1password.exe", "keepass.exe", "keepassxc.exe", "bitwarden.exe",
}


def audit(msg):
    if AUDIT:
        sys.stderr.write("[computeruse] " + msg + "\n")
        sys.stderr.flush()


# ----------------------------------------------------------------- Session
class Stopped(Exception):
    pass


class Session:
    def __init__(self):
        self.lock = threading.RLock()
        self.active = False
        self.paused = False
        self.locked = False  # set by user STOP; cleared only by the panel
        self.allowed = set()
        self.generation = 0
        self.held = set()
        self.last_shot = None

    def start(self, apps):
        with self.lock:
            allowed = {a.strip().lower() for a in apps if a.strip()}
            if not allowed or self.locked:
                return False
            self.allowed = allowed
            self.generation += 1
            self.active, self.paused, self.last_shot = True, False, None
            return True

    def stop(self, by_user=False):
        with self.lock:
            self.active = False
            self.paused = False
            if by_user:
                self.locked = True
            self.allowed = set()  # permission revoked
            self.generation += 1  # discards pending input
            self.last_shot = None
        release_all()

    def unlock(self):
        with self.lock:
            self.locked = False

    def set_paused(self, p):
        with self.lock:
            if self.active:
                self.paused = p
                self.generation += 1
                self.last_shot = None
        if p:
            release_all()

    def status(self):
        with self.lock:
            if self.locked:
                return "stopped by user (locked)"
            if not self.active:
                return "inactive"
            return "paused (user has control)" if self.paused else "active"

    def check(self, gen):
        with self.lock:
            if not self.active or self.paused or gen != self.generation:
                raise Stopped("Session was stopped or paused; input discarded.")


S = Session()


# ----------------------------------------------------------------- Win32 helpers
user32.GetForegroundWindow.restype = wt.HWND
user32.GetWindowTextW.argtypes = [wt.HWND, wt.LPWSTR, ctypes.c_int]
user32.GetWindowRect.argtypes = [wt.HWND, ctypes.POINTER(wt.RECT)]
user32.GetWindowThreadProcessId.argtypes = [wt.HWND, ctypes.POINTER(wt.DWORD)]
user32.IsWindowVisible.argtypes = [wt.HWND]
user32.IsIconic.argtypes = [wt.HWND]
user32.IsWindow.argtypes = [wt.HWND]
user32.SetForegroundWindow.argtypes = [wt.HWND]
user32.ShowWindow.argtypes = [wt.HWND, ctypes.c_int]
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
    """(lowercase exe name, elevated?) ; None where it cannot be determined."""
    hp = kernel32.OpenProcess(PROCESS_QUERY_LIMITED, False, pid)
    if not hp:
        return None, None
    try:
        buf = ctypes.create_unicode_buffer(1024)
        n = wt.DWORD(1024)
        exe = None
        if kernel32.QueryFullProcessImageNameW(hp, 0, buf, ctypes.byref(n)):
            exe = os.path.basename(buf.value).lower()
        elev = None
        tok = wt.HANDLE()
        if advapi32.OpenProcessToken(hp, TOKEN_QUERY, ctypes.byref(tok)):
            val = wt.DWORD()
            ret = wt.DWORD()
            if advapi32.GetTokenInformation(tok, 20, ctypes.byref(val), 4, ctypes.byref(ret)):
                elev = bool(val.value)
            kernel32.CloseHandle(tok)
        return exe, elev
    finally:
        kernel32.CloseHandle(hp)


def self_elevated():
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def allowed_windows():
    """Visible windows of approved apps (never this server's own windows)."""
    out = []
    WNDENUM = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)

    def cb(h, _):
        if user32.IsWindowVisible(h) and win_title(h) and win_pid(h) != OWN_PID:
            exe, elev = proc_info(win_pid(h))
            if exe in S.allowed:
                out.append((h, exe, elev))
        return True

    user32.EnumWindows(WNDENUM(cb), 0)
    return out


def guard_window(h, gen):
    """Check the session and that window h belongs to an approved, non-elevated app."""
    S.check(gen)
    if not h or not user32.IsWindow(h):
        raise ValueError("Window does not exist.")
    if win_pid(h) == OWN_PID:
        raise PermissionError("The control panel is never an automation target.")
    exe, elev = proc_info(win_pid(h))
    if exe not in S.allowed:
        raise PermissionError("Foreground window does not belong to an approved app (%s)." % (exe or "unknown process"))
    if elev or (elev is None and not self_elevated()):
        raise PermissionError("Window runs with higher privileges (UIPI); input would be silently dropped. "
                              "Host-level block; the server never elevates itself.")
    return exe


def guard_foreground(gen):
    h = user32.GetForegroundWindow()
    guard_window(h, gen)
    return h


# ----------------------------------------------------------------- Screenshot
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


def capture(left, top, width, height, out_w, out_h):
    hdc = user32.GetDC(None)
    mdc = gdi32.CreateCompatibleDC(hdc)
    bmp = gdi32.CreateCompatibleBitmap(hdc, out_w, out_h)
    old = gdi32.SelectObject(mdc, bmp)
    try:
        gdi32.SetStretchBltMode(mdc, 4)  # HALFTONE
        if not gdi32.StretchBlt(mdc, 0, 0, out_w, out_h, hdc, left, top, width, height, 0x00CC0020):
            raise OSError("StretchBlt failed")
        bi = BITMAPINFOHEADER(ctypes.sizeof(BITMAPINFOHEADER), out_w, -out_h, 1, 32, 0)
        buf = (ctypes.c_ubyte * (out_w * out_h * 4))()
        if not gdi32.GetDIBits(mdc, bmp, 0, out_h, buf, ctypes.byref(bi), 0):
            raise OSError("GetDIBits failed")
        b = bytes(buf)
    finally:
        gdi32.SelectObject(mdc, old)
        gdi32.DeleteObject(bmp)
        gdi32.DeleteDC(mdc)
        user32.ReleaseDC(None, hdc)
    rgb = bytearray(out_w * out_h * 3)
    rgb[0::3] = b[2::4]
    rgb[1::3] = b[1::4]
    rgb[2::3] = b[0::4]
    return png_bytes(out_w, out_h, rgb)


# ----------------------------------------------------------------- Input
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


def _send(*inputs):
    arr = (INPUT * len(inputs))(*inputs)
    if user32.SendInput(len(inputs), arr, ctypes.sizeof(INPUT)) != len(inputs):
        raise OSError("SendInput failed (possibly blocked by the host/UIPI)")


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
    for vk in list(S.held):
        try:
            _send(_key(vk, 0, 2 | (1 if vk in EXT else 0)))
        except Exception:
            pass
    S.held.clear()


def press_combo(codes, gen):
    try:
        for c in codes:
            S.check(gen)
            _send(_key(c, 0, 1 if c in EXT else 0))
            S.held.add(c)
        time.sleep(0.03)
    finally:
        for c in reversed(codes):
            _send(_key(c, 0, 2 | (1 if c in EXT else 0)))
            S.held.discard(c)


def type_unicode(text, gen, progress):
    for ch in text:
        S.check(gen)  # generation checked between characters: STOP discards the rest
        if ch == "\n":
            press_combo([0x0D], gen)
        else:
            data = ch.encode("utf-16-le")
            for u in struct.unpack("<%dH" % (len(data) // 2), data):
                _send(_key(0, u, 4), _key(0, u, 4 | 2))
        progress[0] += 1
        time.sleep(0.004)


def mouse_click(x, y, button, count, gen):
    S.check(gen)
    user32.SetCursorPos(int(x), int(y))
    down, up = {"left": (2, 4), "right": (8, 16), "middle": (0x20, 0x40)}[button]
    for _ in range(count):
        S.check(gen)
        _send(_mouse(down), _mouse(up))
        time.sleep(0.05)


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
        for h, exe, _ in allowed_windows():
            if (not app or exe == app) and (not q or q in win_title(h).lower()):
                guard_window(h, gen)
                return h
        raise LookupError("No approved window matches.")
    return guard_foreground(gen)


def _fg_summary():
    h = user32.GetForegroundWindow()
    exe, _ = proc_info(win_pid(h)) if h else (None, None)
    if S.active and exe in S.allowed and win_pid(h) != OWN_PID:
        return {"hwnd": int(h), "app": exe, "title": win_title(h)}
    return {"app": "(not an approved app)"}


def t_status(a, gen):
    return {"session": S.status(), "mode": "manual start" if MANUAL_START else "autonomous start",
            "approved_apps": sorted(S.allowed), "foreground": _fg_summary(),
            "server_elevated": self_elevated()}


def t_start(a, gen):
    if MANUAL_START:
        raise PermissionError("Manual-start mode: the user must press Start in the Computer Use panel.")
    if S.locked:
        raise PermissionError("The user pressed STOP. Do not retry; ask the user to press 'Allow again' in the panel.")
    apps = [os.path.basename(str(x)).lower() for x in a.get("apps", [])]
    if not apps:
        raise ValueError("apps must list at least one .exe name.")
    bad = [x for x in apps if x in DENY_APPS]
    if bad:
        raise PermissionError("Not allowed for automation (browsers, terminals, IDEs, system tools, password "
                              "managers): " + ", ".join(bad))
    if not S.start(apps):
        raise PermissionError("Session could not be started.")
    return {"ok": True, "approved_apps": sorted(S.allowed)}


def t_end(a, gen):
    S.stop(by_user=False)
    return {"ok": True}


def t_list_windows(a, gen):
    S.check(gen)
    return [{"hwnd": int(h), "app": e, "title": win_title(h), "rect": win_rect(h), "elevated": bool(el)}
            for h, e, el in allowed_windows()]


def t_open_app(a, gen):
    S.check(gen)
    exe = os.path.basename(str(a["app"])).lower()
    if exe not in S.allowed:
        raise PermissionError("%s is not in the approved app list." % exe)
    path = shutil.which(exe)
    if not path:
        raise FileNotFoundError("App not found on PATH: " + exe)
    subprocess.Popen([path] + [str(x) for x in a.get("args", [])], close_fds=True)  # argv list, no shell
    for _ in range(40):
        time.sleep(0.25)
        S.check(gen)
        w = [x for x in allowed_windows() if x[1] == exe]
        if w:
            return {"ok": True, "windows": [{"hwnd": int(h), "title": win_title(h)} for h, _, _ in w]}
    return {"ok": False, "error": "No window appeared within 10 s."}


def t_focus(a, gen):
    h = pick_window(a, gen)
    if user32.IsIconic(h):
        user32.ShowWindow(h, 9)
    user32.SetForegroundWindow(h)
    time.sleep(0.25)
    ok = user32.GetForegroundWindow() == h
    return {"ok": ok, "hwnd": int(h), "title": win_title(h),
            "note": None if ok else "Windows refused to bring the window forward; ask the user to click it."}


def t_screenshot(a, gen):
    h = pick_window(a, gen)
    if user32.GetForegroundWindow() != h:
        raise PermissionError("Window is not in the foreground; call focus_window first.")
    l, t, r, b = win_rect(h)
    sw, sh = user32.GetSystemMetrics(0), user32.GetSystemMetrics(1)
    l, t, r, b = max(l, 0), max(t, 0), min(r, sw), min(b, sh)
    w, hh = r - l, b - t
    if w < 8 or hh < 8:
        raise ValueError("Window is off-screen or minimized.")
    sc = min(1.0, MAX_SHOT_SIDE / max(w, hh))
    ow, oh = max(1, int(w * sc)), max(1, int(hh * sc))
    S.check(gen)
    png = capture(l, t, w, hh, ow, oh)
    S.check(gen)
    S.last_shot = {"hwnd": h, "rect": win_rect(h), "origin": (l, t), "scale": sc, "w": ow, "h": oh}
    meta = {"hwnd": int(h), "title": win_title(h), "width": ow, "height": oh, "scale": sc,
            "coordinates": "x,y are pixels of this screenshot"}
    return ("image", png, meta)


def _map_point(a, gen):
    h = guard_foreground(gen)
    ls = S.last_shot
    if not ls or ls["hwnd"] != h:
        raise PermissionError("No current screenshot of the target window; call screenshot first.")
    if win_rect(h) != ls["rect"]:
        raise PermissionError("Window moved or resized since the screenshot; take a new screenshot.")
    x, y = float(a["x"]), float(a["y"])
    if not (0 <= x < ls["w"] and 0 <= y < ls["h"]):
        raise ValueError("Coordinates outside the screenshot (%dx%d)." % (ls["w"], ls["h"]))
    return h, ls["origin"][0] + x / ls["scale"], ls["origin"][1] + y / ls["scale"]


def t_click(a, gen):
    h, sx, sy = _map_point(a, gen)
    mouse_click(sx, sy, a.get("button", "left"), 2 if a.get("double") else 1, gen)
    return {"ok": True, "note": "Read the window state again and verify the result."}


def t_type(a, gen):
    text = str(a["text"])
    if len(text) > MAX_TYPE:
        raise ValueError("Text is longer than %d characters." % MAX_TYPE)
    guard_foreground(gen)
    progress = [0]
    try:
        type_unicode(text, gen, progress)
    except Stopped:
        raise Stopped("Session was stopped or paused; remaining input discarded after %d of %d characters."
                      % (progress[0], len(text)))
    return {"ok": True, "characters": len(text)}


def t_key(a, gen):
    guard_foreground(gen)
    press_combo(parse_combo(str(a["combo"])), gen)
    return {"ok": True}


def t_scroll(a, gen):
    h, sx, sy = _map_point(a, gen)
    S.check(gen)
    user32.SetCursorPos(int(sx), int(sy))
    delta = -120 if a.get("direction", "down") == "down" else 120
    for _ in range(min(abs(int(a.get("clicks", 3))), 50)):
        S.check(gen)
        _send(_mouse(0x800, delta & 0xFFFFFFFF))
        time.sleep(0.03)
    return {"ok": True}


# Static script: the window handle and limit reach PowerShell only as environment
# variables (data), never interpolated into the script text.
UIA_PS = r"""
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
$h=[IntPtr][int64]$env:CU_HWND; $max=[int]$env:CU_MAX
$root=[System.Windows.Automation.AutomationElement]::FromHandle($h)
$w=[System.Windows.Automation.TreeWalker]::ControlViewWalker
$out=New-Object System.Collections.ArrayList
function Walk($e,$d){
  if($script:out.Count -ge $max -or $d -gt 12){return}
  $c=$e.Current; $r=$c.BoundingRectangle
  $v=$null
  try{ if(-not $c.IsPassword){ $p=$null; if($e.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern,[ref]$p)){ $v=$p.Current.Value; if($v.Length -gt 500){$v=$v.Substring(0,500)} } } }catch{}
  [void]$script:out.Add([ordered]@{type=$c.ControlType.ProgrammaticName.Replace('ControlType.','');name=$c.Name;id=$c.AutomationId;value=$v;enabled=$c.IsEnabled;focus=$c.HasKeyboardFocus;password=$c.IsPassword;rect=@([int]$r.Left,[int]$r.Top,[int]$r.Right,[int]$r.Bottom);depth=$d})
  $ch=$w.GetFirstChild($e)
  while($ch -ne $null){ Walk $ch ($d+1); $ch=$w.GetNextSibling($ch) }
}
Walk $root 0
[Console]::OutputEncoding=[System.Text.Encoding]::UTF8
ConvertTo-Json -InputObject @($out) -Depth 4 -Compress
"""


def t_window_state(a, gen):
    h = pick_window(a, gen)
    mx = max(1, min(int(a.get("max_elements", 120)), 400))
    env = dict(os.environ, CU_HWND=str(int(h)), CU_MAX=str(mx))
    p = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", UIA_PS],
                       capture_output=True, env=env, timeout=25)
    S.check(gen)
    if p.returncode != 0:
        raise RuntimeError("UI Automation failed: " + p.stderr.decode("utf-8", "replace").strip()[:300])
    out = p.stdout.decode("utf-8", "replace").strip()
    els = json.loads(out) if out else []
    return {"hwnd": int(h), "title": win_title(h), "rect": list(win_rect(h)),
            "foreground": user32.GetForegroundWindow() == h, "elements": els,
            "note": "Element rects are screen coordinates; use screenshot coordinates for click."}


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
TOOLS = {
    "session_status": ("Session state, approved apps and the foreground window. Works without a session.", _obj({}), t_status, False),
    "start_session": ("Start a session for the given approved apps (.exe names). Refused for browsers, terminals, IDEs and "
                      "system tools, after the user pressed STOP, and in manual-start mode.",
                      _obj({"apps": {"type": "array", "items": {"type": "string"}}}, ["apps"]), t_start, False),
    "end_session": ("End the session and revoke permissions when the task is done.", _obj({}), t_end, True),
    "list_windows": ("List windows of approved apps.", _obj({}), t_list_windows, True),
    "open_app": ("Launch an approved app by .exe name.",
                 _obj({"app": {"type": "string"}, "args": {"type": "array", "items": {"type": "string"}}}, ["app"]), t_open_app, True),
    "focus_window": ("Bring an approved window to the foreground.", _obj(WIN_SEL), t_focus, True),
    "window_state": ("Named UI elements of a window (UI Automation).",
                     _obj(dict(WIN_SEL, max_elements={"type": "integer"})), t_window_state, True),
    "screenshot": ("Screenshot of the approved foreground window; click/scroll coordinates are pixels of this image.", _obj(WIN_SEL), t_screenshot, True),
    "click": ("Click at pixels of the latest screenshot (requires a current screenshot).",
              _obj(dict(PT, button={"type": "string", "enum": ["left", "right", "middle"]}, double={"type": "boolean"}), ["x", "y"]), t_click, True),
    "type_text": ("Type text into the foreground approved window.", _obj({"text": {"type": "string"}}, ["text"]), t_type, True),
    "press_key": ("Key combination such as ctrl+s or enter (Windows key blocked).", _obj({"combo": {"type": "string"}}, ["combo"]), t_key, True),
    "scroll": ("Mouse-wheel scroll at a point of the latest screenshot.",
               _obj(dict(PT, direction={"type": "string", "enum": ["up", "down"]}, clicks={"type": "integer"}), ["x", "y"]), t_scroll, True),
    "wait": ("Wait up to 10 s; interrupted by STOP.", _obj({"seconds": {"type": "number"}}), t_wait, True),
}


def call_tool(name, args):
    if name not in TOOLS:
        raise KeyError("Unknown tool " + str(name))
    needs_session = TOOLS[name][3]
    if needs_session and not S.active:
        raise PermissionError("No active session. Call start_session with the apps you need" +
                              (" (manual-start mode: the user must press Start in the panel)." if MANUAL_START else ".")
                              if not S.locked else
                              "The user pressed STOP. Do not continue; ask the user to press 'Allow again' in the panel.")
    with S.lock:
        gen = S.generation
    audit("tool " + name)
    return TOOLS[name][2](args or {}, gen)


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
            "serverInfo": {"name": "computeruse-desktop", "version": "0.2.0"},
            "instructions": "Call start_session first. STOP in the panel locks the server until the user re-allows it."}})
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
    root = tk.Tk()
    root.title("Computer Use - control panel")
    root.attributes("-topmost", True)
    root.resizable(False, False)
    pad = {"padx": 8, "pady": 3}
    st = tk.Label(root, text="", font=("Segoe UI", 12, "bold"), width=44, anchor="w")
    st.pack(**pad)
    tg = tk.Label(root, text="", anchor="w", width=64)
    tg.pack(**pad)
    tk.Label(root, text="Approved apps for manual start (.exe, comma-separated):", anchor="w").pack(fill="x", **pad)
    ent = tk.Entry(root, width=64)
    ent.insert(0, os.environ.get("COMPUTERUSE_APPS_PREFILL", ""))
    ent.pack(**pad)
    fr = tk.Frame(root)
    fr.pack(**pad)

    def do_start():
        S.unlock()  # also acts as "Allow again" after STOP
        apps = [x for x in ent.get().split(",") if x.strip()]
        if apps:
            S.start(apps)
        update(once=True)

    def do_stop():
        S.stop(by_user=True)
        update(once=True)

    def do_pause():
        S.set_paused(not S.paused)
        update(once=True)

    b_start = tk.Button(fr, text="Start / Allow again", command=do_start, width=18)
    b_pause = tk.Button(fr, text="Take over", command=do_pause, width=14)
    b_stop = tk.Button(fr, text="STOP", command=do_stop, width=10, bg="#c62828", fg="white")
    for b in (b_start, b_pause, b_stop):
        b.pack(side="left", padx=4)

    def update(once=False):
        s = S.status()
        st.config(text="Session: " + s, fg="#2e7d32" if s == "active" else ("#555" if s == "inactive" else "#b71c1c"))
        if S.active:
            fg = _fg_summary()
            tg.config(text="Target: %s | window: %s | approved: %s" % (
                fg.get("app"), fg.get("title", "")[:36], ", ".join(sorted(S.allowed))))
        elif S.locked:
            tg.config(text="Locked: Claude cannot start a session until you press 'Start / Allow again'.")
        else:
            tg.config(text="No session. " + ("Press Start to begin." if MANUAL_START else "Claude may start one for approved apps."))
        b_pause.config(text="Give back" if S.paused else "Take over")
        if not once:
            root.after(500, update)

    root.protocol("WM_DELETE_WINDOW", lambda: (S.stop(), os._exit(0)))
    update()
    root.mainloop()


def main():
    threading.Thread(target=stdio_loop, daemon=True).start()
    try:
        run_panel()
    except Exception as e:
        # no panel => no visible STOP => stay locked
        S.locked = True
        sys.stderr.write("Panel could not start (%s); server stays locked.\n" % e)
        threading.Event().wait()


if __name__ == "__main__":
    main()
