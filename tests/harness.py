"""Protocol, regression and Notepad end-to-end tests of the computeruse MCP server (stdio).

Run:  python tests/harness.py          (full, 8 manual clicks)
      python tests/harness.py --quick  (up to the concurrency check, 1 manual click: Approve)

Automatic: locked-without-panel, deny list, program-path rules, proposals grant nothing, no
persistence across server instances, hostile window titles, window_state values off by default,
Notepad flow with Czech characters, overlapped window, focus change while typing, concurrent
input requests, stale snapshot after Take over, panel close revokes the session.
Manual (a line starting with ">>> USER" tells you exactly what to click in the control panel):
  1. Approve            (Claude's request must not start anything by itself)
  2. tick "Allow Claude to read field values"
  3. Take over, then Give back
  4. STOP (while a long type_text is running and a second one is queued)
  5. Allow requests, then Approve again (a new manually approved start is required after STOP)
Writes tests/computeruse_test.txt (git-ignored).
"""
import base64, ctypes, json, os, re, shutil, subprocess, sys, tempfile, threading, time
from ctypes import wintypes as wt

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(HERE, "..", "computeruse", "server", "server.py")
OUT = os.path.join(HERE, "computeruse_test.txt")
TEXT = "Test text from computeruse: hello, world! \u011a\u0161\u010d\u0159\u017e\u00fd\u00e1\u00ed\u00e9"
user32 = ctypes.WinDLL("user32")
user32.SendMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, ctypes.c_void_p]
user32.SendMessageW.restype = ctypes.c_ssize_t
user32.PostMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
user32.SetWindowPos.argtypes = [wt.HWND, wt.HWND, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wt.UINT]
# STOP / Take over write a persistent automation lock; start from a clean settings folder and restore it at exit.
import atexit
_SET = os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "computeruse")
_SETTINGS_FILES = [os.path.join(_SET, "auto-lock.json"), os.path.join(_SET, "enabled.json")]
_BACKUP = {f: open(f, "rb").read() for f in _SETTINGS_FILES if os.path.exists(f)}
for _f in _BACKUP:
    os.remove(_f)


def _restore_settings():
    for f in _SETTINGS_FILES:
        try:
            os.remove(f)
        except OSError:
            pass
        if f in _BACKUP:
            with open(f, "wb") as fh:
                fh.write(_BACKUP[f])


atexit.register(_restore_settings)
ok_all = True
QUICK = "--quick" in sys.argv
NOTEPAD = os.path.normcase(os.path.realpath(shutil.which("notepad.exe")))


def check(name, cond, extra=""):
    global ok_all
    ok_all &= bool(cond)
    print(("PASS " if cond else "FAIL ") + name + (" | " + str(extra)[:170] if extra else ""), flush=True)


def user_step(msg):
    print(">>> USER:", msg, flush=True)


class Server:
    def __init__(self, **env):
        e = dict(os.environ, **env)
        self.p = subprocess.Popen([sys.executable, SERVER], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, env=e, text=True, encoding="utf-8", bufsize=1)
        self.id = 0
        self.inbox = {}
        self.lock = threading.Lock()
        threading.Thread(target=self._read, daemon=True).start()
        self.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "h", "version": "1"}})

    def _read(self):
        for line in self.p.stdout:
            try:
                m = json.loads(line)
            except ValueError:
                continue
            self.inbox[m.get("id")] = m

    def rpc(self, method, params=None):
        with self.lock:
            self.id += 1
            my = self.id
            self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": my, "method": method, "params": params or {}}) + "\n")
            self.p.stdin.flush()
        while my not in self.inbox:
            if self.p.poll() is not None:
                raise RuntimeError("server exited")
            time.sleep(0.02)
        return self.inbox.pop(my)

    def call(self, name, **a):
        r = self.rpc("tools/call", {"name": name, "arguments": a})["result"]
        txt = next((c["text"] for c in r["content"] if c["type"] == "text"), "")
        img = next((c["data"] for c in r["content"] if c["type"] == "image"), None)
        return r["isError"], txt, img

    def status(self):
        return json.loads(self.call("session_status")[1])

    def close(self):
        try:
            self.p.stdin.close()
            self.p.wait(5)
        except Exception:
            self.p.kill()


def wait_for(fn, secs=180):
    end = time.time() + secs
    while time.time() < end:
        try:
            if fn():
                return True
        except Exception:
            pass
        time.sleep(0.3)
    return False


def windows(srv):
    return json.loads(srv.call("list_windows")[1])


def new_window_after(srv, action):
    before = {w["hwnd"] for w in windows(srv)}
    action()
    for _ in range(40):
        fresh = [w for w in windows(srv) if w["hwnd"] not in before]
        if fresh:
            return fresh[0]
        time.sleep(0.25)
    return None


def edit_text(hwnd):
    """Read the classic Notepad edit control directly (independent of the server)."""
    out = []
    EN = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)

    def cb(h, _):
        c = ctypes.create_unicode_buffer(64)
        user32.GetClassNameW(h, c, 64)
        if c.value == "Edit":
            n = user32.SendMessageW(h, 0x000E, 0, None)
            buf = ctypes.create_unicode_buffer(n + 1)
            user32.SendMessageW(h, 0x000D, n + 1, ctypes.addressof(buf))
            out.append(buf.value)
        return True

    user32.EnumChildWindows(hwnd, EN(cb), 0)
    return out[0] if out else ""


def notepad_window_count():
    n = []
    EN = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)

    def cb(h, _):
        if user32.IsWindowVisible(h):
            p = wt.DWORD()
            user32.GetWindowThreadProcessId(h, ctypes.byref(p))
            hp = ctypes.windll.kernel32.OpenProcess(0x1000, False, p.value)
            if hp:
                b = ctypes.create_unicode_buffer(1024)
                sz = wt.DWORD(1024)
                ctypes.windll.kernel32.QueryFullProcessImageNameW(hp, 0, b, ctypes.byref(sz))
                ctypes.windll.kernel32.CloseHandle(hp)
                if os.path.normcase(os.path.realpath(b.value)) == NOTEPAD:
                    n.append(h)
        return True

    user32.EnumWindows(EN(cb), 0)
    return len(n)


def place(hwnd, x=182, y=182, w=1440, h=759):
    """Notepad remembers its last size/position; give every test window a known geometry."""
    user32.SetWindowPos(hwnd, 0, x, y, w, h, 0x14)  # SWP_NOZORDER | SWP_NOACTIVATE
    time.sleep(0.3)


CREATED_WINDOWS = []


def kill_created_windows():
    """Terminate only the Notepad processes that own windows this harness created."""
    for hw_ in CREATED_WINDOWS:
        p = wt.DWORD()
        user32.GetWindowThreadProcessId(hw_, ctypes.byref(p))
        if p.value:
            hp = ctypes.windll.kernel32.OpenProcess(0x0001, False, p.value)  # PROCESS_TERMINATE
            if hp:
                ctypes.windll.kernel32.TerminateProcess(hp, 0)
                ctypes.windll.kernel32.CloseHandle(hp)


def panel_hwnd_of(pid):
    res = []
    EN = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)

    def cb(h, _):
        p = wt.DWORD()
        user32.GetWindowThreadProcessId(h, ctypes.byref(p))
        b = ctypes.create_unicode_buffer(100)
        user32.GetWindowTextW(h, b, 100)
        if p.value == pid and b.value.startswith("Computer Use"):
            res.append(h)
        return True

    user32.EnumWindows(EN(cb), 0)
    return res[0] if res else None


# ================================================================== A. locked without panel
d = Server(COMPUTERUSE_DISABLE_PANEL="1")
st = d.status()
check("no panel: session_status works and shows panel_ready=false", st["panel_ready"] is False and st["session"] == "inactive", st)
for tool, kw in (("request_session", {"apps": ["notepad.exe"]}), ("screenshot", {}), ("type_text", {"text": "x"}),
                 ("open_app", {"app": "notepad.exe"})):
    err, txt, _ = d.call(tool, **kw)
    check("no panel: %s is locked" % tool, err and "not ready" in txt, txt)
d.close()

# ================================================================== B. main server
srv = Server(COMPUTERUSE_TEST_LAUNCH_DELAY="2.5", COMPUTERUSE_TEST_UIA_DELAY="6")  # hooks only add delays
tools = [t["name"] for t in srv.rpc("tools/list")["result"]["tools"]]
check("tools/list has request_session and no start_session",
      "request_session" in tools and "start_session" not in tools, tools)
wait_for(lambda: srv.status()["panel_ready"], 20)
st = srv.status()
check("fresh server: inactive, no permissions", st["session"] == "inactive" and st["approved_programs"] == [], st)

for tool, kw in (("screenshot", {}), ("type_text", {"text": "x"}), ("click", {"x": 1, "y": 1})):
    err, txt, _ = srv.call(tool, **kw)
    check("no session: %s rejected" % tool, err and "No active session" in txt, txt)
for app in ("cmd.exe", "chrome.exe", "python.exe", "explorer.exe"):
    err, txt, _ = srv.call("request_session", apps=[app])
    check("proposal for %s rejected" % app, err and ("Not allowed" in txt or "not found" in txt.lower()), txt)
tmp = tempfile.mkdtemp(prefix="cu_")
fake = os.path.join(tmp, "notepad.exe")
shutil.copy(NOTEPAD, fake)
err, txt, _ = srv.call("request_session", apps=[fake])
check("proposal outside Windows/Program Files rejected", err and "must be in the Windows or Program Files" in txt, txt)
err, txt, _ = srv.call("request_session", apps=["..\\x.exe"])
check("relative path proposal rejected", err, txt)
err, txt, _ = srv.call("request_session", apps=["definitely-not-a-program.exe"])
check("nonexistent program rejected", err, txt)
err, txt, _ = srv.call("open_app", app="notepad.exe", args=["C:\\x.txt"])
check("open_app accepts no model-supplied arguments", err and "Unexpected argument" in txt, txt)

# ---- proposal must not start anything
err, txt, _ = srv.call("request_session", apps=["notepad.exe"], reason="Regression test", wait_seconds=1)
check("request_session returns pending (grants nothing)", not err and json.loads(txt)["status"] == "pending", txt)
st = srv.status()
check("proposal shows resolved full path", st["proposal"] and st["proposal"]["programs"] == [NOTEPAD], st["proposal"])
check("session still inactive after proposal", st["session"] == "inactive" and st["approved_programs"] == [], st["session"])
err, txt, _ = srv.call("type_text", text="x")
check("typing still rejected after proposal", err, txt)
time.sleep(2)
check("proposal does not self-approve over time", srv.status()["session"] == "inactive")

user_step("The panel shows Claude's request for %s - press 'Approve'" % NOTEPAD)
check("user approved in panel", wait_for(lambda: srv.status()["session"] == "active"))
check("approved set is exactly the approved path", srv.status()["approved_programs"] == [NOTEPAD], srv.status()["approved_programs"])

# ---- hostile window title -> window_state, values off by default
evil = os.path.join(tmp, "a';ni pwned_flag;'&$(ni pwned2).txt")
open(evil, "w", encoding="utf-8").write("secret-field-text")
p_evil = None


def open_evil():
    global p_evil
    p_evil = subprocess.Popen([NOTEPAD, evil])


w_evil = new_window_after(srv, open_evil)
check("window with special-character title is visible to the server", w_evil and "pwned_flag" in w_evil["title"], w_evil)
CREATED_WINDOWS.append(w_evil["hwnd"])
place(w_evil["hwnd"])
srv.call("focus_window", hwnd=w_evil["hwnd"])
err, txt, _ = srv.call("window_state", hwnd=w_evil["hwnd"], max_elements=60)
state = json.loads(txt) if not err else {}
check("window_state works (new server instance, hostile title)", not err and state.get("elements"), txt)
check("window_state: values NOT returned by default", all(e.get("value") is None for e in state.get("elements", [])) and state.get("values_included") is False)
check("window_state: navigation names (the window title bar element) are still returned by default",
      any(e.get("type") == "Window" and e.get("name") for e in state.get("elements", [])),
      [e.get("type") for e in state.get("elements", [])][:12])
check("window_state: document text is not leaked by default (also not via element names)",
      "secret-field-text" not in txt, txt[:100])
err, txt, _ = srv.call("window_state", hwnd=w_evil["hwnd"], include_values=True)
check("include_values refused without panel consent (with a note)", not err and json.loads(txt)["values_included"] is False and "NOT returned" in json.loads(txt)["note"], txt)
if not QUICK:
    user_step("tick the checkbox 'Allow Claude to read field values' in the panel")
    check("user enabled field values", wait_for(lambda: srv.status()["field_values_allowed"]))
    err, txt, _ = srv.call("window_state", hwnd=w_evil["hwnd"], include_values=True, max_elements=60)
    state = json.loads(txt) if not err else {}
    check("window_state returns field content only after consent", state.get("values_included") is True and
          "secret-field-text" in txt, txt[:100])
resh = {}
th = threading.Thread(target=lambda: resh.setdefault("r", srv.call("window_state", hwnd=w_evil["hwnd"], include_values=True, max_elements=60)))
th.start()
time.sleep(1.0)
user_step("UNTICK the checkbox 'Allow Claude to read field values' within 5 seconds (a read is running)")
th.join(40)
err, txt, _ = resh["r"]
check("consent withdrawn while window_state was running: everything withheld",
      not err and json.loads(txt)["values_included"] is False and "secret-field-text" not in txt and "Consent changed" in txt,
      "err=%s values_included=%s secret_leaked=%s note=%s" % (
          err, json.loads(txt).get("values_included") if not err else None, "secret-field-text" in txt,
          (json.loads(txt).get("note") if not err else txt)))
flags = [f for d_ in (os.getcwd(), tmp, HERE) for f in ("pwned_flag", "pwned2") if os.path.exists(os.path.join(d_, f))]
check("no injected command ran (no marker files)", not flags, flags)
srv.call("press_key", combo="alt+f4")
time.sleep(1)

# ---- Notepad flow
if os.path.exists(OUT):
    os.remove(OUT)
wa = new_window_after(srv, lambda: srv.call("open_app", app="notepad.exe"))
check("open_app starts the approved program (new window)", wa is not None, wa)
A = wa["hwnd"]
CREATED_WINDOWS.append(A)
place(A)
wa = [w for w in windows(srv) if w["hwnd"] == A][0]
err, txt, _ = srv.call("focus_window", hwnd=A)
check("focus_window", not err and json.loads(txt)["ok"], txt)
err, txt, img = srv.call("screenshot", hwnd=A)
shot = json.loads(txt) if not err else {}
check("screenshot is a PNG of the window content", not err and img and base64.b64decode(img)[:4] == b"\x89PNG", txt)
rect = wa["rect"]
check("screenshot size equals window size (not the screen)", shot.get("scale") == 1.0 and
      (shot["width"], shot["height"]) == (rect[2] - rect[0], rect[3] - rect[1]), (shot.get("width"), shot.get("height"), rect))
err, txt, _ = srv.call("click", x=shot["width"] // 2, y=shot["height"] // 2)
_dbg = ""
if err:  # diagnostics: where is the panel, and which window is really under the point?
    ph_ = panel_hwnd_of(srv.p.pid)
    pr_ = wt.RECT()
    if ph_:
        user32.GetWindowRect(ph_, ctypes.byref(pr_))
    _dbg = " panel_rect=%s" % ((pr_.left, pr_.top, pr_.right, pr_.bottom),)
check("click inside window", not err, txt + _dbg)
err, txt, _ = srv.call("click", x=99999, y=5)
check("click outside screenshot rejected", err, txt)
err, txt, _ = srv.call("type_text", text=TEXT)
check("type_text with Czech characters", not err, txt)
err, txt, _ = srv.call("press_key", combo="win+r")
check("Windows key rejected", err and "Windows key" in txt, txt)
known = {w["hwnd"] for w in windows(srv)}
srv.call("press_key", combo="ctrl+s")
time.sleep(1.5)
dlg = next((w for w in windows(srv) if w["hwnd"] not in known), None)
check("Save As dialog appeared (same approved program)", dlg is not None, dlg)
if dlg:
    srv.call("focus_window", hwnd=dlg["hwnd"])
    err, txt, _ = srv.call("type_text", text=OUT)
    check("type path into Save As", not err, txt)
    srv.call("press_key", combo="enter")
    time.sleep(1.5)
srv.call("focus_window", hwnd=A)
check("file exists at expected path", os.path.isfile(OUT), OUT)
content = ""
if os.path.isfile(OUT):
    raw = open(OUT, "rb").read()
    for enc in ("utf-8-sig", "utf-16", "cp1250"):
        try:
            content = raw.decode(enc)
            if content.strip() == TEXT:
                break
        except Exception:
            content = ""
check("file content matches typed text (Czech diacritics)", content.strip() == TEXT, repr(content[:60]))

# ---- second window B: overlap, focus change
wb = new_window_after(srv, lambda: srv.call("open_app", app="notepad.exe"))
B = wb["hwnd"]
CREATED_WINDOWS.append(B)
place(B, 1500, 300, 380, 300)
srv.call("focus_window", hwnd=A)
err, txt, _ = srv.call("screenshot", hwnd=A)
shot = json.loads(txt)
ra = [w for w in windows(srv) if w["hwnd"] == A][0]["rect"]
cx, cy = (ra[0] + ra[2]) // 2, (ra[1] + ra[3]) // 2
user32.SetWindowPos(B, -1, cx - 150, cy - 100, 300, 200, 0x10)  # HWND_TOPMOST, SWP_NOACTIVATE
time.sleep(0.5)
err, txt, _ = srv.call("click", x=shot["width"] // 2, y=shot["height"] // 2)
check("click refused when another window covers the point", err and "covers" in txt, txt)
err, txt, _ = srv.call("scroll", x=shot["width"] // 2, y=shot["height"] // 2, direction="down")
check("scroll refused when another window covers the point", err and "covers" in txt, txt)
user32.SetWindowPos(B, -2, 0, 0, 0, 0, 0x13)  # HWND_NOTOPMOST, NOMOVE|NOSIZE|NOACTIVATE
srv.call("focus_window", hwnd=A)

before_a = edit_text(A).count("Y")
res = {}
t = threading.Thread(target=lambda: res.setdefault("r", srv.call("type_text", text="Y" * 600)))
t.start()
time.sleep(0.6)
srv.call("focus_window", hwnd=B)  # focus changes while typing
t.join(30)
err, txt, _ = res["r"]
check("focus change during typing aborts the rest", err and "Focus changed" in txt, txt)
m_ = re.search(r"Sent (\d+) of", txt)
sent = int(m_.group(1)) if m_ else -1
time.sleep(2)
y_a = edit_text(A).count("Y") - before_a
check("typed characters stopped at the focus change; none reached the other window",
      0 < sent < 600 and y_a <= sent and edit_text(B).count("Y") == 0, "sent=%d in_A=%d in_B=%d" % (sent, y_a, edit_text(B).count("Y")))
srv.call("focus_window", hwnd=A)
srv.call("screenshot", hwnd=A)
# The foreground changes WITHOUT Claude asking for it: the harness presses Alt+Esc (Windows then
# activates the next window). Input must not follow the new foreground window, whatever it is.
len_before = len(edit_text(A))
for vk, fl in ((0x12, 0), (0x1B, 0), (0x1B, 2), (0x12, 2)):  # Alt down, Esc down, Esc up, Alt up
    ctypes.windll.user32.keybd_event(vk, 0, fl, 0)
    time.sleep(0.05)
time.sleep(0.8)
check("setup: the target is no longer the foreground window", user32.GetForegroundWindow() != A)
err, txt, _ = srv.call("type_text", text="x")
check("foreground changed outside Claude: input refused", err, txt)
err, txt, _ = srv.call("click", x=5, y=5)
check("foreground changed outside Claude: click refused", err, txt)
err, txt, _ = srv.call("press_key", combo="enter")
check("foreground changed outside Claude: key refused", err, txt)
err, txt, _ = srv.call("focus_window", hwnd=A)  # restores the window and makes it the target again
check("focus_window brings the target back to the foreground after an outside change",
      not err and json.loads(txt)["ok"], txt)
srv.call("screenshot", hwnd=A)
check("nothing was typed while the target was not in the foreground", len(edit_text(A)) == len_before,
      "%d -> %d" % (len_before, len(edit_text(A))))
base_text = edit_text(A)
r1, r2 = {}, {}
t1 = threading.Thread(target=lambda: r1.setdefault("r", srv.call("type_text", text="1" * 40)))
t2 = threading.Thread(target=lambda: r2.setdefault("r", srv.call("type_text", text="2" * 40)))
t1.start()
t2.start()
t1.join(30)
t2.join(30)
time.sleep(1.5)
tail = edit_text(A)[len(base_text):]
check("concurrent input requests are serialized (not interleaved)",
      not r1["r"][0] and not r2["r"][0] and re.fullmatch(r"1{40}2{40}|2{40}1{40}", tail) is not None,
      "r1=%s r2=%s tail=%r" % (r1["r"][:2], r2["r"][:2], tail))
if QUICK:  # --quick: stop here (needs only one manual click: Approve)
    srv.call("end_session")
    srv.close()
    print("RESULT (quick):", "ALL OK" if ok_all else "FAILURES", flush=True)
    sys.exit(0 if ok_all else 1)

# ---- Take over / Give back
srv.call("screenshot", hwnd=A)
user_step("press 'Take over' in the panel")
check("user took over", wait_for(lambda: "paused" in srv.status()["session"]))
for tool, kw in (("type_text", {"text": "MUST-NOT-ARRIVE"}), ("press_key", {"combo": "enter"}),
                 ("screenshot", {}), ("click", {"x": 5, "y": 5}), ("focus_window", {"hwnd": A})):
    err, txt, _ = srv.call(tool, **kw)
    check("paused: %s rejected" % tool, err and ("paused" in txt.lower() or "stopped" in txt.lower()), txt)
check("paused: nothing was typed", "MUST-NOT-ARRIVE" not in edit_text(A))
user_step("press 'Give back' in the panel")
check("user gave back control", wait_for(lambda: srv.status()["session"] == "active"))
err, txt, _ = srv.call("type_text", text="x")
check("after give back: the panel in the foreground is never a target", err and "control panel" in txt, txt)
err, txt, _ = srv.call("focus_window", hwnd=A)
check("after give back: focus_window works again", not err and json.loads(txt)["ok"], txt)
err, txt, _ = srv.call("click", x=5, y=5)
check("after give back: the old screenshot is invalid (new screenshot required)", err and "screenshot" in txt.lower(), txt)
err, txt, _ = srv.call("screenshot", hwnd=A)
check("after give back: fresh screenshot works", not err, txt)
n0 = len(edit_text(A))
err, txt, _ = srv.call("type_text", text=" resumed")
check("after give back: server continues",
      not err and wait_for(lambda: len(edit_text(A)) == n0 + 8, 10),  # Notepad drains its key queue asynchronously
      "%s (%d -> %d)" % (txt, n0, len(edit_text(A))))

# ---- Take over during open_app: a dedicated instance delays the launch by 25 s so a human can react
tq = Server(COMPUTERUSE_TEST_LAUNCH_DELAY="25")
wait_for(lambda: tq.status()["panel_ready"], 20)
tq.call("request_session", apps=["notepad.exe"])
user_step("(race instance) the panel's request is from a SECOND server: press 'Approve' for it (use the panel that shows 'Claude's request')")
check("user approved the race instance", wait_for(lambda: tq.status()["session"] == "active"))
before_n = notepad_window_count()
res_o = {}
to = threading.Thread(target=lambda: res_o.setdefault("r", tq.call("open_app", app="notepad.exe")))
to.start()
user_step("open_app is waiting for 25 s before launching: press 'Take over' now (in the same panel that you just approved)")
check("user took over during open_app", wait_for(lambda: "paused" in tq.status()["session"], 22))
to.join(40)
err, txt, _ = res_o["r"]
time.sleep(3)
check("Take over during open_app: the launch was refused", err and ("paused" in txt.lower() or "stopped" in txt.lower()), txt)
check("Take over during open_app: no new process/window started", notepad_window_count() == before_n,
      "%d -> %d" % (before_n, notepad_window_count()))
tq.close()
time.sleep(1)

# ---- STOP with a running and a queued type_text
srv.call("focus_window", hwnd=A)
srv.call("screenshot", hwnd=A)
z0, q0 = edit_text(A).count("Z"), edit_text(A).count("Q")
r1, r2 = {}, {}
t1 = threading.Thread(target=lambda: r1.setdefault("r", srv.call("type_text", text="Z" * 2000)))
t2 = threading.Thread(target=lambda: r2.setdefault("r", srv.call("type_text", text="Q" * 500)))
t1.start()
time.sleep(0.4)
t2.start()
user_step("a long text is being typed NOW (about 12 s) and a second request is queued - press STOP in the panel now")
check("user pressed STOP", wait_for(lambda: "stopped" in srv.status()["session"]))
t1.join(40)
t2.join(40)
err1, txt1, _ = r1["r"]
err2, txt2, _ = r2["r"]
check("STOP interrupted the running type_text", err1 and "Sent" in txt1, txt1)
check("STOP discarded the queued type_text (nothing sent)", err2, txt2)
sent = int(re.search(r"Sent (\d+) of", txt1).group(1)) if "Sent" in txt1 else -1
last, since = -1, time.time()
while time.time() - since < 4 and time.time() < since + 90:
    cur = edit_text(A).count("Z") - z0
    if cur != last:
        last, since = cur, time.time()
    time.sleep(0.3)
check("no input from the old session after STOP (Z count settled <= sent, queued Q=0)",
      0 <= last <= sent < 2000 and edit_text(A).count("Q") - q0 == 0,
      "sent=%d settled=%d (difference = keystrokes that hit the panel)  Q=%d" % (sent, last, edit_text(A).count("Q") - q0))
for tool, kw in (("type_text", {"text": "x"}), ("click", {"x": 5, "y": 5}), ("press_key", {"combo": "enter"}),
                 ("focus_window", {"hwnd": A}), ("screenshot", {})):
    err, txt, _ = srv.call(tool, **kw)
    check("after STOP: %s rejected" % tool, err and "STOP" in txt, txt)
err, txt, _ = srv.call("request_session", apps=["notepad.exe"])
check("after STOP: Claude's request_session is refused", err and "STOP" in txt, txt)
st = srv.status()
check("after STOP: permissions revoked and proposals locked", st["approved_programs"] == [] and "stopped" in st["session"], st)

user_step("press 'Allow requests' in the panel")
check("user allowed requests again", wait_for(lambda: srv.status()["session"] == "inactive"))
err, txt, _ = srv.call("type_text", text="x")
check("allow requests alone does not restore permissions", err, txt)
err, txt, _ = srv.call("request_session", apps=["notepad.exe"], wait_seconds=1)
check("new request is pending, permissions still empty", not err and json.loads(txt)["status"] == "pending" and
      srv.status()["approved_programs"] == [], txt)
user_step("press 'Approve' in the panel again (a new manual approval is required after STOP)")
check("user approved the new session", wait_for(lambda: srv.status()["session"] == "active"))
err, txt, _ = srv.call("type_text", text="x")
check("old target is not reused: input needs focus_window first", err, txt)
# a proposal made while a session is active must not change its permissions (done late on purpose: its
# Approve button stays active in the panel and a stray click would change the session generation)
err, txt, _ = srv.call("request_session", apps=["notepad.exe"])
check("second proposal does not change active permissions", not err and srv.status()["approved_programs"] == [NOTEPAD])
# revocation during open_app (same lock and generation as STOP / Take over): no process may start afterwards
before_n = notepad_window_count()
res_e = {}
te = threading.Thread(target=lambda: res_e.setdefault("r", srv.call("open_app", app="notepad.exe")))
te.start()
time.sleep(0.8)
srv.call("end_session")
te.join(30)
err, txt, _ = res_e["r"]
time.sleep(4)
check("revocation during open_app: the launch was refused", err, txt)
check("revocation during open_app: no new process/window started", notepad_window_count() == before_n,
      "%d -> %d" % (before_n, notepad_window_count()))
srv.call("end_session")
check("end_session revokes permissions", srv.status()["approved_programs"] == [] and srv.status()["session"] == "inactive")
srv.close()
if p_evil:
    p_evil.poll()

# ================================================================== C. new instance + panel close
n = Server(COMPUTERUSE_TEST_LAUNCH_DELAY="25")  # hook only delays the launch
wait_for(lambda: n.status()["panel_ready"], 20)
st = n.status()
check("new server instance has no permissions from earlier sessions", st["session"] == "inactive" and st["approved_programs"] == [], st)
err, txt, _ = n.call("type_text", text="x")
check("new instance: input rejected", err, txt)
n.call("request_session", apps=["notepad.exe"])
user_step("press 'Approve' once more (then the test closes the panel window itself)")
check("user approved", wait_for(lambda: n.status()["session"] == "active"))
n_before = notepad_window_count()
res_s = {}
user_step("(last instance) open_app is waiting for 25 s before launching: press STOP now")
ts = threading.Thread(target=lambda: res_s.setdefault("r", n.call("open_app", app="notepad.exe")))
ts.start()
check("user pressed STOP during open_app", wait_for(lambda: "stopped" in n.status()["session"], 22))
ts.join(40)
err, txt, _ = res_s["r"]
time.sleep(1)
check("STOP during open_app: the launch was refused (nothing started)", err, txt)
ph = panel_hwnd_of(n.p.pid)
check("panel window found", ph is not None)
if ph:
    user32.PostMessageW(ph, 0x0010, 0, 0)  # WM_CLOSE
    for _ in range(40):
        if n.p.poll() is not None:
            break
        time.sleep(0.25)
check("closing the panel ends the server and revokes the session", n.p.poll() is not None)
try:
    n.call("type_text", text="x")
    check("calls after panel close fail", False)
except Exception:
    check("calls after panel close fail", True)

kill_created_windows()
print("\nRESULT:", "ALL OK" if ok_all else "FAILURES", flush=True)
sys.exit(0 if ok_all else 1)
