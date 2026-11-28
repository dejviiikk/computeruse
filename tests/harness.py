"""Protocol + Notepad end-to-end test of the computeruse MCP server (stdio).

Run:  python tests/harness.py

Automatic: protocol, deny-list, autonomous start, manual-start mode, window_state with
hostile window titles (data must never change the PowerShell script), Notepad flow
(open, type, save, verify path and content).
Manual (you click in the panel when a line starting with ">>> USER" appears):
  1. Take over   -> server must reject input
  2. Give back   -> server must continue
  3. STOP        -> while a 2000-character type_text is running; nothing more may arrive
  4. Start / Allow again -> the server stays locked until you do this
Writes tests/computeruse_test.txt (git-ignored).
"""
import base64, ctypes, json, os, subprocess, sys, tempfile, threading, time
from ctypes import wintypes as wt

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(HERE, "..", "computeruse", "server", "server.py")
OUT = os.path.join(HERE, "computeruse_test.txt")
TEXT = "Test text from computeruse: hello, world! Ěščřžýáíé"
user32 = ctypes.WinDLL("user32")
user32.SendMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, ctypes.c_void_p]
user32.SendMessageW.restype = ctypes.c_ssize_t
ok_all = True


def check(name, cond, extra=""):
    global ok_all
    ok_all &= bool(cond)
    print(("PASS " if cond else "FAIL ") + name + (" | " + extra[:160] if extra else ""), flush=True)


class Server:
    def __init__(self, **env):
        e = dict(os.environ, **env)
        self.p = subprocess.Popen([sys.executable, SERVER], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, env=e, text=True, encoding="utf-8", bufsize=1)
        self.id = 0
        self.inbox = {}
        self.lock = threading.Lock()
        threading.Thread(target=self._read, daemon=True).start()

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
            time.sleep(0.02)
        return self.inbox.pop(my)

    def call(self, name, **a):
        r = self.rpc("tools/call", {"name": name, "arguments": a})["result"]
        txt = next((c["text"] for c in r["content"] if c["type"] == "text"), "")
        img = next((c["data"] for c in r["content"] if c["type"] == "image"), None)
        return r["isError"], txt, img

    def close(self):
        try:
            self.p.stdin.close()
            self.p.wait(5)
        except Exception:
            self.p.kill()


def wait_status(srv, word, secs=180):
    end = time.time() + secs
    while time.time() < end:
        if word in srv.call("session_status")[1]:
            return True
        time.sleep(0.3)
    return False


def user_step(msg):
    print(">>> USER:", msg, flush=True)


def new_window(srv, **open_kw):
    """open_app, then return the hwnd of the window that did not exist before."""
    before = {w["hwnd"] for w in json.loads(srv.call("list_windows")[1])}
    err, txt, _ = srv.call("open_app", **open_kw)
    if err:
        return err, txt, 0
    for _ in range(40):
        ws = json.loads(srv.call("list_windows")[1])
        fresh = [w["hwnd"] for w in ws if w["hwnd"] not in before]
        if fresh:
            return False, txt, fresh[0]
        time.sleep(0.25)
    return True, "no new window appeared", 0


def notepad_text(hwnd):
    """Read the classic Notepad edit control directly (independent of the server)."""
    out = []
    EN = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)

    def cb(h, _):
        c = ctypes.create_unicode_buffer(64)
        user32.GetClassNameW(h, c, 64)
        if c.value == "Edit":
            n = user32.SendMessageW(h, 0x000E, 0, None)  # WM_GETTEXTLENGTH
            buf = ctypes.create_unicode_buffer(n + 1)
            user32.SendMessageW(h, 0x000D, n + 1, ctypes.addressof(buf))  # WM_GETTEXT
            out.append(buf.value)
        return True

    user32.EnumChildWindows(hwnd, EN(cb), 0)
    return out[0] if out else ""


# ------------------------------------------------------------------ protocol
srv = Server(COMPUTERUSE_APPS_PREFILL="")
r = srv.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "h", "version": "1"}})
check("initialize", r["result"]["serverInfo"]["name"] == "computeruse-desktop")
tools = [t["name"] for t in srv.rpc("tools/list")["result"]["tools"]]
check("tools/list", {"start_session", "end_session", "screenshot", "click", "type_text", "press_key", "scroll",
                     "open_app", "window_state", "session_status"} <= set(tools), str(tools))

err, txt, _ = srv.call("screenshot")
check("no session: screenshot rejected", err and "No active session" in txt, txt)
err, txt, _ = srv.call("type_text", text="x")
check("no session: typing rejected", err)
err, txt, _ = srv.call("start_session", apps=["cmd.exe"])
check("deny-list: terminal rejected", err and "Not allowed" in txt, txt)
err, txt, _ = srv.call("start_session", apps=["chrome.exe"])
check("deny-list: browser rejected", err and "Not allowed" in txt, txt)
err, txt, _ = srv.call("start_session", apps=["python.exe"])
check("deny-list: python (panel) rejected", err and "Not allowed" in txt, txt)

m = Server(COMPUTERUSE_MANUAL_START="1")
m.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "h", "version": "1"}})
err, txt, _ = m.call("start_session", apps=["notepad.exe"])
check("manual-start mode: Claude cannot start a session", err and "Manual-start" in txt, txt)
m.close()

err, txt, _ = srv.call("start_session", apps=["notepad.exe"])
check("autonomous start_session(notepad.exe)", not err and '"ok": true' in txt, txt)
err, txt, _ = srv.call("open_app", app="calc.exe")
check("app outside approved list rejected", err and "not in the approved" in txt, txt)

# ------------------------------------------------------------------ hostile title -> window_state
tmp = tempfile.mkdtemp(prefix="cu_")
evil = os.path.join(tmp, "a';ni pwned_flag;'&$(ni pwned2).txt")
open(evil, "w", encoding="utf-8").write("x")
err, txt, evil_hw = new_window(srv, app="notepad.exe", args=[evil])
check("open_app with special-character file name", not err and evil_hw, txt)
err, txt, _ = srv.call("window_state", title_contains="pwned_flag';", max_elements=60)
if err:  # title might be matched by a shorter fragment
    err, txt, _ = srv.call("window_state", title_contains="pwned_flag", max_elements=60)
state = json.loads(txt) if not err else {}
check("window_state works with special-character title", not err and state.get("elements"), txt)
check("window_state returns named elements", any(e.get("type") for e in state.get("elements", [])), "")
flags = [f for d in (os.getcwd(), tmp, HERE) for f in ("pwned_flag", "pwned2") if os.path.exists(os.path.join(d, f))]
check("no injected command ran (no marker files)", not flags, str(flags))
srv.call("focus_window", title_contains="pwned_flag")
srv.call("press_key", combo="alt+f4")
time.sleep(1)

# ------------------------------------------------------------------ Notepad flow
if os.path.exists(OUT):
    os.remove(OUT)
err, txt, hw = new_window(srv, app="notepad.exe")
check("open_app notepad (new window)", not err and hw, txt)
err, txt, _ = srv.call("focus_window", hwnd=hw)
check("focus_window", not err and '"ok": true' in txt, txt)
err, txt, img = srv.call("screenshot", hwnd=hw)
check("screenshot returns PNG", not err and img and base64.b64decode(img)[:4] == b"\x89PNG", txt)
shot = json.loads(txt) if not err else {}
err, txt, _ = srv.call("click", x=shot.get("width", 200) // 2, y=shot.get("height", 200) // 2)
check("click inside window", not err, txt)
err, txt, _ = srv.call("click", x=99999, y=5)
check("click outside screenshot rejected", err, txt)
err, txt, _ = srv.call("type_text", text=TEXT)
check("type_text", not err, txt)
err, txt, _ = srv.call("press_key", combo="win+r")
check("Windows key rejected", err and "Windows key" in txt, txt)
err, txt, _ = srv.call("press_key", combo="ctrl+s")
check("ctrl+s", not err, txt)
time.sleep(1.5)
err, txt, _ = srv.call("type_text", text=OUT)
check("type path into Save As", not err, txt)
srv.call("press_key", combo="enter")
time.sleep(1.5)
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
check("file content matches typed text", content.strip() == TEXT, repr(content[:80]))

# ------------------------------------------------------------------ take over / give back
user_step("press 'Take over' in the Computer Use panel")
check("user pressed Take over", wait_status(srv, "paused"))
for tool, kw in (("type_text", {"text": "MUST-NOT-ARRIVE"}), ("press_key", {"combo": "enter"}),
                 ("screenshot", {}), ("click", {"x": 5, "y": 5})):
    err, txt, _ = srv.call(tool, **kw)
    check("paused: %s rejected" % tool, err and ("paused" in txt.lower() or "stopped" in txt.lower()), txt)
check("paused: nothing was typed into Notepad", "MUST-NOT-ARRIVE" not in notepad_text(hw))
user_step("press 'Give back' in the panel")
check("user pressed Give back", wait_status(srv, '"session": "active"'))
err, txt, _ = srv.call("type_text", text="x")
check("after give back: panel (foreground) is never a target", err and "control panel" in txt, txt)
err, txt, _ = srv.call("focus_window", hwnd=hw)
check("after give back: focus_window works again", not err and '"ok": true' in txt, txt)
err, txt, _ = srv.call("screenshot", hwnd=hw)
check("after give back: fresh screenshot", not err, txt)
before = len(notepad_text(hw))
err, txt, _ = srv.call("type_text", text=" resumed")
check("after give back: server continues (typing works)", not err and len(notepad_text(hw)) == before + 8, txt)

# ------------------------------------------------------------------ STOP mid-queue
user_step("a long text will be typed into Notepad in 3 s - press STOP in the panel right away")
time.sleep(3)
srv.call("focus_window", hwnd=hw)
res = {}
t = threading.Thread(target=lambda: res.setdefault("r", srv.call("type_text", text="Z" * 2000)))
base = notepad_text(hw).count("Z")
t.start()
check("user pressed STOP", wait_status(srv, "stopped by user"))
t.join(30)
err, txt, _ = res.get("r", (False, "", None))
check("STOP interrupted the running type_text", err and "discarded after" in txt, txt)
n = int(txt.split("after ")[1].split(" of")[0]) if "discarded after" in txt else -1
check("typing stopped before the end (not all 2000 chars sent)", 0 <= n < 2000, "sent=%d" % n)
# Notepad may still be draining keystrokes the server had ALREADY sent (target-app input queue).
# Wait until the count has not changed for 4 s, then it must equal exactly what the server reported.
last, still_since = -1, time.time()
deadline = time.time() + 90
while time.time() < deadline and time.time() - still_since < 4:
    cur = notepad_text(hw).count("Z") - base
    if cur != last:
        last, still_since = cur, time.time()
    time.sleep(0.3)
b = last
# Characters sent between the click on STOP and the server's check can land in the panel (it takes the
# foreground), so Notepad may hold slightly FEWER than reported, never more.
check("no further input after STOP (settled count stable and <= reported)", 0 <= b <= n,
      "settled=%d reported=%d (difference = keystrokes that hit the panel)" % (b, n))
for tool, kw in (("type_text", {"text": "x"}), ("click", {"x": 5, "y": 5}), ("press_key", {"combo": "enter"}),
                 ("start_session", {"apps": ["notepad.exe"]})):
    err, txt, _ = srv.call(tool, **kw)
    check("after STOP: %s rejected" % tool, err and "STOP" in txt, txt)
err, txt, _ = srv.call("session_status")
check("after STOP: permissions revoked", '"approved_apps": []' in txt, txt)
user_step("press 'Start / Allow again' in the panel")
check("user pressed Allow again", wait_status(srv, "inactive"))
err, txt, _ = srv.call("start_session", apps=["notepad.exe"])
check("after Allow again: new session can start", not err, txt)
srv.call("end_session")
srv.close()
print("\nRESULT:", "ALL OK" if ok_all else "FAILURES", flush=True)
sys.exit(0 if ok_all else 1)
