"""Tests of the OPT-IN automatic mode of the computeruse MCP server (stdio, no Claude client involved).

Run:  python tests/harness_auto.py

It uses the real settings folder (%LOCALAPPDATA%\\computeruse) with profiles named a-harness-notepad and
z-harness-*, backs up and restores enabled.json / auto-lock.json, and removes everything it created.
Manual steps (a line starting with ">>> USER" says what to click in the control panel):
  1. "Review and enable..." and OK   (one-time setup of the profile)  -> everything after it needs NO click
  2. STOP while an automatic session is running
  3. Allow requests (after the restart test)
  4. Take over, then Give back
Output files go to a temporary folder.
"""
import json, os, shutil, subprocess, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(HERE, "..", "computeruse", "server", "server.py")
SETTINGS = os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "computeruse")
PROFILES = os.path.join(SETTINGS, "profiles")
ENABLED = os.path.join(SETTINGS, "enabled.json")
LOCK = os.path.join(SETTINGS, "auto-lock.json")
NOTEPAD = os.path.normcase(os.path.realpath(shutil.which("notepad.exe")))
TEXT = "Auto test text: p\u0159\u00edli\u0161 \u017elu\u0165ou\u010dk\u00fd k\u016f\u0148 \u00fap\u011bl \u010f\u00e1belsk\u00e9 \u00f3dy"
GOOD = "a-harness-notepad"
ok_all = True


def check(name, cond, extra=""):
    global ok_all
    ok_all &= bool(cond)
    print(("PASS " if cond else "FAIL ") + name + (" | " + str(extra)[:170] if extra else ""), flush=True)


def user_step(msg):
    print(">>> USER:", msg, flush=True)


class Server:
    def __init__(self, **env):
        self.p = subprocess.Popen([sys.executable, SERVER], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, env=dict(os.environ, **env), text=True,
                                  encoding="utf-8", bufsize=1)
        self.id, self.inbox, self.lock = 0, {}, threading.Lock()
        threading.Thread(target=self._read, daemon=True).start()
        self.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "h", "version": "1"}})
        wait_for(lambda: self.status()["panel_ready"], 20)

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

    def call(self, _tool, **a):  # (not "name": tools have a "name" argument)
        r = self.rpc("tools/call", {"name": _tool, "arguments": a})["result"]
        return r["isError"], next((c["text"] for c in r["content"] if c["type"] == "text"), "")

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


import ctypes
from ctypes import wintypes as wt
_u32 = ctypes.WinDLL("user32")
_u32.SendMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, ctypes.c_void_p]
_u32.SendMessageW.restype = ctypes.c_ssize_t


def find_windows_of(pid):
    out = []
    EN = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)

    def cb(h, _):
        p = wt.DWORD()
        _u32.GetWindowThreadProcessId(h, ctypes.byref(p))
        t = ctypes.create_unicode_buffer(100)
        _u32.GetWindowTextW(h, t, 100)
        if p.value == pid and _u32.IsWindowVisible(h) and t.value:
            out.append(h)
        return True

    _u32.EnumWindows(EN(cb), 0)
    return out


def read_edit(hwnd):
    found = []
    EN = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)

    def cb(w, _):
        c = ctypes.create_unicode_buffer(64)
        _u32.GetClassNameW(w, c, 64)
        if c.value == "Edit":
            n = _u32.SendMessageW(w, 0x000E, 0, None)
            b = ctypes.create_unicode_buffer(n + 1)
            _u32.SendMessageW(w, 0x000D, n + 1, ctypes.addressof(b))
            found.append(b.value)
        return True

    _u32.EnumChildWindows(hwnd, EN(cb), 0)
    return found[0] if found else ""


def profile_state(srv, name):
    return next((p["state"] for p in srv.status()["profiles"] if p["name"] == name), None)


def write_profile(name, **over):
    prof = {"name": name, "description": "harness profile", "apps": [NOTEPAD],
            "operations": ["open_app", "focus_window", "screenshot", "window_state", "type_text",
                           "write_window_text", "read_output"],
            "keys": [], "max_seconds": 20, "max_type_chars": 200, "max_type_total": 400, "output_dir": OUT}
    prof.update(over)
    prof = {k: v for k, v in prof.items() if v is not None}
    os.makedirs(PROFILES, exist_ok=True)
    path = os.path.join(PROFILES, name + ".json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(prof, f, indent=2)
    return path


# ------------------------------------------------------------------ set-up (and restore at the end)
backup = {}
for f in (ENABLED, LOCK):
    if os.path.exists(f):
        backup[f] = open(f, "rb").read()
        os.remove(f)
OUT = tempfile.mkdtemp(prefix="cu_out_")
PRE_DIR = tempfile.mkdtemp(prefix="cu_pre_")
open(os.path.join(PRE_DIR, "precious.txt"), "w").write("PRECIOUS-USER-TEXT")
created = []
servers = []


def new_server(**env):
    s = Server(**env)
    servers.append(s)
    return s


try:
    good_path = write_profile(GOOD)
    created.append(good_path)
    bad = {
        "z-harness-unknown-key": dict(extra="x"),
        "z-harness-click": dict(operations=["open_app", "click"]),
        "z-harness-denied-app": dict(apps=[r"C:\Windows\System32\cmd.exe"]),
        "z-harness-bad-key": dict(operations=["press_key"], keys=["alt+f4"]),
        "z-harness-system-output": dict(output_dir=r"C:\Windows"),
        "z-harness-no-output": dict(output_dir=None),
    }
    for n, over in bad.items():
        created.append(write_profile(n, **over))

    a = new_server()
    tools = [t["name"] for t in a.rpc("tools/list")["result"]["tools"]]
    check("no tool can create, enable, rewrite or widen a profile",
          not any(k in n for n in tools for k in ("enable", "profile_", "write_profile", "create_profile", "set_profile")),
          tools)

    # ---------------------------------------------------------------- default state
    check("clean install: nothing is enabled, automatic mode is off", profile_state(a, GOOD) == "not enabled", a.status()["profiles"][:2])
    err, txt = a.call("start_auto_session", profile=GOOD)
    check("profile that exists but is not enabled is refused", err and "not enabled" in txt, txt)
    err, txt = a.call("start_auto_session", profile="does-not-exist")
    check("unknown profile is refused", err and "Unknown profile" in txt, txt)
    err, txt = a.call("start_auto_session", profile="..\\..\\evil")
    check("profile name with path characters is refused", err and "Invalid profile name" in txt, txt)
    for n in bad:
        st = profile_state(a, n)
        check("invalid profile %s is shown as invalid" % n, st == "invalid", st)
        err, txt = a.call("start_auto_session", profile=n)
        check("invalid profile %s cannot start" % n, err, txt)
    err, txt = a.call("screenshot")
    check("automatic tools need a session", err and "No active session" in txt, txt)

    # ---------------------------------------------------------------- one-time setup (the only clicks of the first half)
    user_step("ONE-TIME SETUP: in the panel, section 'Automatic profiles', the first profile (a-harness-notepad) is "
              "preselected - press 'Review and enable...' and then OK in the dialog")
    check("user enabled the profile once", wait_for(lambda: profile_state(a, GOOD) == "enabled"))

    # ---------------------------------------------------------------- the task, WITHOUT any click
    print("--- from here to the next >>> USER line the automatic run needs NO click ---", flush=True)
    err, txt = a.call("start_auto_session", profile=GOOD)
    check("start_auto_session starts the enabled profile (no click)", not err and json.loads(txt)["ok"], txt)
    st = a.status()
    check("status shows the automatic session and its limits", st["auto"] and st["auto"]["profile"] == GOOD, st["auto"])
    err, txt = a.call("start_auto_session", profile=GOOD)
    check("a second start while running is refused", err, txt)
    err, txt = a.call("request_session", apps=["notepad.exe"])
    check("manual proposals are not available during an automatic session", err and "not available" in txt, txt)
    err, txt = a.call("click", x=1, y=1)
    check("click is not available in automatic sessions", err and "not available" in txt, txt)
    err, txt = a.call("press_key", combo="ctrl+s")
    check("press_key is outside the profile", err and "does not allow" in txt, txt)
    err, txt = a.call("open_app", app="calc.exe")
    check("another application is refused", err, txt)
    err, txt = a.call("write_window_text", name="x.txt")
    check("writing without a focused target is refused", err, txt)

    # a window of the same program that already exists (with someone's content) must stay untouched
    pre = subprocess.Popen([NOTEPAD, os.path.join(PRE_DIR, "precious.txt")])
    time.sleep(2)
    pre_hw = next((w for w in find_windows_of(pre.pid)), None)
    check("setup: a pre-existing Notepad window with content exists", pre_hw is not None)
    err, txt = a.call("list_windows")
    check("list_windows shows no pre-existing window in an automatic session",
          not err and pre_hw not in [w["hwnd"] for w in json.loads(txt)], txt[:120])
    err, txt = a.call("focus_window", hwnd=pre_hw)
    check("focus_window on a pre-existing window is refused", err and "started by this session" in txt, txt)
    err, txt = a.call("window_state", hwnd=pre_hw)
    check("window_state on a pre-existing window is refused", err and "started by this session" in txt, txt)
    err, txt = a.call("open_app", app="notepad.exe")
    check("open_app notepad inside the profile", not err and json.loads(txt)["ok"], txt)
    check("open_app reports only the window of the process it started",
          len(json.loads(txt)["windows"]) == 1 and json.loads(txt)["windows"][0]["hwnd"] != pre_hw, txt[:160])
    hw = json.loads(txt)["windows"][0]["hwnd"]
    err, txt = a.call("focus_window", hwnd=hw)
    check("focus_window", not err and json.loads(txt)["ok"], txt)
    err, txt = a.call("type_text", text=TEXT)
    check("type_text with Czech diacritics", not err, txt)
    err, txt = a.call("type_text", text="x" * 201)
    check("typing longer than max_type_chars is refused", err and "at most" in txt, txt)
    err, txt = a.call("window_state", hwnd=hw, max_elements=40)
    check("window_state works and withholds the document text", not err and "p\u0159\u00edli\u0161" not in txt, txt[:100])
    time.sleep(0.5)
    err, txt = a.call("write_window_text", name="auto-demo.txt")
    res = json.loads(txt) if not err else {}
    check("server-side write creates the new file in the output folder", not err and res.get("path") and
          os.path.normcase(res["path"]).startswith(os.path.normcase(OUT)), txt)
    out_file = os.path.join(OUT, "auto-demo.txt")
    check("file exists at the expected path", os.path.isfile(out_file), out_file)
    content = open(out_file, "rb").read().decode("utf-8") if os.path.isfile(out_file) else ""
    check("file content equals the typed text (diacritics)", content == TEXT, repr(content[:60]))
    err, txt = a.call("write_window_text", name="auto-demo.txt")
    check("overwriting an existing file is refused", err and "overwriting" in txt, txt)
    check("the existing file was not changed", open(out_file, "rb").read().decode("utf-8") == TEXT)
    for bad_name in ("..\\x.txt", "sub/x.txt", "con.txt", "x.exe", "a" * 80 + ".txt", ""):
        err, txt = a.call("write_window_text", name=bad_name)
        check("file name %r is refused" % bad_name[:20], err, txt)
    err, txt = a.call("read_output", name="auto-demo.txt")
    res = json.loads(txt) if not err else {}
    check("read_output returns path, content and hash check", not err and res.get("content") == TEXT and res.get("sha256_matches"), txt[:120])
    open(os.path.join(OUT, "foreign.txt"), "w").write("not from this session")
    err, txt = a.call("read_output", name="foreign.txt")
    check("files not created by this session cannot be read", err and "created in this session" in txt, txt)
    err, txt = a.call("type_text", text="y" * 200)
    check("second typing call within the total limit works", not err, txt)
    err, txt = a.call("type_text", text="z" * 200)
    check("total typing limit is enforced", err and "total typing limit" in txt, txt)
    check("the pre-existing window still holds only its own content", read_edit(pre_hw) == "PRECIOUS-USER-TEXT", read_edit(pre_hw))
    err, txt = a.call("end_session")
    check("task finished: end_session", not err)
    pre.kill()
    st = a.status()
    check("after completion there is no lock and permissions are gone", st["automation_lock"] is None and st["approved_programs"] == [], st["session"])
    err, txt = a.call("start_auto_session", profile=GOOD)
    check("normal completion does not block the next run of the profile", not err, txt)
    a.call("end_session")
    print("--- end of the click-free part ---", flush=True)

    # ---------------------------------------------------------------- time limit
    err, txt = a.call("start_auto_session", profile=GOOD)
    t0 = time.time()
    check("session for the time-limit test", not err, txt)
    check("the time limit ends the session by itself (20 s)", wait_for(lambda: a.status()["session"].startswith("inactive"), 35),
          "%.0f s" % (time.time() - t0))
    err, txt = a.call("type_text", text="late")
    check("calls after the time limit are refused", err, txt)
    check("the time limit does not lock the profile", a.status()["automation_lock"] is None)

    # ---------------------------------------------------------------- profile changed while running
    err, txt = a.call("start_auto_session", profile=GOOD)
    check("session for the profile-change test", not err, txt)
    original = open(good_path, "rb").read()
    open(good_path, "wb").write(original.replace(b"harness profile", b"harness profile (edited)"))
    check("changing the profile ends the running session", wait_for(lambda: a.status()["session"].startswith("inactive"), 5))
    check("the changed profile shows as 'changed since enabled'", profile_state(a, GOOD) == "changed since enabled", profile_state(a, GOOD))
    err, txt = a.call("start_auto_session", profile=GOOD)
    check("a changed profile cannot start without re-enabling", err and "changed" in txt, txt)
    open(good_path, "wb").write(original)
    check("restoring the exact approved bytes makes it enabled again", wait_for(lambda: profile_state(a, GOOD) == "enabled", 5))
    err, txt = a.call("start_auto_session", profile=GOOD)
    check("start after restoring", not err, txt)
    os.remove(good_path)
    check("deleting the profile ends the running session", wait_for(lambda: a.status()["session"].startswith("inactive"), 5))
    open(good_path, "wb").write(original)
    check("profile is back and enabled", wait_for(lambda: profile_state(a, GOOD) == "enabled", 5))

    # ---------------------------------------------------------------- STOP, restart
    err, txt = a.call("start_auto_session", profile=GOOD)
    check("session for the STOP test", not err, txt)
    rw = {}
    def keep_waiting():  # a long action that is still running whenever the human presses STOP
        end = time.time() + 120
        while time.time() < end:
            err_, txt_ = a.call("wait", seconds=5)
            if err_:
                rw["r"] = (err_, txt_)
                return
        rw["r"] = (False, "no STOP within 120 s")

    tw = threading.Thread(target=keep_waiting)
    tw.start()
    user_step("an automatic session is running - press STOP in the panel")
    check("user pressed STOP", wait_for(lambda: "stopped" in a.status()["session"]))
    tw.join(30)
    check("the running action was cut short by STOP", rw["r"][0], rw["r"][1])
    st = a.status()
    check("after STOP: lock is set and permissions are gone", st["automation_lock"] == "stop" and st["approved_programs"] == [], st["automation_lock"])
    for i in range(3):
        err, txt = a.call("start_auto_session", profile=GOOD)
        check("repeated request %d after STOP is refused" % (i + 1), err and "STOP" in txt, txt)
    check("the lock is stored on disk", os.path.isfile(LOCK))
    a.close()
    b = new_server()
    err, txt = b.call("start_auto_session", profile=GOOD)
    check("a restarted server does not resume automation after STOP", err and "locked" in txt, txt)
    check("restarted server reports the lock", b.status()["automation_lock"] == "stop")
    user_step("press 'Allow requests' in the panel (a deliberate manual action)")
    check("user re-armed automation", wait_for(lambda: b.status()["automation_lock"] is None))
    err, txt = b.call("start_auto_session", profile=GOOD)
    check("after the manual re-arm the enabled profile starts without a new approval", not err, txt)

    # ---------------------------------------------------------------- Take over
    user_step("press 'Take over' in the panel")
    check("user took over", wait_for(lambda: "paused" in b.status()["session"]))
    err, txt = b.call("type_text", text="MUST-NOT-ARRIVE")
    check("Take over: typing is refused", err, txt)
    err, txt = b.call("open_app", app="notepad.exe")
    check("Take over: open_app is refused", err, txt)
    check("Take over sets the persistent lock", b.status()["automation_lock"] == "takeover", b.status()["automation_lock"])
    c = new_server()
    err, txt = c.call("start_auto_session", profile=GOOD)
    check("a restarted server does not resume automation after Take over", err and "locked" in txt, txt)
    c.close()
    user_step("press 'Give back' in the panel")
    check("user gave back control (clears the Take over lock)", wait_for(lambda: b.status()["automation_lock"] is None, 120))
    check("the session continues after Give back", b.status()["session"].startswith("active"), b.status()["session"])
    b.call("end_session")
    err, txt = b.call("start_auto_session", profile=GOOD)
    check("after the manual action the profile starts again", not err, txt)
    b.call("end_session")
finally:
    for s in servers:
        try:
            s.close()
        except Exception:
            pass
    for f in created:
        try:
            os.remove(f)
        except Exception:
            pass
    for f in (ENABLED, LOCK):
        try:
            os.remove(f)
        except Exception:
            pass
        if f in backup:
            open(f, "wb").write(backup[f])
    shutil.rmtree(OUT, ignore_errors=True)
    shutil.rmtree(PRE_DIR, ignore_errors=True)

print("\nRESULT:", "ALL OK" if ok_all else "FAILURES", flush=True)
sys.exit(0 if ok_all else 1)
