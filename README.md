# computeruse

A Claude Code / Claude Desktop plugin that lets Claude operate approved **Windows desktop apps**:
open an app, read window state, click, type, scroll, press shortcuts, and verify the result.
It also ships a local MCP fallback server with a visible control panel (**Take over / Give back / STOP**).

- **Primary tool:** the client's built-in Computer Use. The bundled skill tells Claude to use it first.
- **Fallback:** a local stdio MCP server (`computeruse/server/server.py`, Python standard library only)
  used when the client offers no built-in computer-use tools.
- Claude chooses the app and the steps itself and carries the task through; you stay in control through
  the host's approval prompts and the always-on-top control panel. STOP always wins.

## Requirements

- Windows 10/11, Python 3.9+ with `tkinter` available as `python` on `PATH` (default python.org install).
- Claude Code (tested with 2.1.322) and/or Claude Desktop, signed in.
- For the built-in tool: Computer Use enabled in Claude Desktop (Settings → This computer → System, or
  Capabilities → Computer use; Pro/Max/Ultra plan per Anthropic's documentation). This is separate from the plugin.

## Install from GitHub

```powershell
claude plugin marketplace add dejviiikk/computeruse
claude plugin install computeruse@computeruse-local
```

Open a **new** Claude Code or Claude Desktop (Code tab) session afterwards; in a running Claude Code session run
`/reload-plugins`. The server shows up in `/mcp` as `plugin:computeruse:desktop`.

Try it without installing (one session): `claude --plugin-dir <path-to-clone>\computeruse`

Claude Desktop shares plugin settings with the CLI for local sessions (per Anthropic's documentation); it has
no documented "install from folder" button, so use the commands above.

## Quick test in Notepad

In a new session, ask:

> Open Notepad, type `Hello from computeruse`, save it as a **new** file `computeruse-demo.txt` in my
> Documents folder, then verify the path and the content.

Claude will call `start_session` with `["notepad.exe"]` (your client asks you to approve it), open Notepad,
type, save with Ctrl+S, and read the file back. Delete the demo file afterwards.

## Control panel

A small always-on-top window, **Computer Use - control panel**, opens when the server starts. It runs as a
separate window of the server process (it is not part of Claude Desktop's own UI) and shows the session
state and the current target app/window.

| Button | Effect |
|---|---|
| **Take over** / **Give back** | Pauses the session: every further input is rejected and half-typed text is dropped. Claude must re-read the window and take a new screenshot after *Give back*. |
| **STOP** | Revokes the session's permissions (approved-app list cleared), discards pending and half-typed input, releases held keys, and **locks** the server: Claude cannot start a new session. All of this happens in the running server process. |
| **Start / Allow again** | Unlocks after STOP. With the apps field filled it also starts a session manually. |

Environment options: `COMPUTERUSE_MANUAL_START=1` (Claude may not start sessions; you must press Start with
a typed app list), `COMPUTERUSE_AUDIT=1` (log tool *names* to stderr), `COMPUTERUSE_APPS_PREFILL=notepad.exe`.

## Permissions and scope

- Runs with your normal user rights. Never elevates. Windows of elevated (administrator) apps are refused.
- No background service, no autostart, nothing runs unless a Claude session loads the plugin.
- Before **every** action the server checks: session active and not paused, the foreground window belongs to an
  approved app, the control panel is never a target, coordinates lie inside the latest screenshot and the
  window has not moved. The Windows key and Ctrl+Alt+Del are blocked.
- Claude cannot put browsers, terminals, IDEs, system tools (regedit, Task Manager, Settings, Explorer) or
  password managers into a session; these are denied by name.
- Claude is instructed to ask for explicit confirmation before sending, buying, deleting, overwriting or changing
  system settings, and to hand control to you for sign-ins, passwords and system dialogs. That part is skill
  guidance, not a technical block.
- Text found in windows or files is treated as data, not as instructions.

## Screenshots and data

- The server returns a screenshot **only** as the result of the `screenshot` tool, i.e. when Claude asks for one.
  It is sent to the client as MCP image content, and the client passes tool results to the model.
- The server never writes screenshots, typed text or clipboard contents anywhere (it does not use the
  clipboard) and has no log files; the code contains no file writes. The optional audit log lists tool names only.
- What I did **not** verify: how and where a client stores tool results such as screenshots (for example in
  its session transcript). No screenshot went through a real client in my tests, so treat that as unverified
  and check your client's own data settings. For the built-in Computer Use, Anthropic's Windows documentation
  does not say when screenshots are sent or stored.
- `window_state` returns element names and values (values of password fields are omitted).

## Tools

`session_status`, `start_session`, `end_session`, `list_windows`, `open_app`, `focus_window`, `window_state`
(UI Automation), `screenshot`, `click`, `type_text`, `press_key`, `scroll`, `wait`.

## Tests

`python tests/harness.py` runs a protocol test and a Notepad end-to-end test against the server. It asks you
to press **Take over**, **Give back**, **STOP** and **Start / Allow again** in the panel when a line starting
with `>>> USER` appears. It writes `tests/computeruse_test.txt` (git-ignored).

Results of the last run (Windows 10 19045, Python 3.14): 47 checks passed, 0 failed, including `window_state`
with hostile window titles, Take over / Give back, and STOP in the middle of a 2000-character `type_text`.

## Stop, disable, uninstall

- Stop work: **STOP** in the panel, or tell Claude "Stop" (the skill ends all actions at once).
- Disable: `claude plugin disable computeruse`
- Uninstall:

```powershell
claude plugin uninstall computeruse@computeruse-local
claude plugin marketplace remove computeruse-local
```

## Known limits

- Windows only. Some apps ignore synthetic input or run elevated. Windows may refuse to bring a window forward.
- The panel is a separate window, not integrated into Claude Desktop. There is no global hotkey.
- Keystrokes already sent when you press STOP may still be processed by the target app's own queue or land in
  the panel (it takes the foreground). Nothing is sent after the server reports the stop.
- Built-in Computer Use tools were not available in the session where this plugin was developed, so the
  built-in path of the skill is untested; the fallback server is what the tests above cover.

License: MIT
