# computeruse

A Claude Code / Claude Desktop plugin that lets Claude operate **Windows desktop apps you approve**:
open an app, read window state, click, type, scroll, press shortcuts, and verify the result.

- **Primary tool:** the client's built-in Computer Use (it has its own controls, see below). The bundled
  skill tells Claude to use it first when the client really offers it.
- **Fallback:** a local stdio MCP server (`computeruse/server/server.py`, Python standard library only) with
  its own control panel (**Approve / Take over / Give back / STOP**). It is used when the client offers no
  built-in computer-use tools. **The panel belongs to this local server only**; the built-in Computer Use has
  its own approval prompts and stop controls in the client.

> **This is not a sandbox.** The server is a set of checks inside one process that runs with your normal
> Windows user rights. It narrows what Claude can do *through this server*. It does not stop other software,
> other tools Claude has, or anything you can do yourself. Treat approved programs as fully controllable.

## Requirements

- Windows 10/11, Python 3.9+ with `tkinter` available as `python` on `PATH` (default python.org install).
- Claude Code (tested with 2.1.322) and/or Claude Desktop (Code tab), signed in.
- For the built-in tool: enable Computer Use in Claude Desktop (Settings → This computer → System, or
  Capabilities → Computer use). This is separate from the plugin and per Anthropic's documentation needs a
  Pro/Max/Ultra plan.

## Install from GitHub

```powershell
claude plugin marketplace add dejviiikk/computeruse
claude plugin install computeruse@computeruse-local
```

Open a **new** Claude Code or Claude Desktop (Code tab) session afterwards; in a running Claude Code session run
`/reload-plugins`. The server shows up in `/mcp` as `plugin:computeruse:desktop` and its panel window opens
when the server starts.

Try a branch or a clone without installing (one session):
`claude --plugin-dir <path-to-clone>\computeruse`

Claude Desktop shares plugin settings with the CLI for local sessions (per Anthropic's documentation); it has
no documented "install from folder" button, so use the commands above.

## How consent works (manual start)

1. Claude calls `request_session` with program names such as `notepad.exe`. This is only a **proposal**.
2. The panel shows the **exact resolved program path** (for example `c:\windows\system32\notepad.exe`) and the
   reason Claude gave (shown as untrusted text). Nothing is allowed yet.
3. **You press Approve** in the panel. Only then does the session start, bound to that program path. A
   proposal made over MCP can never start a session, widen permissions, end a pause or undo STOP.
4. Alternatively type program names or full paths into the panel's field and press *Start with chosen
   programs*; you confirm the exact paths in a dialog.

Properties enforced by the server (in the running process, not by instructions):

- Permissions are bound to the full, normalized **program path** of a running process (plus a SHA-256 of the
  file taken at approval; `open_app` refuses to start a file that has changed). A different program that
  merely has the same file name is not accepted. `open_app` starts only the approved path and accepts **no
  arguments**.
- Programs proposed by Claude must live in the Windows or Program Files folders. A deny list (browsers,
  terminals, IDEs, regedit, Task Manager, Settings, Explorer, password managers, `python.exe`, ...) applies to
  proposals, to your manual choices and to every window checked at action time.
- Elevated (administrator) windows are refused. If the server itself runs elevated it refuses all desktop control.
- The control panel is never a target. Desktop tools stay locked until the panel is running and responsive;
  if the panel is closed the session is revoked and the server exits.
- Nothing is persisted. A new server instance (or a restarted client) always starts with no permissions.

## Control panel

An always-on-top window, **Computer Use - control panel**, separate from Claude Desktop's own UI.

| Control | Effect |
|---|---|
| **Approve / Reject** | Answers Claude's pending request. |
| **Take over** / **Give back** | Pauses the session: all further input is rejected, queued and half-typed input is dropped, the screenshot is invalidated. Only you can end the pause with *Give back*; Claude must then focus the window and take a new screenshot. |
| **STOP** | Revokes all permissions, discards pending input, invalidates screenshots, releases held keys, and **locks** Claude's requests until you press *Allow requests*. After STOP a new, manually approved start is required. |
| **Allow requests** | Lets Claude propose again. It grants nothing by itself. |
| **Allow Claude to read field values** | Off by default, reset by STOP. See "Data" below. |
| **Start with chosen programs** | Manual start with programs you type. |

Options: `COMPUTERUSE_AUDIT=1` logs tool *names* to stderr; `COMPUTERUSE_APPS_PREFILL=notepad.exe` prefills the
manual field; `COMPUTERUSE_DISABLE_PANEL=1` (test hook) never starts the panel, so everything stays locked.

## Input handling, STOP and the remaining risk

- Input tools run **one at a time**. Before every short batch (one character, one key, one click) the server
  re-checks, under the same lock that STOP and Take over take: session active and not paused, generation
  unchanged, the foreground window is still the window Claude targeted, and for clicks/scroll that the window
  *under the actual point* is the target (an overlapping window makes the action fail).
- After STOP returns, no further ordinary input leaves the server, and queued requests are discarded.
- On STOP / pause the server sends **key-up** events for keys *it* pressed and still holds. That releases
  state; it is not new input (no key-down, no characters).
- **Residual risk.** Windows offers no atomic "send this input to this window only" for global input. A
  window can still take the foreground in the microseconds between the last check and delivery. Keystrokes the
  server had already handed to Windows before STOP can still be processed by the target app, and some may land
  in the panel, which takes the foreground when you click it. The harness shows counts consistently at or
  below what the server reports as sent.
- Screenshots are bound to window, geometry, program and session generation, and are invalidated by Take over,
  STOP, a permission change and a focus change.
- `focus_window` asks Windows to bring an approved window forward. Because Windows refuses that for processes
  without recent input, it briefly shares the input state of the foreground thread (`AttachThreadInput`, no
  keystrokes are sent) and removes the link at once. If Windows still refuses, the tool says so.
- The panel opens in the bottom-right corner so it covers target windows less often. If it (or any other
  window) covers a click point the server refuses the click and names the covering window.

## Data: what the MCP client receives

- `screenshot` returns **the window's own content** (rendered with `PrintWindow`) as an MCP image result, only
  when Claude calls it. It never falls back to a screen region: if the window cannot render itself the tool
  returns an error. Screenshots show everything visible in the window, including any field contents.
- `window_state` returns UI Automation elements needed to navigate. Field values and the names of
  Edit/Document/Pane elements (some apps put the document text there) are **withheld** unless you tick the panel
  checkbox. Password fields are never returned, in any mode.
- The server writes no logs, screenshots, field values, typed text or clipboard contents (it never uses the
  clipboard) and the code contains no file writes. The PowerShell script is a fixed string; window handle and
  limits reach it as environment variables.
- How a client stores tool results (for example in its session transcript) is up to the client. What was
  checked: the harness calls the server directly, not through a client, so it says nothing about client
  storage. See the test notes below for what was and was not exercised through a real client.

## Tools

`session_status`, `request_session`, `end_session`, `list_windows`, `open_app`, `focus_window`, `window_state`,
`screenshot`, `click`, `type_text`, `press_key`, `scroll`, `wait`.

## Quick test in Notepad

Ask Claude: *"Open Notepad, type `Hello from computeruse`, save it as a new file `computeruse-demo.txt` in my
Documents folder, then verify the path and the content."* Approve the request in the panel when it appears.
Delete the demo file afterwards.

## Tests

`python tests/harness.py` runs protocol, regression and Notepad end-to-end checks against the server (it talks
to the server over stdio, **not** through a Claude client). It announces each manual step (`>>> USER ...`) at the
moment it waits for you: Approve, tick the field-values box, Take over, Give back, STOP, Allow requests,
Approve (twice). `python tests/harness.py --quick` stops after the concurrency checks and needs only one click
(Approve). It writes `tests/computeruse_test.txt` (git-ignored). Close other control panels first: a second
always-on-top panel can legitimately cover the click point and the server then refuses the click.

Covered: locked without panel; proposals grant nothing and are never auto-approved; deny list and path rules;
no `open_app` arguments; no permissions in a new server instance; hostile window titles passed to
`window_state`; field values and element names withheld without consent; screenshot size equals the window;
Czech text typed and saved to a new file with path and content verified; overlapped window refused; focus
change during and outside typing; serialized concurrent input; Take over / Give back; STOP with a running and a
queued request; a new manual approval after STOP; closing the panel revokes the session.

Real Claude client: in a fresh Claude Code session (Claude Desktop, plugin installed from a local marketplace)
the plugin loaded, the server connected with 13 tools, and real tool calls behaved as designed:
`session_status` inactive, `request_session` returned `pending` and granted nothing, `screenshot` and
`open_app` were refused without an approved session, and `open_app` with an extra `args` argument was refused.
Not verified through a real client: a full Notepad run (the harness covers it), screenshot transport and
storage by a client, elevated-window refusal, password-field redaction (the code never returns them, but no
test app with a password field was available), and the built-in Computer Use path.

## Stop, disable, uninstall

- Stop work: **STOP** in the panel, or tell Claude "Stop" (the skill ends all actions at once). For the
  built-in Computer Use use the client's own stop controls.
- Disable: `claude plugin disable computeruse`
- Uninstall:

```powershell
claude plugin uninstall computeruse@computeruse-local
claude plugin marketplace remove computeruse-local
```

## Known limits

- Windows only. Some apps ignore synthetic input, render nothing via `PrintWindow` (then the screenshot tool
  errors), or run elevated. Windows may refuse to bring a window forward.
- Packaged (MSIX) apps are identified by their executable path like any other program; there is no package
  identity check.
- The program file hash is checked at start, not continuously.
- The built-in Computer Use tools were not available in the session where this plugin was developed, so that
  path of the skill is untested.

License: MIT
