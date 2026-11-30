# computeruse

A Claude Code / Claude Desktop plugin that lets Claude operate **Windows desktop apps you approve**:
open an app, read window state, click, type, scroll, press shortcuts, and verify the result.

- **Primary tool:** the client's built-in Computer Use (it has its own approval prompts and stop controls).
  The bundled skill tells Claude to use it first when the client really offers it.
- **Fallback:** a local stdio MCP server (`computeruse/server/server.py`, Python standard library only) with
  **its own** control panel (Approve / Take over / Give back / STOP). The panel belongs to this server only; it is
  not part of Claude Desktop and does not control the built-in Computer Use.
- **Manual mode is the default.** An **optional automatic mode** lets Claude run a task you approved in advance
  without any click in the panel. It is off in a fresh install and is a conscious choice (see below).

> **This is not a sandbox.** The server is a set of checks inside one process that runs with your normal
> Windows user rights. It narrows what Claude can do *through this server*. It does not stop other software,
> other tools Claude has, or anything you can do yourself, and it does not replace Windows isolation.
> Treat approved programs as fully controllable.

## Requirements

- Windows 10/11, Python 3.9+ with `tkinter` available as `python` on `PATH` (default python.org install).
- Claude Code (tested with 2.1.322) and/or Claude Desktop (Code tab), signed in.
- For the built-in tool: enable Computer Use in Claude Desktop (Settings → This computer → System, or
  Capabilities → Computer use). This is separate from the plugin.

## Install from GitHub

```powershell
claude plugin marketplace add dejviiikk/computeruse
claude plugin install computeruse@computeruse-local
```

Open a **new** Claude Code or Claude Desktop (Code tab) session afterwards; in a running Claude Code session run
`/reload-plugins`. The server shows up in `/mcp` as `plugin:computeruse:desktop` and its panel window opens
when the server starts. To try an unmerged branch: `claude plugin marketplace add dejviiikk/computeruse#<branch>`.

## How consent works in manual mode (default)

1. Claude calls `request_session` with program names such as `notepad.exe`. This is only a **proposal**.
2. The panel shows the **exact resolved program path** and Claude's reason (untrusted text). Nothing is allowed yet.
3. **You press Approve.** Only then does the session start, bound to that program path. A proposal can never
   start a session, widen permissions, end a pause or undo STOP.
4. Alternatively type programs into the panel's field and press *Start with chosen programs*.

Enforced by the server (in the running process, not by instructions): permissions are bound to the full program
path of the running process (plus a SHA-256 taken at approval; `open_app` refuses a changed file) and `open_app`
accepts no arguments. Claude-proposed programs must be in the Windows or Program Files folders. A deny list
(browsers, terminals, IDEs, regedit, Task Manager, Settings, Explorer, password managers, `python.exe`, ...)
applies to proposals, manual choices, automatic profiles and every window. Elevated windows are refused, and if
the server itself runs elevated it refuses desktop control. The panel is never a target. Desktop tools stay locked
until the panel is running and responsive; closing the panel revokes the session and exits the server. Nothing is
persisted except the automation lock described below.

## Automatic mode (optional, opt-in)

### What you grant, and the risks you take

Enabling a profile means: **Claude can start that profile's session whenever it asks, as often as it asks, with no
click in the panel, until you press STOP or Take over**. During a session it can, within the profile's limits:
start the listed programs (exact paths, no arguments), focus their windows, read navigation-level window
state, type text into the focused window, press only the keys you listed, and make the server save the text of
the focused window as **one new `.txt` file** in the profile's output folder. It cannot click, scroll, use
Alt/Win/Ctrl+S combinations, sign in, enter passwords, buy, send, delete, or change system settings: none of these
exist as operations. The risks you accept: whatever the typed text does inside the approved program; Claude (or
text it was tricked into following) can create up to 5 new files per session in the output folder; the session
runs until its time limit unless you stop it; Windows can still change the foreground window between the server's
last check and the delivery of input (see "Input handling"). Everything runs with your user rights.

### One-time setup

1. Copy `computeruse/profiles/notepad-demo.example.json` to
   `%LOCALAPPDATA%\computeruse\profiles\notepad-demo.json` (create the folders). The profile file name must equal
   its `"name"`.
2. Edit it: set `"output_dir"` to an **existing** folder you are happy to let Claude write new `.txt` files into
   (not inside Windows or Program Files). Keep `apps` to absolute `.exe` paths.
3. Open the plugin's panel (it appears when a session loads the plugin). In **Automatic profiles** select
   `notepad-demo`, press **Review and enable...**, read the dialog (it lists exact paths, operations, limits and
   the output folder) and press **OK**. The enablement is bound to the SHA-256 of the file: **any change to the
   profile switches it off** until you review and enable it again.

Profile fields: `name`, `description`, `apps` (1-4 absolute `.exe` paths), `operations` (subset of `open_app`,
`focus_window`, `screenshot`, `window_state`, `type_text`, `press_key`, `write_window_text`, `read_output`),
`keys` (subset of enter, tab, backspace, delete, home, end, arrow keys, pageup, pagedown, ctrl+a, ctrl+z,
ctrl+y), `max_seconds` (5-600), `max_type_chars`, `max_type_total`, `output_dir`. Unknown fields make a profile
invalid.

### Running a task without clicks

Ask Claude, for example:

> Use the computeruse plugin profile `notepad-demo`: start it, open Notepad, type "Příliš žluťoučký kůň úpěl
> ďábelské ódy", save it with the server as `demo-1.txt`, read the file back and tell me the path and content,
> then end the session.

Claude calls `start_auto_session`, then `open_app`, `focus_window`, `type_text`, `write_window_text`,
`read_output`, `end_session`. **What goes through the window and what goes through the server:** opening Notepad
(the server starts the approved program) and typing (synthetic keyboard input into the Notepad window) happen
through the window; saving does **not** use Notepad's Save As dialog (a dialog cannot guarantee the path or
forbid overwriting). Instead the server reads the Notepad edit control directly and creates one new file in
`output_dir` with an exclusive create, so it can never overwrite or escape the folder; `read_output` reads back
only files created in the same session.

### STOP, Take over and what survives a restart

- **STOP** or **Take over** ends/pauses the running automatic session at once (pending and half-typed input is
  discarded) and writes a lock file. While it exists, `start_auto_session` is refused **even after the server or
  client restarts and even if Claude repeats the request**. Only a deliberate action in the panel removes it:
  *Allow requests* (after STOP) or *Give back* (after Take over).
- Normal completion (`end_session`), the time limit, and a closed panel do **not** lock anything; the profile can
  simply be started again. Changing, deleting or disabling the profile ends the session within about half a second.
- Disable a profile: *Disable* in the panel, or delete/edit its file.

### Trust boundary

Profiles and the enablement record live in `%LOCALAPPDATA%\computeruse` (fixed location; not configurable through
environment variables, project files or MCP arguments, so a cloned repository cannot point the server at its own
profiles). No MCP tool can create, enable, rewrite or widen a profile; enabling is only possible from the panel,
and an enablement is only valid for the exact profile bytes you reviewed. **Limit:** any program running as you can
write those files, including another tool of your client that is allowed to edit files outside the project. Such
a program could write a profile and an enablement record together. The server does not defend against code that
already runs with your rights; keep your client's file-edit prompts on for paths outside your project.

### Client permission dialogs (separate from the panel)

Claude Code / Claude Desktop have their own tool-approval prompts, independent of this panel. In a default
permission mode the client asks before MCP tool calls; to run the automatic task without any prompt, allow the
plugin's tools in the client's permission rules, for example `mcp__plugin_computeruse_desktop__start_auto_session`,
`mcp__plugin_computeruse_desktop__open_app`, `...focus_window`, `...type_text`, `...write_window_text`,
`...read_output`, `...end_session`, `...session_status`. "No click" in this README means: the plugin's panel needs
none for an approved profile. What your client shows is up to its settings (see the test notes for what appeared).

## Control panel

An always-on-top window, **Computer Use - control panel**, in the bottom-right corner.

| Control | Effect |
|---|---|
| **Approve / Reject** | Answers Claude's pending manual request. |
| **Take over** / **Give back** | Pauses the session: all input is rejected, queued and half-typed input is dropped, screenshots are invalidated. Only you can end the pause. |
| **STOP** | Revokes all permissions, discards pending input, invalidates screenshots, releases held keys and locks requests and automatic starts until you re-allow them. |
| **Allow requests** | Re-allows proposals and automatic starts after STOP. Grants nothing by itself. |
| **Allow Claude to read field values** | Off by default, reset by STOP. See "Data". |
| **Review and enable... / Disable** | Automatic profiles (section above). |
| **Start with chosen programs** | Manual start with programs you type. |

When an automatic session runs the panel shows **AUTOMATIC session**, the profile name, the time left and the
target window.

## Input handling, STOP and the remaining risk

- Input tools run **one at a time**. Before every short batch (one character, one key, one click) the server
  re-checks, under the same lock that STOP and Take over take: session active, not paused and not expired,
  generation unchanged, profile still enabled, the foreground window is the targeted window, **the window and
  the process behind it are the same ones Claude targeted and still approved**, and for clicks/scroll that the
  window under the real point is the target.
- `open_app` and `focus_window` are ordered against STOP: the checks run under the session lock immediately before
  the launch/raise, the (possibly slow) hashing happens outside the lock, so STOP is never delayed. After STOP has
  been processed no process is started from the old session. A launch that already happened is not undone, and a
  window raise requested just before STOP can still complete.
- On STOP / pause the server sends **key-up** events for keys *it* pressed and still holds. That releases state;
  it is not new input.
- **Residual risk.** Windows offers no atomic "send this input to this window only" for global input. The
  foreground window can change in the microseconds between the last check and delivery, and STOP cannot take back
  events Windows already accepted: the target app may still process keystrokes handed over before STOP, and some
  may land in the panel, which takes the foreground when you click it.
- Screenshots are bound to window, geometry, program and session generation and invalidated by Take over, STOP,
  a permission change and a focus change.
- `focus_window` asks Windows to bring an approved window forward; because Windows refuses that for processes
  without recent input it briefly shares the input state of the foreground thread (`AttachThreadInput`, no
  keystrokes) and removes the link at once.
- If a window (also the panel) covers a click point the server refuses and names the covering window.

## Data: what the MCP client receives

- `screenshot` returns **the window's own content** (`PrintWindow`) as an MCP image result, only when Claude
  calls it. No screen-region fallback; if the window cannot render itself, the tool errors. **A screenshot shows
  everything visible in the window, including field contents and sensitive text, regardless of the
  field-values setting**, and the client may pass it to the model.
- `window_state` returns, by default, only what is needed to navigate: element types, rectangles, identifier-like
  ids, and names of navigation controls (buttons, menu items, tabs, ...). Names of text, list, document, edit
  and pane elements, field values, and ids that do not look like identifiers are withheld, and window titles
  are cut to 80 characters (sensitive text can still appear in a title). With the panel checkbox ticked,
  names and values are returned too. Consent is checked again **after** the read: if you withdraw it while a
  read is running, the result is returned with everything withheld. Password fields are never returned.
- The server writes no logs, screenshots, values, typed text or clipboard contents (the clipboard is never used).
  The only files it writes are the profile-related records in `%LOCALAPPDATA%\computeruse` (enabled.json,
  auto-lock.json) and, in automatic sessions, the `.txt` files created by `write_window_text`.
- How a client stores tool results (for example in its session transcript) is up to the client and was not
  verified here.

## Tools

`session_status`, `request_session`, `start_auto_session`, `end_session`, `list_windows`, `open_app`,
`focus_window`, `window_state`, `screenshot`, `click`, `type_text`, `press_key`, `scroll`, `wait`,
`write_window_text`, `read_output`. In automatic sessions only the operations of the profile exist (`click`,
`scroll` and `request_session` never).

## Tests

- `python tests/harness.py` (manual mode) and `python tests/harness_auto.py` (automatic mode) talk to the server
  over stdio, **not** through a Claude client. They announce each manual step (`>>> USER ...`) when they wait for
  you. `harness.py --quick` needs one click. Both use test hooks that only add delays
  (`COMPUTERUSE_TEST_LAUNCH_DELAY`, `COMPUTERUSE_TEST_UIA_DELAY`) and `harness_auto.py` creates, then removes,
  test profiles in the real settings folder (backing up and restoring `enabled.json` / `auto-lock.json`).
  Close other control panels first: a second always-on-top panel can legitimately cover a click point.
- Results and what was and was not verified through a real client are listed in the pull request description.

## Stop, disable, uninstall

- Stop work: **STOP** in the panel, or tell Claude "Stop". For the built-in Computer Use use the client's own controls.
- Disable: `claude plugin disable computeruse`; turn off automatic mode with *Disable* in the panel or by
  deleting `%LOCALAPPDATA%\computeruse`.
- Uninstall:

```powershell
claude plugin uninstall computeruse@computeruse-local
claude plugin marketplace remove computeruse-local
```

## Known limits

- Windows only. Some apps ignore synthetic input or render nothing via `PrintWindow` (the screenshot tool then
  errors). Windows may refuse to bring a window forward.
- Packaged (MSIX) apps are identified by executable path only. The program hash is checked at start, not
  continuously.
- Automatic profiles cover typing and a server-side file write; there is no automatic clicking.
- The built-in Computer Use tools were not available in the session where this plugin was developed, so that
  path of the skill is untested.

License: MIT
