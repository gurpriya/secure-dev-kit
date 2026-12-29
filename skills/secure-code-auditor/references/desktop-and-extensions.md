# Desktop apps, browser extensions and local helpers (Electron, Tauri, updaters, services, pipes)

Load when `package.json` has `electron`, the repo has `src-tauri/`, a `manifest.json` contains `manifest_version`, or there are installer, service or launch files (`*.iss`, `*.nsi`, `*.wxs`, `*.desktop`, `*.service`, LaunchDaemon plists), XPC or named-pipe code, or an auto-updater. Mobile apps: `mobile-apps.md`. The native half (C, C++, Rust): also `lang-rust-c-cpp.md`.

Who attacks: a web page or message shown inside the app, any website the user opens (through a link or an extension), another program running as the same user, a normal user who wants administrator rights, and whoever controls the update server.

## Grep first

```bash
# Electron: window options, IPC, preload, navigation, fuses
rg -n -g '*.{js,ts,mjs,cjs,jsx,tsx,json}' -g '!node_modules' -e 'nodeIntegration\w*:\s*true|contextIsolation:\s*false|sandbox:\s*false|webSecurity:\s*false|allowRunningInsecureContent:\s*true|webviewTag:\s*true|enableBlinkFeatures|experimentalFeatures:\s*true' \
  -e 'ipcMain\.(handle|on|once|handleOnce)\(|exposeInMainWorld\(|ipcRenderer\.(send|invoke|on)\b|shell\.open(External|Path)\(|\.loadURL\(|loadFile\(' \
  -e 'will-navigate|will-attach-webview|setWindowOpenHandler|setPermissionRequestHandler|new BrowserWindow\(' -e 'runAsNode|nodeCliInspect|embeddedAsarIntegrityValidation|onlyLoadAppFromAsar|flipFuses' .

# Tauri: capabilities, config, commands
rg -n -g '*.{json,json5,toml,rs}' -g '!node_modules' -e '"remote"\s*:|"windows"\s*:\s*\[\s*"\*"|shell:(default|allow-(execute|spawn|open))|fs:(allow|scope|default)|"csp"\s*:\s*null|dangerousDisableAssetCspModification|"withGlobalTauri"\s*:\s*true|dangerousRemoteDomainIpcAccess|"allowlist"|#\[tauri::command' .

# Browser extensions: manifest and message handlers
rg -n -g 'manifest*.json' -g 'wxt.config.*' -g '!node_modules' -e 'externally_connectable|web_accessible_resources|<all_urls>|\*://|"(debugger|nativeMessaging|cookies|webRequest|scripting|tabs|management|proxy)"|unsafe-eval' .
rg -n -g '*.{js,ts,jsx,tsx}' -g '!node_modules' -e 'runtime\.on(Message|Connect)(External)?\.addListener|(tabs|scripting)\.executeScript|sender\.(id|origin|url|tab)|connectNative|sendNativeMessage' -e 'addEventListener\(\s*["\x27]message["\x27]' .

# Updaters: who checks the signature of the new version?
rg -n -i -g '!node_modules' -e 'autoUpdater|electron-updater|setFeedURL|verifyUpdateCodeSignature|allowDowngrade|SUFeedURL|SUPublicEDKey|WinSparkle|Squirrel|latest(-mac|-linux)?\.yml|tauri.*updater|check_?for_?updates?|self_?update|update_?(url|server|manifest)' .

# Privileged helpers, setuid, services
rg -n -g '!node_modules' -e 'NSXPCListener|shouldAcceptNewConnection|processIdentifier|SMJobBless|SMAppService|AuthorizationExecuteWithPrivileges|[cC]odeSigningRequirement|xpc_connection_get_pid' \
  -e '\bset(e|re|res)?[ug]id\s*\(|pkexec|polkit|CreateService[AW]?\s*\(|LocalSystem|User=root|<key>UserName</key>' .

# Pipes, sockets, D-Bus, local listeners
rg -n -g '!node_modules' -e 'CreateNamedPipe|NamedPipeServerStream|PipeSecurity|ImpersonateNamedPipeClient|RunAsClient|SECURITY_SQOS_PRESENT|PipeOptions\.' \
  -e 'AF_UNIX|net\.Listen\("unix"|UnixListener::bind|\.sock["\x27]|SO_PEERCRED|LOCAL_PEERCRED|getpeereid|org\.freedesktop\.DBus|dbus_bus_request_name' .

# Library loading, install folders, services with unquoted paths
rg -n -g '!node_modules' -e 'LoadLibrary(Ex)?[AW]?\s*\(|\bdlopen\s*\(|NativeLibrary\.Load|SetDllDirectory|SetDefaultDllDirectories|DYLD_|LD_LIBRARY_PATH|@rpath|disable-library-validation|allow-dyld-environment-variables' \
  -e '(?i)programdata|commonappdata|%TEMP%|binPath\s*=|ImagePath|icacls|users-(modify|full)' .

# URL schemes and credential storage
rg -n -g '!node_modules' -e 'setAsDefaultProtocolClient|open-url|second-instance|CFBundleURLSchemes|URL Protocol|x-scheme-handler|registerProtocolClient|deep-link' \
  -e 'electron-store|safeStorage|keytar|getSelectedStorageBackend|ProtectedData\.(Protect|Unprotect)|CryptProtectData|CredWrite|SecItemAdd|libsecret|\bkeyring\b' .
```

No hit is also an answer: an Electron app without `setWindowOpenHandler`, `will-navigate` or `setPermissionRequestHandler` has no limits there.

## 1. Electron (CWE-79 leading to CWE-94, CWE-749, CWE-346)

**Exploit.** Attacker text (a chat message, Markdown, a file name, a remote page) becomes script inside the window. With Node integration on or context isolation off, that script starts programs directly. With both set right, it uses whatever the preload hands out: the raw `ipcRenderer`, or a main-process handler that takes any path, command or address.

**Severity.** Script injection in a window with Node access, or with a handler that can run programs or write any file, is code execution on the user's computer: critical.

| Check | Weak | Fix |
|---|---|---|
| Window options | `nodeIntegration: true`, `contextIsolation: false`, `sandbox: false`, `webSecurity: false`, `allowRunningInsecureContent: true` | Leave the safe defaults: Node integration off since Electron 5, context isolation on since 12, sandbox on since 20. Turning isolation off also turns the sandbox off |
| Preload | `exposeInMainWorld('api', { ipcRenderer })`, or `send: (ch, ...a) => ipcRenderer.send(ch, ...a)` | One function per action with fixed channel names; callbacks get only the value, never the `event` object |
| `ipcMain` handlers | `handle('read', (_, p) => fs.readFile(p))` | Treat each one as a public API: check the sender, check types, turn an ID into a path in the main process |
| Navigation and new windows | No handler, or `url.startsWith('https://app.example.com')` (matches `https://app.example.com.evil.tld`) | Parse the URL and compare the origin in `will-navigate`; `setWindowOpenHandler(() => ({ action: 'deny' }))` |
| `shell.openExternal(url)`, `shell.openPath` | Address from page content: opens local files, network shares or other apps | Parse first; only `https:` and `mailto:` |
| Permissions | No `setPermissionRequestHandler`: Electron approves every request by default | Deny by default, allow by origin and permission |
| `<webview>` | `allowpopups`, options taken from the page | Avoid it; else check and strip options in `will-attach-webview` |
| Local pages | `file://` pages | A custom protocol through `protocol.handle` that serves only the app folder; strict CSP (`script-src 'self'`) |
| Fuses | `runAsNode`, `nodeCliInspect` left on: another program starts the signed app as a plain Node runtime | Turn both off with `@electron/fuses`; turn on `embeddedAsarIntegrityValidation` and `onlyLoadAppFromAsar`. The integrity check itself had a bypass (CVE-2025-55305, fixed in 35.7.5, 36.8.1 and 37.3.1) |
| Version | An Electron release line that no longer gets fixes | A supported line; every Chromium bug is also a bug of the app |

```js
// Vulnerable
contextBridge.exposeInMainWorld('api', { invoke: (ch, ...a) => ipcRenderer.invoke(ch, ...a) });
ipcMain.handle('open', (_e, file) => shell.openPath(file));
// Fixed: preload
contextBridge.exposeInMainWorld('api', { openReport: (id) => ipcRenderer.invoke('report:open', id) });
// Fixed: main process
const fromApp = (f) => { if (!f) return false; const u = new URL(f.url); return u.protocol === 'app:' && u.host === 'bundle'; };
ipcMain.handle('report:open', (e, id) => {
  if (!fromApp(e.senderFrame) || !/^[a-f0-9]{32}$/.test(id)) throw new Error('refused');
  return shell.openPath(path.join(reportsDir, `${id}.pdf`));      // the path is built here, not in the page
});
```
Do not compare `new URL(...).origin` for a custom scheme: in Node it is the text `null` for all of them. **Test:** from the window's developer console call every exposed function with `../`, another ID, an object instead of a string; open a second frame from another origin and check that each handler refuses it.

## 2. Tauri (CWE-749, CWE-346)

**Exploit.** Script in the web view calls the Rust side through the commands its capability allows. A capability for all windows, for remote addresses, or with broad `shell` and `fs` scopes gives injected script those powers.

- Capability files live in `src-tauri/capabilities/`. They are all active unless `tauri.conf.json` names some; a window listed in several gets the sum of them.
- `"windows": ["*"]`, wildcard `remote.urls`, `shell:allow-execute` without fixed programs and arguments, and `fs` scopes over the home folder are findings.
- **Own commands are open by default:** everything registered with `invoke_handler` can be called by every window and web view unless `build.rs` restricts it with `AppManifest::commands`.
- On Linux and Android Tauri cannot tell an embedded `<iframe>` from the window itself: no foreign frames in a window that has permissions.
- Remote pages were once taken for local ones on Windows and Android (CVE-2026-42184, fixed in 2.11.1): check the version in `Cargo.lock`.

**Fix.** One narrow capability per window; no remote access, or exact hosts; fixed programs and arguments; file scope limited to the app's own folder; a real `csp` instead of `null`; check arguments inside each `#[tauri::command]` as in a web handler. **Test:** a second window without the capability gets an error when it calls the command.

## 3. Browser extensions (CWE-346, CWE-79, CWE-269)

**Exploit.** A web page sends a message to the content script, which passes it on to the privileged worker. Or a site matched by a wildcard in `externally_connectable` has a script injection, and the attacker talks to the extension from there. The worker then acts with the user's sessions on every site it may reach, without asking who sent the order.

| Check | Weak | Fix |
|---|---|---|
| `runtime.onMessage`, `onConnect` | Acts on `msg.url`, `msg.code`, `msg.selector` from the message | Fixed list of actions; check `sender.id === chrome.runtime.id`, and `sender.tab`/`sender.origin` where only one page may ask. A content script can be taken over by its page: treat its messages as untrusted |
| `onMessageExternal`, `onConnectExternal` | No sender check | Exact `sender.origin` or `sender.id` from a list |
| `externally_connectable` | `*://*.example.com/*`: one weak subdomain is enough. **Key missing:** no web page can connect, but every other extension can | Exact hosts in `matches`; `ids` empty or listed |
| `window.addEventListener('message')` in a content script | Any script in the page can send it | Check `event.source === window` and the origin, then still treat the data as page input |
| Host access | `<all_urls>`, `*://*/*`, `debugger`, `cookies`, `webRequest` without need | `activeTab`, `optional_host_permissions`, narrow `host_permissions` |
| `web_accessible_resources` | Whole folders for all sites: pages can frame extension UI and detect it | Single files, single sites; no page that acts on URL parameters |
| Page output | `innerHTML` with page data in the popup or options page | `textContent`; explicit `content_security_policy.extension_pages` |
| Secrets | Tokens in a content script or sent to one; API keys in the package | Tokens stay in the worker; keys on your server |
| Native messaging host | Runs a command or path named in the message | Typed operations, as in §5; `allowed_origins` with your extension ID only |

Sensitive actions (send, buy, delete, read another site) need a confirmation in the extension's own window, not in the page. Take care of the store account too: two-factor login, few publishers. **Test:** from the console of an allowed page and of a foreign page send each action; the foreign one is refused, and an unknown action does nothing.

## 4. Updaters in desktop and self-hosted software (CWE-494, CWE-347)

**Exploit.** The attacker controls the answer to "is there a new version?" (network position, hijacked hosting, stolen storage key) and returns their own installer. An app that checks only TLS, or a hash from the same server, runs it, often with administrator rights. Notepad++ did not verify its downloads before 8.8.9 (CVE-2025-15556, on CISA's list of exploited flaws).

**How to check.** Trace three steps: download, verify, run. Name the line that verifies, the key it uses, and where that key is stored. No line, or a key that comes with the download: high, critical if the updater runs as administrator.

**Fix.** 1) Sign the version file **and** the installer. 2) Verify both against a public key built into the app, before anything runs. 3) Refuse a version lower than the installed one (`allowDowngrade` off). 4) Download to a folder that normal users cannot write to and run the same file that was checked, so it cannot be swapped in between. 5) HTTPS as well, not instead. 6) Keep the signing key in an HSM or a protected CI environment, away from the download server.

electron-updater: do not switch off or override `verifyUpdateCodeSignature` on Windows, and set the publisher name. Sparkle: `SUPublicEDKey` set and `SUFeedURL` on https. Tauri: the updater needs its public key in the config; check that the private key is not in the repo. **Test:** change one byte of the installer, sign it with another key, offer an older signed version: all three are refused.

## 5. Privileged helpers, services and setuid programs (CWE-269, CWE-306, CWE-362)

**Exploit.** The app installed a part that runs as root or SYSTEM. Any local program connects to it and asks it to run a command, copy a file or change an owner. Checking the caller by process ID fails: the ID can belong to another program by the time it is looked up.

**Fix.**
- **macOS XPC:** set a code requirement on the listener or the connection (`setConnectionCodeSigningRequirement`, `setCodeSigningRequirement`, macOS 13 and later) with team ID, bundle ID and a minimum version. Never decide by `processIdentifier`. The client needs the hardened runtime, otherwise code can be injected into it. `AuthorizationExecuteWithPrivileges` is deprecated: replace it.
- **Operations:** a few typed ones ("install the version already verified"), never "run this command" or "write this path". Check the user's right on each call (polkit action, authorization right).
- **Files:** a privileged process that writes, moves or changes rights in a folder a user can write to follows that user's links. Use a private folder, open without following links (`O_NOFOLLOW`, `openat`), check the opened file.
- **setuid programs:** give up rights early and for good, check the return value of `setuid`/`setresuid` (a failed call leaves you root), drop groups before the user, clear the environment. Better: no setuid, a small service instead.
- **Services:** own low-privilege account instead of LocalSystem or root.

**Test:** a small unsigned client connects and calls each operation: refused before any work is done.

## 6. Named pipes, Unix sockets, D-Bus, local ports (CWE-732, CWE-306, CWE-421)

**Exploit.** The endpoint takes orders from every local user. Or another program creates the pipe name first and the real client talks to the impostor, which can then act with the client's rights if that client allows it.

- **Windows:** the default access list of a pipe lets Everyone and the anonymous account read. Give an explicit list (one user or service SID), `PIPE_REJECT_REMOTE_CLIENTS`, and `FILE_FLAG_FIRST_PIPE_INSTANCE` so that start-up fails when the name is already taken. .NET: `PipeOptions.CurrentUserOnly` or `PipeSecurity`. The client opens the pipe with a limited impersonation level (`SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`).
- **Unix:** socket inside a private folder with mode 0700, socket file 0600, not in `/tmp`; read the peer's identity (`SO_PEERCRED`, `getpeereid`) and compare the user ID.
- **D-Bus:** the policy file allows only the user or group that needs it; ask polkit for each method that changes something.
- **Local HTTP and WebSocket ports:** any website can reach them: `web-frontend-and-middleware.md` §26. Check `Host`, `Origin` and a token on the **WebSocket upgrade route separately**, because middleware for normal requests often does not run there.

Then authorise each message as for a web API. **Test:** connect as a second local user, and create the name before the service starts.

## 7. Library search path and weak install folders (CWE-427, CWE-426, CWE-428, CWE-732)

**Exploit.** Windows looks for a library named without a path in several folders in order. An attacker who can write to one of them puts a library with that name there, and it runs with the program's rights. The same happens when a service loads anything from a folder that normal users can change.

- Full paths for `LoadLibrary`, `CreateProcess`, `dlopen`. `LoadLibraryEx` with `LOAD_LIBRARY_SEARCH_*` flags, or `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_APPLICATION_DIR)` as the first call in `main`.
- Install into `Program Files`, not `ProgramData` or a folder in the root of the drive: users can create files there unless the installer sets the access list. Look in the installer script for `users-modify`, `users-full` and `icacls ... /grant`.
- Installers run from the Downloads folder: a library next to them is loaded first. Restrict the search as above.
- Service paths with spaces must be in quotes: `C:\Program Files\My App\svc.exe` without them may start `C:\Program.exe`.
- macOS: no `disable-library-validation` or `allow-dyld-environment-variables` entitlement; `@rpath` only to folders inside the app. Linux: no `RPATH` or `LD_LIBRARY_PATH` with an empty, relative or writable entry.

**Test:** Process Monitor on Windows, filter on `NAME NOT FOUND` for `.dll` in folders a normal user can write to; `otool -l` or `readelf -d` for the search paths.

## 8. Custom URL schemes (CWE-939, CWE-88)

**Exploit.** Any web page can open `myapp://...`. The system hands the text to the app, often as a command-line argument, where it becomes an option, a path or a command.

**Fix.** Parse with a URL parser; a fixed list of actions; no part of it goes into a shell, a file path or an IPC call. In the Windows registry command write `"C:\...\app.exe" -- "%1"` and make the app stop reading options after `--`. Electron: the link arrives in `open-url` (macOS) and in the arguments of `second-instance` and of the first start (Windows, Linux): check all of them. Ask the user before anything changes; show the host when a link names a server. No login token from a link without PKCE and a `state` check, because another app can register the same scheme. **Test:** `myapp://--help`, `myapp://x" --flag`, `myapp://open?path=../../x`, an unknown action.

## 9. Credentials on the desktop (CWE-312, CWE-522)

**Exploit.** Tokens in a JSON config, `localStorage`, `electron-store` or an INI file can be read by every program the user runs and end up in backups and support bundles.

**Fix.** Keychain on macOS, DPAPI or Credential Manager on Windows, Secret Service on Linux. Files hold ciphertext only, mode 0600. Electron `safeStorage` uses these, with limits to state in the report: on Windows other programs of the **same user** can still decrypt; on Linux without a secret store the backend is `basic_text`, which uses a fixed password and protects nothing. Check `safeStorage.getSelectedStorageBackend()` after the `ready` event, and keep the token in memory only (or ask) when it says `basic_text`. An `electron-store` `encryptionKey` in the source is not protection. Short-lived tokens that can be revoked limit the damage. Move and delete plain copies that older versions left. **Test:** log in, then search the app's data folder for the token.

## Tools

```bash
npx @doyensec/electronegativity -i .     # Electron misconfiguration scan (check that it is still maintained)
npx @electron/fuses read --app path/to/App   # which fuses the built app has
codesign -d --entitlements :- App.app ; spctl -a -vv App.app   # macOS signature, entitlements
icacls "C:\Program Files\App"            # who can write (Windows)
```

## Checklist

- [ ] Electron windows on safe defaults; preload has one function per action; every `ipcMain` handler checks sender and arguments
- [ ] Navigation, new windows, permissions and `openExternal` are limited; CSP present; fuses set; supported version
- [ ] Tauri: narrow capability per window, no wildcard remote access, own commands restricted, arguments checked
- [ ] Extension: sender checked in every listener, exact hosts in `externally_connectable`, least host access, tokens only in the worker
- [ ] Updater verifies version file and installer against a built-in key and refuses older versions
- [ ] Helpers identify the caller by signature, not by process ID, and offer typed operations only
- [ ] Pipes and sockets: explicit access list, peer check, name-squatting refused, each message authorised
- [ ] No library, plugin or program is loaded from a folder that normal users can write to; service paths quoted
- [ ] URL scheme input is parsed, listed and confirmed; no option injection
- [ ] Tokens are in the system's credential store; the Linux fallback is handled
