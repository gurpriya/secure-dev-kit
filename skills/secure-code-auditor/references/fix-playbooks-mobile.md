# Fix playbooks: mobile apps (Android, iOS, React Native, Flutter)

**Load when:** fixing or explaining a finding in the code or settings of a mobile app (SKILL phase 10, `fix` and `explain` modes). Findings in the server that the app talks to are in `fix-playbooks-code.md`.

`mobile-apps.md` shows *what the safe code looks like* (tables, vulnerable and fixed snippets). This file is *how to carry the fix through* for an app that is already on people's phones.

## How to use a playbook

1. Read the index and then only the sections you need. For every finding read **Root-cause fix**, **Fixes that look right but aren't** and **Prove it** (plus **Ask first** where present); the rest for critical and high findings, or when stored data or the server is involved.
2. Work through the bullets in order, with the safe-fix protocol (audit-methodology-and-reporting.md). Steps are marked `[Claude]` (in the repo) or `[You: <who>]` (a person).
3. **The store release is a closing action in every section here.** The old version keeps its hole on every phone until it is replaced. Write one row in `FIX_PLAN.md` section 1: build, test on a device, release, and then decide how versions without the fix are handled (update notice, or the server refuses versions below a minimum). One release that carries several fixes is one row with all finding IDs.
4. **Status**: app code that was not compiled and run on a device or simulator is `fix_pending`, whatever a source-level test says (findings-lifecycle.md, "Which run counts as proof").
5. **No toolchain here?** Write a source-level test (read the manifest, plist or source file, and fail when the dangerous setting is there or the new check is missing), run the parse-only checks in tooling.md, and name the device check for each finding. Unit tests for pure functions (is this host allowed?) belong in the app's own test folder.
6. **Close it on the server first where you can.** Server changes reach everyone today: end sessions, shorten token lifetimes, refuse a route. Do that for critical findings, and say what users will notice.

Effort (same scale in every file of this skill): **S** = an hour or a few, one place; **M** = about a day, several files or a staged change; **L** = days to weeks. The time for store review and for users to update comes on top.

## Index

| # | Class | CWE | Effort | Needs a human? |
|---|---|---|---|---|
| 1 | Tokens or personal data in plain storage, logs of the device or backups | 312, 922 | M | Yes: store release; end old sessions |
| 2 | Links that act, sign in or switch the server | 939, 940 | M | Yes: store release; which servers are allowed |
| 3 | WebView: loads foreign pages, bridge open to them | 749 | M | Yes: store release; change in the web pages |
| 4 | Exported components and content providers | 926, 22 | S–M | Yes: store release; which apps may call |
| 5 | Certificate checks switched off, cleartext traffic | 295, 319 | S–M | Yes: store release; valid certificate on every server |
| 6 | PendingIntent and broadcasts other apps can change or read | 927 | S | Yes: store release |

---

### 1. Tokens or personal data in plain storage or backups (CWE-312, CWE-922)
- **In plain words**: the app writes the login token into an ordinary settings file. Anyone who gets a backup of the phone, or runs software with higher rights on it, can copy the token and use the account from another device.
- **Ask first**: must anything run while the phone is locked (background sync, push handling)? No answer: assume no, and use the stricter class.
- **Root-cause fix**: `[Claude]` one storage class for secrets that the whole app uses. Android: AES-GCM with a key made in the Android Keystore, a new nonce for each value, the value's name as additional data. iOS: Keychain with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`; `AfterFirstUnlockThisDeviceOnly` only for what background work needs. React Native and Flutter: the Keychain/Keystore plugins named in mobile-apps.md §2. `[Claude]` **Move what old versions stored**: at the first start of the new version read the old value, write it to the new place, read it back, then **delete the old value**; if that fails, delete it and ask for a new login. `[Claude]` Exclude the token store from cloud backup **and** device transfer. `[Claude]` A value that cannot be opened (new phone, restored backup, deleted key) means "signed out", not a crash.
- **Fixes that look right but aren't**: new code writes safely, but the old plain entry stays in the file · encryption with a key that is in the app · excluding the file from backup only · the refresh token moved, the access token or a cached answer with personal data left · Keychain classes without `ThisDeviceOnly` · clearing only the new store at logout.
- **Roll out without breaking production**: keep the move-over code for as long as old versions may update. When the server **starts to rotate refresh tokens**, check first that the app stores the new one each time and that parallel requests share **one** refresh; otherwise the second request presents a used token and the server ends the session.
- **Not done until**: `[You: app owner]` the release is out. `[You: server owner]` decide whether sessions from old versions are ended; their tokens may already be in backups.
- **Was it exploited?**: one refresh token used from two devices or countries; a used refresh token presented again.
- **Prove it**: on a device: install the old version, sign in, update, start: still signed in, and the old settings file holds no token. Then sign out: both stores are empty. A backup or device transfer holds no token. Source-level: no token key is written to the settings store; the delete of the old key exists.
- **Effort / risk of breakage**: M. Breaks: background work while the phone is locked, users signed out when the move fails.

### 2. Links that act, sign in or switch the server (CWE-939, CWE-940)
- **In plain words**: a link in a mail, a web page or a QR code can open the app and tell it to do something. If a link can change the server the app talks to, the next login and the stored token go to whoever wrote the link.
- **Ask first**: do customers run their own servers, and how do they tell the app the address? Is there a list of them? No answer: only the hosts visible in the repo are accepted; everything else needs the confirmation below.
- **Root-cause fix**: `[Claude]` links may **open** screens; they do not **do** anything. A link that would change something shows a screen in the app that names what will change, and waits for the person. Never take a token or an account from a link. **Server change**: (1) accept only `https`, no user name, path or query in the address; compare with the allowlist if there is one. (2) Show the **host name** and say that this server will receive the password. (3) After the yes, **end the current session first**: cancel running requests, delete tokens, cookies and cached data, then store the new address, then show the login. (4) Bind each stored token to the server that issued it, and refuse to send it anywhere else. **An address that a link set in an older version**: do not trust it. At the first start treat an unconfirmed stored address as a proposal: go back to the standard server, sign out, and ask. Links that carry codes use verified App Links or Universal Links.
- **Fixes that look right but aren't**: a confirmation that does not show the host · asking, but keeping the session, so the old token goes to the new server · setting the address first and asking then · checking the host with `contains` or `endsWith` without the dot · the check in the link handler only, while a QR scanner or a settings screen calls the same function directly.
- **Roll out without breaking production**: customers with their own server must confirm once: tell them before the release. Printed QR codes keep working, with one more tap.
- **Not done until**: `[You: app owner]` the release is out. `[You: server owner]` for a link that could hand over sessions: end all sessions that older versions hold, after the log check.
- **Was it exploited?**: the server sees little, because the traffic went elsewhere. Look for users who vanish and come back with a new login, tokens used from data-centre addresses, and links with a foreign server in mails or chats.
- **Prove it**: on a device: open the link with a foreign server while signed in → nothing changes, the question shows the host; "No" → same server, still signed in; "Yes" → signed out, and **no request with the old token reaches the new host** (watch a test server). Start with an address stored by the old version → question, not silent use. Source-level: the function that stores the address is called only from the confirmation.
- **Effort / risk of breakage**: M. Breaks: set-up links that worked without a question.

### 3. WebView: loads foreign pages, bridge open to them (CWE-749)
- **In plain words**: the app shows web pages inside itself and gives them a "bridge", functions of the app that the page may call, often one that returns the login token. If a foreign page gets into that window, it calls the same functions.
- **Ask first**: which hosts must open inside the app, what do those pages use the bridge for, and how do they sign in? No answer: only the hosts visible in the repo; everything else opens in the system browser.
- **Root-cause fix**: `[Claude]` one function decides whether an address may load inside: `https` and a host **equal** to an allowlist entry. Use it before the first load **and** on every navigation and redirect; other addresses go to the system browser. `[Claude]` Keep the bridge small and tied to the origin: Android `addWebMessageListener` with explicit origins in place of `addJavascriptInterface`; iOS checks `frameInfo.isMainFrame` and the `securityOrigin`. **The bridge never returns a token.** `[Claude]` File access and debugging off; cancel on certificate errors. **How pages sign in without the token bridge**: the app asks the server, with its own token, for a single-use code that lives for seconds and is meant for this page; the WebView opens the page with it; the server swaps it for an `HttpOnly`, `Secure` session cookie and redirects to an address without the code. Until the server offers this, let people sign in on the page. The cookie is deleted at logout.
- **Fixes that look right but aren't**: checking only the first address · a host check on the text of the address (`startsWith("https://good.example")` fits `https://good.example.evil.example`) · removing the bridge and putting the token in the address instead · `addJavascriptInterface` after a check of the current page (frames and later pages get it too) · setting the token as a cookie for a whole parent domain.
- **Roll out without breaking production**: the web pages are used by old and new app versions at once: first let the page accept the code, then release the app, then remove the bridge call from the page (the order in fix-playbooks-code.md §75).
- **Not done until**: `[You: web team]` the pages sign in with the code. `[You: app owner]` the release is out.
- **Was it exploited?**: page addresses of foreign hosts in app analytics; tokens used outside the app.
- **Prove it**: on a device: a page on another host → opens in the browser or not at all; a redirect from an allowed page to a foreign one → the same; on a foreign page, and in a foreign frame inside an allowed page, the bridge object does not exist. The sign-in code works once and not after a minute. Source-level: unit test of the host function with the usual tricks (`@`, a suffix, upper case, another scheme).
- **Effort / risk of breakage**: M. Breaks: partner pages shown inside the app, pages that read the token from the bridge.

### 4. Exported components and content providers (CWE-926, CWE-22)
- **In plain words**: Android apps can offer parts of themselves to other apps. A part that is open by mistake lets any installed app start actions in yours or read its files.
- **Ask first**: which other apps must call this part, and are they signed with the same key? No answer: none; close it.
- **Root-cause fix**: `[Claude]` `android:exported="false"` for everything no other app needs; check the **merged** manifest, because libraries add components. Where your own apps need it: a permission with `protectionLevel="signature"`. A partner's app with another key: check the caller's package **and** signing certificate. Treat every extra as foreign input; a component that must stay open never acts on an account without asking in the app. `[Claude]` Providers: not exported, files shared one at a time with `FLAG_GRANT_READ_URI_PERMISSION`; build the path from an ID of your own, resolve it, and check that it stays inside the folder; read-only mode; bound arguments in queries. Receivers registered in code: `RECEIVER_NOT_EXPORTED`.
- **Fixes that look right but aren't**: removing the intent filter but leaving `exported="true"` · a custom permission with the level `normal` (any app gets it) · checking the package name only · `path.contains("..")` as the path check · closing the activity while a service or provider does the same thing.
- **Roll out without breaking production**: list who calls the part today (widgets, the launcher, partner apps, notifications); the start activity must stay exported.
- **Not done until**: `[You: app owner]` the release is out; partners who used the open part have the new way.
- **Was it exploited?**: hardly visible; look for actions on the server that the app's own screens never send in that order.
- **Prove it**: on a device: `adb shell am start -n <PACKAGE>/<COMPONENT>` and `adb shell content read --uri content://<AUTHORITY>/<PATH>` → denied; a path with `..%2F` → denied; sharing a file from the app still works. Source-level: a test reads the manifest and fails on every exported component that is not on a short list.
- **Effort / risk of breakage**: S–M. Breaks: partner apps and shortcuts that used the open part.

### 5. Certificate checks switched off, cleartext traffic (CWE-295, CWE-319)
- **In plain words**: the app encrypts its traffic but does not check who is at the other end, or does not encrypt at all. Anyone in the same Wi-Fi can pose as your server and read logins.
- **Ask first**: which server made somebody switch the check off (a test server, a customer with their own certificate), and who can give it a valid certificate? No answer: remove the exception; that server must be repaired.
- **Root-cause fix**: `[Claude]` **delete** the code that accepts everything (trust manager, host-name check, WebView error handler, URL-session delegate, `badCertificateCallback`): the platform's standard check is right. A private authority: ship **its** certificate and trust it for that host only (network security config; on iOS an anchor plus the full evaluation). Development exceptions live in the debug build only. `[Claude]` Cleartext off in manifest, network config and `Info.plist`; addresses in code and settings start with `https://`.
- **Fixes that look right but aren't**: `if (BuildConfig.DEBUG)` around it while the release build has debug on · accepting any certificate "for our host" · comparing only the name in the certificate · adding pinning on top of a switched-off check · fixing the main client but not the WebView, the image loader or the upload client.
- **Roll out without breaking production**: list every server the app reaches, test each certificate **before** the release (`[You: server owner]`), and renew the bad ones; after the release an invalid certificate means the app does not connect. Pinning is a separate decision, with a spare key and an end date.
- **Not done until**: `[You: server owner]` all servers present a valid chain. `[You: app owner]` the release is out. Passwords and tokens sent over the open connection count as reachable: ending sessions is the follow-up the owner decides.
- **Was it exploited?**: not visible on the server, except one account used from two places.
- **Prove it**: on a device, through a proxy with an unknown certificate: login, API, upload and WebView all **fail**; with the real server all work. Source-level: none of the accept-all names appears in release code; the network config has no cleartext and no user certificates outside `<debug-overrides>`.
- **Effort / risk of breakage**: S for the code, M with server certificates. Breaks: servers with expired or self-signed certificates.

### 6. PendingIntent and broadcasts other apps can change or read (CWE-927)
- **In plain words**: a pending intent is a signed blank order: another app may carry out an action **as your app**. If the order is changeable and names no target, the other app fills in what it likes. An open broadcast is the reverse: your app calls out data and every app can listen.
- **Root-cause fix**: `[Claude]` `FLAG_IMMUTABLE` always, with an **explicit** target (your own class) in the base intent. `FLAG_MUTABLE` only where the system has to add something (an inline reply in a notification), and then with an explicit target as well. Different orders need different request codes, or one replaces the extras of another. Put an ID in the extras, not personal data, and let the target screen check the login. Broadcasts inside the app: a direct call or `setPackage` with your own package; nothing secret in extras.
- **Fixes that look right but aren't**: setting the flag while the intent stays implicit · immutable in one place, a helper elsewhere still creates the old kind · the same request code for two people's reminders.
- **Roll out without breaking production**: orders handed out by the old version stay valid: cancel and create alarms and notifications again at the first start after the update.
- **Not done until**: `[You: app owner]` the release is out.
- **Was it exploited?**: not visible outside the phone; check that server actions started from notifications fit real notifications.
- **Prove it**: on a device: tap a notification and an inline reply: both work; `adb shell dumpsys activity intents` lists the app's pending intents, each with your own component. Source-level: every `PendingIntent.get…` call has `FLAG_IMMUTABLE` or is on a short list, and its intent names a class.
- **Effort / risk of breakage**: S. Breaks: inline replies if they are made immutable.

---

## When to stop and get a human

The table in fix-playbooks-code.md ("When to stop and get a human") applies. Typical for apps: a released version that hands over sessions (someone must decide about ending all sessions and telling users), a signing key or store account in foreign hands, and forcing people to update.
