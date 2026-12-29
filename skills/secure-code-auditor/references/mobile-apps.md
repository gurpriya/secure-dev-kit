# Mobile apps (Android, iOS, React Native, Flutter)

Load when the repo has `AndroidManifest.xml`, `Info.plist`, `*.xcodeproj`, `*.swift`, `Podfile`, `pubspec.yaml`, `react-native` or `expo` in `package.json`. Purpose: find what an attacker gets from the shipped binary, a rooted/jailbroken device, a hostile app on the same device, a hostile link, or a hostile network. To fix a finding from this file, use `fix-playbooks-mobile.md` (steps, who does what, rollout).

## Grep first

```bash
# Android: manifest, network security config, FileProvider paths, build config
rg -n -g 'AndroidManifest.xml' -e 'android:exported="true"|usesCleartextTraffic="true"|allowBackup="true"|debuggable="true"|android:scheme=|BROWSABLE|autoVerify|grantUriPermissions="true"|networkSecurityConfig|meta-data.*(?i:key|token|secret)' .   # exported components, deep links, cleartext, backup, keys in manifest
rg -n -g '*.xml' -e 'cleartextTrafficPermitted="true"|<certificates\s+src="user"|<debug-overrides|<root-path|<external-path|<pin-set' .   # NSC opt-outs, user CAs trusted, wide FileProvider roots, pin expiry
rg -n -g '*.gradle' -g '*.gradle.kts' -g 'gradle.properties' -e 'buildConfigField|resValue|minifyEnabled\s+false|isMinifyEnabled\s*=\s*false|debuggable\s+true|isDebuggable\s*=\s*true|(?i:storePassword|keyPassword)\s*=?\s*["\x27]' .   # secrets compiled into the APK, release not minified, signing passwords in VCS

# Android code: WebView, TLS overrides, storage, intents, biometrics, logs
rg -n -t kotlin -t java -e 'addJavascriptInterface|setJavaScriptEnabled\(true\)|javaScriptEnabled\s*=\s*true|setAllow(File|Content)Access|AccessFromFileURLs|setWebContentsDebuggingEnabled|onReceivedSslError|handler\.proceed\(' \
  -e 'X509TrustManager|checkServerTrusted|HostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER' -e '\.host\??\.(contains|startsWith|endsWith)\(|intent\.(data|getStringExtra)|getParcelableExtra|getQueryParameter\(' .   # JS bridges, accept-all TLS, weak host checks, intent data used as input
rg -n -t kotlin -t java -e 'getSharedPreferences\(|getDefaultSharedPreferences\(|MODE_WORLD_(READ|WRITE)ABLE|getExternal(FilesDir|StorageDirectory|CacheDir)' -e 'PendingIntent\.get\w+\(|FLAG_MUTABLE|registerReceiver\(|sendBroadcast\(' \
  -e 'onAuthenticationSucceeded|setUserAuthenticationRequired|CryptoObject' -e 'Log\.[dveiw]\(.*(?i:token|passw|secret|authorization|cookie)' -e 'FLAG_SECURE' .   # plaintext token storage, mutable pending intents, boolean-only biometrics, secrets in logcat

# Android: overlays (no hit at all in an app with payment, delete or approval screens is a finding), code loading, old task behaviour, notifications
rg -n -g '*.{xml,kt,java}' -e 'filterTouchesWhenObscured|setHideOverlayWindows|HIDE_OVERLAY_WINDOWS|PARTIALLY_OBSCURED|accessibilityDataSensitive' -e '(Dex|Path|InMemoryDex|DelegateLastDex)ClassLoader|System\.load(Library)?\(|createPackageContext\(|UnityPlayer' -e 'NotificationCompat\.Builder|setVisibility\(|setPublicVersion\(' .
rg -n -g '*.{gradle,kts,xml,toml}' -e '\bminSdk(Version)?\b|taskAffinity|allowTaskReparenting|launchMode="single(Task|Instance)' .

# iOS: plist, entitlements, code
rg -n -g '*.plist' -g '*.entitlements' -g '*.xcconfig' -e 'NSAllowsArbitraryLoads|NSExceptionAllowsInsecureHTTPLoads|NSExceptionMinimumTLSVersion|NSPinnedDomains|CFBundleURLSchemes|get-task-allow|keychain-access-groups|associated-domains|UIFileSharingEnabled|LSSupportsOpeningDocumentsInPlace|(?i:api_?key|secret|token|passw)' -A1 .   # ATS exceptions, URL schemes, debug entitlement, keys in plist
rg -n -t swift -t objc -e 'UserDefaults.*(?i:token|passw|secret|session|jwt|credential)|@AppStorage\(.*(?i:token|passw|secret|jwt)' -e '\b\w*[dD]efaults\.(set|setValue)\(.*(?i:token|passw|secret|session|jwt|credential)' -e 'kSecAttrAccessible(Always|AfterFirstUnlock\b|WhenUnlocked\b)' -e 'evaluatePolicy\(|SecAccessControlCreateWithFlags' \
  -e 'URLCredential\(trust:|credentialForTrust|allowInvalidCertificates|validatesDomainName\s*=\s*(NO|false)|DisabledTrustEvaluator|SecTrustSetExceptions' -e '(NSLog|print|os_log|debugPrint)\(.*(?i:token|passw|secret|authorization)|privacy:\s*\.public' .   # tokens outside Keychain (also through a variable such as `defaults.set(x, forKey: "refresh_token")`), migratable Keychain items, boolean biometrics, TLS trust overrides, secrets in logs
rg -n -t swift -t objc -e 'WKScriptMessageHandler|userContentController\.add|addScriptMessageHandler|evaluateJavaScript\(|loadHTMLString\(|loadFileURL\(|AccessFromFileURLs|UIWebView|isInspectable' -e 'openURLContexts|open url: URL|openURL:|continue userActivity|\.host\??\.(contains|hasPrefix|hasSuffix)\(|absoluteString\.(contains|hasPrefix)\(' \
  -e 'UIPasteboard\.general|unarchiveObject\(|unarchiveTopLevelObjectWithData|SFAuthenticationSession|prefersEphemeralWebBrowserSession' -e 'shouldAllowExtensionPointIdentifier|UNMutableNotificationContent|UNNotificationServiceExtension|hiddenPreviewsBodyPlaceholder|NSExtensionContext|suiteName:' .   # keyboards, notifications, extensions and App Groups; WKWebView bridges and file access, URL-scheme handlers, weak host checks, insecure unarchiving

# All platforms: can a link, a scanned code or a setting change the server the app talks to? (§4)
rg -n -i -t swift -t objc -t kotlin -t java -t dart -t js -t ts -g '!node_modules' -g '!*test*' -e '\b(use|set|switch|change|update|select|configure)\w*\([^)]{0,40}\b(server|host|base_?url|endpoint|environment|tenant)\w*\s*[:=,)]' -e '(queryItems|getQueryParameter|searchParams|queryParameters|values|params)\W.{0,40}["\x27](server|host|url|base_?url|endpoint|env|environment|account|token|session)["\x27]' .

# React Native / Expo
rg -n -t js -t ts -g '!node_modules' -e 'AsyncStorage\.(setItem|multiSet|mergeItem)\(' -e 'originWhitelist=\{\[\s*["\x27]\*|onMessage=|injectedJavaScript|allowFileAccess|allowUniversalAccessFromFileURLs|mixedContentMode|setSupportMultipleWindows' \
  -e 'Linking\.(getInitialURL|addEventListener)\(|useURL\(' -e 'EXPO_PUBLIC_\w*(?i:secret|key|token|passw)|from\s+["\x27](react-native-config|react-native-dotenv|@env)["\x27]' \
  -e '[cC]odePush|Updates\.(fetchUpdateAsync|reloadAsync)' -e 'console\.(log|debug|info|warn)\(.*(?i:token|passw|secret|authorization)' -e 'LocalAuthentication\.authenticateAsync|trustAllCerts|disableAllSecurity' .   # plaintext storage, WebView bridge, deep links, env values bundled, OTA updates, log leaks

# Flutter
rg -n -t dart -e 'badCertificateCallback|onBadCertificate|HttpOverrides\.global' -e '(prefs|[pP]references)\.set\w+\(.*(?i:token|passw|secret|jwt|session)|Hive\.openBox\(' -e 'JavaScriptMode\.unrestricted|addJavaScriptChannel|addJavaScriptHandler|loadHtmlString\(' \
  -e 'String\.fromEnvironment\(|dotenv\.(env|load)' -e 'LocalAuthentication\(\)|getInitialLink|uriLinkStream|getInitialUri' -e '(print|debugPrint|log)\(.*(?i:token|passw|secret|authorization)' .   # TLS override, plaintext storage, WebView channels, compiled-in env, boolean biometrics, deep links, log leaks

# Secrets shipped in the bundle (all stacks)
rg -n --hidden -g '.env*' -g 'app.json' -g 'app.config.*' -g 'eas.json' -g 'pubspec.yaml' -g 'strings.xml' -g 'google-services.json' -g 'GoogleService-Info.plist' -g '!node_modules' \
  -e '(?i)(api[_-]?key|secret|token|passw(or)?d|private[_-]?key)\w*["\x27<>]?\s*[:=>]' -e 'AIza[0-9A-Za-z_-]{35}|sk_live_|-----BEGIN' -e '^\s*-\s+\.env' .   # every hit ships to users unless it is a public, restricted key
```

Swift, Objective-C and Dart **as languages** (predicates, format strings, unsafe pointers, `Process`, raw SQL): run and read those sections of `lang-shell-sql-other.md` too.

Labels: OWASP MASVS v2 control groups (MASVS-STORAGE, -CRYPTO, -AUTH, -NETWORK, -PLATFORM, -CODE, -RESILIENCE, -PRIVACY). OWASP Mobile Top 10 2024: M1 Improper Credential Usage, M2 Inadequate Supply Chain Security, M3 Insecure Authentication/Authorization, M4 Insufficient Input/Output Validation, M5 Insecure Communication, M6 Inadequate Privacy Controls, M7 Insufficient Binary Protections, M8 Security Misconfiguration, M9 Insecure Data Storage, M10 Insufficient Cryptography. CWEs: 798 (hardcoded credentials), 312/922 (cleartext/insecure storage), 319 (cleartext transport), 295 (certificate validation), 926 (exported component), 1021 (overlay, task hijacking), 94/427 (code loaded from outside), 927 (implicit intent), 939 (URL-scheme handler authorization), 940 (channel source not verified), 749 (exposed dangerous method, JS bridge), 532 (secrets in logs), 602 (client-side enforcement), 489 (debug code left on).

Severity rule of thumb: the attacker owns the device and the binary. A finding is high when it exposes a secret that works against the backend, lets another app or a link drive an authenticated action, or lets a network attacker read or change traffic. It is **critical** when one tap on a link is enough to hand over the session or to switch the app to another server (methodology, "Fixed anchors"). "Needs root" lowers likelihood, it does not close the finding for tokens with long lifetimes.

## 1. Secrets and API keys in the app

Anything in the APK/IPA/JS bundle is public: `BuildConfig` fields, `strings.xml`, manifest `meta-data`, `Info.plist`, `.xcconfig` values, `--dart-define`, `.env` read by `react-native-config`, `EXPO_PUBLIC_*`, native `.so` strings. Obfuscation (R8, `--obfuscate`, Hermes bytecode, string XOR, NDK) raises effort by minutes, not more.

| Kind of value | Verdict | Fix |
|---|---|---|
| Server-side secret: payment secret key, cloud access key, admin/service-role key, SMTP password, signing key, LLM provider key | Finding (CWE-798, M1), usually critical. Rotate, since it has already shipped | Move the call behind your backend; the app sends the user's session token, the backend holds the secret |
| Publishable/client key meant to ship: Firebase config, Maps key, Stripe publishable key, Sentry DSN | Not a secret, but check restrictions | Restrict by package name + signing cert SHA / bundle ID and by API; enforce Firebase Security Rules and App Check; set quotas |
| OAuth `client_secret` in a mobile app | Finding: native apps are public clients | Remove; use authorization code + PKCE (§6) |
| Keystore/signing passwords, `google-services` service-account JSON, `.p12`/`.jks` in repo | Finding (secrets-management.md) | CI secret store; rotate |

Firebase/Supabase-style backends: the client key is public by design, so access control lives only in the rules/RLS policies. Read them; `allow read, write: if true` or a missing RLS policy is the real finding.

## 2. Local storage

| Pattern | Risk | Fix |
|---|---|---|
| Tokens/passwords/PII in `SharedPreferences`, `UserDefaults`/`@AppStorage`, plist files, `AsyncStorage`, Flutter `shared_preferences`, unencrypted SQLite/Realm/Hive/MMKV | Plaintext in the app sandbox: readable via backup, rooted/jailbroken device, malware with root, forensic tools (CWE-312/922, M9) | Android: Keystore-backed key (AES-GCM) wrapping the value; `EncryptedSharedPreferences` does this but the Jetpack security-crypto library is deprecated (all APIs, since 1.1.0, in favour of platform APIs and direct use of Android Keystore; DataStore + a Keystore key or Tink is a common replacement). iOS: Keychain. RN: `react-native-keychain` or `expo-secure-store`. Flutter: `flutter_secure_storage` |
| Keychain item with `kSecAttrAccessibleAlways*` (deprecated) or without `ThisDeviceOnly` | Item readable while locked, or migrates through backups to another device | `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`; `AfterFirstUnlockThisDeviceOnly` only if background access is needed; `WhenPasscodeSetThisDeviceOnly` for high value |
| Hardcoded or derived-from-constant DB encryption key (SQLCipher, Realm, Hive `HiveAesCipher`, MMKV) | Encryption with a key in the binary is plaintext | Random key generated on device, stored in Keystore/Keychain |
| Files on external/shared storage (`getExternalFilesDir`, `Documents` with `UIFileSharingEnabled`) | Other apps or the user's computer read them | Internal storage; iOS file protection `NSFileProtectionComplete` for sensitive files |
| Android `allowBackup="true"` (the default) with no rules; iOS files not excluded from iCloud/iTunes backup | Tokens and databases leave the device | Android: `android:dataExtractionRules` (12+) and `fullBackupContent` (≤11) excluding token stores, or `allowBackup="false"` (for apps targeting Android 12+, on some manufacturers' devices this stops cloud backup but not device-to-device transfer, so exclude token stores in the `<device-transfer>` rules as well). iOS: `isExcludedFromBackup` on files; `ThisDeviceOnly` Keychain classes |
| Sensitive screens visible in app switcher, screenshots, screen recording | Card numbers, OTPs, balances in snapshots | Android `window.setFlags(FLAG_SECURE, FLAG_SECURE)` on those activities; iOS cover view on `sceneWillResignActive`; `isSecureTextEntry` for secrets |
| Clipboard and keyboard cache | Other apps/keyboards read copied secrets | iOS `UIPasteboard` with `.localOnly` + expiration; Android mark clip sensitive (`ClipDescription.EXTRA_IS_SENSITIVE`, API 33+); disable autocorrect on sensitive fields |

**Old versions stored it already.** Writing new tokens safely leaves the plain copy from earlier versions on the phone. Look for code that moves the old value at the first start and deletes it (fix-playbooks-mobile.md §1).

Also check: HTTP response caches (`Cache.db`, OkHttp cache) holding authenticated responses, WebView cookies/localStorage holding sessions, and crash dumps written to disk.

## 3. Network

| Pattern | Risk | Fix |
|---|---|---|
| Android `usesCleartextTraffic="true"`, NSC `cleartextTrafficPermitted="true"`, `http://` base URLs | MITM reads/changes traffic (CWE-319, M5). Cleartext is off by default for targetSdk 28+ | Remove; if one legacy host needs it, scope it with `<domain-config>` and state why |
| NSC `<certificates src="user"/>` outside `<debug-overrides>` | Any user-installed CA (proxy, malware profile) can intercept release builds | Keep user CAs inside `<debug-overrides>` only |
| iOS `NSAllowsArbitraryLoads=true`, `NSExceptionAllowsInsecureHTTPLoads`, lowered `NSExceptionMinimumTLSVersion` | ATS disabled globally or per domain | Delete the global flag; keep narrow per-domain exceptions only with a reason; `NSAllowsLocalNetworking` for dev |
| Accept-all trust: Android empty `checkServerTrusted`, `HostnameVerifier { _, _ -> true }`, `onReceivedSslError { handler.proceed() }`; iOS `completionHandler(.useCredential, URLCredential(trust: serverTrust))` with no evaluation, AFNetworking `allowInvalidCertificates`, Alamofire `DisabledTrustEvaluator`; Flutter `badCertificateCallback = (_, _, _) => true`; RN patched OkHttp/`trustAllCerts` | TLS without authentication (CWE-295): full MITM on any Wi-Fi | Delete the override. For a private CA, bundle that CA (NSC `<trust-anchors>`, `SecTrustSetAnchorCertificates` + `SecTrustEvaluateWithError`, Dart `SecurityContext.setTrustedCertificates`). Check debug-only overrides cannot reach release (build-type source sets, `#if DEBUG`, `kReleaseMode`) |

Certificate pinning (NSC `<pin-set>`, OkHttp `CertificatePinner`, iOS `NSPinnedDomains` or TrustKit, RN/Flutter pinning plugins): stops interception by a mis-issued or user-installed CA, and slows reverse engineering. Costs: a rotated or expired pin bricks the app until users update, so pin the SPKI of an intermediate or of two keys (current + backup), set an NSC pin `expiration` deliberately, and have a tested rotation plan. Missing pinning is a hardening note (MASVS-NETWORK), low to medium for finance/health apps, not a vulnerability by itself. Broken pinning that fails open, or pins only in one HTTP client while a second client (WebView, analytics, RN `fetch` vs native) is unpinned, is worth reporting. Pinning is bypassable on a device the attacker controls; it protects users, not your API.

## 4. Deep links, intents and URL schemes

Every externally reachable entry point is attacker input: Android exported activities/services/receivers/providers and intent extras, iOS `application(_:open:options:)` / `scene(_:openURLContexts:)` / `continue userActivity`, RN `Linking`, Flutter `app_links`/router deep links.

- **Exported components (CWE-926).** `android:exported="true"`, or any `<intent-filter>` (explicit `exported` is mandatory for targetSdk 31+). Ask for each one: what can another app make it do with crafted extras? Set `exported="false"` unless needed; protect cross-app IPC with a `signature`-level permission. Context-registered receivers: `RECEIVER_NOT_EXPORTED` (required choice for targetSdk 34+).
- **Custom schemes (`myapp://`) are not owned.** Any app can register the same scheme and receive the link (OAuth codes, reset tokens). Use verified App Links (`android:autoVerify="true"` + `/.well-known/assetlinks.json`) and Universal Links (Associated Domains entitlement + `apple-app-site-association`) for anything carrying credentials. Check the association files exist and list the right package/cert/team ID.
- **Host validation by exact match.** Parse, then compare scheme and host for equality against an allowlist. `contains()`, `startsWith()`, `endsWith()`, `hasPrefix`, or regex without anchors on the URL string are bypassed by `https://good.com.evil.tld`, `https://evil.tld/?good.com`, `https://good.com@evil.tld`. Compare `host == "app.example.com"`, or `host.endsWith(".example.com")` with the leading dot.
- **Links that act.** A deep link must not perform a state change (pay, transfer, add device, change email, log in with a token from the URL) without user confirmation inside the app; it is the mobile form of CSRF (CWE-939). Navigation targets from the link go through an allowlist of routes, and route guards still check login.
- **Link to WebView.** `myapp://open?url=...` loaded into an authenticated WebView or one with a JS bridge is the most common critical chain (§5).
- **List what each link can change.** Write one line per link and parameter: what it opens, what it changes. A link that changes the **server address, account or environment** sends every later login and token to whoever wrote the link. It needs a confirmation inside the app that shows the host name, an allowlist of hosts where that is possible, and it must **end the current session first**, so that no existing token goes to the new server. Without the confirmation, one tap is enough: critical. A server address that a link set in an **earlier version** is still stored after the update: it must be asked about again, not used (fix-playbooks-mobile.md §2).
- **Intent redirection.** Taking a nested `Intent` from extras (`getParcelableExtra`) and calling `startActivity`/`sendBroadcast` on it lets another app reach non-exported components and grant-URI permissions. Build the inner intent yourself, or check its resolved component is your own.
- **Pending intents.** `FLAG_MUTABLE` with an empty or implicit base intent lets the receiving app fill in the target. Use `FLAG_IMMUTABLE` and an explicit component.
- **Implicit broadcasts and results** carrying tokens are readable by any app with a matching filter (CWE-927). Use explicit intents / `setPackage`.

- **Launch options from other apps.** Intent extras or link parameters passed on as command-line or engine options let another app name a library that the runtime then loads with your permissions (CWE-88/427). The Unity runtime did this (CVE-2025-59489, builds made with a runtime from before 2025-10-02): updating the editor is not enough, the app must be rebuilt and shipped again. Take only the extras you know, by name and type.

## 5. WebViews

| Pattern | Risk | Fix |
|---|---|---|
| Android `addJavascriptInterface` on a WebView that can load non-app content | Every frame, including third-party iframes, can call the bridge (CWE-749): token theft, native actions | Load only allowlisted https origins (enforce in `shouldOverrideUrlLoading`); prefer `WebViewCompat.addWebMessageListener` with explicit allowed origins; keep the bridge surface minimal and treat its arguments as untrusted |
| `loadUrl(intent.data...)`, URL from a deep link/push/QR into a WebView | Attacker page runs inside your app chrome with your cookies/bridge; phishing | Exact-match origin allowlist before load and on every navigation; open everything else in the system browser/Custom Tab |
| `setAllowFileAccess(true)`, `setAllowFileAccessFromFileURLs(true)`, `setAllowUniversalAccessFromFileURLs(true)`, `setAllowContentAccess` | A loaded `file://` page reads app-private files and posts them out | Leave off (file access defaults to off for targetSdk 30+); serve local assets through `WebViewAssetLoader` on an https origin |
| `onReceivedSslError` calling `proceed()`; `MIXED_CONTENT_ALWAYS_ALLOW` | MITM inside the WebView | Cancel on error; no mixed content |
| `setWebContentsDebuggingEnabled(true)` / iOS `isInspectable = true` in release | Anyone with USB access inspects the session | Debug builds only |
| iOS `WKScriptMessageHandler` that does not check the sender | Any frame can post messages to native code | Check `message.frameInfo.isMainFrame` and `securityOrigin` host/scheme; add handlers only for trusted content |
| iOS `loadFileURL(_:allowingReadAccessTo:)` with a wide directory, KVC `allowFileAccessFromFileURLs` / `allowUniversalAccessFromFileURLs`, `loadHTMLString` with user content and a privileged `baseURL` | Local file read, XSS in a privileged origin | Narrow read-access directory; `baseURL: nil` or an inert origin; escape/sanitize HTML |
| `evaluateJavaScript("fn('\(userValue)')")`, RN `injectedJavaScript` built by concatenation, Flutter `runJavaScript` with interpolation | Script injection into the page | JSON-encode arguments; pass data through message channels |
| `UIWebView` | Deprecated, no process isolation, rejected by App Store review | `WKWebView` |

**Removing a bridge that hands out the token needs a replacement**: a single-use code that the server swaps for a session cookie (fix-playbooks-mobile.md §3).

RN `react-native-webview`: `originWhitelist={['*']}`, `onMessage` handlers that trust `event.nativeEvent.data`, `allowUniversalAccessFromFileURLs`, `mixedContentMode="always"`; restrict with `originWhitelist` and `onShouldStartLoadWithRequest`. Flutter `webview_flutter`: `addJavaScriptChannel` plus a `NavigationDelegate` that allows any URL.

## 6. Auth on mobile

- **Flow.** Authorization code + PKCE (S256) as a public client, in the system browser: Android Custom Tabs, iOS `ASWebAuthenticationSession` (RFC 8252). Libraries: AppAuth, `expo-auth-session`, `flutter_appauth`. Findings: implicit flow, password grant (ROPC), a `client_secret` in the app, missing `state`, `code_challenge_method=plain`.
- **No embedded WebView login.** The app can read the credentials and cookies, users cannot see the URL, SSO and passkeys do not work, and many IdPs block it.
- **Redirect URI.** Prefer a verified https App Link / Universal Link. A custom-scheme redirect can be claimed by another app; PKCE is what makes a stolen code useless, so it is mandatory.
- **Token storage.** Access token in memory where practical; refresh token in Keystore/Keychain-backed storage (§2), never in `AsyncStorage`/`SharedPreferences`/`UserDefaults`. Server side: short access-token lifetime, refresh-token rotation with reuse detection, revocation on logout and password change (authn-sessions-tokens.md). When the server starts to rotate, the app must store the **new** refresh token after every refresh, and parallel requests must share **one** refresh call; check both in each app before the server change ships.
- **Biometric gating done right.** `BiometricPrompt` success callbacks, `LAContext.evaluatePolicy`, RN `LocalAuthentication.authenticateAsync`, Flutter `local_auth` return a boolean. On a hooked or patched app the boolean is flipped (Frida/objection one-liner). Bind the secret to the check instead: Android Keystore key with `setUserAuthenticationRequired(true)` and `setInvalidatedByBiometricEnrollment(true)`, used through `BiometricPrompt.CryptoObject`; iOS Keychain item with `SecAccessControlCreateWithFlags(..., .biometryCurrentSet, ...)`, so the OS releases the token only after the user authenticates. For step-up on sensitive server actions, sign a server challenge with a Keystore/Secure Enclave key and verify on the server.
- **Local PIN/passcode** checked only in app code with an unbounded retry count is bypassable; derive a key from it (or gate a Keystore/Keychain item) and enforce attempt limits server-side where the PIN protects server actions.
- **Logout** must clear Keystore/Keychain items, WebView cookies and caches, and revoke the refresh token server-side. iOS Keychain items survive app uninstall; clear on first launch after install.
- **Push and SMS.** No secrets or full PII in push payloads; notifications with personal data hide it on the lock screen (Android `VISIBILITY_PRIVATE` plus `setPublicVersion(...)`, iOS `hiddenPreviewsBodyPlaceholder` on the category); OTP auto-read must verify the sender/format (Android SMS Retriever / User Consent API).

## 7. Platform config

| Item | What to check |
|---|---|
| Android `debuggable="true"`, `isDebuggable = true` in a release build type | Attach debugger, `run-as` reads app data (CWE-489). Must be false for release |
| `allowBackup`, `dataExtractionRules`, `fullBackupContent` | §2 |
| Exported `<provider>` | `exported="false"`, or read/write permissions; `openFile` must canonicalize and confine paths (CWE-22); queries built by concatenating `selection` are SQLi |
| `FileProvider` paths XML | `<root-path>`, or `<external-path path="."/>`, shares the whole filesystem/storage. Declare the narrowest directory; grant per-URI with `FLAG_GRANT_READ_URI_PERMISSION`, not `grantUriPermission` to wide packages |
| Receiving shared files | The `_display_name` from another app's provider is attacker-controlled; using it as a local filename overwrites app files (path traversal). Generate your own filename |
| Permissions | Requested dangerous permissions match features; custom permissions use `protectionLevel="signature"` |
| Tapjacking and overlays | See "Overlays" below the table |
| Code loaded at run time | `System.loadLibrary("fixed")` is fine. `System.load(path)`, `DexClassLoader`, `createPackageContext(..., CONTEXT_INCLUDE_CODE)`: trace the path. If another app can write or choose it, that app's code runs with your permissions (CWE-94/427). Ship code inside the app; if it must be loaded, keep it in internal storage and verify a signature against a built-in key first |
| Task hijacking ("StrandHogg") | On Android 10 and older a hostile app can put its own screen into your app's task, so the user sees a fake login when opening your app. Fix: `minSdk` 30. Below that `taskAffinity=""` and no `allowTaskReparenting="true"` help only against the first version of the attack |
| Keyboards, accessibility, app extensions | Third-party keyboards read what is typed: iOS `shouldAllowExtensionPointIdentifier` returns false for `.keyboard` in high-risk apps. Android 14+: `accessibilityDataSensitive` on codes and balances. An extension or widget checks the session itself, does not trust the shared App Group folder, and shows no personal data on the lock screen |
| Release hardening | R8/minify on, no test/dev activities or debug menus, no `http://10.0.2.2`/staging endpoints, logging stripped |
| iOS entitlements | `get-task-allow` false in distribution; `keychain-access-groups` and App Groups shared only with apps that need them; `aps-environment` production; associated domains correct; no `?mode=developer` on associated domains in release |
| iOS `Info.plist` | ATS (§3); `CFBundleURLTypes` schemes all handled safely (§4); `UIFileSharingEnabled`/`LSSupportsOpeningDocumentsInPlace` expose `Documents`; each `NS*UsageDescription` is present, truthful and matches real use (MASVS-PRIVACY, M6) |
| iOS privacy manifest | `PrivacyInfo.xcprivacy` declares collected data and required-reason APIs for the app and bundled SDKs (verify current App Store requirements) |
| iOS data protection | Default file protection class is adequate (`NSFileProtectionComplete` for sensitive files); `NSKeyedUnarchiver` uses `requiringSecureCoding: true` with explicit classes |

**Overlays (CWE-1021).** A hostile app on the same phone tricks the user into tapping your button: it covers the button, or it covers everything **except** the button so that the text reads differently, or it opens your screen with an almost invisible animation. Since Android 12 the system blocks taps through full overlays from other apps, except layers under 0.8 opacity in system-alert windows and window animations. **Partial covering has no protection by default.** On screens that pay, delete, grant rights or approve a login:
- `android:filterTouchesWhenObscured="true"` in the layout; on Android 14+ this also hides the view from accessibility services that are not assistive tools.
- `window.setHideOverlayWindows(true)` (Android 12+, permission `HIDE_OVERLAY_WINDOWS`).
- Ignore touches with `FLAG_WINDOW_IS_PARTIALLY_OBSCURED` (this can annoy users of harmless floating apps: limit it to these screens).
- Do not export these activities. No high-value action with one tap: biometric or typed value, and the server checks it.

## 8. Logging and analytics leakage

- `Log.d`/`println`, `NSLog`/`print`/`os_log` with `%{public}` or `privacy: .public`, `console.log`, Dart `print`/`debugPrint` with tokens, passwords, OTPs, full request/response bodies, PII (CWE-532). Release builds still log: Android logcat is readable over ADB and by privileged apps, iOS unified logs by anyone with the device and a Mac, RN `console.log` runs in release unless stripped (`babel-plugin-transform-remove-console`).
- HTTP logging interceptors (OkHttp `HttpLoggingInterceptor` at `BODY`, Alamofire event monitors, Dio `LogInterceptor`) enabled outside debug.
- Crash reporters and analytics (Sentry, Crashlytics, Firebase Analytics, Mixpanel, session replay SDKs): breadcrumbs, URLs with tokens in query strings, screen recordings of sensitive screens, user identifiers sent before consent. Scrub in `beforeSend`-style hooks; mask sensitive views in replay; no tokens in URLs.
- Fix by removing the data from the call, not by lowering the log level. Keep a redacting logger wrapper as the only logging path.

## 9. React Native and Flutter specifics

- **The JS bundle is readable.** `index.android.bundle` / `main.jsbundle` is plain or minified JS; Hermes bytecode decompiles with public tools. All business logic, endpoints, feature flags and strings in JS are public. Flutter AOT snapshots (`libapp.so`) keep string constants; `--obfuscate --split-debug-info` renames symbols only.
- **Env files are bundled.** `react-native-config`, `react-native-dotenv`, Expo `EXPO_PUBLIC_*` and `extra` in `app.json`/`app.config.js`, Flutter `--dart-define`, and `flutter_dotenv` with `.env` listed under `assets:` in `pubspec.yaml` all end up in the binary. Same verdict table as §1.
- **Storage.** RN: `AsyncStorage` is plaintext; use `react-native-keychain` (set `accessible` to a `*_THIS_DEVICE_ONLY` class, `accessControl` for biometric binding) or `expo-secure-store` (`requireAuthentication` for biometric binding). MMKV encryption only helps if its key comes from the Keychain/Keystore. Redux-persist/Zustand-persist/React Query persisters often write whole auth state to AsyncStorage. Flutter: `flutter_secure_storage` for secrets (check Android/iOS options for backup and accessibility; defaults changed across major versions: v10 moved Android off Jetpack `encryptedSharedPreferences` to RSA-OAEP key wrapping with AES-GCM and migrates old data automatically; the iOS default accessibility is `unlocked`); `shared_preferences` and default Hive boxes are plaintext.
- **Network.** RN `fetch` uses the native stack, so NSC/ATS apply; a pinning library covers only the client it wraps. Dart `HttpClient` does its own TLS: look for `badCertificateCallback`, `HttpOverrides.global`, Dio `onBadCertificate`. Pinning in Flutter must be done in Dart (`SecurityContext` or a plugin).
- **Native bridges.** RN Native Modules / TurboModules and Flutter `MethodChannel` handlers are an input boundary when a WebView or deep link can reach them; validate arguments on the native side.
- **Deep links.** RN `Linking.getInitialURL()`/`addEventListener('url')` and React Navigation `linking` config, Flutter `app_links`/`go_router`: every mapped route is reachable from a link; guards must run for linked routes and params are untrusted (§4).
- **Over-the-air updates (CodePush-style services, Expo EAS Update, Shorebird).** An OTA channel is remote code execution into every install. Check: deployment keys/tokens not in the repo, who can publish to the production channel (MFA, CI-only), update code signing enabled where the service supports it, updates fetched over https only, rollback plan. App Center, with its hosted CodePush, was retired on March 31, 2025; Microsoft published a self-hosted `code-push-server`, and a self-hosted update server is yours to secure.
- **Dev leftovers.** Dev menu/Flipper/`__DEV__` branches, Flutter debug banners or `kDebugMode` backdoors, Storybook screens, staging endpoint switchers reachable in release.

## 10. Third-party SDKs and supply chain

- SDKs run with the app's full permissions and data access. Inventory them (Gradle, `Podfile.lock`, `Package.resolved`, `package.json`, `pubspec.lock`); question each ad/analytics/attribution SDK: what it collects, where it sends it, whether it loads remote code or config.
- Lockfiles committed and used in CI (`npm ci`, `pod install --deployment`, Gradle dependency verification/locking, `flutter pub get --enforce-lockfile`). No dependencies from Git branches, unknown Maven repos, `jcenter()`, or `http://` repositories. Repository order and content filters in Gradle prevent dependency confusion for internal group IDs.
- RN/Flutter plugins carry native code plus install scripts; abandoned plugins are common. Check maintenance and advisories (`npm audit`, `osv-scanner`, GitHub advisories).
- Signing and release: keystores, `.p12`, provisioning profiles, App Store Connect API keys, Play service-account JSON, `fastlane` `.env`/`Appfile` credentials out of the repo; CI secrets not exposed to fork PRs (supply-chain-and-cicd.md).
- Prebuilt `.aar`/`.xcframework`/`.so` checked into the repo: record origin and version; scan them.

## 11. What the backend must never trust from the app

- **Every client check is advisory** (CWE-602). Price, role, `isPremium`, feature flags, purchase state, step ordering, input validation, rate limits enforced only in the app are bypassed with a proxy or a patched build. Each one needs the same check on the server (access-control-and-apis.md). In-app purchases: verify receipts/purchase tokens server-side with Apple/Google.
- **The API is public.** Hidden endpoints, "internal" admin routes, and undocumented parameters are found from the bundle in minutes. An app-embedded API key or custom `User-Agent`/header is not authentication.
- **Device identifiers and client-reported facts** (device ID, GPS location, app version, "biometric passed", root status) are attacker-controlled.
- **Root/jailbreak/emulator/hook detection** is bypassable client code. Useful as friction and telemetry (MASVS-RESILIENCE), never as the control that makes an action safe. Absence is a note for high-risk apps, not a vulnerability.
- **Attestation (Play Integrity API, Apple App Attest/DeviceCheck) is a signal.** Verify the verdict on the server, bind it to a server nonce and the request, handle unavailable/failed verdicts explicitly, and use it to raise friction or risk score. It does not replace user authentication or authorization.
- **Certificate pinning does not hide the API** from the device owner.

## Vulnerable vs fixed

**Deep link host check + WebView bridge (Android)**: a web page links `myapp://open?url=https://example.com.evil.tld/` and its script calls the bridge.
```kotlin
// Vulnerable
val url = intent.data?.getQueryParameter("url") ?: return
if (url.startsWith("https://example.com")) { web.addJavascriptInterface(Bridge(session), "app"); web.loadUrl(url) }
// Fixed
val u = Uri.parse(url)
if (u.scheme == "https" && u.host in setOf("app.example.com")) web.loadUrl(u.toString())
else startActivity(Intent(Intent.ACTION_VIEW, u).addCategory(Intent.CATEGORY_BROWSABLE))   // or refuse
// same allowlist in WebViewClient.shouldOverrideUrlLoading; bridge via addWebMessageListener(web, "app", setOf("https://app.example.com"), listener)
```

**Token storage (React Native)**: a backup or rooted device yields a long-lived refresh token.
```js
// Vulnerable
await AsyncStorage.setItem('refreshToken', token);
// Fixed
import * as Keychain from 'react-native-keychain';
await Keychain.setGenericPassword('refresh', token, { service: 'auth', accessible: Keychain.ACCESSIBLE.WHEN_UNLOCKED_THIS_DEVICE_ONLY });
```

**TLS trust override (iOS and Flutter)**: any network attacker presents a self-signed certificate and reads the session.
```swift
// Vulnerable
func urlSession(_ s: URLSession, didReceive c: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
    completionHandler(.useCredential, URLCredential(trust: c.protectionSpace.serverTrust!))
}
// Fixed: delete the delegate method (default evaluation), or for pinning evaluate first and fail closed
guard let t = c.protectionSpace.serverTrust, SecTrustEvaluateWithError(t, nil), pinMatches(t) else { return completionHandler(.cancelAuthenticationChallenge, nil) }
completionHandler(.useCredential, URLCredential(trust: t))
```
```dart
// Vulnerable
HttpClient()..badCertificateCallback = (cert, host, port) => true;
// Fixed: remove it; for a private CA: SecurityContext(withTrustedRoots: false)..setTrustedCertificatesBytes(caPem)
```

**Biometric gate (Android)**: hooking `onAuthenticationSucceeded` opens the vault without a fingerprint.
```kotlin
// Vulnerable: boolean result guards a plaintext token
override fun onAuthenticationSucceeded(r: BiometricPrompt.AuthenticationResult) { useToken(prefs.getString("refresh", null)) }
// Fixed: the key cannot be used without user authentication; the token is stored encrypted under it
val spec = KeyGenParameterSpec.Builder("vault", KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
    .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
    .setUserAuthenticationRequired(true).setInvalidatedByBiometricEnrollment(true).build()
// cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv)); prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
override fun onAuthenticationSucceeded(r: BiometricPrompt.AuthenticationResult) { useToken(r.cryptoObject!!.cipher!!.doFinal(encToken)) }
```

**Biometric-bound Keychain item (iOS)**: replaces `evaluatePolicy` + `UserDefaults`.
```swift
let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, nil)!
let add: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "auth",
    kSecAttrAccount as String: "refresh", kSecValueData as String: tokenData, kSecAttrAccessControl as String: ac]
SecItemAdd(add as CFDictionary, nil)      // SecItemCopyMatching later triggers the system prompt; no boolean to flip
```

**Secret in the app (any stack)**: `strings`/apkleaks on the binary yields the provider key; attacker bills your account or reads all data.
```kotlin
// Vulnerable
buildConfigField("String", "PAYMENTS_SECRET_KEY", "\"sk_live_...\"")      // build.gradle.kts; same for .env + react-native-config, --dart-define, Info.plist
// Fixed: app calls your backend with the user session; backend holds the secret and authorizes per user
api.post("/v1/payments/intents", body, bearer = session.accessToken)
```

**Exported component + mutable PendingIntent (Android)**
```xml
<!-- Vulnerable --> <activity android:name=".TransferActivity" android:exported="true"/>
<!-- Fixed -->      <activity android:name=".TransferActivity" android:exported="false"/>
```
```kotlin
PendingIntent.getActivity(ctx, 0, Intent(ctx, InboxActivity::class.java), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)   // explicit + immutable
```

## Tools

```bash
mobsfscan .                                   # MobSF static rules for Android/iOS source (semgrep-based)
semgrep --config p/kotlin --config p/java --config p/swift --config p/javascript --config p/secrets .   # verify ruleset names against the registry
gitleaks detect --source . ; trufflehog filesystem .
./gradlew lint                                # Android Lint security checks (ExportedContentProvider, SetJavaScriptEnabled, UnsafeIntentLaunch, ...)
apkleaks -f app-release.apk                   # secrets and endpoints in the built APK
jadx -d out app-release.apk ; apktool d app-release.apk   # confirm what actually ships: merged manifest, strings, NSC
codesign -d --entitlements :- Payload/App.app ; plutil -p Payload/App.app/Info.plist   # shipped entitlements and ATS (macOS)
strings Payload/App.app/main.jsbundle | rg -i 'key|secret|token' -   # same for index.android.bundle, libapp.so
osv-scanner -r . ; npm audit ; flutter pub outdated
```
MobSF (full app, static + dynamic) for built artifacts. Dynamic checks when a device/emulator is available: mitmproxy or Burp for traffic, Frida/objection for storage, pinning and biometric bypass tests, drozer for Android IPC. Reference: OWASP MASTG test cases map one-to-one to MASVS controls. Always check the merged manifest (`./gradlew :app:processReleaseMainManifest`, or the APK) because libraries add exported components and permissions.

## Fix verification

No toolchain or device here: write the source-level test (manifest, plist, source file), keep the finding `fix_pending` (findings-lifecycle.md, "Which run counts as proof"), and name the matching device check from this list as a closing action.

- Deep links: instrumented test (Espresso / XCUITest / Detox / `integration_test`) opens `https://app.example.com.evil.tld/`, `https://evil.tld/?app.example.com`, `https://app.example.com@evil.tld/`, `javascript:`, `file://`; each is refused. A link to a state-changing route shows a confirmation and does nothing when logged out. A link that names another server changes nothing until the user confirms the host shown, and the old session is gone afterwards (assert that no request with the old token reaches the new host). Manual: `adb shell am start -a android.intent.action.VIEW -d '<url>'`, `xcrun simctl openurl booted '<url>'`.
- Exported components: unit test parses the merged manifest and fails on any `exported="true"` not in an allowlist; `adb shell am start -n pkg/.TransferActivity` from the shell is denied.
- Overlays: a small test app draws over everything except the confirm button; the tap does nothing. Code loading: start the entry activity with unknown extras (`adb shell am start -n pkg/.Main --es x y`); nothing changes.
- WebView: test page on a non-allowlisted origin gets no bridge object (`typeof window.app === 'undefined'`) and navigation to it is blocked.
- Storage: after login, test reads `shared_prefs/*.xml`, `Library/Preferences/*.plist`, the AsyncStorage DB, and app documents; no token/password pattern appears. Keychain query asserts the item's accessibility class. `adb backup`/device transfer contains no token store.
- Network: app run through an intercepting proxy with an untrusted CA makes zero successful API calls; with pinning, also with a user-trusted CA. CI check: merged manifest and `Info.plist` contain no cleartext/ATS-wide exceptions; release build has no accept-all `TrustManager` (grep in CI).
- Biometric: with the success callback hooked (Frida) and no real biometric, the token stays undecryptable; enrolling a new fingerprint invalidates the key.
- Secrets: CI runs gitleaks on the repo and apkleaks/`strings` on the release artifact; rotated keys are confirmed dead with a live call returning 401.
- Logs: run the login and payment flows on a release build; `adb logcat` / Console.app output matches no token/PII pattern.
- Backend: replay API calls with modified price/role/user ID and without the attestation header; server rejects (403/400). These tests live in the backend suite.

## Checklist

- [ ] No server-side secret in the binary, bundle, env files, plist, manifest or Gradle; shipped keys are restricted and rules/RLS reviewed
- [ ] Tokens and credentials only in Keystore/Keychain-backed storage with `ThisDeviceOnly`-style protection; excluded from backups
- [ ] Sensitive screens protected from screenshots/app-switcher; clipboard and logs carry no secrets
- [ ] No cleartext traffic; no ATS/NSC broad exceptions; no trust-all code in any HTTP client or WebView; pinning (if used) has backup pins and a rotation plan
- [ ] Every exported component, URL scheme, App/Universal Link handler validates input, matches hosts exactly, and never performs a sensitive action without in-app confirmation; no link changes server, account or environment without showing the host and ending the session
- [ ] Payment, delete and approval screens are protected against overlays, partial ones included; no code or engine option comes from another app; `minSdk` 30 or the reason why not
- [ ] Notifications, widgets and extensions show no personal data on the lock screen
- [ ] WebViews load only allowlisted https origins; bridges origin-checked; file access off; debugging off in release
- [ ] OAuth code + PKCE in the system browser; no client secret, no embedded WebView login; refresh tokens rotated and revocable
- [ ] Biometric/PIN gates release a Keystore/Keychain-bound secret rather than a boolean
- [ ] Release build: not debuggable, minified, `get-task-allow` false, backups ruled, FileProvider paths narrow, pending intents immutable, privacy strings/manifest accurate
- [ ] OTA update channel is access-controlled and signed; SDK inventory reviewed; lockfiles enforced
- [ ] Every client-side check has a server-side twin; root detection and attestation are treated as signals only
