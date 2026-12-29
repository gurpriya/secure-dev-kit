# Shell, PowerShell, SQL files, Swift/Objective-C, Dart, Elixir/Erlang, Scala, Perl, Lua

Load when the repo has `*.sh`/`*.bash`/`*.ps1` scripts, `*.sql` migrations or stored procedures, `*.swift`/`*.m`, `*.dart`, `*.ex`/`*.exs`/`*.erl`, `*.scala`, `*.pl`/`*.pm`/`*.cgi`, or `*.lua`. Run only the lines for the languages that are there and read only their sections. App settings and platform rules for Swift and Dart apps are in `mobile-apps.md`; shell steps inside CI files in `supply-chain-and-cicd.md`.

These sections are short: sinks, exploit, fix. Everything that does not depend on the language (login, access control, SSRF, uploads) comes from the topic references. A web server in one of these languages gets the same route table and access checks as any other.

## Grep first

```bash
# Shell: eval, numbers as code, unquoted values, temp files, download-and-run
rg -n -g '*.{sh,bash,zsh,ksh}' -e '\beval\b|\b(ba|z|k)?sh\s+-c\b|\bsource\s+["$]|^\s*\.\s+["$]' -e '\[\[[^\]]*\s-(eq|ne|lt|le|gt|ge)\s' -e '\(\(.*[A-Za-z_]|\blet\s|\b(declare|typeset|local)\s+-i' \
  -e '\b(curl|wget)\b.*\|\s*(sudo\s+)?(ba|z)?sh\b' -e '>\s*/tmp/|=["\x27]?/tmp/|\bmktemp\s+-u' -e '\b(rm|mv|cp|chown|chmod|tar|find|git|ssh|scp|rsync|curl)\b[^#"]*\s\$\{?\w' -e 'xargs\s+(-I\s*\S+\s+)?(ba)?sh|find\b.*-exec\s+(ba)?sh' -e 'curl\b.*\s(-k|--insecure)\b|StrictHostKeyChecking[= ]no|set\s+-x|chmod\s+(-R\s+)?(0?777|a\+w)' .
rg -l -e '^#!.*\b(ba|z|k|da)?sh\b' -g '!*.{sh,bash,zsh,ksh}' .   # shell scripts without an extension: read these too

# PowerShell
rg -n -i -g '*.{ps1,psm1,psd1}' -e 'Invoke-Expression|\biex\b|\[scriptblock\]::Create|InvokeScript|Add-Type|DownloadString|-EncodedCommand|cmd(\.exe)?\s+/c|Start-Process\b.*-ArgumentList\s+["$]' \
  -e 'ConvertTo-SecureString.*-AsPlainText|ServerCertificateValidationCallback|-SkipCertificateCheck|Import-Clixml|-ExecutionPolicy\s+Bypass|Set-ExecutionPolicy' .

# SQL files and stored procedures
rg -n -i -g '*.{sql,pls,pkb,pks,prc,ddl,psql}' -e 'SECURITY\s+DEFINER|EXECUTE\s+AS\s+(OWNER|SELF|\x27)|AUTHID\s+DEFINER|SQL\s+SECURITY\s+DEFINER|search_path' \
  -e '\bEXECUTE\s+(IMMEDIATE\s+)?[^;]*(\|\||format\s*\(|concat\s*\()|\bEXEC(UTE)?\s*\(\s*(@|N?\x27)|sp_executesql|DBMS_SQL|\bPREPARE\s+\w+\s+FROM' \
  -e 'xp_cmdshell|COPY\s+.*PROGRAM|LOAD_FILE\s*\(|INTO\s+(OUT|DUMP)FILE|GRANT\s+.*\b(PUBLIC|ALL)\b|DISABLE\s+ROW\s+LEVEL|IDENTIFIED\s+BY|PASSWORD\s+\x27' .

# Swift and Objective-C as languages
rg -n -g '*.{swift,m,mm}' -e 'NSPredicate\(format:\s*("[^"]*\\\(|[a-z]\w*\s*[,)])|predicateWithFormat:\s*[^@\s]' -e '(NSLog|stringWithFormat:|String\(format:)\s*\(?\s*[a-z]\w*\s*[,)\]]' \
  -e 'Unsafe(Mutable)?(Raw)?(Buffer)?Pointer|unsafeBitCast|withUnsafe\w*|assumingMemoryBound|unowned\(unsafe\)|\.unsafelyUnwrapped' -e 'try!|\bas!' -e '\bProcess\(\)|NSTask|NSAppleScript|\bdlopen\(' -e 'sqlite3_(exec|prepare\w*)\([^)]*\\\(|\.raw\(\s*"[^"]*\\\(|unsafeRaw' .

# Dart
rg -n -g '*.dart' -e 'Process\.(run|start|runSync)\(|runInShell:\s*true' -e 'dart:ffi|DynamicLibrary\.(open|process)' -e 'raw(Query|Insert|Update|Delete)\([^)]*\$' -e 'badCertificateCallback' -e '\.host\.(contains|startsWith|endsWith)\(|File\(\s*["\x27][^"\x27]*\$' .

# Elixir and Erlang
rg -n -g '*.{ex,exs,erl,hrl,heex,eex,leex}' -e 'String\.to_atom|List\.to_atom|(binary|list)_to_atom|Module\.concat|keys:\s*:atoms\b|:"[^"]*#\{' -e 'binary_to_term|Plug\.Crypto\.non_executable|Code\.(eval_|compile_)|EEx\.eval_|erl_eval' \
  -e ':os\.cmd|\bos:cmd|System\.shell|Port\.open|open_port' -e '\braw\(|Phoenix\.HTML\.raw|fragment\(\s*[^"\s]|(Repo|SQL)\.query!?\([^)]*(#\{|<>)' -e 'verify_none|check_origin:\s*false|-setcookie' .

# Scala (run the Java block of lang-java-kotlin.md on these files too)
rg -n -g '*.{scala,sc,sbt,conf}' -e '#\$\w|#\$\{' -e '\bHtml\(|Unparsed\(' -e 'import\s+(scala\.)?sys\.process|\bProcess\(\s*(s"|"[^"]*"\s*\+)|(\bs"[^"]*"|\w)\s*\.?\s*!!' -e 'allow-java-serialization\s*=\s*on|ObjectInputStream' -e 'ToolBox|csrf.*disable|nocsrf' .
rg -n -g '*.scala.html' -e '@Html\(' .

# Perl
rg -n -g '*.{pl,pm,cgi,t}' -e '\bopen\s*\(?\s*[^,;]+,\s*[^,;]+\)?\s*(;|\bor\b|\|\|)' -e 'Storable|\bthaw\b|\beval\s*\(?\s*["$]|\bqx\b|`[^`]*[\$@]|\b(system|exec)\s*\(?\s*"[^"]*[\$@]' -e '->(do|prepare|select\w*)\(\s*"[^"]*\$|SSL_VERIFY_NONE|verify_hostname\s*=>\s*0|/\$\w+/e{2}' .

# Lua, and Lua sent to Redis from other languages
rg -n -g '*.lua' -e '\bloadstring\b|\bload\s*\(|\bdofile\b|os\.execute|io\.popen|ngx\.(say|print)\(.*(ngx\.var|get_uri_args)|\.\.\s*ngx\.var|ngx\.quote_sql_str' .
rg -n -g '*.{js,ts,py,rb,php,go,java}' -e '\.(eval|Eval)\(\s*(ctx,\s*)?(f["\x27]|[`"\x27][^)]*(\$\{|["\x27]\s*\+|#\{|\s%\s))' .
rg -n -g '*.{sh,bash}' -g '*Dockerfile*' -g '*cron*' -e '\b(tar|chown|chmod|rsync|zip|scp)\s[^|;&#\n]*\s\*(\s|$)' -e '\b(curl|wget)\b[^#\n]*\|\s*(sudo\s+)?(tar|bash|sh|python3?)\b' -e '\b(curl|wget)\b[^#\n]*http://' -e '^\s*\w*(URL|HOST|BASE)\w*=["\x27]?http://' .   # a bare * turns file names into options; downloads that are unpacked or run unchecked, or fetched without TLS
rg -n -U -i -g '*.sql' -e '\bformat\s*\([^;]*?%s' -e '\bexecute\b[^;]*?\|\|' .   # plpgsql text built from values, also over several lines: %s inserts as is, %I quotes a name, %L quotes a value
rg -n -i -g '*.sql' -e 'create (or replace )?function|security definer|set search_path|revoke\s[^;]*from public' .   # every definer function: fixed search_path, `revoke ... from public`, and a check of the caller inside?
```

## Shell scripts (CWE-78, CWE-88, CWE-367)

For each hit find out where the variable comes from: request field, file name, branch name, environment value, output of another program.

| Pattern | How it is exploited | Fix |
|---|---|---|
| `eval "$x"`, `sh -c "cmd $x"`, `ssh host "cmd $x"` | The text is read a second time as code: `x='a; id'` | Command as an array: `cmd=(tool --in "$f"); "${cmd[@]}"`. With `sh -c`: fixed text, values as arguments: `sh -c 'tool -- "$1"' _ "$x"` |
| **Number as code (Bash):** `[[ "$n" -gt 5 ]]`, `(( n > 5 ))`, `let`, `declare -i`, `${arr[$n]}` | Bash works out the value as arithmetic, and an array index inside it may hold a command substitution, which runs. **Quotes and a length check do not help.** This gave code execution without login in Ivanti EPMM in 2026 (CVE-2026-1281, CVE-2026-1340) | First a text test: `[[ $n =~ ^[0-9]+$ ]] \|\| exit 1`, then `10#$n`. The plain `[ "$n" -gt 5 ]` prints an error instead of running the text |
| `rm -rf $dir/*`, `cp $f /x` without quotes | Spaces and `*` split into more arguments; empty `$dir` gives `rm -rf /*` | Quote every use; `"${dir:?}"/*`; `set -euo pipefail` |
| `git checkout "$b"`, `tar czf x *`, `curl "$u"` | A value or file name that starts with `-` is an option | `--` before user values where the tool knows it, else refuse a leading `-`; `./*` instead of `*` |
| `find ... -exec sh -c "x {}"`, `xargs sh -c` | A file name becomes code | `-exec sh -c 'x "$1"' _ {} \;`; `find -print0 \| xargs -0` |
| `> /tmp/app.$$`, `mktemp -u` | Another user creates the name or a link first | `d=$(mktemp -d) && trap 'rm -rf "$d"' EXIT` |
| `curl ... \| sh`, download without check | Whoever controls the server or the path runs code | Fixed version, checksum or signature from another source, then run |
| Script started by root (cron, `sudo`, installer) | `PATH`, `LD_*`, `IFS`, or a script or folder that others can change | Fixed `PATH` in line 2, absolute paths, `sudo` without `SETENV` or wildcards in arguments; script and folders owned by root |
| Secrets as arguments, `set -x` | Visible in `ps`, logs, CI output | stdin, a file descriptor or a 0600 file; no `set -x` around secrets |

Tools: `shellcheck $(git ls-files '*.sh')`, also for scripts without extension. A clean ShellCheck run says nothing about the arithmetic case. **Test:** run the script with the values `-x`, `a b`, `*`, an empty string, and `a[$(touch marker)]` for each number; the file `marker` must not appear.

## PowerShell (CWE-78, CWE-94)

| Pattern | How it is exploited | Fix |
|---|---|---|
| `Invoke-Expression "... $x"`, `[scriptblock]::Create($x)`, `powershell -Command "... $x"` | The value closes the command and adds its own | Call the command directly: `& $exe @args`, `Get-Process -Id $x`. Types on parameters (`[int]`), `[ValidateSet()]`, `[ValidatePattern('\A[a-z0-9-]+\z')]`. Last resort: single quotes with `[System.Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($x)` |
| `cmd /c "... $x"`, `Start-Process -ArgumentList "... $x"` | Added commands or options | Array of arguments, no `cmd` |
| `iex (New-Object Net.WebClient).DownloadString(...)` | Whoever answers runs code | Download, check signature or hash, then run |
| `ConvertTo-SecureString 'x' -AsPlainText` | The secret is in the script | Vault or SecretManagement module; a managed identity |
| `ServerCertificateValidationCallback = { $true }`, `-SkipCertificateCheck` | Network attacker reads and changes the traffic | Remove; install the private CA |

`Set-ExecutionPolicy` is not a protection against an attacker. Tools: `Invoke-ScriptAnalyzer -Recurse`, plus the InjectionHunter rules. **Test:** pass `1; Write-Output INJECTED` and `a'; Write-Output INJECTED; '`.

## SQL files and stored procedures (CWE-89, CWE-250, CWE-426)

| Pattern | How it is exploited | Fix |
|---|---|---|
| Dynamic SQL inside a procedure: `EXECUTE 'SELECT ... ' \|\| x`, `EXEC(@sql)`, `EXECUTE IMMEDIATE`, MySQL `PREPARE s FROM @sql` | Injection, although the app itself binds its parameters | Values: `EXECUTE ... USING x`, `sp_executesql @sql, N'@x int', @x`, `EXECUTE IMMEDIATE ... USING`. Names: `format('%I', n)`, `QUOTENAME(@n)`, `DBMS_ASSERT`, or a fixed list. `format('%s')` protects nothing |
| PostgreSQL `SECURITY DEFINER` without `SET search_path` | The function runs with its owner's rights. A normal user creates a table or function with the same name in a schema that is searched earlier, and the owner's rights use it | `SET search_path = trusted_schema, pg_temp`: only schemas that users cannot write to, `pg_temp` **last** (left out, it is searched first). Schema-qualified names |
| The same functions, open to all | PostgreSQL gives EXECUTE to PUBLIC on every new function | `REVOKE ALL ON FUNCTION ... FROM PUBLIC` in the same transaction as the `CREATE`, then `GRANT` to one role; check the caller's rights inside |
| SQL Server `WITH EXECUTE AS OWNER`, Oracle `AUTHID DEFINER` (the default), MySQL `SQL SECURITY DEFINER` (the default) | The caller acts with the owner's rights | Caller's rights (`AUTHID CURRENT_USER`, `SQL SECURITY INVOKER`) unless needed, else a small owner account |
| `xp_cmdshell`, `COPY ... PROGRAM`, `INTO OUTFILE` | From an injection to commands or files on the database server | Turn off; no superuser or `FILE` right for the app |
| `GRANT ALL ... TO PUBLIC`, app user owns the tables, tenant table without row-level security (or owner bypass without `FORCE`) | One hole gives all data | Least rights; `ENABLE` and `FORCE ROW LEVEL SECURITY`; migrations under a different account |
| Passwords and real customer rows in seed files | Readable by everyone with the repo | Vault; made-up data |

**Test:** call each such function as the lowest role, with `x' OR '1'='1` and a name such as `a"; --`; create a temporary table with the name of a table the function reads and check that it is not used.

## Swift and Objective-C (CWE-134, CWE-943, CWE-119)

| Pattern | How it is exploited | Fix |
|---|---|---|
| `NSPredicate(format: "name == '\(x)'")`, `predicateWithFormat:` with built text | The value changes the query and returns other rows | `NSPredicate(format: "name == %@", x)`; key names (`%K`) from a fixed list |
| `NSLog(x)`, `String(format: x)`, `[NSString stringWithFormat:x]` | `%@` or `%n` in the input reads memory or crashes the app | Fixed format text, the value as argument |
| `UnsafePointer`, `unsafeBitCast`, `withUnsafeBytes` with a length from input | Reads or writes past the end | `Span` or checked slices; check the length first. Swift 6.2: compile with `-strict-memory-safety` to list all unsafe uses |
| `try!`, `as!`, `x!`, `array[i]` on network data | One bad answer crashes the app or the server | `guard let`, `try`, `as?`, `indices.contains(i)` |
| `Process()` with `/bin/sh -c`, `NSAppleScript(source:)` | Command injection | Fixed `executableURL`, `arguments` as an array, `--` |
| SQL text with `\(x)` in SQLite, GRDB or Vapor/Fluent raw queries | SQL injection | Bound parameters. SQLKit `raw("... \(bind: x)")` binds; `\(unsafeRaw: x)` does not |

A Vapor or Hummingbird server: routes registered outside the group with the login middleware are public; also check `Content` types used directly as database models (mass assignment). Objective-C also has the C risks: `lang-rust-c-cpp.md`.

## Dart (CWE-78, CWE-22)

`Process.run('sh', ['-c', 'x $v'])` and `runInShell: true` let the value add commands: fixed program, list of arguments, no shell. `rawQuery("... $v")`: use `?` and the argument list. `File('$dir/$name')`: normalise with `package:path` and check `p.isWithin(dir, full)`. Host checks: parse with `Uri.parse`, refuse text with a backslash, compare `uri.host` for equality (browsers and Dart have read backslashes differently). `dart:ffi`: see `lang-rust-c-cpp.md`. Server frameworks (shelf, dart_frog): a login middleware covers only the pipeline or folder it is in.

## Elixir and Erlang (CWE-502, CWE-770, CWE-94)

| Pattern | How it is exploited | Fix |
|---|---|---|
| `String.to_atom(x)`, `Module.concat`, `keys: :atoms`, `:"f_#{x}"`, `list_to_atom` | Atoms are never freed. Enough different values fill the table and the whole VM stops | Lookup table, or `String.to_existing_atom`; `keys: :strings` |
| `:erlang.binary_to_term(x)` on outside data | Builds any term, functions included: crash or code execution. The gRPC library for Elixir did this before 1.0.0 (CVE-2026-48853) | JSON across a trust boundary. `[:safe]` stops new atoms and new function references; it does not make the data safe for your app. For signed internal data: `Plug.Crypto.non_executable_binary_to_term` after the signature check |
| `:os.cmd`, `System.shell`, `System.cmd("sh", ["-c", x])` | Command injection | `System.cmd(program, [args])`, check values with a leading `-` |
| `Code.eval_string`, `EEx.eval_string` | Code execution | Remove; fixed templates |
| `fragment("... #{x}")`, `Repo.query("... #{x}")` | SQL injection | `fragment("... ?", ^x)`, `Repo.query(sql, [x])` |
| `raw(x)` in HEEx | XSS | Leave escaping on; sanitise rich text |
| `cast(params, [:role, :admin])` | Mass assignment | Separate changesets for user and admin |

Phoenix: `check_origin: false` opens sockets to every site; each LiveView needs its own login check in `on_mount` (the plug pipeline runs only for the first page load), and each `handle_event` checks rights again. Distribution port with a weak cookie: whoever connects controls the node. Tools: `mix sobelow`, `mix deps.audit`, `Credo.Check.Warning.UnsafeToAtom` (off by default). **Test:** send 1,000 new keys and compare `:erlang.system_info(:atom_count)` before and after.

## Scala (CWE-89, CWE-78, CWE-79)

First the tables of `lang-java-kotlin.md`; they apply to all of it. In addition: Slick `sql"... #$x"` pastes the text, while `$x` binds; the same goes for Doobie `Fragment.const(x)` and Anorm `#$x` (fixed list for names). `import sys.process._` with `s"cmd $x".!`: use `Seq("cmd", x).!`. Play: `@Html(x)` turns escaping off, `+ nocsrf` in `routes` removes CSRF protection, an `Action` without the login wrapper is public. Akka and Pekko: `allow-java-serialization = on`, or a remoting port others can reach, means deserialization of outside data.

## Perl (CWE-78, CWE-502)

`open(F, $name)` with two arguments reads the mode from the name: a name that starts or ends with `|` runs a command. Use `open(my $fh, '<', $name)`. `system("x $v")`, backticks and `qx`: use the list form `system('x', '--', $v)`. `eval "$v"`, `s/.../$v/ee`: remove. `Storable::thaw` on outside data: JSON. DBI: `prepare` with `?`. CGI: `param()` in list context can add extra pairs to a hash: `scalar $q->param('x')`. Taint mode (`-T`) for CGI and setuid. Tool: `perlcritic` with `ProhibitTwoArgOpen` and `ProhibitStringyEval`.

## Lua, and scripts in Redis or a proxy (CWE-94, CWE-416)

`load(x)` or `loadstring(x)` with outside text runs it, and precompiled bytecode can leave the sandbox: `load(s, "name", "t", env)` accepts text only, with a small `env`. `os.execute` and `io.popen` with a value: command injection. OpenResty: `ngx.say(ngx.var.arg_x)` is XSS; SQL needs `ngx.quote_sql_str`; check who may set the headers that `access_by_lua` trusts.

**Redis `EVAL`:** the script is fixed text and values go into `KEYS` and `ARGV`; a script built from input lets the user run any Redis command. A logged-in user could also break out of the Lua sandbox (CVE-2025-49844, fixed in 6.2.20, 7.2.11, 7.4.6, 8.0.4 and 8.2.2): patch, require a login, and take `EVAL` and `EVALSHA` away by ACL from accounts that do not need them.

## Checklist

- [ ] All scripts found, also those without extension; every outside value traced
- [ ] Numbers tested as text before any Bash arithmetic; no `eval`; everything quoted; temp folders by `mktemp -d`
- [ ] PowerShell without `Invoke-Expression`; typed and validated parameters
- [ ] Owner-rights functions: fixed `search_path` with `pg_temp` last, EXECUTE revoked from PUBLIC, own rights check, no pasted SQL
- [ ] Format strings and predicates are fixed text; no forced unwraps on outside data
- [ ] No atoms, terms or code from input in Elixir and Erlang
- [ ] Languages with no section here or in another reference are named in the report as only partly reviewed
