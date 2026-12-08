#!/usr/bin/env python3
"""Checks the "Grep first" blocks in the skill's reference files.

The skill runs these commands verbatim on other people's repositories, so a
broken one silently drops a whole class of checks. Two layers:

1. Static (always): every command parses as shell, and every `rg` that starts a
   pipeline names a path (without one, rg reads stdin and hangs in CI).
2. Dynamic (only when ripgrep is installed): each block runs against a small
   fixture tree and no command may exit with an error (rc >= 2) or time out.

Run: python3 tests/test_grep_blocks.py
"""
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REFS = Path(__file__).resolve().parent.parent / "skills" / "secure-code-auditor" / "references"
# rg options that take a separate value argument.
VALUE_OPTS = {"-e", "-g", "-t", "-T", "-A", "-B", "-C", "-m", "-f", "--glob", "--type", "--type-not",
              "--type-add", "--regexp", "--max-count", "--max-depth", "-d", "--sort", "--sortr", "-r",
              "--replace", "-M", "--max-columns", "--iglob", "-j", "--threads", "--max-filesize"}


def grep_block(text: str) -> str | None:
    m = re.search(r"^## Grep first[^\n]*\n(?:[^\n]*\n)*?```bash\n(.*?)\n```", text, re.M | re.S)
    return m.group(1) if m else None


def logical_commands(block: str) -> list[str]:
    """Join backslash continuations; drop blank lines and pure comments."""
    out, cur = [], ""
    for line in block.splitlines():
        if cur:
            cur += "\n" + line
        else:
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            cur = line
        if cur.rstrip().endswith("\\"):
            continue
        out.append(cur)
        cur = ""
    if cur:
        out.append(cur)
    return out


def pipeline_heads(cmd: str) -> list[list[str]]:
    """Token lists for every simple command that does NOT read from a pipe."""
    lex = shlex.shlex(cmd.replace("\\\n", " "), posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    lex.commenters = "#"
    tokens = list(lex)
    heads, cur, from_pipe = [], [], False
    for t in tokens + [";"]:
        if t in ("|", "||", "&&", ";", "(", ")", "{", "}", "do", "then", "done", "fi", "&"):
            if cur and not from_pipe:
                heads.append(cur)
            from_pipe = t == "|"
            cur = []
        else:
            cur.append(t)
    return heads


def rg_has_path(tokens: list[str]) -> bool:
    args, positional, has_e, files_mode, i = tokens[1:], [], False, False, 0
    while i < len(args):
        a = args[i]
        if a == "--files":
            files_mode = True
        elif a in ("-e", "--regexp"):
            has_e = True
            i += 1
        elif a in VALUE_OPTS:
            i += 1
        elif a.startswith("-") and a != "-":
            pass
        else:
            positional.append(a)
        i += 1
    needed = 1 if (has_e or files_mode) else 2   # pattern + path, unless the pattern came via -e
    return len(positional) >= needed


class GrepBlocks(unittest.TestCase):
    def blocks(self):
        for f in sorted(REFS.glob("*.md")):
            b = grep_block(f.read_text(encoding="utf-8"))
            if b:
                yield f.name, b

    def test_some_blocks_exist(self):
        self.assertGreaterEqual(len(list(self.blocks())), 14)

    def test_static(self):
        problems = []
        for name, block in self.blocks():
            for cmd in logical_commands(block):
                try:
                    heads = pipeline_heads(cmd)
                except ValueError as e:
                    problems.append(f"{name}: does not parse as shell ({e}): {cmd[:90]}")
                    continue
                for tokens in heads:
                    if tokens and tokens[0] == "rg" and not rg_has_path(tokens):
                        problems.append(f"{name}: rg without an explicit path: {cmd[:90]}")
        self.assertEqual(problems, [], "\n" + "\n".join(problems))

    def test_dynamic(self):
        rg = shutil.which("rg")
        if not rg:
            self.skipTest("ripgrep not installed; static checks only")
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            samples = {
                "src/app.py": "import os\nDEBUG = True\n", "src/app.ts": "const x = eval(y)\n",
                "src/Main.java": "class Main {}\n", "src/main.go": "package main\n", "src/a.php": "<?php echo 1;\n",
                "src/a.rb": "puts 1\n", "src/a.rs": "fn main() {}\n", "src/a.cs": "class A {}\n", "src/a.c": "int main(){}\n",
                "src/a.kt": "fun main() {}\n", "src/a.swift": "let a = 1\n", "lib/a.dart": "void main() {}\n",
                "Dockerfile": "FROM node:20\n", "main.tf": "resource \"x\" \"y\" {}\n", "k8s/deploy.yaml": "kind: Deployment\n",
                ".github/workflows/ci.yml": "on: push\n", ".gitlab-ci.yml": "stages: [build]\n", "Jenkinsfile": "pipeline {}\n",
                "package.json": "{}\n", "AndroidManifest.xml": "<manifest/>\n", "Info.plist": "<plist/>\n",
                "templates/a.html": "<p>{{ a }}</p>\n", "app.bicep": "param a string\n",
            }
            for rel, body in samples.items():
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(body, encoding="utf-8")
            failures = []
            for name, block in self.blocks():
                script = ("set -o pipefail\n"
                          "trap 'rc=$?; if [ $rc -ge 2 ]; then echo \"GREPFAIL rc=$rc: $BASH_COMMAND\"; fi' ERR\n"
                          + block + "\ntrue\n")
                try:
                    r = subprocess.run(["bash", "-c", script], cwd=root, stdin=subprocess.DEVNULL,
                                       capture_output=True, text=True, timeout=120)
                except subprocess.TimeoutExpired:
                    failures.append(f"{name}: block timed out (a command is waiting on stdin?)")
                    continue
                bad = [l for l in r.stdout.splitlines() if l.startswith("GREPFAIL")]
                bad += [l for l in r.stderr.splitlines() if "regex parse error" in l or "unrecognized" in l or "syntax error" in l]
                if bad:
                    failures.append(f"{name}:\n    " + "\n    ".join(b[:200] for b in bad[:5]))
            self.assertEqual(failures, [], "\n" + "\n".join(failures))


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0], "-v"] if "-v" in sys.argv else [sys.argv[0]])
