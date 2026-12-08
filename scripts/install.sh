#!/usr/bin/env bash
# Install the secure-code-auditor skill for Claude Code.
#   ./scripts/install.sh --user              -> ~/.claude/skills (all your projects)
#   ./scripts/install.sh --project <path>    -> <path>/.claude/skills (commit it so the whole team gets it)
# Options (after the target):
#   --link     symlink to this kit instead of copying (updates follow `git pull`;
#              don't use with --project if you commit the skill)
#   --dry-run  print what would happen, change nothing
# Safe to re-run: an existing install is replaced atomically (copy to a temp
# dir, then swap), and only a directory named secure-code-auditor inside a
# .claude/skills directory is ever removed.
set -euo pipefail

SKILL="secure-code-auditor"
KIT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
SRC="$KIT_DIR/skills/$SKILL"

usage() { echo "usage: $0 --user | --project <path>  [--link] [--dry-run]" >&2; exit 1; }
die() { echo "error: $*" >&2; exit 1; }

MODE="copy"; DRY=0; DEST=""
case "${1:-}" in
  --user)
    [ -n "${HOME:-}" ] && [ "$HOME" != "/" ] || die "HOME is empty or /"
    DEST="$HOME/.claude/skills"; shift ;;
  --project)
    [ -n "${2:-}" ] || usage
    [ -d "$2" ] || die "project path not found: $2"
    DEST="$(cd -- "$2" && pwd -P)/.claude/skills"; shift 2 ;;
  -h|--help) usage ;;
  *) usage ;;
esac
while [ $# -gt 0 ]; do
  case "$1" in
    --link) MODE="link" ;;
    --dry-run) DRY=1 ;;
    *) usage ;;
  esac
  shift
done

[ -f "$SRC/SKILL.md" ] || die "skill source not found at $SRC"
# Guard against odd destinations before anything is deleted.
case "$DEST" in
  */.claude/skills) ;;
  *) die "refusing unexpected destination: $DEST" ;;
esac
[ "$DEST" != "/.claude/skills" ] || die "refusing to install at filesystem root"
TARGET="$DEST/$SKILL"
SRC_REAL="$(cd -- "$SRC" && pwd -P)"
if [ -d "$TARGET" ] && [ ! -L "$TARGET" ] && [ "$(cd -- "$TARGET" && pwd -P)" = "$SRC_REAL" ]; then
  die "destination is the kit's own source directory: $TARGET"
fi

run() { if [ "$DRY" = 1 ]; then printf 'would run:'; printf ' %q' "$@"; echo; else "$@"; fi; }

run mkdir -p "$DEST"
if [ -e "$TARGET" ] || [ -L "$TARGET" ]; then
  echo "Updating existing skill at $TARGET"
fi

if [ "$MODE" = "link" ]; then
  # ln -sfn replaces an existing symlink; a real directory must be moved aside first.
  if [ -d "$TARGET" ] && [ ! -L "$TARGET" ]; then
    run rm -rf -- "$TARGET"
  fi
  run ln -sfn -- "$SRC_REAL" "$TARGET"
else
  if [ "$DRY" = 1 ]; then
    run cp -R -- "$SRC_REAL" "$TARGET"
  else
    STAGE="$(mktemp -d "$DEST/.$SKILL.new.XXXXXX")"
    trap 'rm -rf -- "$STAGE"' EXIT
    cp -R -- "$SRC_REAL/." "$STAGE/"
    chmod +x "$STAGE/scripts/"*.sh 2>/dev/null || true
    chmod 755 "$STAGE"   # mktemp -d creates 0700
    if [ -L "$TARGET" ]; then
      rm -f -- "$TARGET"
    elif [ -e "$TARGET" ]; then
      OLD="$DEST/.$SKILL.old.$$"
      mv -- "$TARGET" "$OLD"
      mv -- "$STAGE" "$TARGET" || { mv -- "$OLD" "$TARGET"; die "install failed; previous version restored"; }
      rm -rf -- "$OLD"
    fi
    [ -e "$TARGET" ] || mv -- "$STAGE" "$TARGET"
    trap - EXIT
  fi
fi

if [ "$DRY" = 1 ]; then echo "Dry run: nothing changed."; exit 0; fi
echo "Installed ($MODE) to $TARGET"
echo "Start Claude Code in a project and ask: \"Run a security audit of this repo\""
