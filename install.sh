#!/bin/sh
# ai-sast installer.
#
#   curl -fsSL https://raw.githubusercontent.com/OWNER/ai-sast/main/install.sh | sh
#   curl -fsSL .../install.sh | sh -s -- --global
#   curl -fsSL .../install.sh | sh -s -- --scope            # into ./.ai-sast
#   curl -fsSL .../install.sh | sh -s -- --scope ~/code/app # into ~/code/app/.ai-sast
#
# Run with --help for every option.
set -eu

# Where the package comes from. Override with --source or AI_SAST_SOURCE.
DEFAULT_SOURCE="https://github.com/OWNER/ai-sast.git"

usage() {
  cat <<'EOF'
Install ai-sast, the local-LLM SAST scanner.

Usage: install.sh [--global | --scope [DIR]] [options]

Install mode (asked interactively when omitted and a terminal is available; defaults to --global):
  --global            Install for the current user; `ai-sast` goes on your PATH (~/.local/bin).
  --scope [DIR]       Install only for one project, into DIR/.ai-sast (DIR defaults to the current
                      directory). Run it as DIR/.ai-sast/bin/ai-sast. Nothing outside DIR is touched.

Options:
  --version REF       Git tag, branch or commit to install (default: the default branch).
  --source SRC        Git URL or local checkout to install from (default: AI_SAST_SOURCE or the
                      project repository).
  --with-semgrep      Also install Semgrep for extra rules.
  --uninstall         Remove a previous install (combine with --global or --scope [DIR]).
  -y, --yes           Never prompt; use defaults.
  -h, --help          Show this help.

Requires Python 3.11+ or uv (https://docs.astral.sh/uv/). uv is used when present.
EOF
}

say() { printf '%s\n' "$*"; }
info() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mwarning:\033[0m %s\n' "$*" >&2; }
die() { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }
has() { command -v "$1" >/dev/null 2>&1; }

find_python() {
  for py in python3.13 python3.12 python3.11 python3 python; do
    if has "$py" && "$py" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then
      command -v "$py"
      return 0
    fi
  done
  return 1
}

# PEP 508 requirement understood by both uv and pip, for a git URL or a local directory.
package_spec() {
  extras=""
  [ "$WITH_SEMGREP" = 1 ] && extras="[semgrep]"
  case "$SOURCE" in
    http://* | https://* | git@* | ssh://* | git+*)
      has git || die "git is required to install from $SOURCE"
      url="${SOURCE#git+}"
      if [ -n "$REF" ]; then spec="ai-sast$extras @ git+$url@$REF"; else spec="ai-sast$extras @ git+$url"; fi
      ;;
    *)
      [ -d "$SOURCE" ] || die "source $SOURCE is neither a git URL nor a directory"
      [ -z "$REF" ] || warn "--version is ignored for a local source"
      abs=$(cd "$SOURCE" && pwd)
      [ -f "$abs/pyproject.toml" ] || die "$abs has no pyproject.toml"
      spec="ai-sast$extras @ file://$abs"
      ;;
  esac
  printf '%s' "$spec"
}

bin_dir() { printf '%s' "${XDG_BIN_HOME:-$HOME/.local/bin}"; }
venv_home() { printf '%s' "${XDG_DATA_HOME:-$HOME/.local/share}/ai-sast"; }

install_global() {
  spec=$(package_spec)
  if has uv; then
    info "Installing globally with uv tool"
    uv tool install --quiet --force --reinstall "$spec"
    exe="$(uv tool dir --bin 2>/dev/null || bin_dir)/ai-sast"
  else
    py=$(find_python) || die "Python 3.11+ not found. Install Python 3.11+ or uv, then rerun."
    home=$(venv_home)
    info "Installing globally into $home (uv not found, using $py)"
    rm -rf "$home/venv"
    mkdir -p "$home" "$(bin_dir)"
    "$py" -m venv "$home/venv"
    "$home/venv/bin/python" -m pip install --quiet --upgrade pip
    "$home/venv/bin/python" -m pip install --quiet "$spec"
    ln -sf "$home/venv/bin/ai-sast" "$(bin_dir)/ai-sast"
    exe="$(bin_dir)/ai-sast"
  fi
  [ -x "$exe" ] || die "install finished but $exe is missing"
  info "Installed ai-sast $("$exe" --version 2>/dev/null) at $exe"
  case ":$PATH:" in
    *":$(dirname "$exe"):"*) ;;
    *) warn "$(dirname "$exe") is not on your PATH. Add this to your shell profile:"
       say "    export PATH=\"$(dirname "$exe"):\$PATH\"" ;;
  esac
  CMD="ai-sast"
}

install_scope() {
  spec=$(package_spec)
  mkdir -p "$SCOPE_DIR"
  dir=$(cd "$SCOPE_DIR" && pwd)
  target="$dir/.ai-sast"
  info "Installing into $target"
  rm -rf "$target"
  if has uv; then
    uv venv --quiet --python ">=3.11" "$target"
    uv pip install --quiet --python "$target/bin/python" "$spec"
  else
    py=$(find_python) || die "Python 3.11+ not found. Install Python 3.11+ or uv, then rerun."
    "$py" -m venv "$target"
    "$target/bin/python" -m pip install --quiet --upgrade pip
    "$target/bin/python" -m pip install --quiet "$spec"
  fi
  [ -x "$target/bin/ai-sast" ] || die "install finished but $target/bin/ai-sast is missing"
  # Keep the environment out of version control.
  printf '*\n' > "$target/.gitignore"
  info "Installed ai-sast $("$target/bin/ai-sast" --version) at $target/bin/ai-sast"
  CMD="$target/bin/ai-sast"
  [ "$dir" = "$(pwd)" ] && CMD="./.ai-sast/bin/ai-sast"
  return 0
}

uninstall() {
  if [ "$MODE" = scope ]; then
    dir=$(cd "$SCOPE_DIR" 2>/dev/null && pwd) || die "$SCOPE_DIR does not exist"
    [ -d "$dir/.ai-sast" ] || die "no scoped install in $dir"
    rm -rf "$dir/.ai-sast"
    info "Removed $dir/.ai-sast"
    return
  fi
  removed=0
  if has uv && uv tool list 2>/dev/null | grep -q '^ai-sast '; then
    uv tool uninstall ai-sast && removed=1
  fi
  if [ -d "$(venv_home)" ]; then
    rm -rf "$(venv_home)"
    [ -L "$(bin_dir)/ai-sast" ] && rm -f "$(bin_dir)/ai-sast"
    removed=1
  fi
  if [ "$removed" = 1 ]; then info "Removed the global install"; else warn "no global install found"; fi
}

ask_mode() {
  # `curl | sh` feeds the script on stdin, so read the answer from the terminal.
  if [ "$YES" = 1 ] || ! (: </dev/tty) 2>/dev/null; then
    MODE=global
    return
  fi
  {
    say "Where should ai-sast be installed?"
    say "  1) Globally for $(id -un 2>/dev/null || echo you): the ai-sast command works everywhere"
    say "  2) Scoped to this project: $(pwd)/.ai-sast"
    printf "Choose [1]: "
  } >/dev/tty
  read -r answer </dev/tty || answer=""
  case "$answer" in
    2 | s | scope | scoped) MODE=scope ;;
    "" | 1 | g | global) MODE=global ;;
    *) die "unknown choice: $answer" ;;
  esac
}

post_install() {
  if has curl && curl -fsS -m 2 "http://localhost:11434/api/version" >/dev/null 2>&1; then
    info "Ollama is running on localhost:11434"
  else
    warn "Ollama was not found on localhost:11434. Install it from https://ollama.com or point"
    say "    ai-sast at another local server with --provider openai --base-url URL."
  fi
  say ""
  say "Next steps:"
  say "  $CMD check --model qwen2.5-coder:7b"
  say "  $CMD scan . --model qwen2.5-coder:7b --format json -o ai-sast-report.json"
  say "  $CMD serve ai-sast-report.json --open"
}

main() {
  MODE=""
  SCOPE_DIR="."
  SOURCE="${AI_SAST_SOURCE:-$DEFAULT_SOURCE}"
  REF="${AI_SAST_VERSION:-}"
  WITH_SEMGREP=0
  UNINSTALL=0
  YES=0
  CMD=ai-sast

  while [ $# -gt 0 ]; do
    case "$1" in
      --global) MODE=global ;;
      --scope | --local)
        MODE=scope
        if [ $# -gt 1 ] && [ "${2#-}" = "$2" ]; then SCOPE_DIR="$2"; shift; fi ;;
      --version) [ $# -gt 1 ] || die "--version needs a value"; REF="$2"; shift ;;
      --source) [ $# -gt 1 ] || die "--source needs a value"; SOURCE="$2"; shift ;;
      --with-semgrep) WITH_SEMGREP=1 ;;
      --uninstall) UNINSTALL=1 ;;
      -y | --yes) YES=1 ;;
      -h | --help) usage; exit 0 ;;
      *) die "unknown option: $1 (see --help)" ;;
    esac
    shift
  done

  if [ "$UNINSTALL" = 1 ]; then
    [ -n "$MODE" ] || MODE=global
    uninstall
    return
  fi

  case "$SOURCE" in
    *OWNER*) die "no install source configured. Pass --source <git URL or local checkout> or set AI_SAST_SOURCE." ;;
  esac
  [ -n "$MODE" ] || ask_mode
  if [ "$MODE" = scope ]; then install_scope; else install_global; fi
  post_install
}

# Everything runs from main so a partially downloaded script never executes half an install.
main "$@"
