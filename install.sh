#!/usr/bin/env bash
set -euo pipefail

REPO="fluffypony/nsh"
INSTALL_DIR="${CARGO_HOME:-$HOME/.cargo}/bin"
SUPPORTED_PREBUILT_TARGETS=(
    "aarch64-apple-darwin"
    "x86_64-apple-darwin"
    "x86_64-unknown-freebsd"
    "i686-unknown-linux-gnu"
    "aarch64-unknown-linux-gnu"
    "riscv64gc-unknown-linux-gnu"
    "x86_64-unknown-linux-gnu"
)

BOLD='\033[1m' DIM='\033[2m' GREEN='\033[32m' CYAN='\033[36m'
YELLOW='\033[33m' RED='\033[31m' RESET='\033[0m'

info()  { printf "${CYAN}▸${RESET} %s\n" "$*"; }
ok()    { printf "${GREEN}✓${RESET} %s\n" "$*"; }
warn()  { printf "${YELLOW}!${RESET} %s\n" "$*"; }
error() { printf "${RED}✗${RESET} %s\n" "$*" >&2; exit 1; }

# ── Detect platform ─────────────────────────────────────
OS="$(uname -s)"
ARCH="$(uname -m)"

IS_WSL=0
if [ -f /proc/version ] && grep -qi microsoft /proc/version 2>/dev/null; then
    IS_WSL=1
    info "Detected WSL (Windows Subsystem for Linux)"
fi

case "$OS" in
    Linux)  PLATFORM="unknown-linux-gnu" ;;
    Darwin) PLATFORM="apple-darwin" ;;
    FreeBSD) PLATFORM="unknown-freebsd" ;;
    MINGW*|MSYS*|CYGWIN*)
        error "nsh does not run natively on Windows yet. Install WSL (wsl --install) and run this installer inside it." ;;
    *)      error "Unsupported OS: $OS. nsh requires Linux, macOS, or FreeBSD." ;;
esac

case "$ARCH" in
    x86_64|amd64)   ARCH="x86_64" ;;
    i386|i486|i586|i686|x86) ARCH="i686" ;;
    aarch64|arm64)  ARCH="aarch64" ;;
    riscv64|riscv64gc) ARCH="riscv64gc" ;;
    *)              error "Unsupported architecture: $ARCH" ;;
esac

TARGET="${ARCH}-${PLATFORM}"
info "Detected: $OS $ARCH"

# Where nsh keeps its config and core program (Config::nsh_dir in src/config.rs)
NSH_DIR="$HOME/.nsh"

has_prebuilt_target() {
    local target="$1"
    for t in "${SUPPORTED_PREBUILT_TARGETS[@]}"; do
        if [[ "$t" == "$target" ]]; then
            return 0
        fi
    done
    return 1
}

# ── Try pre-built binary first ──────────────────────────
# Fails when there is no program for this system. Other problems end the installer.
install_from_release() {
    if ! has_prebuilt_target "$TARGET"; then
        return 1
    fi

    info "Checking for pre-built release..."
    # This link leads to the newest release, whose address ends with the tag. The API of GitHub
    # answers only 60 requests an hour from one address.
    local LATEST
    LATEST="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest")" \
        || error "Could not reach GitHub. Try again later."
    LATEST="${LATEST##*/}"
    [[ "$LATEST" == v* ]] || return 1

    local URL="https://github.com/$REPO/releases/download/${LATEST}/nsh-${TARGET}.tar.gz"
    info "Downloading nsh $LATEST for $TARGET..."

    local TMP status
    TMP="$(mktemp -d)"
    # Also after `error`. The names are filled in now: TMP is local, and the environment can hold
    # another folder in it.
    trap "$(printf 'rm -rf %q %q %q' "$TMP" "$INSTALL_DIR/nsh.new" "$NSH_DIR/bin/nsh-core.new")" EXIT

    status="$(curl -sSL "$URL" -o "$TMP/nsh_archive" -w '%{http_code}')" \
        || error "Could not download $URL. Try again later."
    if [[ "$status" == 200 ]]; then
        # Compute SHA256 of downloaded archive
        local actual_sha=""
        if command -v sha256sum &>/dev/null; then
            actual_sha="$(sha256sum "$TMP/nsh_archive" | awk '{print $1}')"
        elif command -v shasum &>/dev/null; then
            actual_sha="$(shasum -a 256 "$TMP/nsh_archive" | awk '{print $1}')"
        fi

        # GitHub checksum verification. Every release has this file.
        local expected_sha=""
        if command -v sha256sum &>/dev/null || command -v shasum &>/dev/null; then
            curl -fsSL "$URL.sha256" -o "$TMP/nsh.sha256" \
                || error "Could not download $URL.sha256, so the program cannot be checked. Try again later."
            expected_sha="$(awk '{print $1}' "$TMP/nsh.sha256")"
            if [[ -z "$actual_sha" || "$actual_sha" != "$expected_sha" ]]; then
                error "Checksum verification failed! Expected: $expected_sha Got: $actual_sha"
            fi
            ok "Checksum verified"
        else
            warn "No sha256sum or shasum available, skipping checksum verification"
        fi

        # The caller tests this function, so `set -e` does not stop it here.
        tar xzf "$TMP/nsh_archive" -C "$TMP" || error "Could not unpack the release"

        # Compute SHA256 of extracted core binary (nsh) used by DNS TXT update records
        local binary_sha=""
        if [[ -f "$TMP/nsh" ]]; then
            local extracted_core="$TMP/nsh"
            if command -v sha256sum &>/dev/null; then
                binary_sha="$(sha256sum "$extracted_core" | awk '{print $1}')"
            elif command -v shasum &>/dev/null; then
                binary_sha="$(shasum -a 256 "$extracted_core" | awk '{print $1}')"
            fi
        fi

        # DNS TXT cross-check
        local dns_verify_sha=""
        if command -v dig &>/dev/null; then
            local dns_records
            dns_records="$(dig +short TXT update.nsh.tools 2>/dev/null | tr -d '"')"
            dns_verify_sha="$(echo "$dns_records" | grep "^${LATEST#v}:${TARGET}:" | head -1 | cut -d: -f3)"
        fi
        if [[ -n "$dns_verify_sha" && -n "$binary_sha" ]]; then
            if [[ "$binary_sha" != "$dns_verify_sha" ]]; then
                error "DNS verification failed! Extracted binary SHA does not match DNS TXT record."
            fi
            ok "DNS verified"
        elif [[ -n "$dns_verify_sha" ]]; then
            warn "DNS record found but no sha256 tool available, skipping DNS verification"
        elif [[ -n "$expected_sha" ]]; then
            ok "GitHub checksum verified (DNS unavailable)"
        else
            warn "No verification available, proceeding with unverified binary"
        fi

        # Place both binaries when available:
        #  - Shim: `nsh` in cargo bin. `nsh update` never replaces it, only this installer does.
        #    A shell that is open keeps the old one until it ends.
        #  - Core: $NSH_DIR/bin/nsh-core
        mkdir -p "$INSTALL_DIR"
        local NSH_BIN_DIR="$NSH_DIR/bin"
        mkdir -p "$NSH_BIN_DIR" || error "Could not create $NSH_BIN_DIR"

        # Unix archive: nsh (core), nsh-shim (shim). Both are complete before one of them replaces
        # an old one, because the disk can be full.
        install -m 755 "$TMP/nsh" "$NSH_BIN_DIR/nsh-core.new" || error "Could not write $NSH_BIN_DIR/nsh-core"
        install -m 755 "$TMP/nsh-shim" "$INSTALL_DIR/nsh.new" || error "Could not write $INSTALL_DIR/nsh"
        # A program for another C library cannot start here. It must not replace one that can. With
        # the real HOME, this start would tell a running daemon to restart before the new core is in
        # its place.
        if ! HOME="$TMP" "$NSH_BIN_DIR/nsh-core.new" --version &>/dev/null; then
            warn "The pre-built program does not start on this system."
            return 1
        fi
        mv -f "$INSTALL_DIR/nsh.new" "$INSTALL_DIR/nsh" || error "Could not write $INSTALL_DIR/nsh"
        ok "Installed shim to $INSTALL_DIR/nsh"
        mv -f "$NSH_BIN_DIR/nsh-core.new" "$NSH_BIN_DIR/nsh-core" || error "Could not write $NSH_BIN_DIR/nsh-core"
        ok "Installed core to $NSH_BIN_DIR/nsh-core"
        return 0
    fi
    [[ "$status" == 404 ]] || error "Could not download $URL: GitHub answered $status. Try again later."
    return 1
}

install_from_source() {
    if ! command -v cargo &>/dev/null; then
        info "Cargo not found. Installing Rust via rustup..."
        curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path
        source "${CARGO_HOME:-$HOME/.cargo}/env"
    fi

    local rust_ver
    rust_ver="$(rustc --version | awk '{print $2}')"
    info "Rust $rust_ver found"

    info "Building nsh from source (this may take a minute)..."
    local TMP
    TMP="$(mktemp -d)"
    trap 'rm -rf "$TMP"' RETURN

    if command -v git &>/dev/null; then
        git clone --depth 1 "https://github.com/${REPO}.git" "$TMP/nsh" 2>&1 | tail -1
    else
        curl -fsSL "https://github.com/${REPO}/archive/refs/heads/main.tar.gz" \
            | tar xz -C "$TMP"
        mv "$TMP"/nsh-* "$TMP/nsh"
    fi

    cargo install --path "$TMP/nsh" --locked 2>&1 | tail -5
}

# Without Rust, nothing has put the install dir on PATH: new shells need it too. The build from
# source changes PATH, but only for this script.
NEEDS_PATH=0
case ":$PATH:" in
    *":$INSTALL_DIR:"*) ;;
    *) NEEDS_PATH=1 ;;
esac

# Try release binary first, fall back to source
if ! install_from_release; then
    warn "No pre-built binary available for $TARGET."
    printf "  Build from source? This installs Rust if it is missing and takes a few minutes. [y/N] "
    # Not from stdin, which is this script in `curl ... | bash`
    ans=""
    { read -r ans < /dev/tty; } 2>/dev/null || echo ""
    if [[ "$ans" != "y" && "$ans" != "Y" ]]; then
        error "Installation aborted. To build it yourself: cargo install --locked --git https://github.com/$REPO nsh"
    fi
    install_from_source
fi

# ── Verify ──────────────────────────────────────────────
if ! command -v nsh &>/dev/null; then
    if [[ -x "$INSTALL_DIR/nsh" ]]; then
        export PATH="$INSTALL_DIR:$PATH"
    else
        error "Installation failed — nsh binary not found"
    fi
fi

ok "nsh installed at $(command -v nsh)"

# ── Config ──────────────────────────────────────────────
CONFIG_FILE="$NSH_DIR/config.toml"
mkdir -p "$NSH_DIR"

if [[ ! -f "$CONFIG_FILE" ]]; then
    api_key="${OPENROUTER_API_KEY:-}"
    if [[ -z "$api_key" ]] && [[ -t 0 ]]; then
        echo ""
        info "nsh needs an LLM provider API key."
        echo "  Get an OpenRouter key at: https://openrouter.ai/keys"
        echo "  Or a Requesty key at:     https://requesty.ai"
        echo "  Or a MartLLM key at:      https://martllm.com/signup"
        echo "  Or an AI API key at:      https://aiapi.network/keys"
        echo ""
        printf "  Enter your API key (or press Enter to skip): "
        read -r api_key
    fi

    # nsh picks current models for the providers it has defaults for.
    PROVIDER="openrouter"
    MODEL=""
    if [[ "$api_key" == sk-ant-* ]]; then
        PROVIDER="anthropic"
    elif [[ "$api_key" == rqsty-sk-* ]]; then
        PROVIDER="requesty"
        MODEL="openai/gpt-4o-mini"
    elif [[ "$api_key" == ull_* ]]; then
        PROVIDER="martllm"
        MODEL="google/gemini-3-flash-preview"
    elif [[ "$api_key" == aiapi_* ]]; then
        PROVIDER="aiapi_network"
        MODEL="deepseek-v4.1-flash"
    elif [[ "$api_key" == sk-* ]] && [[ "$api_key" != sk-or-* ]]; then
        PROVIDER="openai"
    fi

    (
        umask 077
        {
            echo "[provider]"
            echo "default = \"$PROVIDER\""
            [[ -z "$MODEL" ]] || echo "model = \"$MODEL\""
            echo ""
            echo "[provider.$PROVIDER]"
            if [[ -n "$api_key" ]]; then
                echo "api_key = \"$api_key\""
            else
                echo '# api_key = "sk-or-v1-..."'
            fi
        } > "$CONFIG_FILE"
    )
    ok "Created config at $CONFIG_FILE"
else
    ok "Config already exists at $CONFIG_FILE"
fi

# ── Shell integration ───────────────────────────────────
CURRENT_SHELL="$(basename "${SHELL:-bash}")"

# The hooks need `nsh` on PATH. A file from an earlier install can lack the line for that.
check_path_line() {
    local rc_file="$1" path_line="$2"
    if (( NEEDS_PATH )) && ! grep -qF -e "$INSTALL_DIR" -e .cargo/bin -e .cargo/env "$rc_file"; then
        warn "New shells may not find nsh. Add this line to $rc_file, above the line with nsh init:"
        echo "    $path_line"
    fi
}

add_shell_integration() {
    local rc_file="$1" init_line="$2" lines=""
    local path_line="export PATH=\"$INSTALL_DIR:\$PATH\""
    if [[ -f "$rc_file" ]] && grep -qF 'nsh init' "$rc_file"; then
        ok "Shell integration already present in $rc_file"
        check_path_line "$rc_file" "$path_line"
        return
    fi
    (( NEEDS_PATH )) && lines="$path_line"$'\n'
    lines+="$init_line"
    if printf '\n# nsh — Natural Shell (https://github.com/%s)\n%s\n' "$REPO" "$lines" >> "$rc_file"; then
        ok "Added nsh integration to $rc_file"
    else
        warn "Could not write $rc_file. Add these lines yourself:"
        echo "$lines"
    fi
}

add_shell_integration_for() {
    local s="$1"
    case "$s" in
        zsh)
            add_shell_integration "${ZDOTDIR:-$HOME}/.zshrc" 'eval "$(nsh init zsh)"'
            ;;
        bash)
            local RC="$HOME/.bashrc" file
            if [[ "$OS" == "Darwin" && "$CURRENT_SHELL" == bash ]]; then
                # Terminal starts login shells, which read only the first of these files
                RC="$HOME/.bash_profile"
                for file in .bash_profile .bash_login .profile; do
                    if [[ -f "$HOME/$file" ]]; then
                        RC="$HOME/$file"
                        break
                    fi
                done
                grep -qs bashrc "$RC" && RC="$HOME/.bashrc"
            fi
            add_shell_integration "$RC" 'eval "$(nsh init bash)"'
            ;;
        fish)
            local FISH_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/fish"
            local FISH_FILE="$FISH_DIR/conf.d/nsh.fish" lines="" path_line="fish_add_path --path \"$INSTALL_DIR\""
            mkdir -p "$FISH_DIR/conf.d" || true
            (( NEEDS_PATH )) && lines="$path_line"$'\n'
            lines+="nsh init fish | source"
            if [[ -f "$FISH_FILE" ]]; then
                ok "Fish integration already present"
                check_path_line "$FISH_FILE" "$path_line"
            elif printf '# nsh — Natural Shell integration\n%s\n' "$lines" > "$FISH_FILE"; then
                ok "Added nsh integration to $FISH_FILE"
            else
                warn "Could not write $FISH_FILE. Put these lines into it yourself:"
                echo "$lines"
            fi
            ;;
        *)
            warn "nsh has no hooks for $s. Use it in zsh, bash or fish."
            ;;
    esac
}

# Detect available shells
SHELLS_FOUND=()
[[ -f "$HOME/.bashrc" || -f "$HOME/.bash_profile" ]] && SHELLS_FOUND+=(bash)
[[ -f "${ZDOTDIR:-$HOME}/.zshrc" ]] && SHELLS_FOUND+=(zsh)
[[ -d "${XDG_CONFIG_HOME:-$HOME/.config}/fish" ]] && SHELLS_FOUND+=(fish)

# If current shell not in detected list, add it
case " ${SHELLS_FOUND[*]-} " in
    *" $CURRENT_SHELL "*) ;;
    *) SHELLS_FOUND+=("$CURRENT_SHELL") ;;
esac

if (( ${#SHELLS_FOUND[@]} > 1 )); then
    echo ""
    echo "Multiple shells detected: ${SHELLS_FOUND[*]}"
    for s in "${SHELLS_FOUND[@]}"; do
        if [[ "$s" == "$CURRENT_SHELL" ]]; then
            add_shell_integration_for "$s"
        else
            printf "  Add nsh to %s? [Y/n] " "$s"
            if [[ -t 0 ]]; then
                read -r ans
                [[ "$ans" != "n" && "$ans" != "N" ]] && add_shell_integration_for "$s"
            else
                add_shell_integration_for "$s"
            fi
        fi
    done
elif (( ${#SHELLS_FOUND[@]} == 1 )); then
    add_shell_integration_for "${SHELLS_FOUND[0]}"
else
    warn "No supported shell detected. Add manually:"
    warn '  eval "$(nsh init bash)"   # or zsh/fish'
fi

echo ""

ok "nsh installed successfully!"
echo ""
echo "  Start a new shell, then try:"
echo -e "    ${DIM}?${RESET} what is my ip address"
echo ""
