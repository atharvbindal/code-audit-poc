#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

die() { echo "Error: $*" >&2; exit 1; }

py=.venv/bin/python
imports="${START_UI_IMPORTS:-import starlette, uvicorn, sse_starlette, multipart, yaml, openai, langchain, langchain_openai, langgraph, mcp}"
python_check='import sys; sys.exit(not ((3, 11) <= sys.version_info[:2] <= (3, 13) and sys.maxsize > 2**32))'

venv_python() {
    [[ -x $py ]] && "$py" -IB -c "import sys, pip; assert sys.prefix != sys.base_prefix; $python_check"
}

venv_ready() {
    venv_python && "$py" -IB -c "$imports"
} >/dev/null 2>&1

is_jdk() {
    local line
    [[ -n $1 && -x $1/bin/java && -x $1/bin/javac && -r $1/release ]] || return 1
    while IFS= read -r line; do
        if [[ $line =~ ^JAVA_VERSION=\"?([0-9]+) ]]; then
            (( BASH_REMATCH[1] >= 21 ))
            return
        fi
    done < "$1/release"
    return 1
}

find_jdk() {
    local home compiler
    for home in "${JAVA_HOME:-}" "$PWD"/.rea-engines/jdk*; do
        if is_jdk "$home"; then echo "$home"; return; fi
    done
    # rea_engines.py needs JAVA_HOME even when javac is on PATH.
    while IFS= read -r compiler; do
        compiler=$(readlink -f -- "$compiler") || continue
        home=${compiler%/bin/javac}
        if is_jdk "$home"; then echo "$home"; return; fi
    done < <(type -aP javac 2>/dev/null)
    return 1
}

# start_ui.sh sources just the checks above.
if [[ ${BASH_SOURCE[0]} != "$0" ]]; then return 0; fi

NODE_VERSION=22.23.4
REA_VERSION=6.8.0
GHIDRA_SERIES=12.1
JADX_VERSION=0.7.1
# From https://nodejs.org/dist/v22.23.4/SHASUMS256.txt (the win-x64 entry there matches setup_rea.ps1)
NODE_SHA256_X64=1805bcd35e6815559bd2eb97db438d3fdb0eb3a5e6a977b7c1badca76337e9ce
NODE_SHA256_ARM64=6287aa46b6c375d816e63ae66d024fbbfd70404825aabdfdf898a970871d2f4b
runtime=.rea-runtime
engines=.rea-engines
node=$runtime/node_modules/node/bin/node
entry=$runtime/node_modules/rea-agents/scripts/rea.mjs
jadx_release=$runtime/node_modules/rea-agents/dist/android/JadxRelease.js
ghidra_api='https://api.github.com/repos/NationalSecurityAgency/ghidra/releases?per_page=40'

rea=true ghidra=false jadx=false dry=false
for arg in "$@"; do
    case $arg in
        --no-rea) rea=false ;;
        --ghidra) ghidra=true ;;
        --jadx) jadx=true ;;
        --engines) ghidra=true jadx=true ;;
        --dry-run) dry=true ;;
        --help|-h)
            cat <<'HELP'
Usage: bash setup_linux.sh [options]
Install the Python environment and project-local REA runtime on Linux.
  --no-rea    Skip the runtime (JADX then needs an existing REA installation)
  --ghidra    Install Ghidra
  --jadx      Install jadx-headless-mcp
  --engines   Install both engines
  --dry-run   Show the plan without network access or changes
  --help      Show this help
HELP
            exit 0 ;;
        *) die "Unknown option $arg. Try --help." ;;
    esac
done

[[ $(uname -s) == Linux ]] || die "This installer requires Linux."
case $(uname -m) in
    x86_64) arch=x64; java_arch=x64; node_sha=$NODE_SHA256_X64 ;;
    aarch64) arch=arm64; java_arch=aarch64; node_sha=$NODE_SHA256_ARM64 ;;
    *) die "Only x86_64 and aarch64 Linux are supported." ;;
esac

node_url=https://nodejs.org/dist/v$NODE_VERSION
node_file=node-v$NODE_VERSION-linux-$arch.tar.xz
jdk_api="https://api.adoptium.net/v3/assets/latest/21/hotspot?os=linux&architecture=$java_arch&image_type=jdk&vendor=eclipse"
jadx_file=jadx-headless-mcp-$JADX_VERSION-all.jar
if $dry; then
    echo "Project folder: $PWD"
    echo "https://pypi.org/simple/ -> pip and requirements.txt -> .venv/ ($py)"
    if $rea; then
        echo "$node_url/$node_file (SHA-256 $node_sha) -> $node"
        echo "https://registry.npmjs.org/rea-agents/-/rea-agents-$REA_VERSION.tgz -> $runtime/node_modules/ -> $entry"
        echo "npm also writes $runtime/package.json and $runtime/package-lock.json"
    fi
    if $ghidra || $jadx; then
        echo "Engine downloads: $engines/downloads/"
        if home=$(find_jdk); then
            echo "Use JDK at $home"
        else
            echo "$jdk_api -> jdk.json"
            echo "https://github.com/adoptium/temurin21-binaries/releases/download/<release>/OpenJDK21U-jdk_${java_arch}_linux_hotspot_<build>.tar.gz -> $engines/jdk-21*/"
        fi
    fi
    if $ghidra; then
        echo "$ghidra_api -> ghidra.json"
        echo "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_${GHIDRA_SERIES}.x_build/ghidra_${GHIDRA_SERIES}.x_PUBLIC_<date>.zip -> $engines/ghidra_${GHIDRA_SERIES}.x_PUBLIC/"
    fi
    if $jadx; then
        echo "JADX URL and SHA-256 from $jadx_release"
        url="https://github.com/<REA-pinned-release>/$jadx_file"
        if [[ -f $jadx_release ]]; then
            pattern='url:[[:space:]]*"(https://github\.com/[^"]+\.jar)"'
            if [[ $(<"$jadx_release") =~ $pattern ]]; then url=${BASH_REMATCH[1]}; fi
        fi
        echo "$url -> $engines/jadx/$jadx_file"
    fi
    echo "Exact release URLs and dependency files are resolved during installation."
    echo "Dry run complete. Nothing was downloaded or changed."
    exit 0
fi

require_tool() {
    command -v "$1" >/dev/null || die "Missing $1. Install the ${2:-$1} package."
}

if $jadx && ! $rea && [[ ! -f $jadx_release ]]; then
    die "JADX needs $jadx_release. Run setup without --no-rea first."
fi
if $rea || $ghidra || $jadx; then
    command -v curl >/dev/null || command -v wget >/dev/null || die "Install curl or wget."
    require_tool sha256sum coreutils
fi
if $rea; then
    require_tool mktemp coreutils
    require_tool tar
    require_tool xz xz-utils
fi
if $ghidra; then require_tool unzip; fi
if $ghidra || $jadx; then
    require_tool readlink coreutils
    if ! find_jdk >/dev/null; then
        require_tool tar
        require_tool gzip
    fi
fi

setup_python() {
    local base
    if venv_ready; then echo "Python packages are ready."; return; fi
    if ! venv_python >/dev/null 2>&1; then
        for base in python3.13 python3.12 python3.11 python3; do
            if "$base" -IB -c "$python_check" 2>/dev/null; then break; fi
            base=
        done
        [[ -n $base ]] || die "Install 64-bit Python 3.13, 3.12 or 3.11."
        "$base" -IB -c 'import venv, ensurepip' 2>/dev/null ||
            die "Install venv for $base. On Debian or Ubuntu run: sudo apt install python3-venv"
        echo "Creating .venv with $base..."
        [[ ! -L .venv ]] || die "Cannot rebuild a symlinked .venv."
        local options=()
        if [[ -f .venv/pyvenv.cfg ]]; then options+=(--clear); fi
        "$base" -m venv "${options[@]}" .venv ||
            die "Could not create .venv. On Debian or Ubuntu try: sudo apt install $base-venv"
    fi
    "$py" -m pip install --disable-pip-version-check --upgrade pip
    "$py" -m pip install --disable-pip-version-check -r requirements.txt
    "$py" -IB -c "$imports" || die "Packages installed, but the app cannot import them."
}

download() {
    echo "Downloading $1"
    if command -v curl >/dev/null; then
        curl -fL --proto '=https' --progress-bar -A rea-setup -o "$2" "$1"
    else
        wget -q --show-progress --https-only -U rea-setup -O "$2" "$1"
    fi
}

# Engines inside .rea-engines are found automatically; only a JDK elsewhere is saved,
# the same way setup_rea_engines.ps1 does on Windows.
save_setting() {
    local key=$1 value=$2 file=rea_engines.txt
    if $dry; then echo "  would set $key=$value in $file"; return; fi
    {
        if [[ -f $file ]]; then
            grep -Ev "^[[:space:]]*${key}[[:space:]]*=" "$file" || true
        else
            echo "# Analysis engines for REA. Written by setup_linux.sh or the web UI."
        fi
        echo "$key=$value"
    } > "$file.tmp"
    mv -f -- "$file.tmp" "$file"
    echo "  saved $key in $file"
}

matches_sha() {
    local actual
    [[ -f $1 && $2 =~ ^[0-9a-fA-F]{64}$ ]] || return 1
    actual=$(sha256sum -- "$1") || return 1
    [[ ${actual%% *} == "${2,,}" ]]
}

verified_download() {
    local url=$1 dest=$2 sha=$3
    [[ $sha =~ ^[0-9a-fA-F]{64}$ ]] || die "No valid SHA-256 for $url."
    if matches_sha "$dest" "$sha"; then return; fi
    download "$url" "$dest.partial"
    if ! matches_sha "$dest.partial" "$sha"; then
        rm -f -- "$dest.partial"
        die "SHA-256 mismatch for $url. The download was deleted."
    fi
    mv -f -- "$dest.partial" "$dest"
}

runtime_ready() {
    [[ -x $node && ! -f $node.exe && -f $entry ]] &&
        [[ $("$node" --version) == "v$NODE_VERSION" ]] &&
        [[ $("$node" -p "require('./$runtime/node_modules/rea-agents/package.json').version") == "$REA_VERSION" ]] &&
        "$node" "$entry" --version
} >/dev/null 2>&1

setup_runtime() (
    if runtime_ready; then echo "Node and REA are ready."; return; fi
    local boot
    mkdir -p "$runtime/bootstrap"
    boot=$(mktemp -d "$runtime/bootstrap/node.XXXXXXXX")
    trap 'rm -rf -- "$boot"; rmdir -- "$runtime/bootstrap" 2>/dev/null || true' EXIT
    verified_download "$node_url/$node_file" "$boot/$node_file" "$node_sha"
    tar -xJf "$boot/$node_file" -C "$boot" --strip-components=1
    PATH="$PWD/$boot/bin:$PATH" "$boot/bin/node" "$boot/lib/node_modules/npm/bin/npm-cli.js" \
        install --prefix "$runtime" --save-exact --no-audit --no-fund "rea-agents@$REA_VERSION"
    # Install the verified executable after npm has finished pruning node_modules.
    mkdir -p "${node%/*}"
    mv -f -- "$boot/bin/node" "$node"
    rm -f -- "$node.exe"  # The backend checks the Windows filename first.
    runtime_ready || die "Node or REA failed its version check."
)

# Read release metadata as data. Return only a validated digest and download URL.
release_info() {
    "$py" -IB - "$1" "$2" "$GHIDRA_SERIES" "$JADX_VERSION" <<'PY'
import json
import re
import sys
from pathlib import Path

kind, source, series, jadx_version = sys.argv[1:]
text = Path(source).read_text(encoding="utf-8")
if kind == "jadx":
    # Use the exact same pin as Get-JadxRelease in setup_rea_engines.ps1.
    version = re.search(r'version:\s*"([^"]+)"', text)
    sha = re.search(r'sha256:\s*"([0-9a-f]{64})"', text)
    url = re.search(r'url:\s*"(https://github\.com/[^"]+\.jar)"', text)
    if not (version and version[1] == jadx_version and sha and url):
        sys.exit(f"Expected jadx-headless-mcp {jadx_version} and its SHA-256 in {source}.")
    digest, link = sha[1], url[1]
elif kind == "jdk":
    packages = (item["binary"]["package"] for item in json.loads(text))
    package = next((p for p in packages if p["name"].endswith(".tar.gz")), None)
    if not package:
        sys.exit("Adoptium did not return a JDK 21 archive.")
    digest, link = package["checksum"], package["link"]
else:
    builds = {}
    for release in json.loads(text):
        tag = re.fullmatch(rf"Ghidra_{re.escape(series)}(?:\.(\d+))?_build", release["tag_name"])
        if tag and not release["prerelease"] and not release["draft"]:
            builds[int(tag[1] or 0)] = release
    if not builds:
        sys.exit(f"No stable Ghidra {series}.x release found.")
    release = builds[max(builds)]
    version = release["tag_name"].split("_")[1]
    pattern = rf"ghidra_{re.escape(version)}_PUBLIC_\d+\.zip"
    asset = next((a for a in release["assets"] if re.fullmatch(pattern, a["name"])), None)
    if not asset:
        sys.exit(f"No Ghidra {version} public ZIP found.")
    link = asset["browser_download_url"]
    digest = (asset.get("digest") or "").removeprefix("sha256:")
    if not digest:
        for line in (release.get("body") or "").splitlines():
            if asset["name"] in line and (match := re.search(r"\b[0-9a-fA-F]{64}\b", line)):
                digest = match[0]
                break

if not re.fullmatch(r"[0-9a-fA-F]{64}", digest or ""):
    sys.exit(f"No published SHA-256 for {kind}.")
if not re.fullmatch(r"https://\S+/[A-Za-z0-9][A-Za-z0-9._+-]*", link):
    sys.exit(f"Invalid download URL for {kind}.")
print(digest, link)
PY
}

setup_engine() {
    local kind=$1 source info sha url name file target
    local downloads=$engines/downloads
    mkdir -p "$downloads"
    if [[ $kind == jadx ]]; then
        source=$jadx_release
        [[ -f $source ]] || die "REA is missing $source."
    else
        source=$downloads/$kind.json
        download "$2" "$source"
    fi
    info=$(release_info "$kind" "$source")
    if [[ $kind != jadx ]]; then rm -f -- "$source"; fi
    read -r sha url <<< "$info"
    name=${url##*/}
    file=$downloads/$name
    case $kind in
        jdk)
            verified_download "$url" "$file" "$sha"
            tar -xzf "$file" -C "$engines"
            find_jdk >/dev/null || die "No full JDK 21 found after extraction." ;;
        ghidra)
            target=$engines/${name%_*.zip}
            if [[ -s $target/Ghidra/application.properties && -x $target/support/analyzeHeadless ]]; then
                echo "Ghidra is ready at $target."
                return
            fi
            verified_download "$url" "$file" "$sha"
            echo "Extracting Ghidra (this takes a few minutes)..."
            unzip -qo "$file" -d "$engines"
            chmod +x "$target/support/analyzeHeadless" "$target/ghidraRun" 2>/dev/null || true
            [[ -s $target/Ghidra/application.properties && -x $target/support/analyzeHeadless ]] ||
                die "Ghidra was not found at $target." ;;
        jadx)
            [[ $name == "$jadx_file" ]] || die "Unexpected JADX filename $name."
            target=$engines/jadx/$name
            if matches_sha "$target" "$sha"; then echo "JADX is ready at $target."; return; fi
            verified_download "$url" "$file" "$sha"
            mkdir -p "$engines/jadx"
            mv -f -- "$file" "$target" ;;
    esac
    rm -f -- "$file"
}

setup_python
summary="Python in .venv"
if $rea; then
    setup_runtime
    summary+=", Node $NODE_VERSION and REA $REA_VERSION in $runtime"
fi
if $ghidra || $jadx; then
    if ! find_jdk >/dev/null; then setup_engine jdk "$jdk_api"; fi
    jdk=$(find_jdk)
    echo "Using JDK at $jdk"
    if [[ $jdk != "$PWD/$engines/"* && $jdk != "${JAVA_HOME:-}" ]]; then save_setting JAVA_HOME "$jdk"; fi
    if [[ $arch == arm64 ]] && $ghidra; then
        echo "Note: Ghidra includes native components only for x86_64 Linux; on ARM64 build them with support/buildNatives."
    fi
    if $ghidra; then
        setup_engine ghidra "$ghidra_api"
        summary+=", Ghidra $GHIDRA_SERIES.x"
    fi
    if $jadx; then
        setup_engine jadx
        summary+=", JADX $JADX_VERSION"
    fi
    rmdir -- "$engines/downloads" 2>/dev/null || true
    echo "Engines are in $engines."
fi
echo "Ready: $summary."
printf 'Next, run: bash %q\n' "$PWD/start_ui.sh"
