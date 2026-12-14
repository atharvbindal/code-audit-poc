#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

# Use the same Python and Java checks as the installer.
source ./setup_linux.sh
if ! venv_ready; then
    bash ./setup_linux.sh --no-rea
fi
if jdk=$(find_jdk); then
    export JAVA_HOME="$jdk"
fi

args=()
if [[ -z ${NO_BROWSER:-} ]]; then
    args+=(--open)
fi
echo "Code Audit Agent is starting. Press Ctrl+C to stop."
exec .venv/bin/python web_app.py "${args[@]}" "$@"
