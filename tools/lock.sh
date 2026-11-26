#!/bin/sh
# Regenerate requirements.lock from requirements.txt: every package and dependency pinned to one version with the
# SHA-256 of each published file, for every Python the helper supports (3.9-3.14) and every OS (--universal).
# Run after changing requirements.txt or when you choose to take newer packages; review the diff, run the tests,
# then commit both files. Needs uv (the installer puts one in .uv/bin; or: pip install uv).
set -e
cd "$(dirname "$0")/.."
UV="${UV:-$(command -v .uv/bin/uv || command -v uv)}"
[ -n "$UV" ] || { echo "uv not found (pip install uv)"; exit 1; }
"$UV" pip compile requirements.txt --universal --generate-hashes --python-version 3.9 \
  --custom-compile-command "tools/lock.sh" -o requirements.lock "$@"
