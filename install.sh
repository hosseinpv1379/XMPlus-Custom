#!/usr/bin/env bash
set -euo pipefail
umask 077
if (( $# > 1 )) || [[ $# == 1 && $1 != --upgrade ]]; then
    echo "Usage: install.sh [--upgrade]" >&2
    exit 2
fi
if [[ $EUID != 0 || $(uname -sm) != "Linux x86_64" || ! -d /run/systemd/system ]]; then
    echo "Run as root on Linux AMD64 with systemd." >&2
    exit 1
fi
for tool in curl sha256sum systemctl /usr/bin/python3; do
    command -v "$tool" >/dev/null || { echo "Missing dependency: $tool" >&2; exit 1; }
done
release=https://github.com/hosseinpv1379/XMPlus-Custom/releases/download/v1.4.0-custom.39
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
curl -qfsSL --proto '=https' --proto-redir '=https' --retry 3 "$release/install.py" -o "$tmp/install.py"
echo "17bc4a560c8dd75d97f1b1cad630a0f7d365c3556190eeac00e5b481a227899f  $tmp/install.py" | sha256sum -c -
/usr/bin/python3 -I "$tmp/install.py" "$@" </dev/null
