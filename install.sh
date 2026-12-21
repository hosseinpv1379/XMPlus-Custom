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
release=https://github.com/hosseinpv1379/XMPlus-Custom/releases/download/v1.4.0-custom.27
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
curl -qfsSL --proto '=https' --proto-redir '=https' --retry 3 "$release/install.py" -o "$tmp/install.py"
echo "df8d2eb6b3ea8ec3b5f26bcd41bf342a8d008f74f1f74f9b544b68d75e441077  $tmp/install.py" | sha256sum -c -
/usr/bin/python3 -I "$tmp/install.py" "$@" </dev/null
