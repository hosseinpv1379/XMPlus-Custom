#!/usr/bin/env bash
set -euo pipefail
umask 077
if [[ $EUID != 0 || $(uname -sm) != "Linux x86_64" || ! -d /run/systemd/system ]]; then
    echo "Run as root on Linux AMD64 with systemd." >&2
    exit 1
fi
for tool in curl sha256sum systemctl /usr/bin/python3; do
    command -v "$tool" >/dev/null || { echo "Missing dependency: $tool" >&2; exit 1; }
done
release=https://github.com/hosseinpv1379/XMPlus-Custom/releases/download/v1.4.0-custom.14
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
curl -qfsSL --proto '=https' --proto-redir '=https' --retry 3 "$release/install.py" -o "$tmp/install.py"
echo "9cf9876c8f3660d7622ec0109280050700b7e1b39e1508436b94d7e55710b9ca  $tmp/install.py" | sha256sum -c -
/usr/bin/python3 -I "$tmp/install.py" </dev/tty
