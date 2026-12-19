#!/usr/bin/env bash
set -euo pipefail
umask 077
if [[ $EUID != 0 || $(uname -sm) != "Linux x86_64" || ! -d /run/systemd/system ]]; then
    echo "Run as root on Linux AMD64 with systemd." >&2
    exit 1
fi
for tool in curl sha256sum /usr/bin/python3; do
    command -v "$tool" >/dev/null || { echo "Missing dependency: $tool" >&2; exit 1; }
done
release=https://github.com/hosseinpv1379/XMPlus-Custom/releases/download/v1.4.0-custom.13
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
curl -qfsSL --proto '=https' --proto-redir '=https' --retry 3 "$release/install.py" -o "$tmp/install.py"
echo "2aa754d080852cae01c20977c48d630949767c6f731944d2b62a71f96e43e465  $tmp/install.py" | sha256sum -c -
/usr/bin/python3 -I "$tmp/install.py" </dev/tty
