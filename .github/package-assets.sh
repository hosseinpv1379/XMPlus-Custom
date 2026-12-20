#!/usr/bin/env bash
set -euo pipefail
repo=Loyalsoldier/v2ray-rules-dat
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
fetch() {
    curl -qfsSL --proto '=https' --proto-redir '=https' --retry 4 --retry-all-errors "$1" -o "$2"
}
mkdir "$tmp/files"
cp files/{config.yml,dns.json,inbound.json,outbound.json,route.json,rulelist} "$tmp/files/"
if [[ -n ${GH_TOKEN:-} ]]; then
    gh api "repos/$repo/releases/latest" > "$tmp/release.json"
else
    fetch "https://api.github.com/repos/$repo/releases/latest" "$tmp/release.json"
fi
tag=$(jq -er 'select(.draft==false and .prerelease==false) | .tag_name' "$tmp/release.json")
[[ $tag =~ ^[0-9]{12,14}$ ]]
printf %s "$tag" > "$tmp/files/geo-version"
for name in geoip.dat geosite.dat; do
    digest=$(jq -er --arg name "$name" '.assets[] | select(.name==$name) | .digest' "$tmp/release.json")
    [[ $digest =~ ^sha256:[0-9a-f]{64}$ ]]
    fetch "https://github.com/$repo/releases/download/$tag/$name" "$tmp/files/$name"
    echo "${digest#sha256:}  $tmp/files/$name" | sha256sum -c -
done
XM_TEST_GEO="$tmp/files" go test ./service/controller -count=1 -run '^TestGeoPair$'
tar -czf XMPlus-files.tar.gz -C "$tmp" files
cp XMPlus-linux-amd64 "$tmp/XMPlus"
zip -qj XMPlus-linux-amd64.zip "$tmp/XMPlus" "$tmp/files/"* install.py install.sh
unzip -tq XMPlus-linux-amd64.zip
cp XMPlus-linux-amd64 xmplus
sha256sum XMPlus-linux-amd64 xmplus XMPlus-linux-amd64.zip install.sh install.py XMPlus-files.tar.gz > SHA256SUMS
