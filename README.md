# XMPlus Custom

Independent XMPlus node backend based on [XMPlusDev/XMPlus](https://github.com/XMPlusDev/XMPlus/tree/4b7e8bb913a543d94a8dfdd3fec2d9d529cd0567) with [Xray-core v26.11.9](https://github.com/XTLS/Xray-core/tree/676eaf66f8f05d4d558ee7a74b4736623d3feeb9).

## Install on Linux AMD64

1. Install the matching Custom 12 panel update and enable the Server API. Use HTTPS and forward the X-XM-* headers.
2. In **Servers**, save an unassigned server record and note its numeric ID. Use a distinct listening port for each node on the same address.
3. On the VPS, open a root shell with systemd, curl, sha256sum and /usr/bin/python3 (3.7 or later). Run the following block.

```sh
(
  set -eu
  umask 077
  installer=$(mktemp)
  trap 'rm -f -- "$installer"' EXIT
  curl -qfsSL --proto '=https' --proto-redir '=https' --retry 3 https://github.com/hosseinpv1379/XMPlus-Custom/releases/download/v1.4.0-custom.12/install.py -o "$installer"
  printf '%s  %s\n' '87195ee48c1105010f873bcbcffe4989ce26c9bb1ba8557d22617432fee1b40f' "$installer" | sha256sum -c -
  /usr/bin/python3 -I "$installer"
)
```

Enter the panel URL, node ID and panel API key when prompted. Keep the key private. The installer stores it in /etc/XMPlus/.panel.json with root-only permissions. Each VPS uses one panel, one binary and one XMPlus.service. Open the listening port in the firewall separately. For file-based TLS, place the certificate and key in /etc/XMPlus/certs/ID.crt and ID.key first.

### Manage nodes

Run `xmplus` as root to list nodes, add or remove a node, restart individual workers and inspect logs. To connect another unassigned record, replace 42 with its ID.

```sh
xmplus nodes
xmplus add 42
systemctl status XMPlus.service
```

Existing shared installations can update through the panel first. Run `xmplus assets` to install missing host defaults. Existing node settings are preserved. Each new worker gets its own routing credentials, outbound configuration and rule list. See [VPS management](FLEET.md).

### Downloads and installed files

[Installer](https://github.com/hosseinpv1379/XMPlus-Custom/releases/download/v1.4.0-custom.12/install.py) · [Linux AMD64 binary](https://github.com/hosseinpv1379/XMPlus-Custom/releases/download/v1.4.0-custom.12/XMPlus-linux-amd64) · [Configuration samples and rulelist](https://github.com/hosseinpv1379/XMPlus-Custom/releases/download/v1.4.0-custom.12/XMPlus-files.tar.gz) · [SHA256SUMS](https://github.com/hosseinpv1379/XMPlus-Custom/releases/download/v1.4.0-custom.12/SHA256SUMS)

| Path under /etc/XMPlus | Purpose |
| --- | --- |
| geoip.dat and geosite.dat | Downloaded together from [Loyalsoldier releases](https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest). The installer verifies both SHA-256 digests and checks that Xray can read the pair. |
| rulelist | [Default local detection rules](files/rulelist), including speed-test and torrent patterns. New nodes get independent copies. |
| config.yml.example, dns.json, inbound.json, outbound.json, route.json | [Reference files](files). Sample credentials and routing rules remain inactive. |
| ID/config.yml and ID/rulelist | Active node configuration and local rules. |
| ID/geoip.dat and ID/geosite.dat | Initially hard-linked to the host files. Use the panel to update individual nodes. Avoid editing linked files in place. |

If asset download fails, check outbound HTTPS to GitHub and retry with `/usr/local/bin/XMPlus add 42` using the intended ID. If the panel reports an existing assignment, verify the original VPS before removing it. An active or pending assignment cannot be claimed from another VPS.

## Custom 2 changes

- XHTTP and VLESS Encryption support. Configure private VLESSDecryption values locally.
- Optional per-node outbound and routing updates every 15 seconds. The matching panel extension is distributed separately. Set RoutingToken under each node's ControllerConfig and use an HTTPS panel URL. Leave the token empty for file-based operation.
- Active connections keep their route during an update. Rejected changes preserve the running policy. When a node starts without access to the panel, the previous in-memory policy is unavailable. Keep essential restrictions in the base configuration.

## Build from source

Use Go 1.27.5. Local integration tests use loopback listeners.

```sh
go mod verify
go test ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags="-s -w" -o XMPlus-linux-amd64 .
```

See [LICENSE](LICENSE) and [LICENSE-Xray](LICENSE-Xray). This repository contains the node backend only.

### Panel-managed VLESS changes

Custom 5 checks the matching panel at startup and on the regular node refresh (approximately 60 seconds). This requires the installer-managed single-node JSON configuration, systemd working directory and scoped HTTPS credential. An explicit import can enroll an existing key without restarting the listener. When changing encryption, the node validates the pair, rebuilds its VLESS inbound, restores its users, saves the private setting with mode 0600 and acknowledges the job. Keep request and response body logging disabled for /api/vless and /api/install. Refresh client subscriptions after the panel confirms a change. Changing the key can interrupt connections using the previous key.

## Panel upgrades

Use **Check and update** on a connected node. An upgrade replaces the shared executable and restarts all workers on the VPS. Verify the reported version and check `journalctl -u XMPlus.service` if a worker fails to reconnect.

## Custom 7 monitoring and route groups

On managed nodes the panel can display host CPU, memory, root filesystem usage, aggregate network rates, uptime, active Xray dispatches and certificate expiry when available. Dashboard data is sent with the authenticated routing poll. A confirmed restart request is limited to the local installer-managed systemd unit.

Enabled panel outbounds except Block are tested through their actual handlers approximately every 30 seconds. The check requests an HTTPS 204 response from www.gstatic.com, with cp.cloudflare.com as a second target. Times include connection setup. Failed probes do not prove that every destination is unreachable. The panel receives only timing and health data, not browsing history.

Rules can use a pool with mode fastest, backup (first healthy member in priority order) or balanced (round robin across healthy members). New connections fail closed while all members are unavailable. Existing connections are not migrated. As before, a restart without access to the panel cannot recover an in-memory routing policy. Keep essential restrictions in the base configuration.
