# XMPlus Custom

Independent XMPlus node backend based on [XMPlusDev/XMPlus](https://github.com/XMPlusDev/XMPlus/tree/4b7e8bb913a543d94a8dfdd3fec2d9d529cd0567) with [Xray-core v26.11.9](https://github.com/XTLS/Xray-core/tree/676eaf66f8f05d4d558ee7a74b4736623d3feeb9).

## Hysteria and Hysteria2

The same process runs Xray and QUIC services adapted from [sing-quic](https://github.com/SagerNet/sing-quic/tree/a512d1004402) with sing-box TLS and routing adapters. Choose a sing-box primary or a UDP path in the panel. Allow the UDP port and use a valid TLS certificate. A TCP listener can share the same port number. With a non-TLS primary, supply CertFile and KeyFile for the additional TLS paths. Hysteria uses XPlus and Hysteria2 supports Salamander and an optional static masquerade response.

Each subscription UUID authenticates its own sessions. Both cores share the node's routing, rate limits, IP limits and traffic counters. Purchases and renewals update the live credential table without restarting QUIC listeners. Removing or replacing a credential closes only its associated sessions. Use the singbox subscription for automatic selection across compatible protocols.

### Advanced UDP options

Port hopping accepts comma-separated UDP ports and inclusive ranges (2 to 512 distinct ports per listener). Keep the primary UDP port for fixed-port clients and allow every configured port through the firewall. The process binds each port and shares one QUIC session handler. It does not modify firewall rules. A fixed interval of at least five seconds works with both versions. Hysteria2 also supports a random interval.

Both versions support QUIC idle and keepalive timers, receive windows, stream limits, packet size and path MTU discovery settings. Hysteria2 supports standard, conservative and aggressive BBR profiles. Selecting BBR removes fixed protocol bandwidth from generated profiles. Enable Ignore client bandwidth with BBR to force BBR for clients that request a fixed rate. With fixed rates the same switch requires a client bandwidth request. XMPlus account limits remain active.

Masquerade Proxy forwards GET and HEAD requests to a configured public HTTP or HTTPS website. Use an origin you control. The proxy strips credentials and cookies. Use the singbox subscription to retain all client settings.

## Smart ports

Starting with Custom 39, Xray Smart ports inherit `acceptProxyProtocol` from the primary inbound. When enabled, configure the upstream proxy to send a PROXY header on each affected TCP port.

## WireGuard health

Custom 37 checks HTTPS connectivity and public IP through each monitored WireGuard exit using Cloudflare and, when needed, ipify. Linux native and panel-managed interfaces also report their most recent peer handshake. Xray-managed engines do not expose a handshake timestamp.

For panel-managed tunnels, enable Auto recovery per outbound to rebuild that tunnel after three consecutive failed checks and five minutes without a handshake. Recovery is off by default. Attempts are spaced at least 15 minutes apart during the tunnel lifetime. A successful replacement interrupts connections using that tunnel. Missing telemetry never triggers a restart.

## Quick install · Linux AMD64

[Download the complete ZIP](https://github.com/hosseinpv1379/XMPlus-Custom/releases/download/v1.4.0-custom.39/XMPlus-linux-amd64.zip) · [Shell installer](https://github.com/hosseinpv1379/XMPlus-Custom/releases/download/v1.4.0-custom.39/install.sh) · [Configuration and geodata](https://github.com/hosseinpv1379/XMPlus-Custom/releases/download/v1.4.0-custom.39/XMPlus-files.tar.gz) · [SHA256 checksums](https://github.com/hosseinpv1379/XMPlus-Custom/releases/download/v1.4.0-custom.39/SHA256SUMS)

Run this command as root on Linux AMD64 with systemd, curl, sha256sum and /usr/bin/python3 (3.7 or later). No panel settings are required to install the files.

```bash
bash <(curl -fsSL https://github.com/hosseinpv1379/XMPlus-Custom/releases/latest/download/install.sh)
```

To pin this version and check the shell script before execution, use this command instead.

```bash
( set -eu; f=$(mktemp); trap 'rm -f -- "$f"' EXIT; curl -qfsSL --proto '=https' --proto-redir '=https' --retry 3 https://github.com/hosseinpv1379/XMPlus-Custom/releases/download/v1.4.0-custom.39/install.sh -o "$f"; echo "6bd0befd99497374bdfcaf63d47cb5ca574d8c3c3412f40953cde1dc2f18ad0e  $f" | sha256sum -c -; bash "$f" )
```

The installer verifies the Python helper and complete ZIP before installation. It takes the binary, GeoIP, GeoSite, rulelist and configuration examples from the same release. The VPS does not need to fetch geodata from another repository during initial setup.

### Existing vendor installation

The same command automatically replaces the original Linux AMD64 XMPlus executable at `/usr/local/XMPlus/XMPlus` when the service uses that directory and `--config /etc/XMPlus/config.yml`. It keeps the service, YAML and local assets intact. Allow a short interruption for active nodes. The installer saves a private backup under `/root/xmplus-direct-*`, checks the running executable and restores the previous binary if startup fails or the process changes during the ten-second check. Verify node reports separately. An inactive service stays inactive.

Direct YAML installations remain in direct mode. Run a newer installer with `--upgrade` to update an existing Custom binary in this layout. A normal repeat leaves it alone. Units with overrides or mixed managed state require manual review.

### Managed installation

Installation finishes without reading input or opening a menu. Run `xmplus` as root when you are ready to configure the panel. On a new VPS the shared service stays disabled until you configure the panel. Repeating the command preserves existing installations and leaves running nodes alone.

1. Apply the Custom 33 or later panel update before installing or upgrading, enable Server API and create the server records. Assign distinct listening ports on each address.
2. Select **1 Configure panel**. Enter the HTTPS panel origin, an existing node ID to verify API access and the API key at the hidden prompt. Verification leaves the node unassigned. One VPS uses one panel. The manager stores the verified key in `/etc/XMPlus/.panel.json` and synchronizes it to each `Nodes[].ApiConfig.ApiKey` in `/etc/XMPlus/config.yml`. Both files use mode 0600. Protect them and all backups as panel-wide Server API credentials.
3. Open the required ports in the firewall. For file-based TLS, install certificates in `/etc/XMPlus/certs/ID.crt` and `ID.key`.
4. Select **2 Add nodes**. Enter one ID or a list such as `12,15,18`. Each node starts independently. A failed node leaves successful additions intact.
5. Use **3 Manage nodes** to restart or remove one worker. **4 View configuration** lists paths without displaying credentials.

### Foreground mode and service migration

On a configured VPS, upgrade the service as root. The installer backs up the old configuration, migrates the recognized Python unit and removes the old host.py after a successful upgrade. Python is used for installation and upgrades. Node supervision and local node management run in Go.

```bash
bash <(curl -fsSL https://github.com/hosseinpv1379/XMPlus-Custom/releases/download/v1.4.0-custom.39/install.sh) --upgrade
systemctl cat XMPlus.service
```

The service runs `/usr/local/bin/xmplus -c /etc/XMPlus/config.yml`. To run it interactively, stop the service first. This interrupts active connections.

```bash
systemctl stop XMPlus.service
cd /etc/XMPlus
xmplus -c config.yml
```

Press Ctrl+C to stop the foreground process. Run `systemctl start XMPlus.service` to resume automatic management. A host lock prevents duplicate supervisors.

### Direct YAML configuration

Install the matching Custom 33 panel update and enable Server API. A plain /etc/XMPlus/config.yml can start one or more nodes without enrollment, a panel settings file or per-node directories. Each node needs just these settings.

```yaml
Nodes:
  - ApiConfig:
      ApiHost: "https://panel.example.com"
      ApiKey: "YOUR_PANEL_API_KEY"
      NodeID: 312
```

Protect this file with chmod 600 and run `xmplus -c /etc/XMPlus/config.yml` or start XMPlus.service. Use a separate plain YAML file to test direct configuration without overwriting managed settings. Never run two copies of the same node. Direct mode loads server settings, subscriptions and routing. Managed fleet operations and automatic private key updates use the optional menu installation. TLS file mode defaults to /etc/XMPlus/certs/ID.crt and ID.key. Encrypted VLESS still needs its matching private decryption material.

### Shared YAML configuration

Custom 20 creates `/etc/XMPlus/config.yml` at installation with an empty `Nodes` list. Run `xmplus add 12,15` to append registered nodes. The layout follows the [XMPlus configuration guide](https://docs.xmplus.dev/backend/config.html). Edit logging, connection settings, DNS paths, timeouts, certificate paths, fallbacks and IP limits in this file. Keep the first comment, managed node comments, IDs, API hosts and synchronized API keys intact. Use option 1 to change the panel key for all workers. The shared Server API client sends the key in the X-XM-Panel-Key header. Shared nodes use that same API key for routing, fleet management, updates and key synchronization. The --upgrade installer removes old node keys, routing tokens and registration IDs from active shared node files. Keep the matching panel update installed. After the first authenticated routing sync, the panel stops accepting the old node key and routing token. Protect the file with mode 0600. Restart a node from menu 3 for local changes or use menu 7 for global changes.

Use the shell installer with `--upgrade` when migrating from Custom 18 or earlier. Run `xmplus config-sync` to import registered nodes without re-enrolling them. New host settings start with the bundled defaults. Review any manually customized global settings from older per-node files before switching. A foreign or invalid host YAML is never overwritten. Use the menu for adding or removing registered nodes. Only registered nodes run, each in its own worker. Private routing and VLESS settings remain managed separately.

### Manage nodes

Run `xmplus` to see the service state and the number of local workers ready. The dashboard adapts to your terminal. Press **r** to refresh after resizing, **n** and **p** to browse longer lists, or **0** to exit. Use `NO_COLOR=1 xmplus` for plain text. The noninteractive `xmplus nodes` command still prints the complete inventory.

```sh
xmplus
xmplus nodes
xmplus add 42
xmplus add 12,15,18
systemctl status XMPlus.service
```

Option 10 downloads the latest compatible release, backs up configuration and restarts the active service. A failed restart restores the previous service unit and binary. Option 11 updates host geodata for new nodes. Existing nodes retain their own files and can be updated from the panel. Option 12 creates a private configuration archive under /root. Protect this archive like the panel key.

If a panel upgrade updated only the binary, run the shell installer with `--upgrade` to migrate the service unit. This explicitly requests an unattended upgrade and restarts active nodes. Run `xmplus assets` to install missing defaults on a configured VPS. See [VPS management](FLEET.md).

### Downloads and installed files

[Python installer](https://github.com/hosseinpv1379/XMPlus-Custom/releases/download/v1.4.0-custom.39/install.py) · [Linux AMD64 binary](https://github.com/hosseinpv1379/XMPlus-Custom/releases/download/v1.4.0-custom.39/XMPlus-linux-amd64) · [All defaults including GeoIP and GeoSite](https://github.com/hosseinpv1379/XMPlus-Custom/releases/download/v1.4.0-custom.39/XMPlus-files.tar.gz) · [SHA256SUMS](https://github.com/hosseinpv1379/XMPlus-Custom/releases/download/v1.4.0-custom.39/SHA256SUMS)

| Path under /etc/XMPlus | Purpose |
| --- | --- |
| geoip.dat and geosite.dat | Packaged by GitHub Actions from [Loyalsoldier releases](https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest). The workflow checks both SHA-256 digests and tests the pair with Xray before publication. |
| rulelist | [Default local detection rules](files/rulelist), including speed-test and torrent patterns. New nodes get independent copies. |
| config.yml.example, dns.json, inbound.json, outbound.json, route.json | [Reference files](files). Sample credentials and routing rules remain inactive. |
| config.yml | Editable shared YAML and registered node list. |
| ID/config.yml and ID/rulelist | Private registration state for compatibility and local rules. |
| ID/geoip.dat and ID/geosite.dat | Initially hard-linked to the host files. Use the panel to update individual nodes. Avoid editing linked files in place. |

If the initial download fails, check HTTPS access to GitHub and run the installer again. If the panel reports an existing assignment, verify the original VPS before removing it. An active or pending assignment cannot be claimed from another VPS.

## Custom 2 changes

- XHTTP and VLESS Encryption support. Configure private VLESSDecryption values locally.
- Optional per-node outbound and routing updates every 15 seconds. The matching panel extension is distributed separately. HTTPS nodes use the panel API key by default. Existing manual configurations with a legacy routing token are still supported.
- Active connections keep their route during an update. Rejected changes preserve the running policy. Managed nodes persist accepted policies to /etc/XMPlus/<node-id>/outbound.json and route.json with mode 0600. The private .routing.json commit record repairs interrupted writes. Keep these files together and edit via the panel. Existing unrelated files are never adopted. Leave the global OutboundConfigPath and RouteConfigPath unset for panel-only routing.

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

Rules can use a pool with mode fastest, backup (first healthy member in priority order) or balanced (round robin across healthy members). New connections fail closed while all members are unavailable. Existing connections are not migrated. Workers restore the last committed policy before the first routing poll, including the paused state. Startup still requires the node and subscription APIs.
