# XMPlus Custom

Independent XMPlus node backend based on [XMPlusDev/XMPlus](https://github.com/XMPlusDev/XMPlus/tree/4b7e8bb913a543d94a8dfdd3fec2d9d529cd0567) with [Xray-core v26.11.9](https://github.com/XTLS/Xray-core/tree/676eaf66f8f05d4d558ee7a74b4736623d3feeb9).

## Linux AMD64

[Download the latest release](https://github.com/hosseinpv1379/XMPlus-Custom/releases/latest). Download the executable and SHA256SUMS into the same empty directory. Authenticated GitHub CLI users can run the following commands.

```sh
gh release download --repo hosseinpv1379/XMPlus-Custom --pattern XMPlus-linux-amd64 --pattern SHA256SUMS
sha256sum -c SHA256SUMS && chmod 755 XMPlus-linux-amd64 && ./XMPlus-linux-amd64 version
```

Back up the current service executable and configuration before upgrading. Keep the existing node ID and credentials. Replace the service binary and restart it once. Test on a staging node first. Sample files under files/ contain placeholders.

## Custom 6 installation

Use the matching panel update and copy the command from the new node dialog into a private root shell on Linux AMD64 with systemd. The command pins the release checksum and passes a single-use token to the installer on stdin. Treat that command as a secret until used or expired.

Each new node gets its own XMPlus-ID.service, /usr/local/bin/XMPlus-ID executable and /etc/XMPlus/ID/config.yml (JSON syntax, valid YAML). It uses node-scoped API authentication and a separate routing credential. The panel must be reachable over HTTPS without redirects. Forward X-XM-* headers and disable caching for API calls.

For managed VLESS encryption, generate the pair in the matching panel or import it from an existing Custom 3 node before moving it. Import reads the existing configuration without restarting the service. Back up the encrypted panel records and their master key separately. Keep the node configuration private. Never log installation requests or responses.

An encrypted install or reinstall requires the matching panel update. The installer verifies the supplied native X25519 authentication pair before registration and fails closed on missing or inconsistent keys. It never generates a replacement. Existing installations are unchanged until an administrator explicitly runs a command. Manual local configurations and the standalone vlessenc command remain supported.

File-based TLS needs /etc/XMPlus/certs/ID.crt and ID.key in advance. DNS challenges need manual configuration. HTTP and TLS challenges require a valid domain and reachable challenge port. The installer does not change firewall rules or replace existing services.

For a port conflict, fix the listen port and request a new command. If the command reports a lost final response, check systemctl status XMPlus-ID and journalctl -u XMPlus-ID before retrying. Do not start a second copy of an existing node.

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

Upgrade earlier managed nodes once using the matching panel's bootstrap command. Custom 6 polls for an explicit admin request during node refresh. The service needs root, Linux AMD64, systemd-run with --collect, flock, and outbound HTTPS to the GitHub API and release assets. Only newer stable v1.4.0-custom.N releases in hosseinpv1379/XMPlus-Custom are eligible. The node checks GitHub's asset SHA-256 before switching binaries. A transient unit restarts just that node and restores its previous binary if startup fails. Connections may drop briefly. Check the reported running version after restart. A missing confirmation requires checking connectivity and the system journal.

## Custom 7 monitoring and route groups

On managed nodes the panel can display host CPU, memory, root filesystem usage, aggregate network rates, uptime, active Xray dispatches and certificate expiry when available. Dashboard data is sent with the authenticated routing poll. A confirmed restart request is limited to the local installer-managed systemd unit.

Enabled panel outbounds except Block are tested through their actual handlers approximately every 30 seconds. The check requests an HTTPS 204 response from www.gstatic.com, with cp.cloudflare.com as a second target. Times include connection setup. Failed probes do not prove that every destination is unreachable. The panel receives only timing and health data, not browsing history.

Rules can use a pool with mode fastest, backup (first healthy member in priority order) or balanced (round robin across healthy members). New connections fail closed while all members are unavailable. Existing connections are not migrated. As before, a restart without access to the panel cannot recover an in-memory routing policy. Keep essential restrictions in the base configuration.
