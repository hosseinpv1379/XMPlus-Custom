# XMPlus Custom

Independent XMPlus node backend based on [XMPlusDev/XMPlus](https://github.com/XMPlusDev/XMPlus/tree/4b7e8bb913a543d94a8dfdd3fec2d9d529cd0567) with [Xray-core v26.11.9](https://github.com/XTLS/Xray-core/tree/676eaf66f8f05d4d558ee7a74b4736623d3feeb9).

## Linux AMD64

[Download the latest release](https://github.com/hosseinpv1379/XMPlus-Custom/releases/latest). Download the executable and SHA256SUMS into the same empty directory. Authenticated GitHub CLI users can run the following commands.

```sh
gh release download --repo hosseinpv1379/XMPlus-Custom --pattern XMPlus-linux-amd64 --pattern SHA256SUMS
sha256sum -c SHA256SUMS && chmod 755 XMPlus-linux-amd64 && ./XMPlus-linux-amd64 version
```

Back up the current service executable and configuration before upgrading. Keep the existing node ID and credentials. Replace the service binary and restart it once. Test on a staging node first. Sample files under files/ contain placeholders.

## Custom 3 installation

Use the matching panel update and copy the command from the new node dialog into a private root shell on Linux AMD64 with systemd. The command pins the release checksum and passes a single-use token to the installer on stdin. Treat that command as a secret until used or expired.

Each new node gets its own XMPlus-ID.service, /usr/local/bin/XMPlus-ID executable and /etc/XMPlus/ID/config.yml (JSON syntax, valid YAML). It uses node-scoped API authentication and a separate routing credential. The panel must be reachable over HTTPS without redirects. Forward X-XM-* headers and disable caching for API calls.

For automatic VLESS encryption, the installer creates a key pair on the VPS and sends the public setting to the panel. Keep a private backup of the config. File-based TLS needs /etc/XMPlus/certs/ID.crt and ID.key in advance. DNS challenges need manual configuration. HTTP and TLS challenges require a valid domain and reachable challenge port. The installer does not change firewall rules or replace existing services.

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
