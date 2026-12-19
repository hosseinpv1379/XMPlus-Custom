# XMPlus Custom

Independent XMPlus node backend based on [XMPlusDev/XMPlus](https://github.com/XMPlusDev/XMPlus/tree/4b7e8bb913a543d94a8dfdd3fec2d9d529cd0567) with [Xray-core v26.11.9](https://github.com/XTLS/Xray-core/tree/676eaf66f8f05d4d558ee7a74b4736623d3feeb9).

## Linux AMD64

[Download the latest release](https://github.com/hosseinpv1379/XMPlus-Custom/releases/latest). Download the executable and SHA256SUMS into the same empty directory. Authenticated GitHub CLI users can run the following commands.

```sh
gh release download --repo hosseinpv1379/XMPlus-Custom --pattern XMPlus-linux-amd64 --pattern SHA256SUMS
sha256sum -c SHA256SUMS && chmod 755 XMPlus-linux-amd64 && ./XMPlus-linux-amd64 version
```

Back up the current service executable and configuration before upgrading. Keep the existing node ID and credentials. Replace the service binary and restart it once. Test on a staging node first. Sample files under files/ contain placeholders.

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
