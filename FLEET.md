# Shared VPS service (Custom 10)

Use the panel-generated command on a Linux AMD64 VPS with systemd, curl, sha256sum and /usr/bin/python3 (3.7+). Enable the panel Server API first. The command checks the tagged GitHub script, which verifies the backend against the same release's SHA256SUMS. Enter the panel API key privately at the first prompt. Each host is bound to one HTTPS panel.

XMPlus.service runs /etc/XMPlus/host.py. Each managed node runs the same /usr/local/bin/XMPlus in its own working directory. Node restarts are independent. Shared binary upgrades restart all workers. Check journalctl -u XMPlus. Allow listener ports in the firewall separately.

The panel key in /etc/XMPlus/.panel.json grants panel-wide Server API access. Keep it private. After rotating the key, update the key field as root and restart XMPlus.service. Per-node credentials remain in /etc/XMPlus/<id>/config.yml for fleet operations, routing and key synchronization. Do not copy these files, .host-key or private backups into machine images.

For legacy panel installations, choose Shared service setup for each node on the same host. Confirm the node ID. The installer backs up the old unit and binary under /root. Finish migrating all siblings before adding remote nodes. Hand-written YAML and unrelated units are left alone. Remove a node before deleting its panel record. Removing the last worker leaves the shared service installed.
