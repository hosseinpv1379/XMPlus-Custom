# Shared VPS service (Custom 12)

Use the [GitHub installer](README.md) for a new VPS.

XMPlus.service runs /etc/XMPlus/host.py. Each managed node runs the same /usr/local/bin/XMPlus in its own working directory. Node restarts are independent. Shared binary upgrades restart all workers. Check journalctl -u XMPlus. Allow listener ports in the firewall separately.

The panel key in /etc/XMPlus/.panel.json grants panel-wide Server API access. Keep it private. After rotating the key, update the key field as root and restart XMPlus.service. Per-node credentials remain in /etc/XMPlus/<id>/config.yml for fleet operations, routing and key synchronization. Do not copy these files, .host-key or private backups into machine images.

Keep private backups of legacy installations. Remove a node before deleting its panel record. Removing the last worker leaves the shared service installed.

## Local management

Run `sudo xmplus` for the interactive menu or `sudo xmplus nodes` to print the local inventory. Shared workers create the lowercase shortcut when they start. If another program owns the shortcut, use `sudo /usr/local/bin/XMPlus menu`. The existing service command with --config continues to start the backend.

Enter an unassigned node ID in the Add node menu. The backend obtains a one-time ticket using the panel API key. Removal requires the ID twice, preserves the panel record and keeps a private backup under /root. The inventory excludes archived directories and never displays API credentials.
