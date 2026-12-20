# Shared VPS service (Custom 20)

Use the [GitHub installer](README.md) for a new VPS.

XMPlus.service runs /usr/local/bin/xmplus -c /etc/XMPlus/config.yml. The Go supervisor runs in the foreground and owns a single host lock. Each managed node runs the same /usr/local/bin/XMPlus in its own working directory. Node restarts are independent. Shared binary upgrades restart all workers. Check journalctl -u XMPlus. Allow listener ports in the firewall separately.

The panel key in /etc/XMPlus/.panel.json grants panel-wide Server API access. Keep it private. The same panel key appears under ApiKey in every managed entry in /etc/XMPlus/config.yml. After rotating the key, configure it once with option 1 in xmplus. This refreshes the YAML and restarts the service. Per-node credentials remain in /etc/XMPlus/<id>/config.yml for fleet operations, routing and key synchronization. Do not copy these files, .host-key or private backups into machine images.

Keep private backups of legacy installations. Remove a node before deleting its panel record. Removing the last worker leaves the shared service installed.

## Local management

Run `sudo xmplus` for the interactive menu or `sudo xmplus nodes` to print the local inventory. The installer creates the lowercase shortcut before the first worker starts. The installer stops if another program owns the shortcut. The existing service command with --config continues to start the backend.

Choose Configure panel once, then enter unassigned node IDs in Add nodes, separated by spaces or commas. The backend obtains a one-time ticket using the panel API key. Removal requires the ID twice, preserves the panel record and keeps a private backup in a sibling directory with a .removed- suffix. The inventory excludes archived directories and never displays API credentials.
