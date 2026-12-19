# Managed VPS groups (Custom 8)

Upgrade the panel first. On each Linux AMD64 VPS with systemd, install the first node using the panel command or upgrade an existing panel-managed node. The node contacts its own HTTPS panel every 15 seconds. No inbound management port is needed.

A private host key in /etc/XMPlus/.host-key identifies this installation per panel origin. Keep it private. Do not copy it or node credentials into a machine image. Legacy hand-written multi-node YAML files are outside this feature.

All managed sibling nodes have independent systemd services, API credentials, routing policies and VLESS keys. An authenticated panel can ask a running service to install another numeric node using its own executable, or detach a different verified sibling. It cannot provide a program, arbitrary path or shell command. Local port probes run before installation. Allow new ports through the firewall separately. Updates and restarts can interrupt connections.

Keep one running node to manage the VPS. Detach a sibling before deleting its panel record. Detached configurations are retained under /etc/XMPlus with a .removed- suffix. Treat backups as private. If the panel connection is interrupted during a change, verify the last reported state before retrying.
