Server-side subset of github.com/sagernet/sing-quic at a512d1004402
(GPL-3.0-or-later, see LICENSE). Modified for XMPlus on 2026-12-21.
The upstream services read a plain map during authentication. These versions
use a shared, synchronized credential and session registry for live updates
and selective revocation. Hysteria2 serializes authentication and publishes
its result atomically. Clients, congestion control and obfuscation remain
upstream. Review the server files and internal protocol on sing-quic upgrades.
