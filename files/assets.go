package files

import "embed"

//go:embed config.yml dns.json inbound.json outbound.json route.json rulelist
var Defaults embed.FS
