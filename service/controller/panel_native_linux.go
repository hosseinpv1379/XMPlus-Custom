package controller

import (
	"github.com/vishvananda/netlink"
	"net"
)

func nativeReady(name string) bool {
	link, err := netlink.LinkByName(name)
	return err == nil && link.Type() == "wireguard" && link.Attrs().Flags&net.FlagUp != 0
}
