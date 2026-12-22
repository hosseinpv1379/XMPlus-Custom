//go:build !linux

package controller

import (
	"errors"
	"github.com/XMPlusDev/XMPlus/app/xdispatcher"
)

func nativeReady(string) bool { return false }

func (c *Controller) prepareManaged(g *xdispatcher.Generation, entries []managedEntry) error {
	if len(entries) > 0 {
		return errors.New("wg-linux")
	}
	return nil
}
