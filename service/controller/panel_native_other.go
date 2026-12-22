//go:build !linux

package controller

func nativeReady(string) bool { return false }
