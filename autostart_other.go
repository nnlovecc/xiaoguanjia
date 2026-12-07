//go:build !windows

package main

func setAutostart(enabled bool) error { return nil }

func getAutostart() bool { return false }
