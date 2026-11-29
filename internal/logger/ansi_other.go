//go:build !windows

package logger

func enableANSI() bool { return true }
