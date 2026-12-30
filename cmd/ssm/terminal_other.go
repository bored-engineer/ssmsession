//go:build !windows

package main

// enableTerminalOutput is only needed on Windows.
func enableTerminalOutput(int) (restore func()) { return func() {} }
