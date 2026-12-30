package main

import "golang.org/x/sys/windows"

// enableTerminalOutput makes the console interpret escape sequences, which it
// doesn't do by default. It returns a function to restore the previous mode.
func enableTerminalOutput(fd int) (restore func()) {
	h := windows.Handle(fd)
	var mode uint32
	if err := windows.GetConsoleMode(h, &mode); err != nil {
		return func() {}
	}
	if err := windows.SetConsoleMode(h, mode|windows.ENABLE_PROCESSED_OUTPUT|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING); err != nil {
		return func() {}
	}
	return func() { _ = windows.SetConsoleMode(h, mode) }
}
