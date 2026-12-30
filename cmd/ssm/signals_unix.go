//go:build unix

package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/term"
)

func notifySignals(ctx context.Context) (context.Context, context.CancelFunc) {
	// If the reader of stdout goes away, writing should fail instead of ending
	// the process, which would leave the session open. Unlike ignoring the
	// signal, this doesn't affect child processes such as credential_process.
	signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)
	// OpenSSH ends its ProxyCommand with SIGHUP. Without handling it the session
	// would stay open until it is idle for too long.
	return signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
}

func watchResize(ctx context.Context, done <-chan struct{}, fd, cols, rows int, resize func(cols, rows int) error) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGWINCH)
	defer signal.Stop(ch)
	for {
		// The size may have changed while the session was starting.
		c, r, err := term.GetSize(fd)
		if err == nil && (c != cols || r != rows) && resize(c, r) == nil {
			cols, rows = c, r
		}
		select {
		case <-done:
			return
		case <-ctx.Done():
			return
		case <-ch:
		}
	}
}
