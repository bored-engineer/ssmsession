//go:build !unix

package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/term"
)

func notifySignals(ctx context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
}

func watchResize(ctx context.Context, done <-chan struct{}, fd, cols, rows int, resize func(cols, rows int) error) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		c, r, err := term.GetSize(fd)
		if err == nil && (c != cols || r != rows) && resize(c, r) == nil {
			cols, rows = c, r
		}
	}
}
