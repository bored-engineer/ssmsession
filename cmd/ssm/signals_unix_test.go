//go:build unix

package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/bored-engineer/ssmsession/internal/fakessm"
	"github.com/bored-engineer/ssmsession/internal/message"
)

// TestBrokenPipe runs itself in another process, as the signal would end it.
func TestBrokenPipe(t *testing.T) {
	const env = "SSM_TEST_BROKEN_PIPE"
	if os.Getenv(env) == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestBrokenPipe$")
		cmd.Env = append(os.Environ(), env+"=1")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadFull(stdout, make([]byte, 1))
		_ = stdout.Close()
		if err := cmd.Wait(); err != nil {
			t.Fatalf("%v: %s", err, stderr.Bytes())
		}
		return
	}

	ctx, stop := notifySignals(context.Background())
	defer stop()
	srv := fakessm.New()
	srv.SessionType = message.NonInteractiveCommands
	srv.Handler = func(ctx context.Context, a *fakessm.Agent) string {
		for ctx.Err() == nil {
			a.Send(message.Output, []byte("y\n"))
			time.Sleep(time.Millisecond)
		}
		return ""
	}
	a, _ := newTestApp(srv, strings.NewReader(""), os.Stdout, os.Stderr)
	err := a.run(ctx, []string{"exec", "i-1", "yes"})
	if err == nil || len(srv.Terminated) != 1 {
		_, _ = os.Stderr.WriteString("the session was not terminated\n")
		os.Exit(1)
	}
	os.Exit(0)
}
