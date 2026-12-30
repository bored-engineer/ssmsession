package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

var errInput = errors.New("input failed")

// fakeRemote fails all writes. Its output ends after that, or once it is closed.
type fakeRemote struct {
	written, closed chan struct{}
	once            sync.Once
	ended           bool
}

func (r *fakeRemote) Write([]byte) (int, error) {
	close(r.written)
	return 0, errInput
}

func (r *fakeRemote) Read(p []byte) (int, error) {
	if !r.ended {
		<-r.closed
		return 0, io.EOF
	}
	// The failed input must not stop the output from being copied.
	<-r.written
	time.Sleep(50 * time.Millisecond)
	return 0, io.EOF
}

func (r *fakeRemote) Close() error {
	r.once.Do(func() { close(r.closed) })
	return nil
}

func (r *fakeRemote) Err() error {
	if r.ended {
		return io.EOF
	}
	return nil
}

func TestPipeInputFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stdin")
	if err := os.WriteFile(path, []byte("input"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, ended := range map[string]bool{"open": false, "ended": true} {
		t.Run(name, func(t *testing.T) {
			stdin, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer stdin.Close()
			old := os.Stdin
			os.Stdin = stdin
			defer func() { os.Stdin = old }()
			r := &fakeRemote{written: make(chan struct{}), closed: make(chan struct{}), ended: ended}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			err = pipe(ctx, r, func() { t.Error("the input did not end") })
			if ctx.Err() != nil {
				t.Fatal("pipe did not return")
			}
			if want := !ended; errors.Is(err, errInput) != want {
				t.Errorf("pipe = %v, want the input error: %v", err, want)
			}
		})
	}
}

func TestRunSSHRejectsExtraArgs(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "empty")
	t.Setenv("AWS_CONFIG_FILE", empty)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", empty)
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	err := run([]string{"ssh", "i-0123456789abcdef0", "22", "extra"})
	if err == nil || err.Error() != "invalid arguments" {
		t.Fatalf("run = %v, want invalid arguments", err)
	}
}
