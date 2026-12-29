package ssmsession_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bored-engineer/ssmsession"
	"github.com/bored-engineer/ssmsession/internal/fakessm"
)

func forwardWithStall(t *testing.T) (*ssmsession.Forwarder, net.Conn, func(), func()) {
	t.Helper()
	var stalled atomic.Bool
	release := make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	addr := echoServer(t)
	_, client, ctx := newClient(t, func(s *fakessm.Server) {
		port(fakessm.PortProperties)(s)
		s.Handler = fakessm.Mux(addr)
		s.ToAgent = func(frame []byte) [][]byte {
			if stalled.Load() {
				<-release
			}
			return [][]byte{frame}
		}
	})
	f, err := client.Forward(ctx, &ssmsession.ForwardInput{Target: target, Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resume(); f.Close() })
	conn, err := f.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	checkEcho(t, conn, 100)
	return f, conn, func() { stalled.Store(true) }, resume
}

func waitForFullSendWindow(t *testing.T, f *ssmsession.Forwarder) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for {
		dialCtx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
		conn, err := f.Dial(dialCtx)
		cancel()
		if ctx.Err() != nil {
			t.Fatal("send window did not fill")
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
		time.Sleep(20 * time.Millisecond)
	}
}

func TestForwardUpdatedWriteDeadline(t *testing.T) {
	for _, setBoth := range []bool{false, true} {
		name := "write deadline"
		if setBoth {
			name = "both deadlines"
		}
		t.Run(name, func(t *testing.T) {
			f, conn, stall, resume := forwardWithStall(t)
			stall()
			data := bytes.Repeat([]byte("x"), 2<<20)
			type result struct {
				n   int
				err error
			}
			written := make(chan result, 1)
			go func() { n, err := conn.Write(data); written <- result{n, err} }()
			waitForFullSendWindow(t, f)
			deadline := time.Now().Add(20 * time.Millisecond)
			var err error
			if setBoth {
				err = conn.SetDeadline(deadline)
			} else {
				err = conn.SetWriteDeadline(deadline)
			}
			if err != nil {
				t.Fatal(err)
			}
			var r result
			select {
			case r = <-written:
				var ne net.Error
				if !errors.As(r.err, &ne) || !ne.Timeout() {
					t.Fatalf("Write = %d, %v, want timeout", r.n, r.err)
				}
			case <-time.After(time.Second):
				t.Fatal("updated deadline did not interrupt Write")
			}
			// Accepted bytes belong to the connection, even after Write times out.
			clear(data)
			resume()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			got := make([]byte, r.n)
			if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, bytes.Repeat([]byte("x"), r.n)) {
				t.Fatalf("accepted output was altered: %v", err)
			}
			_ = conn.SetDeadline(time.Time{})
			checkEcho(t, conn, 100)
			other, err := f.Dial(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close()
			checkEcho(t, other, 100)
		})
	}
}

func TestForwardServeCancelWhileStalled(t *testing.T) {
	f, _, stall, resume := forwardWithStall(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	finished := make(chan error, 1)
	go func() { finished <- f.Serve(ctx, l) }()
	local, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	checkEcho(t, local, 100)
	stall()
	go func() { _, _ = local.Write(make([]byte, 2<<20)) }()
	go io.Copy(io.Discard, local)
	waitForFullSendWindow(t, f)
	cancel()
	select {
	case err := <-finished:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Serve = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Serve did not return after cancellation")
	}
	resume()
	other, err := f.Dial(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	checkEcho(t, other, 100)
}

func TestForwardCloseDeliversAcceptedWrites(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	received := make(chan []byte, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		data, _ := io.ReadAll(conn)
		received <- data
	}()
	_, client, ctx := newClient(t, func(s *fakessm.Server) {
		port(fakessm.PortProperties)(s)
		s.Handler = fakessm.Mux(l.Addr().String())
	})
	f, err := client.Forward(ctx, &ssmsession.ForwardInput{Target: target, Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	conn, err := f.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := bytes.Repeat([]byte("pending"), 10000)
	if _, err := conn.Write(want); err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-received:
		if !bytes.Equal(got, want) {
			t.Errorf("received %d bytes, want %d", len(got), len(want))
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
