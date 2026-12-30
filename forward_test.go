package ssmsession_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/bored-engineer/ssmsession"
	"github.com/bored-engineer/ssmsession/internal/fakessm"
	"github.com/bored-engineer/ssmsession/internal/message"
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

func TestForwardBasicIsolatesRetransmissions(t *testing.T) {
	addr := echoServer(t)
	var release atomic.Bool
	held := make(chan struct{})
	var once sync.Once
	srv, client, ctx := newClient(t, func(s *fakessm.Server) {
		port(fakessm.PortProperties)(s)
		s.AgentVersion = "3.0.196.0"
		s.Handler = fakessm.Basic(addr, false)
		s.ToClient = func(b []byte) [][]byte {
			var m message.Message
			if m.UnmarshalBinary(b) == nil && m.PayloadType == message.Output && !release.Load() {
				once.Do(func() { close(held) })
				return nil
			}
			return [][]byte{b}
		}
	})
	params := map[string][]string{"option": {"original"}}
	f, err := client.Forward(ctx, &ssmsession.ForwardInput{Target: target, Port: 80, Parameters: params})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	params["option"][0] = "changed"
	first, err := f.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(first, "previous"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-held:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second, err := f.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	release.Store(true)
	_ = second.SetDeadline(time.Now().Add(3 * time.Second))
	checkEcho(t, second, 16)
	defer srv.Lock()()
	if len(srv.Started) != 3 || srv.Started[2].Parameters["option"][0] != "original" {
		t.Errorf("expected protocol negotiation and two independent sessions with the original parameters")
	}
}

func TestForwardPreservesUnreadResponseAfterWriteFailure(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.CopyN(io.Discard, conn, 1)
		_, _ = io.WriteString(conn, "last reply")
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
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	// Leave the reply buffered while waiting for the remote FIN to reach
	// the background writer. The first write may only reach the pipe.
	for err == nil {
		time.Sleep(10 * time.Millisecond)
		_, err = conn.Write([]byte("b"))
	}
	if !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Write = %v", err)
	}
	if b, err := io.ReadAll(conn); err != nil || string(b) != "last reply" {
		t.Errorf("ReadAll = %q, %v", b, err)
	}
	if err := conn.Close(); !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("closing the connection lost the write failure: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Errorf("Close = %v after the destination closed a connection", err)
	}
}

func TestForwardBufferedReadDeadline(t *testing.T) {
	_, conn, _, _ := forwardWithStall(t)
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, "ab"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1)
	if _, err := io.ReadFull(conn, buf); err != nil || buf[0] != 'a' {
		t.Fatalf("first byte = %q, %v", buf, err)
	}
	// Leave the second byte in smux. An expired deadline must not consume it.
	if err := conn.SetDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := conn.Read(buf); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expired Read = %d, %v, want 0, os.ErrDeadlineExceeded", n, err)
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, buf); err != nil || buf[0] != 'b' {
		t.Fatalf("after clearing deadline = %q, %v", buf, err)
	}
}

func TestForwardConcurrentReadDeadline(t *testing.T) {
	_, conn, _, _ := forwardWithStall(t)
	defer conn.Close()
	results := make(chan error, 2)
	for range 2 {
		go func() { _, err := conn.Read(make([]byte, 1)); results <- err }()
	}
	time.Sleep(50 * time.Millisecond)
	if err := conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		select {
		case err := <-results:
			var ne net.Error
			if !errors.Is(err, os.ErrDeadlineExceeded) || !errors.As(err, &ne) || !ne.Timeout() {
				t.Errorf("Read = %v, want timeout matching os.ErrDeadlineExceeded", err)
			}
		case <-time.After(time.Second):
			t.Fatal("reader stayed blocked")
		}
	}
}

// busyListener fails several times before it accepts connections.
type busyListener struct {
	net.Listener
	failures atomic.Int64
}

func (l *busyListener) Accept() (net.Conn, error) {
	if l.failures.Add(1) <= 3 {
		return nil, &net.OpError{Op: "accept", Err: syscall.EMFILE}
	}
	return l.Listener.Accept()
}

func TestServeRetriesTemporaryErrors(t *testing.T) {
	addr := echoServer(t)
	_, client, ctx := newClient(t, func(s *fakessm.Server) {
		port(fakessm.PortProperties)(s)
		s.Handler = fakessm.Mux(addr)
	})
	f, err := client.Forward(ctx, &ssmsession.ForwardInput{Target: target, Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	finished := make(chan error, 1)
	go func() { finished <- f.Serve(ctx, &busyListener{Listener: l}) }()
	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	checkEcho(t, conn, 100)
	cancel()
	if err := <-finished; !errors.Is(err, context.Canceled) {
		t.Errorf("Serve = %v", err)
	}
}

// listen serves each connection with handle, which need not close it.
func listen(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				handle(conn)
			}()
		}
	}()
	return l.Addr().String()
}

// TestForwardBasicRemoteClose closes connections from the destination, which
// agents without multiplexing only report for the SSH document.
func TestForwardBasicRemoteClose(t *testing.T) {
	addr := listen(t, func(conn net.Conn) { _, _ = io.WriteString(conn, "bye") })
	srv, client, ctx := newClient(t, func(s *fakessm.Server) {
		port(fakessm.PortProperties)(s)
		s.AgentVersion = "3.0.196.0"
		s.Handler = fakessm.Basic(addr, false)
	})
	f, err := client.Forward(ctx, &ssmsession.ForwardInput{Target: target, Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for range 2 {
		conn, err := f.Dial(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if b, err := io.ReadAll(conn); err != nil || string(b) != "bye" {
			t.Errorf("ReadAll = %q, %v", b, err)
		}
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
	}
	defer srv.Lock()()
	if in := srv.Started[1]; *in.DocumentName != "AWS-StartSSHSession" || in.Parameters["portNumber"][0] != "80" {
		t.Errorf("connected with %q, %v", *in.DocumentName, in.Parameters)
	}
}

func TestForwardBasicDocuments(t *testing.T) {
	const portDocument = "AWS-StartPortForwardingSession"
	for name, tc := range map[string]struct {
		deny string
		in   ssmsession.ForwardInput
	}{
		"denied":     {deny: "AWS-StartSSHSession"},
		"document":   {in: ssmsession.ForwardInput{DocumentName: portDocument}},
		"parameters": {in: ssmsession.ForwardInput{Parameters: map[string][]string{"option": {"x"}}}},
	} {
		t.Run(name, func(t *testing.T) {
			addr := echoServer(t)
			srv, client, ctx := newClient(t, func(s *fakessm.Server) {
				port(fakessm.PortProperties)(s)
				s.AgentVersion = "3.0.196.0"
				s.Handler = fakessm.Basic(addr, false)
				s.DenyDocument = tc.deny
			})
			tc.in.Target, tc.in.Port = target, 80
			f, err := client.Forward(ctx, &tc.in)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			for range 2 {
				conn, err := f.Dial(ctx)
				if err != nil {
					t.Fatal(err)
				}
				checkEcho(t, conn, 100)
				_ = conn.Close()
			}
			defer srv.Lock()()
			for _, in := range srv.Started {
				if *in.DocumentName != portDocument {
					t.Errorf("started %q", *in.DocumentName)
				}
			}
		})
	}
}

// TestForwardServeHalfClose uses clients that stop sending after the request.
func TestForwardServeHalfClose(t *testing.T) {
	closed := make(chan struct{}, 1)
	addr := listen(t, func(conn net.Conn) {
		request := make([]byte, 5)
		_, _ = io.ReadFull(conn, request)
		time.Sleep(100 * time.Millisecond)
		_, _ = io.WriteString(conn, "response")
		if string(request) == "stay\n" {
			_, _ = io.Copy(io.Discard, conn)
			closed <- struct{}{}
		}
	})
	_, client, ctx := newClient(t, func(s *fakessm.Server) {
		port(fakessm.PortProperties)(s)
		s.Handler = fakessm.Mux(addr)
	})
	f, err := client.Forward(ctx, &ssmsession.ForwardInput{Target: target, Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go f.Serve(ctx, l)
	// The destination either closes the connection, or is disconnected later.
	for _, request := range []string{"done\n", "stay\n"} {
		conn, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, request)
		if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		if b, err := io.ReadAll(conn); err != nil || string(b) != "response" {
			t.Errorf("response to %q = %q, %v", request, b, err)
		}
	}
	select {
	case <-closed:
	case <-ctx.Done():
		t.Error("the destination was not disconnected")
	}
}

// TestDialSSHEndsWhileWriting checks that Close reports lost data.
func TestDialSSHEndsWhileWriting(t *testing.T) {
	_, client, ctx := newClient(t, func(s *fakessm.Server) {
		port(nil)(s)
		s.Handler = func(_ context.Context, a *fakessm.Agent) string { <-a.In; return "" }
	})
	conn, err := client.DialSSH(ctx, &ssmsession.SSHInput{Target: target})
	if err != nil {
		t.Fatal(err)
	}
	// This is a single write to the session, which takes at least 30 ms.
	if _, err := conn.Write(make([]byte, 30<<10)); err != nil {
		t.Fatal(err)
	}
	<-conn.Done()
	if err := conn.Close(); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("Close = %v, want io.ErrUnexpectedEOF", err)
	}
}

func TestForwardBasicRemoteHostKeepsDocument(t *testing.T) {
	addr := echoServer(t)
	srv, client, ctx := newClient(t, func(s *fakessm.Server) {
		port(fakessm.PortProperties)(s)
		s.AgentVersion = "3.0.196.0"
		s.Handler = fakessm.Basic(addr, false)
	})
	f, err := client.Forward(ctx, &ssmsession.ForwardInput{Target: target, Host: "db.internal", Port: 5432})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	conn, err := f.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	checkEcho(t, conn, 100)
	defer srv.Lock()()
	for _, in := range srv.Started {
		if *in.DocumentName != "AWS-StartPortForwardingSessionToRemoteHost" {
			t.Errorf("started %q, want AWS-StartPortForwardingSessionToRemoteHost", *in.DocumentName)
		}
	}
}
