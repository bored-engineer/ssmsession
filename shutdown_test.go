package ssmsession_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/bored-engineer/ssmsession"
	"github.com/bored-engineer/ssmsession/internal/fakessm"
	"github.com/bored-engineer/ssmsession/internal/message"
)

type pausedTermination struct {
	*fakessm.Server
	started, release chan struct{}
}

func (p *pausedTermination) TerminateSession(ctx context.Context, in *ssm.TerminateSessionInput, optFns ...func(*ssm.Options)) (*ssm.TerminateSessionOutput, error) {
	close(p.started)
	<-p.release
	return p.Server.TerminateSession(ctx, in, optFns...)
}

// TestShellWriteWhileClosing writes after pending input was flushed, but before
// the session has ended.
func TestShellWriteWhileClosing(t *testing.T) {
	srv := &pausedTermination{fakessm.New(), make(chan struct{}), make(chan struct{})}
	defer srv.Close()
	srv.Handler = fakessm.Echo
	client := ssmsession.New(aws.Config{}, func(o *ssmsession.Options) { o.SSM = srv })
	sh, err := client.Shell(t.Context(), &ssmsession.ShellInput{Target: target})
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan error, 1)
	go func() { closed <- sh.Close() }()
	<-srv.started
	if n, err := sh.Write([]byte("late")); n != 0 || !errors.Is(err, net.ErrClosed) {
		t.Errorf("Write = %d, %v, want net.ErrClosed", n, err)
	}
	if err := sh.Resize(t.Context(), 80, 24); !errors.Is(err, net.ErrClosed) {
		t.Errorf("Resize = %v, want net.ErrClosed", err)
	}
	close(srv.release)
	if err := <-closed; err != nil {
		t.Errorf("Close = %v", err)
	}
}

// forwardTo returns a forwarder to a new listener.
func forwardTo(t *testing.T) (*fakessm.Server, *ssmsession.Forwarder, net.Listener, context.Context) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	srv, client, ctx := newClient(t, func(s *fakessm.Server) {
		port(fakessm.PortProperties)(s)
		s.Handler = fakessm.Mux(l.Addr().String())
	})
	f, err := client.Forward(ctx, &ssmsession.ForwardInput{Target: target, Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return srv, f, l, ctx
}

// dialPair returns both ends of a new connection.
func dialPair(t *testing.T, ctx context.Context, f *ssmsession.Forwarder, l net.Listener) (conn, dest net.Conn) {
	t.Helper()
	conn, err := f.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	dest, err = l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dest.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_ = dest.SetDeadline(time.Now().Add(5 * time.Second))
	return conn, dest
}

// TestForwardFailureStopsWrites breaks receiving, which doesn't affect sending.
func TestForwardFailureStopsWrites(t *testing.T) {
	srv, f, l, ctx := forwardTo(t)
	conn, dest := dialPair(t, ctx, f, l)
	other, otherDest := dialPair(t, ctx, f, l)
	if _, err := io.WriteString(dest, "reply"); err != nil {
		t.Fatal(err)
	}
	// Reading a part of it ensures that the rest is buffered.
	if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	// This connection ends properly before the failure.
	if _, err := io.WriteString(otherDest, "bye"); err != nil {
		t.Fatal(err)
	}
	_ = otherDest.Close()
	if _, err := io.ReadFull(other, make([]byte, 3)); err != nil {
		t.Fatal(err)
	}
	if _, err := other.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("Read = %v, want io.EOF", err)
	}

	srv.Agent().Send(message.Output, make([]byte, 8))
	<-f.Done()
	if n, err := conn.Write([]byte("x")); n != 0 || err == nil || err.Error() != f.Err().Error() {
		t.Errorf("Write = %d, %v, want %v", n, err, f.Err())
	}
	if b, err := io.ReadAll(conn); string(b) != "eply" || err == nil || err.Error() != f.Err().Error() {
		t.Errorf("ReadAll = %q, %v, want %v", b, err, f.Err())
	}
	if _, err := other.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("Read = %v after the end of a complete response", err)
	}
	if err := f.Close(); err != nil {
		t.Errorf("Close = %v without accepted writes", err)
	}
	if n, _ := dest.Read(make([]byte, 1)); n != 0 {
		t.Error("the destination received data after the failure")
	}
}

// TestForwardRefusalIsNotShared refuses connections while others are open that
// have not received anything.
func TestForwardRefusalIsNotShared(t *testing.T) {
	_, f, l, ctx := forwardTo(t)
	conn, dest := dialPair(t, ctx, f, l)
	_ = l.Close()
	for i := range 3 {
		refused, err := f.Dial(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_ = refused.SetDeadline(time.Now().Add(5 * time.Second))
		// Closing one before its refusal arrives must not affect others.
		if i > 0 {
			if _, err := refused.Read(make([]byte, 1)); !errors.Is(err, ssmsession.ErrConnectionRefused) {
				t.Errorf("Read = %v, want ErrConnectionRefused", err)
			}
		}
		_ = refused.Close()
	}
	_ = dest.Close()
	if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("Read = %v from an established connection, want io.EOF", err)
	}
}

// slowConn returns from Write some time after the data was sent.
type slowConn struct {
	net.Conn
	slow *atomic.Bool
}

func (c slowConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if c.slow.Load() {
		time.Sleep(50 * time.Millisecond)
	}
	return n, err
}

// TestForwardGreetingBeforeDialReturns receives the first output, and in one
// case the end of the connection, while smux still opens the stream.
func TestForwardGreetingBeforeDialReturns(t *testing.T) {
	addr := listen(t, func(conn net.Conn) { _, _ = io.WriteString(conn, "hello") })
	srv := fakessm.New()
	defer srv.Close()
	port(fakessm.PortProperties)(srv)
	srv.Handler = fakessm.Mux(addr)
	var slow atomic.Bool
	client := ssmsession.New(aws.Config{}, func(o *ssmsession.Options) {
		o.SSM = srv
		o.HTTPClient = &http.Client{Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
				return slowConn{conn, &slow}, err
			},
		}}
	})
	f, err := client.Forward(t.Context(), &ssmsession.ForwardInput{Target: target, Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	slow.Store(true)
	errs := make(chan error)
	const conns = 5
	for range conns {
		go func() {
			conn, err := f.Dial(t.Context())
			if err != nil {
				errs <- err
				return
			}
			defer conn.Close()
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			b, err := io.ReadAll(conn)
			if err == nil && string(b) != "hello" {
				err = errors.New("incomplete greeting: " + string(b))
			}
			errs <- err
		}()
	}
	for range conns {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
}

// TestCloseReportsInputBehindResize loses a message that isn't input itself.
// The agent acknowledges the input after it, but never processes it.
func TestCloseReportsInputBehindResize(t *testing.T) {
	t.Parallel()
	srv, client, ctx := newClient(t, nil)
	sh, err := client.Shell(ctx, &ssmsession.ShellInput{Target: target})
	if err != nil {
		t.Fatal(err)
	}
	srv.Agent().SetRefuse(true) // only affects the next expected message
	if err := sh.Resize(ctx, 80, 24); err != nil {
		t.Fatal(err)
	}
	if _, err := sh.Write([]byte("input")); err != nil {
		t.Fatal(err)
	}
	if err := sh.Close(); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Close = %v, want a flush timeout", err)
	}
}

// TestForwardAfterSessionEnd uses connections after the shared session ended.
func TestForwardAfterSessionEnd(t *testing.T) {
	srv, f, l, ctx := forwardTo(t)
	open, openDest := dialPair(t, ctx, f, l)
	complete, completeDest := dialPair(t, ctx, f, l)
	for _, dest := range []net.Conn{openDest, completeDest} {
		if _, err := io.WriteString(dest, "reply"); err != nil {
			t.Fatal(err)
		}
	}
	_ = completeDest.Close()
	if b, err := io.ReadAll(complete); err != nil || string(b) != "reply" {
		t.Fatalf("ReadAll = %q, %v", b, err)
	}
	// Reading a part of it ensures that the rest is buffered.
	if _, err := io.ReadFull(open, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
	refused, err := f.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := refused.Read(make([]byte, 1)); !errors.Is(err, ssmsession.ErrConnectionRefused) {
		t.Fatalf("Read = %v, want ErrConnectionRefused", err)
	}

	id := f.ID()
	if _, err := srv.TerminateSession(ctx, &ssm.TerminateSessionInput{SessionId: &id}); err != nil {
		t.Fatal(err)
	}
	<-f.Done()
	if n, err := open.Write([]byte("x")); n != 0 || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("Write = %d, %v, want io.ErrUnexpectedEOF", n, err)
	}
	if b, err := io.ReadAll(open); string(b) != "eply" || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("ReadAll = %q, %v, want the buffered reply and io.ErrUnexpectedEOF", b, err)
	}
	if _, err := complete.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("Read = %v from a complete connection, want io.EOF", err)
	}
	if _, err := refused.Read(make([]byte, 1)); !errors.Is(err, ssmsession.ErrConnectionRefused) {
		t.Errorf("Read = %v, want ErrConnectionRefused", err)
	}
	if err := f.Close(); err != nil {
		t.Errorf("Close = %v without accepted writes", err)
	}
}

// TestShellCloseDiscardsBufferedOutput ensures unread output in both the reader
// buffer and channel queue is not returned after a local Close.
func TestShellCloseDiscardsBufferedOutput(t *testing.T) {
	_, client, ctx := newClient(t, func(s *fakessm.Server) {
		s.Handler = func(ctx context.Context, a *fakessm.Agent) string {
			a.Send(message.Output, []byte("hello world"))
			a.Send(message.Output, []byte("second frame"))
			<-ctx.Done()
			return ""
		}
	})
	sh, err := client.Shell(ctx, &ssmsession.ShellInput{Target: target})
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(sh, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("first Read = %q, %v", buf, err)
	}
	if err := sh.Close(); err != nil {
		t.Fatal(err)
	}
	if n, err := sh.Read(buf); n != 0 || !errors.Is(err, net.ErrClosed) {
		t.Errorf("Read after Close = %d, %v, want 0, net.ErrClosed", n, err)
	}
}

// TestConnWriteAfterDoneAndDeadlinesAfterClose checks deterministic errors for
// small writes after remote session end and deadline calls after Close.
func TestConnWriteAfterDoneAndDeadlinesAfterClose(t *testing.T) {
	_, client, ctx := newClient(t, func(s *fakessm.Server) {
		port(nil)(s)
		s.Handler = func(_ context.Context, a *fakessm.Agent) string { return "" }
	})
	for range 20 {
		conn, err := client.DialSSH(ctx, &ssmsession.SSHInput{Target: target})
		if err != nil {
			t.Fatal(err)
		}
		<-conn.Done()
		if n, err := conn.Write([]byte("x")); n != 0 || !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("Write after Done = %d, %v, want 0, io.ErrUnexpectedEOF", n, err)
		}
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
		if err := conn.SetReadDeadline(time.Now()); !errors.Is(err, net.ErrClosed) {
			t.Errorf("SetReadDeadline after Close = %v, want net.ErrClosed", err)
		}
		if err := conn.SetWriteDeadline(time.Now()); !errors.Is(err, net.ErrClosed) {
			t.Errorf("SetWriteDeadline after Close = %v, want net.ErrClosed", err)
		}
	}
	_, f, l, fctx := forwardTo(t)
	conn, _ := dialPair(t, fctx, f, l)
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetWriteDeadline(time.Now()); !errors.Is(err, net.ErrClosed) {
		t.Errorf("mux SetWriteDeadline after Close = %v, want net.ErrClosed", err)
	}
}

func TestForwardWriteAfterRemoteFIN(t *testing.T) {
	_, f, l, ctx := forwardTo(t)
	conn, dest := dialPair(t, ctx, f, l)
	_ = dest.Close()
	if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("Read = %v, want EOF", err)
	}
	if n, err := conn.Write([]byte("late")); n != 0 || !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("Write after remote FIN = %d, %v", n, err)
	}
}
