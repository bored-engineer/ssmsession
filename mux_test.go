package ssmsession

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/bored-engineer/ssmsession/internal/fakessm"
	"github.com/bored-engineer/ssmsession/internal/message"
	"github.com/xtaci/smux"
)

func TestMuxConfig(t *testing.T) {
	for version, disabled := range map[string]bool{"3.1.1511.0": false, "3.1.1575.0": true} {
		cfg := muxConfig(version, time.Minute)
		if err := smux.VerifyConfig(cfg); err != nil {
			t.Error(err)
		}
		if cfg.KeepAliveDisabled != disabled {
			t.Errorf("KeepAliveDisabled = %v for agent %s", cfg.KeepAliveDisabled, version)
		}
		// smux gives up if nothing arrives between two ticks of the timeout. The
		// last keep-alive may precede the outage by an interval.
		if cfg.KeepAliveTimeout < time.Minute+2*cfg.KeepAliveInterval {
			t.Errorf("KeepAliveTimeout = %v is too short to resume the session", cfg.KeepAliveTimeout)
		}
	}
}

// TestMuxFailure breaks smux while the session stays open.
func TestMuxFailure(t *testing.T) {
	for name, fail := range map[string]func(*Forwarder, *fakessm.Agent){
		// What smux does if it receives no keep-alives.
		"keep-alive": func(f *Forwarder, _ *fakessm.Agent) { _ = f.mux.mux.Close() },
		"protocol":   func(_ *Forwarder, a *fakessm.Agent) { a.Send(message.Output, make([]byte, 8)) },
	} {
		t.Run(name, func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			srv := fakessm.New()
			defer srv.Close()
			srv.SessionType, srv.Properties = message.Port, fakessm.PortProperties
			srv.Handler = fakessm.Mux(l.Addr().String())
			client := New(aws.Config{}, func(o *Options) { o.SSM, o.KMS = srv, srv })
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			f, err := client.Forward(ctx, &ForwardInput{Target: "i-1", Port: 80})
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			conn, err := f.Dial(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			local, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			served := make(chan error, 1)
			go func() { served <- f.Serve(ctx, local) }()

			fail(f, srv.Agent())
			if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("Read = %v, want io.ErrUnexpectedEOF", err)
			}
			if err := <-served; !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("Serve = %v, want io.ErrUnexpectedEOF", err)
			}
			select {
			case <-f.Done():
			default:
				t.Error("Done is not closed")
			}
			if err := f.Err(); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("Err = %v, want io.ErrUnexpectedEOF", err)
			}
			if _, err := f.Dial(ctx); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("Dial = %v, want io.ErrUnexpectedEOF", err)
			}
			if err := f.Close(); err != nil {
				t.Errorf("Close = %v", err)
			}
			// Either by the flag sent to the agent or by the API.
			for !srv.Agent().Ended() {
				if ctx.Err() != nil {
					t.Fatal("the session was not ended")
				}
				time.Sleep(time.Millisecond)
			}
		})
	}
}

// TestMuxCloseWaitsForWrite closes a forwarder while smux writes to the session.
func TestMuxCloseWaitsForWrite(t *testing.T) {
	srv := fakessm.New()
	defer srv.Close()
	srv.SessionType, srv.Properties = message.Port, fakessm.PortProperties
	srv.Handler = fakessm.Mux("127.0.0.1:1")
	client := New(aws.Config{}, func(o *Options) { o.SSM, o.KMS = srv, srv })
	f, err := client.Forward(t.Context(), &ForwardInput{Target: "i-1", Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	f.mux.conn.writing <- struct{}{} // as Write does
	closed := make(chan error, 1)
	go func() { closed <- f.Close() }()
	select {
	case err := <-closed:
		t.Fatalf("Close = %v before the write finished", err)
	case <-time.After(100 * time.Millisecond):
	}
	if srv.Agent().Ended() {
		t.Error("the session was terminated before the write finished")
	}
	<-f.mux.conn.writing
	if err := <-closed; err != nil {
		t.Errorf("Close = %v", err)
	}
	if n, err := f.mux.conn.Write([]byte("late")); n != 0 || !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("Write after Close = %d, %v", n, err)
	}
}

// TestMuxOpenTimeout stalls the session until smux gives up opening a stream,
// which doesn't remove its SYN from the queue.
func TestMuxOpenTimeout(t *testing.T) {
	if testing.Short() {
		t.Skip("waits 30s for smux")
	}
	// Another Dial may still be waiting when the session recovers. The late SYN
	// can't be told apart from its own then, and is sent.
	for name, concurrent := range map[string]bool{"alone": false, "concurrent": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			accepted := make(chan net.Conn, 4)
			go func() {
				for {
					conn, err := l.Accept()
					if err != nil {
						return
					}
					accepted <- conn
				}
			}()
			srv := fakessm.New()
			defer srv.Close()
			srv.SessionType, srv.Properties = message.Port, fakessm.PortProperties
			srv.Handler = fakessm.Mux(l.Addr().String())
			client := New(aws.Config{}, func(o *Options) { o.SSM, o.KMS = srv, srv })
			f, err := client.Forward(t.Context(), &ForwardInput{Target: "i-1", Port: 80})
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()

			f.mux.conn.writing <- struct{}{} // as a stalled Write does
			second := make(chan net.Conn, 1)
			if concurrent {
				go func() {
					time.Sleep(5 * time.Second)
					conn, err := f.Dial(t.Context())
					if err != nil {
						t.Errorf("concurrent Dial = %v", err)
					}
					second <- conn
				}()
			}
			_, err = f.Dial(t.Context())
			<-f.mux.conn.writing
			if !errors.Is(err, smux.ErrTimeout) {
				t.Fatalf("Dial = %v, want a timeout", err)
			}

			conn := net.Conn(nil)
			if concurrent {
				conn = <-second
			} else if conn, err = f.Dial(t.Context()); err != nil {
				t.Fatal(err)
			}
			if conn == nil {
				return
			}
			defer conn.Close()
			if _, err := conn.Write([]byte("x")); err != nil {
				t.Fatal(err)
			}
			// Only the connection that was returned may stay open.
			used := 0
			for {
				var dest net.Conn
				select {
				case dest = <-accepted:
				case <-time.After(time.Second):
				}
				if dest == nil {
					break
				}
				defer dest.Close()
				_ = dest.SetReadDeadline(time.Now().Add(5 * time.Second))
				if n, err := dest.Read(make([]byte, 1)); n == 1 {
					used++
				} else if err != io.EOF {
					t.Errorf("Read = %v from an abandoned connection, want io.EOF", err)
				}
			}
			if used != 1 {
				t.Errorf("%d connections were used, want 1", used)
			}
			f.mux.conn.mu.Lock()
			defer f.mux.conn.mu.Unlock()
			if n := len(f.mux.conn.unclaimed); n != 0 {
				t.Errorf("%d streams are still unclaimed", n)
			}
		})
	}
}

// TestMuxInvalidVersionFINNotEOF sends a corrupt frame with an invalid version
// whose command and stream ID resemble a FIN for an open stream.
func TestMuxInvalidVersionFINNotEOF(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	srv := fakessm.New()
	defer srv.Close()
	srv.SessionType, srv.Properties = message.Port, fakessm.PortProperties
	srv.Handler = fakessm.Mux(l.Addr().String())
	client := New(aws.Config{}, func(o *Options) { o.SSM, o.KMS = srv, srv })
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	f, err := client.Forward(ctx, &ForwardInput{Target: "i-1", Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	conn, err := f.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	mc := conn.(*muxConn)
	bad := make([]byte, muxHeaderSize)
	bad[0], bad[1] = 0, muxFIN // invalid version with FIN command
	binary.LittleEndian.PutUint32(bad[4:], mc.Stream.ID())
	srv.Agent().Send(message.Output, bad)
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("Read = %v, want io.ErrUnexpectedEOF", err)
	}
}

// Flood a stream without reading from it. Once both receive buffers fill,
// acknowledgements for the reverse direction are stuck behind that output.
func TestMuxCloseReleasesFlowControl(t *testing.T) {
	srv := fakessm.New()
	defer srv.Close()
	srv.SessionType, srv.Properties = message.Port, fakessm.PortProperties
	flooded := make(chan struct{})
	srv.Handler = func(ctx context.Context, a *fakessm.Agent) string {
		select {
		case <-ctx.Done():
			return ""
		case syn := <-a.In:
			frame := make([]byte, muxHeaderSize+32768)
			frame[0], frame[1] = muxVersion, muxPSH
			binary.LittleEndian.PutUint16(frame[2:], 32768)
			copy(frame[4:8], syn.Data[4:8])
			for range smux.DefaultConfig().MaxReceiveBuffer / 32768 {
				a.Send(message.Output, frame)
			}
			for range 1100 {
				a.Send(message.Output, frame[:1])
			}
		}
		close(flooded)
		<-ctx.Done()
		return ""
	}
	client := New(aws.Config{}, func(o *Options) {
		o.SSM, o.SendInterval, o.CloseTimeout = srv, 0, 2*time.Second
	})
	f, err := client.Forward(t.Context(), &ForwardInput{Target: "i-1", Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	conn, err := f.Dial(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	<-flooded
	_ = conn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
	n, err := conn.Write(make([]byte, 2<<20))
	if n == 0 || err == nil {
		t.Fatalf("expected a stalled write, got %d, %v", n, err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-conn.(*muxConn).sent:
	case <-time.After(3 * time.Second):
		t.Error("unread output blocked delivery after Close")
	}
	if err := f.Close(); err != nil {
		t.Error(err)
	}
}
