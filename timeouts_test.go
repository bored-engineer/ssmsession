package ssmsession_test

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/bored-engineer/ssmsession"
	"github.com/bored-engineer/ssmsession/internal/fakessm"
)

// TestCloseTimeout closes a shell whose input the agent accepts late or never.
func TestCloseTimeout(t *testing.T) {
	for name, tc := range map[string]struct {
		timeout, accept time.Duration
		delivered       bool
	}{
		"short":   {timeout: 200 * time.Millisecond},
		"long":    {timeout: 20 * time.Second, accept: 3 * time.Second, delivered: true},
		"default": {accept: time.Second, delivered: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := fakessm.New()
			defer srv.Close()
			srv.Handler = fakessm.Echo
			client := ssmsession.New(aws.Config{}, func(o *ssmsession.Options) {
				o.SSM, o.CloseTimeout = srv, tc.timeout
			})
			sh, err := client.Shell(t.Context(), &ssmsession.ShellInput{Target: target})
			if err != nil {
				t.Fatal(err)
			}
			srv.Agent().SetRefuse(true)
			if _, err := sh.Write([]byte("x")); err != nil {
				t.Fatal(err)
			}
			if tc.accept > 0 {
				time.AfterFunc(tc.accept, func() { srv.Agent().SetRefuse(false) })
			}
			start := time.Now()
			err = sh.Close()
			if tc.delivered && err != nil || !tc.delivered && !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("Close = %v after %v", err, time.Since(start))
			}
			if took := time.Since(start); !tc.delivered && took > 2*time.Second {
				t.Errorf("Close took %v", took)
			}
			if terminated(srv) != 1 {
				t.Error("the session was not terminated")
			}
		})
	}
}

// TestForwardHalfCloseTimeout sends a response some time after the client
// stopped sending.
func TestForwardHalfCloseTimeout(t *testing.T) {
	addr := listen(t, func(conn net.Conn) {
		_, _ = io.ReadFull(conn, make([]byte, 1))
		time.Sleep(time.Second)
		_, _ = io.WriteString(conn, "response")
	})
	for name, tc := range map[string]struct {
		timeout time.Duration
		want    string
	}{
		"default":  {want: "response"},
		"short":    {timeout: 100 * time.Millisecond},
		"negative": {timeout: -1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, client, ctx := newClient(t, func(s *fakessm.Server) {
				port(fakessm.PortProperties)(s)
				s.Handler = fakessm.Mux(addr)
			})
			f, err := client.Forward(ctx, &ssmsession.ForwardInput{Target: target, Port: 80, HalfCloseTimeout: tc.timeout})
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			go f.Serve(ctx, l)
			conn, err := net.Dial("tcp", l.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_, _ = io.WriteString(conn, "x")
			if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			if b, err := io.ReadAll(conn); err != nil || string(b) != tc.want {
				t.Errorf("ReadAll = %q, %v, want %q", b, err, tc.want)
			}
		})
	}
}
