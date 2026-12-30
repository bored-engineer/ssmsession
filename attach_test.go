package ssmsession_test

import (
	"context"
	"io"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/bored-engineer/ssmsession"
	"github.com/bored-engineer/ssmsession/internal/fakessm"
	"github.com/bored-engineer/ssmsession/internal/message"
)

func attachTestClient(srv *fakessm.Server) *ssmsession.Client {
	return ssmsession.New(aws.Config{Region: "us-east-1"}, func(o *ssmsession.Options) {
		o.SSM = srv
		o.KMS = srv
		o.SendInterval = 0
	})
}

func TestAttachShellWithURLAndToken(t *testing.T) {
	srv := fakessm.New()
	defer srv.Close()
	srv.Handler = fakessm.Echo

	started, err := srv.StartSession(t.Context(), &ssm.StartSessionInput{Target: aws.String("i-attach")})
	if err != nil {
		t.Fatal(err)
	}

	client := attachTestClient(srv)
	sh, err := client.AttachShell(t.Context(), &ssmsession.AttachInput{
		SessionID:  aws.ToString(started.SessionId),
		StreamURL:  aws.ToString(started.StreamUrl),
		TokenValue: aws.ToString(started.TokenValue),
		Cols:       100,
		Rows:       30,
	})
	if err != nil {
		t.Fatal(err)
	}
	if sh.ID() != aws.ToString(started.SessionId) {
		t.Fatalf("ID = %q, want %q", sh.ID(), aws.ToString(started.SessionId))
	}
	if _, err := io.WriteString(sh, "hello"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(sh, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("read = %q, %v", buf, err)
	}
	if err := sh.Close(); err != nil {
		t.Fatal(err)
	}
	if len(srv.Terminated) != 1 || srv.Terminated[0] != sh.ID() {
		t.Fatalf("Terminated = %v, want [%s]", srv.Terminated, sh.ID())
	}
}

func TestAttachShellDetachAndPresignedNoCreds(t *testing.T) {
	for _, tc := range []struct {
		name      string
		presigned bool
		detach    bool
		zeroCreds bool
	}{
		{name: "explicit_detach", detach: true},
		{name: "presigned_url", presigned: true},
		{name: "zero_creds_cloudshell", presigned: true, zeroCreds: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := fakessm.New()
			defer srv.Close()
			srv.SkipHandshake = true
			srv.Handler = func(ctx context.Context, a *fakessm.Agent) string {
				a.Send(message.Output, []byte("$ "))
				return fakessm.Echo(ctx, a)
			}

			started, err := srv.StartSession(t.Context(), &ssm.StartSessionInput{Target: aws.String("cloudshell")})
			if err != nil {
				t.Fatal(err)
			}
			streamURL := aws.ToString(started.StreamUrl)
			if tc.presigned {
				u, err := url.Parse(streamURL)
				if err != nil {
					t.Fatal(err)
				}
				q := u.Query()
				q.Set("X-Amz-Signature", "deadbeef")
				u.RawQuery = q.Encode()
				streamURL = u.String()
			}

			var client *ssmsession.Client
			if tc.zeroCreds {
				// No AWS credentials or SSM client at all (pure presigned CloudShell case).
				client = ssmsession.New(aws.Config{}, func(o *ssmsession.Options) { o.SendInterval = 0 })
			} else {
				client = attachTestClient(srv)
			}

			sh, err := client.AttachShell(t.Context(), &ssmsession.AttachInput{
				// Deliberately omit SessionID to verify URL path inference.
				StreamURL:  streamURL,
				TokenValue: aws.ToString(started.TokenValue),
				Detach:     tc.detach,
			})
			if err != nil {
				t.Fatal(err)
			}
			if sh.ID() != aws.ToString(started.SessionId) {
				t.Fatalf("inferred ID = %q, want %q", sh.ID(), aws.ToString(started.SessionId))
			}

			prompt := make([]byte, 2)
			if _, err := io.ReadFull(sh, prompt); err != nil || string(prompt) != "$ " {
				t.Fatalf("prompt = %q, %v", prompt, err)
			}
			if _, err := io.WriteString(sh, "hi"); err != nil {
				t.Fatal(err)
			}
			echo := make([]byte, 2)
			if _, err := io.ReadFull(sh, echo); err != nil || string(echo) != "hi" {
				t.Fatalf("echo = %q, %v", echo, err)
			}
			if err := sh.Close(); err != nil {
				t.Fatal(err)
			}
			if len(srv.Terminated) != 0 {
				t.Fatalf("Terminated = %v, want none when detached/presigned", srv.Terminated)
			}
			if srv.Resumed != 0 {
				t.Fatalf("Resumed = %d, want 0", srv.Resumed)
			}
		})
	}
}

func TestAttachShellBySessionIDOnly(t *testing.T) {
	srv := fakessm.New()
	defer srv.Close()
	srv.Handler = fakessm.Echo

	started, err := srv.StartSession(t.Context(), &ssm.StartSessionInput{Target: aws.String("i-resume")})
	if err != nil {
		t.Fatal(err)
	}

	client := attachTestClient(srv)
	sh, err := client.AttachShell(t.Context(), &ssmsession.AttachInput{
		SessionID: aws.ToString(started.SessionId),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(sh, "ok\x04"); err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(sh)
	if err != nil || string(out) != "ok" {
		t.Fatalf("ReadAll = %q, %v", out, err)
	}
	if err := sh.Close(); err != nil {
		t.Fatal(err)
	}
	if srv.Resumed != 1 {
		t.Fatalf("Resumed = %d, want 1", srv.Resumed)
	}
}

func TestAttachSSH(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		conn, err := backend.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()

	srv := fakessm.New()
	defer srv.Close()
	srv.SessionType = message.Port
	srv.Properties = map[string]string{"portNumber": "2222"}
	srv.Handler = fakessm.Basic(backend.Addr().String(), true)

	started, err := srv.StartSession(t.Context(), &ssm.StartSessionInput{Target: aws.String("i-ssh")})
	if err != nil {
		t.Fatal(err)
	}

	conn, err := attachTestClient(srv).AttachSSH(t.Context(), &ssmsession.AttachInput{
		SessionID:  aws.ToString(started.SessionId),
		StreamURL:  aws.ToString(started.StreamUrl),
		TokenValue: aws.ToString(started.TokenValue),
		Target:     "i-ssh",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got := conn.RemoteAddr().String(); got != "i-ssh:2222" {
		t.Fatalf("RemoteAddr = %q, want i-ssh:2222", got)
	}
	if _, err := io.WriteString(conn, "ssh"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 3)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ssh" {
		t.Fatalf("read = %q, %v", buf, err)
	}
}

func TestAttachForward(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		for {
			conn, err := backend.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()

	srv := fakessm.New()
	defer srv.Close()
	srv.SessionType = message.Port
	srv.Properties = fakessm.PortProperties
	srv.Handler = fakessm.Mux(backend.Addr().String())

	started, err := srv.StartSession(t.Context(), &ssm.StartSessionInput{Target: aws.String("i-fwd")})
	if err != nil {
		t.Fatal(err)
	}

	fwd, err := attachTestClient(srv).AttachForward(t.Context(), &ssmsession.AttachInput{
		SessionID:  aws.ToString(started.SessionId),
		StreamURL:  aws.ToString(started.StreamUrl),
		TokenValue: aws.ToString(started.TokenValue),
		Target:     "i-fwd",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer fwd.Close()

	conn, err := fwd.Dial(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "mux"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 3)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "mux" {
		t.Fatalf("read = %q, %v", buf, err)
	}
}

func TestAttachForwardRejectsNonMuxAgent(t *testing.T) {
	srv := fakessm.New()
	defer srv.Close()
	srv.AgentVersion = "3.0.196.0"
	srv.SessionType = message.Port
	srv.Properties = fakessm.PortProperties
	srv.Handler = fakessm.Echo

	started, err := srv.StartSession(t.Context(), &ssm.StartSessionInput{Target: aws.String("i-old")})
	if err != nil {
		t.Fatal(err)
	}
	_, err = attachTestClient(srv).AttachForward(t.Context(), &ssmsession.AttachInput{
		SessionID:  aws.ToString(started.SessionId),
		StreamURL:  aws.ToString(started.StreamUrl),
		TokenValue: aws.ToString(started.TokenValue),
	})
	if err == nil || !strings.Contains(err.Error(), "3.0.222.0") {
		t.Fatalf("AttachForward = %v, want agent version error", err)
	}
}

func TestAttachValidation(t *testing.T) {
	noCreds := ssmsession.New(aws.Config{})
	if _, err := noCreds.Shell(t.Context(), nil); err == nil {
		t.Error("expected error for nil ShellInput")
	}
	if _, err := noCreds.Forward(t.Context(), nil); err == nil {
		t.Error("expected error for nil ForwardInput")
	}
	if _, err := noCreds.DialSSH(t.Context(), nil); err == nil {
		t.Error("expected error for nil SSHInput")
	}
	if _, err := noCreds.AttachShell(t.Context(), nil); err == nil {
		t.Error("expected error for nil AttachInput")
	}
	if _, err := noCreds.AttachShell(t.Context(), &ssmsession.AttachInput{}); err == nil {
		t.Error("expected error for empty AttachInput")
	}
	if _, err := noCreds.AttachShell(t.Context(), &ssmsession.AttachInput{SessionID: "s-1"}); err == nil {
		t.Error("expected error for SessionID-only without credentials")
	}
	if _, err := noCreds.AttachShell(t.Context(), &ssmsession.AttachInput{SessionID: "s-1", Detach: true}); err == nil {
		t.Error("expected error for SessionID-only with Detach")
	}
	if _, err := noCreds.AttachShell(t.Context(), &ssmsession.AttachInput{
		StreamURL:  "wss://example.com/v1/data-channel/s-1",
		TokenValue: "tok",
		Cols:       70000,
		Rows:       24,
	}); err == nil {
		t.Error("expected error for invalid terminal size")
	}
}

func TestAttachDetachedDropFailsImmediately(t *testing.T) {
	dropped := make(chan struct{})
	srv := fakessm.New()
	defer srv.Close()
	srv.Handler = func(ctx context.Context, a *fakessm.Agent) string {
		a.Send(message.Output, []byte("ok"))
		<-dropped
		a.Disconnect()
		<-ctx.Done()
		return ""
	}

	started, err := srv.StartSession(t.Context(), &ssm.StartSessionInput{Target: aws.String("i-drop")})
	if err != nil {
		t.Fatal(err)
	}
	client := ssmsession.New(aws.Config{Region: "us-east-1"}, func(o *ssmsession.Options) {
		o.SSM = srv
		o.SendInterval = 0
		o.ReconnectTimeout = time.Minute // must fail immediately, not wait a minute
	})
	sh, err := client.AttachShell(t.Context(), &ssmsession.AttachInput{
		SessionID:  aws.ToString(started.SessionId),
		StreamURL:  aws.ToString(started.StreamUrl),
		TokenValue: aws.ToString(started.TokenValue),
		Detach:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(sh, buf); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	close(dropped)
	_, err = sh.Read(make([]byte, 16))
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("detached drop took %v, expected immediate failure", elapsed)
	}
	if err == nil || !strings.Contains(err.Error(), "cannot resume session") {
		t.Fatalf("Read = %v, want cannot resume error", err)
	}
	_ = sh.Close()
	if srv.Resumed != 0 || len(srv.Terminated) != 0 {
		t.Fatalf("Resumed=%d Terminated=%v, want none", srv.Resumed, srv.Terminated)
	}
}
