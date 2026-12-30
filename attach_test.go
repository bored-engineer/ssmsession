package ssmsession_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/smithy-go"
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

func TestAttachShell(t *testing.T) {
	for _, tc := range []struct {
		name          string
		presigned     bool
		detach        bool
		zeroCreds     bool
		wantTerminate bool
	}{
		{name: "managed", wantTerminate: true},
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
				client = ssmsession.New(aws.Config{}, func(o *ssmsession.Options) { o.SendInterval = 0 })
			} else {
				client = attachTestClient(srv)
			}

			sh, err := client.AttachShell(t.Context(), &ssmsession.AttachInput{
				StreamURL:  streamURL,
				TokenValue: aws.ToString(started.TokenValue),
				Cols:       100,
				Rows:       30,
				Detach:     tc.detach,
			})
			if err != nil {
				t.Fatal(err)
			}
			if sh.ID() != aws.ToString(started.SessionId) {
				t.Fatalf("ID = %q, want %q", sh.ID(), aws.ToString(started.SessionId))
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
			wantN := 0
			if tc.wantTerminate {
				wantN = 1
			}
			if len(srv.Terminated) != wantN {
				t.Fatalf("Terminated = %v, want %d", srv.Terminated, wantN)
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

func TestAttachRequiresStreamWhenDetached(t *testing.T) {
	noCreds := ssmsession.New(aws.Config{})
	if _, err := noCreds.AttachShell(t.Context(), &ssmsession.AttachInput{SessionID: "s-1"}); err == nil {
		t.Error("expected error for SessionID-only without credentials")
	}
	if _, err := noCreds.AttachShell(t.Context(), &ssmsession.AttachInput{SessionID: "s-1", Detach: true}); err == nil {
		t.Error("expected error for SessionID-only with Detach")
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
		o.ReconnectTimeout = time.Minute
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

// startOutOfBand starts a session that echoes its input.
func startOutOfBand(t *testing.T) (*fakessm.Server, *ssm.StartSessionOutput) {
	t.Helper()
	srv := fakessm.New()
	t.Cleanup(srv.Close)
	srv.Handler = fakessm.Echo
	out, err := srv.StartSession(t.Context(), &ssm.StartSessionInput{Target: aws.String("i-attach")})
	if err != nil {
		t.Fatal(err)
	}
	return srv, out
}

// The SDK retries temporary errors by itself, and others such as missing
// credentials are not always API errors. The session may be in use by its owner.
func TestAttachFailureKeepsSession(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		resumeErr  error
		stream     string
		wantErr    string
		wantResume int
	}{
		"denied":      {&smithy.GenericAPIError{Code: "AccessDeniedException", Message: "not authorized"}, "", "AccessDeniedException", 1},
		"credentials": {errors.New("no credentials found"), "", "no credentials found", 1},
		"stream":      {nil, "ws://example.com/v1/data-channel/x", "insecure stream URL", 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv, started := startOutOfBand(t)
			srv.ResumeErr = tc.resumeErr
			in := &ssmsession.AttachInput{SessionID: aws.ToString(started.SessionId)}
			if tc.stream != "" {
				in.StreamURL, in.TokenValue = tc.stream, "token"
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			_, err := attachTestClient(srv).AttachShell(ctx, in)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("AttachShell = %v, want %q", err, tc.wantErr)
			}
			defer srv.Lock()()
			if srv.Resumed != tc.wantResume || len(srv.Terminated) != 0 {
				t.Errorf("Resumed = %d, Terminated = %v, want %d and none", srv.Resumed, srv.Terminated, tc.wantResume)
			}
		})
	}
}

func TestAttachWithoutCredentialsIsUnsigned(t *testing.T) {
	t.Parallel()
	srv, started := startOutOfBand(t)
	client := ssmsession.New(aws.Config{
		Region: "us-east-1",
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{}, errors.New("no credentials found")
		}),
	}, func(o *ssmsession.Options) { o.SSM = srv })
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	sh, err := client.AttachShell(ctx, &ssmsession.AttachInput{
		StreamURL:  aws.ToString(started.StreamUrl),
		TokenValue: aws.ToString(started.TokenValue),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sh.Close(); err != nil {
		t.Error(err)
	}
	defer srv.Lock()()
	if len(srv.Headers) != 1 || srv.Headers[0].Get("Authorization") != "" {
		t.Errorf("headers = %v, want one unsigned request", srv.Headers)
	}
}

func TestAttachUnknownSessionIDIsDetached(t *testing.T) {
	t.Parallel()
	srv, started := startOutOfBand(t)
	sh, err := attachTestClient(srv).AttachShell(t.Context(), &ssmsession.AttachInput{
		StreamURL:  strings.Replace(aws.ToString(started.StreamUrl), "/v1/data-channel/", "/other/", 1),
		TokenValue: aws.ToString(started.TokenValue),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sh.Close(); err != nil {
		t.Error(err)
	}
	defer srv.Lock()()
	if len(srv.Terminated) != 0 {
		t.Errorf("Terminated = %q, want none", srv.Terminated)
	}
}

func TestAttachDetachedSSHCloseDisconnects(t *testing.T) {
	t.Parallel()
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	disconnected := make(chan struct{})
	go func() {
		defer close(disconnected)
		conn, err := backend.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(io.Discard, conn)
	}()
	srv := fakessm.New()
	defer srv.Close()
	srv.SessionType = message.Port
	srv.Properties = map[string]string{"portNumber": "22"}
	srv.Handler = fakessm.Basic(backend.Addr().String(), true)
	started, err := srv.StartSession(t.Context(), &ssm.StartSessionInput{Target: aws.String("i-ssh")})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := attachTestClient(srv).AttachSSH(t.Context(), &ssmsession.AttachInput{
		StreamURL:  aws.ToString(started.StreamUrl),
		TokenValue: aws.ToString(started.TokenValue),
		Detach:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Error(err)
	}
	select {
	case <-disconnected:
	case <-time.After(5 * time.Second):
		t.Error("the agent is still connected to the destination")
	}
	defer srv.Lock()()
	if len(srv.Terminated) != 0 {
		t.Errorf("Terminated = %v, want no API calls", srv.Terminated)
	}
}

func TestAttachToSessionInUse(t *testing.T) {
	t.Parallel()
	srv := fakessm.New()
	defer srv.Close()
	srv.Handler = fakessm.Echo
	owner, err := attachTestClient(srv).Shell(t.Context(), &ssmsession.ShellInput{Target: "i-1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(owner, "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(owner, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	resumed := make(chan struct{})
	srv.OnResume = sync.OnceFunc(func() { close(resumed) })
	go func() {
		<-resumed
		for range 20 { // the connection is established some time after this
			time.Sleep(50 * time.Millisecond)
			srv.Agent().Send(message.Output, []byte("y"))
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	_, err = attachTestClient(srv).AttachShell(ctx, &ssmsession.AttachInput{SessionID: owner.ID()})
	if err == nil || !strings.Contains(err.Error(), "already had another client") {
		t.Errorf("AttachShell = %v", err)
	}
	// The agent forgets what was acknowledged, whoever did that.
	got := make(chan string, 1)
	go func() {
		b := make([]byte, 20)
		n, _ := io.ReadFull(owner, b)
		got <- string(b[:n])
	}()
	select {
	case s := <-got:
		if s != strings.Repeat("y", 20) {
			t.Errorf("the owner received %q", s)
		}
	case <-time.After(10 * time.Second):
		t.Error("the owner lost output")
	}
	defer srv.Lock()()
	if len(srv.Terminated) != 0 {
		t.Errorf("Terminated = %v, want none", srv.Terminated)
	}
}

// A completed handshake doesn't mean the caller can use the session. Rejecting
// it must neither invoke TerminateSession nor send the Port termination flag.
func TestAttachRejectedAfterHandshake(t *testing.T) {
	for _, tc := range []struct {
		name    string
		typ     message.SessionType
		props   any
		version string
	}{
		{"wrong session", message.StandardStream, nil, "3.3.0.0"},
		{"wrong port type", message.Port, map[string]string{"portNumber": "22"}, "3.3.0.0"},
		{"old agent", message.Port, fakessm.PortProperties, "3.0.196.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := fakessm.New()
			defer srv.Close()
			srv.SessionType, srv.Properties, srv.AgentVersion = tc.typ, tc.props, tc.version
			srv.Handler = func(ctx context.Context, _ *fakessm.Agent) string {
				<-ctx.Done()
				return ""
			}
			out, err := srv.StartSession(t.Context(), &ssm.StartSessionInput{Target: aws.String(target)})
			if err != nil {
				t.Fatal(err)
			}
			_, err = attachTestClient(srv).AttachForward(t.Context(), &ssmsession.AttachInput{SessionID: *out.SessionId})
			if err == nil {
				t.Fatal("accepted incompatible session")
			}
			if n := terminated(srv); n != 0 {
				t.Errorf("terminated %d sessions", n)
			}
			select {
			case p, ok := <-srv.Agent().In:
				if ok {
					t.Errorf("sent unexpected payload %v", p)
				}
			default:
			}
		})
	}
}
