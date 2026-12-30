package ssmsession_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/smithy-go"
	"github.com/bored-engineer/ssmsession"
	"github.com/bored-engineer/ssmsession/internal/fakessm"
	"github.com/bored-engineer/ssmsession/internal/message"
)

const target = "i-0123456789abcdef0"

func newClient(t *testing.T, configure func(*fakessm.Server)) (*fakessm.Server, *ssmsession.Client, context.Context) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	srv := fakessm.New()
	t.Cleanup(srv.Close)
	srv.Handler = fakessm.Echo
	if configure != nil {
		configure(srv)
	}
	cfg := aws.Config{Region: "us-east-1", Credentials: credentials.NewStaticCredentialsProvider("AKID", "SECRET", "SESSION")}
	return srv, ssmsession.New(cfg, func(o *ssmsession.Options) {
		o.SSM, o.KMS = srv, srv
		o.ReconnectTimeout = 2 * time.Second
	}), ctx
}

func port(props any) func(*fakessm.Server) {
	return func(s *fakessm.Server) {
		s.SessionType, s.Properties = message.Port, props
	}
}

func checkEcho(t *testing.T, rw io.ReadWriter, size int) {
	t.Helper()
	want := make([]byte, size)
	_, _ = rand.Read(want)
	// EOT makes the fake shell exit.
	want = bytes.ReplaceAll(want, []byte{4}, []byte{5})
	errc := make(chan error, 1)
	go func() {
		_, err := rw.Write(want)
		errc <- err
	}()
	got := make([]byte, size)
	if _, err := io.ReadFull(rw, got); err != nil {
		t.Fatalf("reading echo: %v", err)
	}
	if err := <-errc; err != nil {
		t.Fatalf("writing: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("echo differs from input")
	}
}

func parameter(srv *fakessm.Server, name string) string {
	defer srv.Lock()()
	if v := srv.Started[0].Parameters[name]; len(v) == 1 {
		return v[0]
	}
	return ""
}

func document(srv *fakessm.Server) string {
	defer srv.Lock()()
	return aws.ToString(srv.Started[0].DocumentName)
}

func terminated(srv *fakessm.Server) int {
	defer srv.Lock()()
	return len(srv.Terminated)
}

func TestShell(t *testing.T) {
	for name, configure := range map[string]func(*fakessm.Server){
		"handshake":    nil,
		"no handshake": func(s *fakessm.Server) { s.SkipHandshake = true },
		"encrypted":    func(s *fakessm.Server) { s.KMSKeyID = "arn:aws:kms:us-east-1:1:key/k" },
		"encrypted with KMS challenge": func(s *fakessm.Server) {
			s.KMSKeyID = "arn:aws:kms:us-east-1:1:key/k"
			s.KMSChallenge = "+/8AAQIDBAUGBwgJCgsMDQ=="
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv, client, ctx := newClient(t, func(s *fakessm.Server) {
				if configure != nil {
					configure(s)
				}
				s.Handler = func(ctx context.Context, a *fakessm.Agent) string {
					a.Send(message.Output, []byte("$ "))
					if p := <-a.In; p.Type != message.Size || string(p.Data) != `{"cols":80,"rows":24}` {
						return fmt.Sprintf("unexpected payload %+v", p)
					}
					return fakessm.Echo(ctx, a)
				}
			})
			sh, err := client.Shell(ctx, &ssmsession.ShellInput{Target: target, Cols: 80, Rows: 24, Reason: "test"})
			if err != nil {
				t.Fatal(err)
			}
			defer sh.Close()
			prompt := make([]byte, 2)
			if _, err := io.ReadFull(sh, prompt); err != nil || string(prompt) != "$ " {
				t.Fatalf("prompt = %q, %v (%s)", prompt, err, sh.CloseReason())
			}
			checkEcho(t, sh, 5000)
			if got := sh.Handshake().Encrypted; got != (srv.KMSKeyID != "") {
				t.Errorf("Encrypted = %v", got)
			}
			if name != "no handshake" && sh.Handshake().CustomerMessage != "welcome" {
				t.Errorf("CustomerMessage = %q", sh.Handshake().CustomerMessage)
			}
			// The remote side ends the session.
			if _, err := sh.Write([]byte("bye\x04")); err != nil {
				t.Fatal(err)
			}
			if rest, err := io.ReadAll(sh); err != nil || string(rest) != "bye" {
				t.Errorf("rest = %q, %v", rest, err)
			}
			if err := sh.Close(); err != nil {
				t.Error(err)
			}
			if n := terminated(srv); n != 0 {
				t.Errorf("terminated %d times after a remote close", n)
			}
			if document(srv) != "" {
				t.Errorf("document = %q", document(srv))
			}
			defer srv.Lock()()
			if srv.KMSKeyID != "" {
				if len(srv.Contexts) != 1 {
					t.Fatalf("got %d KMS requests, want 1", len(srv.Contexts))
				}
				ec := srv.Contexts[0]
				challenge, present := ec["aws:ssm:RandomChallenge"]
				if ec["aws:ssm:SessionId"] != sh.ID() || ec["aws:ssm:TargetId"] != target ||
					challenge != srv.KMSChallenge || present != (srv.KMSChallenge != "") {
					t.Errorf("encryption context = %v", ec)
				}
			}
			h := srv.Headers[0]
			if auth := h.Get("Authorization"); !strings.Contains(auth, "/us-east-1/ssmmessages/aws4_request") || h.Get("X-Amz-Security-Token") != "SESSION" {
				t.Errorf("request is not signed: %q", auth)
			}
		})
	}
}

func TestShellCommandDocument(t *testing.T) {
	srv, client, ctx := newClient(t, func(s *fakessm.Server) { s.SessionType = message.InteractiveCommands })
	sh, err := client.Shell(ctx, &ssmsession.ShellInput{Target: target, Command: "top"})
	if err != nil {
		t.Fatal(err)
	}
	if err := sh.Close(); err != nil {
		t.Fatal(err)
	}
	if document(srv) != "AWS-StartInteractiveCommand" || parameter(srv, "command") != "top" {
		t.Errorf("started %q with command %q", document(srv), parameter(srv, "command"))
	}
	if terminated(srv) != 1 {
		t.Error("session was not terminated")
	}
	if _, err := sh.Write([]byte("x")); err == nil {
		t.Error("Write after Close succeeded")
	}
}

func TestCloseReportsTerminateError(t *testing.T) {
	denied := errors.New("denied")
	_, client, ctx := newClient(t, func(s *fakessm.Server) { s.TerminateErr = denied })
	sh, err := client.Shell(ctx, &ssmsession.ShellInput{Target: target})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := sh.Close(); !errors.Is(err, denied) {
			t.Errorf("Close = %v, want %v", err, denied)
		}
	}
}

func TestCloseAfterRemoteEnd(t *testing.T) {
	// Returned by AWS if the session ends just before it is terminated.
	ended := &smithy.GenericAPIError{Code: "ValidationException", Message: "Session is not in a valid state"}
	_, client, ctx := newClient(t, func(s *fakessm.Server) { s.TerminateErr = ended })
	sh, err := client.Shell(ctx, &ssmsession.ShellInput{Target: target})
	if err != nil {
		t.Fatal(err)
	}
	if err := sh.Close(); err != nil {
		t.Errorf("Close = %v", err)
	}
}

func TestReconnect(t *testing.T) {
	srv, client, ctx := newClient(t, nil)
	sh, err := client.Shell(ctx, &ssmsession.ShellInput{Target: target})
	if err != nil {
		t.Fatal(err)
	}
	defer sh.Close()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(300 * time.Millisecond):
				srv.Agent().Disconnect()
			}
		}
	})
	checkEcho(t, sh, 1_000_000)
	close(stop)
	wg.Wait()
	defer srv.Lock()()
	if srv.Resumed == 0 {
		t.Error("the session was never resumed")
	}
}

// TestEndsWhileDisconnected ends the session before or after ResumeSession. In
// the latter case the connection succeeds, but the client is told nothing.
func TestEndsWhileDisconnected(t *testing.T) {
	for _, when := range []string{"before resume", "after resume"} {
		for _, exit := range []string{"", "EXIT_CODE: 3"} {
			t.Run(when+"/"+exit, func(t *testing.T) {
				t.Parallel()
				resumed := make(chan struct{})
				var once sync.Once
				srv, client, ctx := newClient(t, func(s *fakessm.Server) {
					s.SessionType = message.NonInteractiveCommands
					s.Handler = func(_ context.Context, a *fakessm.Agent) string {
						a.Send(message.Output, []byte("out"))
						if exit != "" {
							a.Send(message.ExitCode, []byte(exit))
						}
						a.Drain()
						a.Disconnect()
						if when == "after resume" {
							<-resumed
						}
						return ""
					}
				})
				if when == "after resume" {
					srv.OnResume = func() {
						once.Do(func() {
							close(resumed)
							for !srv.Agent().Ended() {
								time.Sleep(time.Millisecond)
							}
						})
					}
				}
				out, err := client.Command(target, "x").Output(ctx)
				if string(out) != "out" {
					t.Errorf("output = %q", out)
				}
				var status *ssmsession.ExitError
				if exit == "" && !errors.Is(err, ssmsession.ErrEnded) {
					t.Errorf("Output = %v, want %v", err, ssmsession.ErrEnded)
				} else if exit != "" && (!errors.As(err, &status) || status.Code != 3) {
					t.Errorf("Output = %v, want exit status 3", err)
				}
			})
		}
	}
}

func TestResumeFailure(t *testing.T) {
	for name, tc := range map[string]struct {
		configure func(*fakessm.Server)
		want      string
	}{
		"expired": {func(s *fakessm.Server) { s.ResumeExpired = true }, "expired"},
		"error":   {func(s *fakessm.Server) { s.ResumeErr = errors.New("throttled") }, "throttled"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv, client, ctx := newClient(t, tc.configure)
			sh, err := client.Shell(ctx, &ssmsession.ShellInput{Target: target})
			if err != nil {
				t.Fatal(err)
			}
			defer sh.Close()
			srv.Agent().Disconnect()
			if _, err := sh.Read(make([]byte, 1)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Read = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestStartFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		configure func(*fakessm.Server)
		want      string
	}{
		"unsupported action": {func(s *fakessm.Server) { s.ExtraAction = "Dance" }, "unsupported action"},
		"unknown type":       {func(s *fakessm.Server) { s.SessionType = "Bogus" }, "unknown session type"},
		"wrong type":         {port(nil), `type "Port"`},
	} {
		t.Run(name, func(t *testing.T) {
			srv, client, ctx := newClient(t, tc.configure)
			_, err := client.Shell(ctx, &ssmsession.ShellInput{Target: target})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Shell = %v, want %q", err, tc.want)
			}
			if terminated(srv) != 1 {
				t.Errorf("terminated %d times, want 1", terminated(srv))
			}
		})
	}
}

func TestStartContext(t *testing.T) {
	// An agent that never sends output keeps a shell without handshake pending.
	srv, client, _ := newClient(t, func(s *fakessm.Server) { s.SkipHandshake = true })
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := client.Shell(ctx, &ssmsession.ShellInput{Target: target}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Shell = %v", err)
	}
	if terminated(srv) != 1 {
		t.Error("session was not terminated")
	}
}

func command(exit string) func(*fakessm.Server) {
	return func(s *fakessm.Server) {
		s.SessionType = message.NonInteractiveCommands
		s.Handler = func(_ context.Context, a *fakessm.Agent) string {
			a.Send(message.Output, []byte("out"))
			a.Send(message.StdErr, []byte("err"))
			if exit != "" {
				a.Send(message.ExitCode, []byte(exit))
				return ""
			}
			return "killed"
		}
	}
}

func TestCommand(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		srv, client, ctx := newClient(t, command("EXIT_CODE: 0"))
		out, err := client.Command(target, "uname").Output(ctx)
		if err != nil || string(out) != "out" {
			t.Errorf("Output = %q, %v", out, err)
		}
		if document(srv) != "AWS-StartNonInteractiveCommand" || parameter(srv, "command") != "uname" || parameter(srv, "separateOutputStream") != "true" {
			t.Errorf("started %q with %v", document(srv), srv.Started[0].Parameters)
		}
	})
	t.Run("encrypted failure", func(t *testing.T) {
		_, client, ctx := newClient(t, func(s *fakessm.Server) {
			command("EXIT_CODE: 3")(s)
			s.KMSKeyID = "k"
		})
		_, err := client.Command(target, "false").Output(ctx)
		var exit *ssmsession.ExitError
		if !errors.As(err, &exit) || exit.Code != 3 || string(exit.Stderr) != "err" {
			t.Errorf("Output = %#v", err)
		}
	})
	t.Run("combined", func(t *testing.T) {
		_, client, ctx := newClient(t, command("EXIT_CODE: 0"))
		if out, err := client.Command(target, "x").CombinedOutput(ctx); err != nil || string(out) != "outerr" {
			t.Errorf("CombinedOutput = %q, %v", out, err)
		}
	})
	t.Run("no exit status", func(t *testing.T) {
		_, client, ctx := newClient(t, command(""))
		err := client.Command(target, "x").Run(ctx)
		if !errors.Is(err, ssmsession.ErrNoExitStatus) || !strings.Contains(err.Error(), "killed") {
			t.Errorf("Run = %v", err)
		}
	})
	t.Run("merged", func(t *testing.T) {
		srv, client, ctx := newClient(t, func(s *fakessm.Server) {
			s.SessionType = message.NonInteractiveCommands
			s.Handler = func(_ context.Context, a *fakessm.Agent) string {
				a.Send(message.Output, []byte("out"))
				return ""
			}
		})
		cmd := client.Command(target, "x")
		cmd.MergeOutput = true
		if err := cmd.Run(ctx); err != nil {
			t.Error(err)
		}
		if got := parameter(srv, "separateOutputStream"); got != "" {
			t.Errorf("separateOutputStream = %q", got)
		}
	})
	t.Run("malformed exit code", func(t *testing.T) {
		_, client, ctx := newClient(t, command("0"))
		if err := client.Command(target, "x").Run(ctx); err == nil || !strings.Contains(err.Error(), "malformed") {
			t.Errorf("Run = %v", err)
		}
	})
	t.Run("canceled", func(t *testing.T) {
		srv, client, _ := newClient(t, func(s *fakessm.Server) { s.SessionType = message.NonInteractiveCommands })
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		if err := client.Command(target, "sleep").Run(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Run = %v", err)
		}
		if terminated(srv) != 1 {
			t.Error("session was not terminated")
		}
	})
}

type blockingWriter struct {
	entered chan struct{}
	release chan struct{}
}

func (w *blockingWriter) Write(p []byte) (int, error) {
	close(w.entered)
	<-w.release
	return len(p), nil
}

func TestCommandCancelWhileWriting(t *testing.T) {
	for _, stream := range []message.PayloadType{message.Output, message.StdErr} {
		t.Run(fmt.Sprint(stream), func(t *testing.T) {
			killed := make(chan struct{})
			srv, client, base := newClient(t, func(s *fakessm.Server) {
				s.SessionType = message.NonInteractiveCommands
				s.Handler = func(ctx context.Context, a *fakessm.Agent) string {
					a.Send(stream, []byte("output"))
					<-ctx.Done()
					close(killed)
					return ""
				}
			})
			w := &blockingWriter{entered: make(chan struct{}), release: make(chan struct{})}
			release := sync.OnceFunc(func() { close(w.release) })
			defer release()
			ctx, cancel := context.WithCancel(base)
			defer cancel()
			cmd := client.Command(target, "long-running")
			cmd.Stdout, cmd.Stderr = w, w
			finished := make(chan error, 1)
			go func() { finished <- cmd.Run(ctx) }()
			select {
			case <-w.entered:
			case err := <-finished:
				t.Fatalf("Run returned before writing output: %v", err)
			case <-base.Done():
				t.Fatal(base.Err())
			}
			cancel()
			select {
			case <-killed:
			case <-time.After(2 * time.Second):
				t.Fatal("cancellation did not terminate the session while output was blocked")
			}
			release()
			if err := <-finished; !errors.Is(err, context.Canceled) {
				t.Errorf("Run = %v, want context.Canceled", err)
			}
			if n := terminated(srv); n != 1 {
				t.Errorf("terminated %d times, want 1", n)
			}
		})
	}
}

// echoServer is a TCP server that greets its clients.
func echoServer(t *testing.T) string {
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
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	return l.Addr().String()
}

func closedPort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func TestDialSSH(t *testing.T) {
	addr := echoServer(t)
	srv, client, ctx := newClient(t, func(s *fakessm.Server) {
		port(map[string]string{"portNumber": "22"})(s)
		s.Handler = fakessm.Basic(addr, true)
	})
	conn, err := client.DialSSH(ctx, &ssmsession.SSHInput{Target: target})
	if err != nil {
		t.Fatal(err)
	}
	checkEcho(t, conn, 50_000)
	if got := conn.RemoteAddr().String(); got != target+":22" {
		t.Errorf("RemoteAddr = %q", got)
	}
	_ = conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	var nerr net.Error
	if _, err := conn.Read(make([]byte, 1)); !errors.As(err, &nerr) || !nerr.Timeout() {
		t.Errorf("Read = %v, want a timeout", err)
	}
	if err := conn.Close(); err != nil {
		t.Error(err)
	}
	if document(srv) != "AWS-StartSSHSession" || parameter(srv, "portNumber") != "22" {
		t.Errorf("started %q with port %q", document(srv), parameter(srv, "portNumber"))
	}
}

func TestDialSSHRejectsForwarding(t *testing.T) {
	srv, client, ctx := newClient(t, port(fakessm.PortProperties))
	conn, err := client.DialSSH(ctx, &ssmsession.SSHInput{
		Target: target, DocumentName: "AWS-StartPortForwardingSession",
	})
	if conn != nil {
		defer conn.Close()
		t.Fatal("DialSSH returned a raw connection for a forwarding session")
	}
	if err == nil || !strings.Contains(err.Error(), "LocalPortForwarding") || terminated(srv) != 1 {
		t.Errorf("DialSSH = %v, terminations = %d", err, terminated(srv))
	}
}

func TestDialSSHLegacyAgent(t *testing.T) {
	_, client, ctx := newClient(t, func(s *fakessm.Server) {
		port(map[string]string{"portNumber": "22"})(s)
		s.AgentVersion = "2.3.672.0" // predates the forwarding disconnect flag
	})
	conn, err := client.DialSSH(ctx, &ssmsession.SSHInput{Target: target, DocumentName: "CustomSSH"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	checkEcho(t, conn, 100)
}

func TestDialSSHRefused(t *testing.T) {
	_, client, ctx := newClient(t, func(s *fakessm.Server) {
		port(nil)(s)
		s.Handler = fakessm.Basic(closedPort(t), true)
	})
	conn, err := client.DialSSH(ctx, &ssmsession.SSHInput{Target: target})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Read(make([]byte, 1)); err == nil || !strings.Contains(err.Error(), "Unable to connect to specified port") {
		t.Errorf("Read = %v", err)
	}
}

func TestCommandMergedFailure(t *testing.T) {
	_, client, ctx := newClient(t, func(s *fakessm.Server) {
		s.SessionType = message.NonInteractiveCommands
		s.Handler = func(context.Context, *fakessm.Agent) string { return "The user name or password is incorrect." }
	})
	cmd := client.Command(target, "true")
	cmd.MergeOutput = true
	if err := cmd.Run(ctx); err == nil || !strings.Contains(err.Error(), "password is incorrect") {
		t.Errorf("Run = %v", err)
	}
}

func TestCommandMergedMalformedClose(t *testing.T) {
	for _, payload := range []string{"{", "null", `{"Output":42}`} {
		t.Run(payload, func(t *testing.T) {
			_, client, ctx := newClient(t, func(s *fakessm.Server) {
				s.SessionType = message.NonInteractiveCommands
				s.Handler = func(_ context.Context, a *fakessm.Agent) string {
					a.Send(message.Output, []byte("partial"))
					return "failed to run command"
				}
				s.ToClient = func(b []byte) [][]byte {
					var m message.Message
					if m.UnmarshalBinary(b) == nil && m.Type == message.ChannelClosed {
						m.Payload = []byte(payload)
						b, _ = m.MarshalBinary()
					}
					return [][]byte{b}
				}
			})
			cmd := client.Command(target, "test")
			cmd.MergeOutput = true
			out, err := cmd.Output(ctx)
			if string(out) != "partial" || !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("Output = %q, %v, want partial output and io.ErrUnexpectedEOF", out, err)
			}
		})
	}
}

func TestCommandExitedWithoutTermination(t *testing.T) {
	for _, code := range []int{0, 3} {
		srv, client, ctx := newClient(t, func(s *fakessm.Server) {
			s.SessionType = message.NonInteractiveCommands
			s.TerminateErr = errors.New("access denied")
			s.Handler = func(ctx context.Context, a *fakessm.Agent) string {
				a.Send(message.ExitCode, fmt.Appendf(nil, "EXIT_CODE: %d", code))
				<-ctx.Done()
				return ""
			}
		})
		err := client.Command(target, "true").Run(ctx)
		if exit := (*ssmsession.ExitError)(nil); code == 0 && err != nil || code != 0 && (!errors.As(err, &exit) || exit.Code != code || err != error(exit)) {
			t.Errorf("Run = %v for exit status %d", err, code)
		}
		if n := terminated(srv); n != 1 {
			t.Errorf("terminated %d times, want 1", n)
		}
	}
}

// TestCommandStartFailure mirrors how the agent reports that it could not start
// a command: the exit status comes first, and the reason a second later.
func TestCommandStartFailure(t *testing.T) {
	t.Parallel()
	const reason = "could not start command"
	_, client, ctx := newClient(t, func(s *fakessm.Server) {
		s.SessionType = message.NonInteractiveCommands
		s.Handler = func(ctx context.Context, a *fakessm.Agent) string {
			a.Send(message.ExitCode, []byte("EXIT_CODE: 1"))
			select {
			case <-time.After(time.Second):
				a.Send(message.StdErr, []byte(reason))
			case <-ctx.Done():
			}
			return ""
		}
	})
	_, err := client.Command(target, "x").Output(ctx)
	// The documentation promises this type, not just an error wrapping it.
	exit, ok := err.(*ssmsession.ExitError)
	if !ok || exit.Code != 1 || string(exit.Stderr) != reason {
		t.Errorf("Output = %#v, want exit status 1 with stderr %q", err, reason)
	}
}

func TestShellEnded(t *testing.T) {
	_, client, ctx := newClient(t, func(s *fakessm.Server) {
		s.SessionType = message.InteractiveCommands
		s.Handler = func(_ context.Context, a *fakessm.Agent) string {
			a.Send(message.Output, []byte("output"))
			return "a reason"
		}
	})
	sh, err := client.Shell(ctx, &ssmsession.ShellInput{Target: target, Command: "true"})
	if err != nil {
		t.Fatal(err)
	}
	<-sh.Done()
	_, writeErr := sh.Write([]byte("x"))
	for name, err := range map[string]error{"Write": writeErr, "Resize": sh.Resize(ctx, 80, 24)} {
		if !errors.Is(err, io.ErrUnexpectedEOF) || !strings.Contains(err.Error(), "a reason") {
			t.Errorf("%s = %v", name, err)
		}
	}
	if out, err := io.ReadAll(sh); err != nil || string(out) != "output" {
		t.Errorf("output = %q, %v", out, err)
	}
	if err := sh.Close(); err != nil {
		t.Errorf("Close = %v", err)
	}
}

// The command may end before the terminal size is sent.
func TestShellShortCommand(t *testing.T) {
	_, client, ctx := newClient(t, func(s *fakessm.Server) {
		s.SkipHandshake = true
		s.Handler = func(_ context.Context, a *fakessm.Agent) string {
			a.Send(message.Output, []byte("output"))
			return ""
		}
	})
	for range 100 {
		sh, err := client.Shell(ctx, &ssmsession.ShellInput{Target: target, Command: "true", Cols: 80, Rows: 24})
		if err != nil {
			t.Fatal(err)
		}
		if out, err := io.ReadAll(sh); err != nil || string(out) != "output" {
			t.Fatalf("output = %q, %v", out, err)
		}
		if err := sh.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// flood waits for input and then sends more than the client buffers.
func flood(ctx context.Context, a *fakessm.Agent) string {
	select {
	case <-a.In:
	case <-ctx.Done():
	}
	for range 3000 {
		a.Send(message.Output, []byte("x"))
	}
	for {
		select {
		case <-a.In:
		case <-ctx.Done():
			return ""
		}
	}
}

func TestCloseWithUnreadOutput(t *testing.T) {
	for name, tc := range map[string]struct {
		typ  message.SessionType
		dial func(context.Context, *ssmsession.Client) (io.WriteCloser, error)
	}{
		"shell": {message.InteractiveCommands, func(ctx context.Context, c *ssmsession.Client) (io.WriteCloser, error) {
			return c.Shell(ctx, &ssmsession.ShellInput{Target: target, Command: "yes"})
		}},
		"ssh": {message.Port, func(ctx context.Context, c *ssmsession.Client) (io.WriteCloser, error) {
			return c.DialSSH(ctx, &ssmsession.SSHInput{Target: target})
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv, client, ctx := newClient(t, func(s *fakessm.Server) {
				s.SessionType, s.Handler = tc.typ, flood
			})
			conn, err := tc.dial(ctx, client)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Write([]byte("start")); err != nil {
				t.Fatal(err)
			}
			time.Sleep(300 * time.Millisecond) // until the client stops reading
			if _, err := conn.Write([]byte("stop")); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			if err := conn.Close(); err != nil {
				t.Errorf("Close = %v", err)
			}
			if d := time.Since(start); d > 2*time.Second {
				t.Errorf("Close took %v", d)
			}
			if n := terminated(srv); n != 1 {
				t.Errorf("terminated %d times, want 1", n)
			}
		})
	}
}

func TestDialSSHRemoteEndWithUnreadOutput(t *testing.T) {
	const greeting = "unread greeting"
	_, client, ctx := newClient(t, func(s *fakessm.Server) {
		port(nil)(s)
		s.Handler = func(_ context.Context, a *fakessm.Agent) string {
			a.Send(message.Output, []byte(greeting))
			return ""
		}
	})
	conn, err := client.DialSSH(ctx, &ssmsession.SSHInput{Target: target})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	select {
	case <-conn.Done():
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	// The deadline bounds a regression that would otherwise block indefinitely.
	_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := conn.Write(make([]byte, 64<<10)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("Write after remote end = %v, want io.ErrUnexpectedEOF", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if got, err := io.ReadAll(conn); err != nil || string(got) != greeting {
		t.Errorf("unread output = %q, %v", got, err)
	}
}

func TestForwardMux(t *testing.T) {
	for _, key := range []string{"", "k"} {
		t.Run("key="+key, func(t *testing.T) {
			addr := echoServer(t)
			srv, client, ctx := newClient(t, func(s *fakessm.Server) {
				port(fakessm.PortProperties)(s)
				s.KMSKeyID = key
				s.Handler = fakessm.Mux(addr)
			})
			f, err := client.Forward(ctx, &ssmsession.ForwardInput{Target: target, Host: "db.internal", Port: 5432})
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			var wg sync.WaitGroup
			for range 5 {
				wg.Go(func() {
					conn, err := f.Dial(ctx)
					if err != nil {
						t.Error(err)
						return
					}
					defer conn.Close()
					want := bytes.Repeat([]byte("0123456789abcdef"), 2000)
					go conn.Write(want)
					got := make([]byte, len(want))
					if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, want) {
						t.Errorf("echo failed: %v", err)
					}
				})
			}
			wg.Wait()
			if document(srv) != "AWS-StartPortForwardingSessionToRemoteHost" || parameter(srv, "host") != "db.internal" || parameter(srv, "portNumber") != "5432" {
				t.Errorf("started %q with %v", document(srv), srv.Started[0].Parameters)
			}
			if err := f.Close(); err != nil {
				t.Error(err)
			}
			if _, err := f.Dial(ctx); err == nil {
				t.Error("Dial after Close succeeded")
			}
		})
	}
}

func TestForwardRefused(t *testing.T) {
	_, client, ctx := newClient(t, func(s *fakessm.Server) {
		port(fakessm.PortProperties)(s)
		s.Handler = fakessm.Mux(closedPort(t))
	})
	f, err := client.Forward(ctx, &ssmsession.ForwardInput{Target: target, Port: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	conn, err := f.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, ssmsession.ErrConnectionRefused) {
		t.Errorf("Read = %v", err)
	}
}

func TestForwardHTTP(t *testing.T) {
	var hits atomic.Int64
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.Copy(w, r.Body)
	}))
	defer web.Close()
	_, client, ctx := newClient(t, func(s *fakessm.Server) {
		port(fakessm.PortProperties)(s)
		s.Handler = fakessm.Mux(web.Listener.Addr().String())
	})
	f, err := client.Forward(ctx, &ssmsession.ForwardInput{Target: target, Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	hc := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return f.Dial(ctx) },
	}}
	defer hc.CloseIdleConnections()
	for i := range 5 {
		want := fmt.Sprint("request ", i)
		resp, err := hc.Post("http://node/", "text/plain", strings.NewReader(want))
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(got) != want {
			t.Errorf("response = %q, %v", got, err)
		}
	}
	if hits.Load() != 5 {
		t.Errorf("server saw %d requests", hits.Load())
	}
}

func TestForwardServe(t *testing.T) {
	for _, network := range []string{"tcp", "unix"} {
		for name, version := range map[string]string{"mux": "3.3.1611.0", "basic": "3.0.196.0"} {
			t.Run(network+"/"+name, func(t *testing.T) {
				addr := echoServer(t)
				_, client, ctx := newClient(t, func(s *fakessm.Server) {
					port(fakessm.PortProperties)(s)
					s.AgentVersion = version
					s.Handler = fakessm.Mux(addr)
					if name == "basic" {
						s.Handler = fakessm.Basic(addr, false)
					}
				})
				f, err := client.Forward(ctx, &ssmsession.ForwardInput{Target: target, Port: 80})
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				listen := "127.0.0.1:0"
				if network == "unix" {
					listen = filepath.Join(t.TempDir(), "s")
				}
				l, err := net.Listen(network, listen)
				if err != nil {
					t.Skipf("listening: %v", err)
				}
				serveCtx, stop := context.WithCancel(ctx)
				defer stop()
				errc := make(chan error, 1)
				go func() { errc <- f.Serve(serveCtx, l) }()
				for range 3 {
					conn, err := net.Dial(network, l.Addr().String())
					if err != nil {
						t.Fatal(err)
					}
					checkEcho(t, conn, 20_000)
					conn.Close()
				}
				stop()
				if err := <-errc; !errors.Is(err, context.Canceled) {
					t.Errorf("Serve = %v", err)
				}
			})
		}
	}
}

// TestForwardServerFirst uses a protocol in which the client waits for the
// server, on connections made well after the session was started.
func TestForwardServerFirst(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.WriteString(conn, "hello")
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()
	for name, version := range map[string]string{"mux": "3.3.1611.0", "basic": "3.0.196.0"} {
		t.Run(name, func(t *testing.T) {
			_, client, ctx := newClient(t, func(s *fakessm.Server) {
				port(fakessm.PortProperties)(s)
				s.AgentVersion = version
				s.Handler = fakessm.Mux(l.Addr().String())
				if name == "basic" {
					s.Handler = fakessm.Basic(l.Addr().String(), false)
				}
			})
			f, err := client.Forward(ctx, &ssmsession.ForwardInput{Target: target, Port: 80})
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			time.Sleep(50 * time.Millisecond)
			for range 3 {
				conn, err := f.Dial(ctx)
				if err != nil {
					t.Fatal(err)
				}
				_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
				buf := make([]byte, 5)
				if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "hello" {
					t.Errorf("Read = %q, %v", buf, err)
				}
				conn.Close()
			}
		})
	}
}

// TestForwardDialContext dials while the send window is full, because the
// agent has stopped reading.
func TestForwardDialContext(t *testing.T) {
	var stalled atomic.Bool
	release := make(chan struct{})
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
	defer f.Close()
	resume := sync.OnceFunc(func() { close(release) })
	defer resume()
	conn, err := f.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	checkEcho(t, conn, 100)
	stalled.Store(true)
	go func() { _, _ = conn.Write(make([]byte, 2<<20)) }()
	go func() { _, _ = io.Copy(io.Discard, conn) }()

	// Dial succeeds until the window is full.
	for err == nil {
		dialCtx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
		start := time.Now()
		_, err = f.Dial(dialCtx)
		cancel()
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("Dial = %v after %v", err, d)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
		t.Fatalf("Dial = %v", err)
	}

	// The abandoned connection does not affect later ones.
	resume()
	conn, err = f.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	checkEcho(t, conn, 100)
}

// TestClosed checks that connections report being closed like those of net.
func TestClosed(t *testing.T) {
	addr := echoServer(t)
	forward := func(version string, handler func(string) func(context.Context, *fakessm.Agent) string, closeForwarder bool) func(*testing.T) (io.ReadWriter, func()) {
		return func(t *testing.T) (io.ReadWriter, func()) {
			_, client, ctx := newClient(t, func(s *fakessm.Server) {
				port(fakessm.PortProperties)(s)
				s.AgentVersion = version
				s.Handler = handler(addr)
			})
			f, err := client.Forward(ctx, &ssmsession.ForwardInput{Target: target, Port: 80})
			if err != nil {
				t.Fatal(err)
			}
			conn, err := f.Dial(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if !closeForwarder {
				t.Cleanup(func() { f.Close() })
				return conn, func() { conn.Close() }
			}
			return conn, func() {
				if err := f.Close(); err != nil {
					t.Errorf("Close = %v", err)
				}
				if _, err := f.Dial(ctx); !errors.Is(err, net.ErrClosed) {
					t.Errorf("Dial = %v", err)
				}
			}
		}
	}
	basic := func(addr string) func(context.Context, *fakessm.Agent) string { return fakessm.Basic(addr, false) }
	for name, open := range map[string]func(*testing.T) (io.ReadWriter, func()){
		"mux conn":        forward("3.3.1611.0", fakessm.Mux, false),
		"mux forwarder":   forward("3.3.1611.0", fakessm.Mux, true),
		"basic conn":      forward("3.0.196.0", basic, false),
		"basic forwarder": forward("3.0.196.0", basic, true),
		"ssh": func(t *testing.T) (io.ReadWriter, func()) {
			_, client, ctx := newClient(t, func(s *fakessm.Server) {
				port(nil)(s)
				s.Handler = fakessm.Basic(addr, true)
			})
			conn, err := client.DialSSH(ctx, &ssmsession.SSHInput{Target: target})
			if err != nil {
				t.Fatal(err)
			}
			if conn.ID() == "" {
				t.Error("no session ID")
			}
			return conn, func() { conn.Close() }
		},
		"shell": func(t *testing.T) (io.ReadWriter, func()) {
			_, client, ctx := newClient(t, nil)
			sh, err := client.Shell(ctx, &ssmsession.ShellInput{Target: target})
			if err != nil {
				t.Fatal(err)
			}
			return sh, func() {
				sh.Close()
				if !errors.Is(sh.Err(), net.ErrClosed) {
					t.Errorf("Err = %v", sh.Err())
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			conn, closeConn := open(t)
			checkEcho(t, conn, 100)
			blocked := make(chan error, 1)
			go func() {
				_, err := conn.Read(make([]byte, 1))
				blocked <- err
			}()
			time.Sleep(20 * time.Millisecond)
			closeConn()
			if err := <-blocked; !errors.Is(err, net.ErrClosed) {
				t.Errorf("blocked Read = %v", err)
			}
			if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
				t.Errorf("Read = %v", err)
			}
			if _, err := conn.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
				t.Errorf("Write = %v", err)
			}
		})
	}
}

func TestForwardOldAgent(t *testing.T) {
	_, client, ctx := newClient(t, func(s *fakessm.Server) {
		port(fakessm.PortProperties)(s)
		s.AgentVersion = "2.3.707.0"
		s.Handler = fakessm.Basic(echoServer(t), false)
	})
	_, err := client.Forward(ctx, &ssmsession.ForwardInput{Target: target, Port: 80})
	if err == nil || !strings.Contains(err.Error(), "2.3.714.0 or later") {
		t.Errorf("Forward = %v", err)
	}
}

func TestForwardRefusedBasic(t *testing.T) {
	_, client, ctx := newClient(t, func(s *fakessm.Server) {
		port(fakessm.PortProperties)(s)
		s.AgentVersion = "3.0.196.0"
		s.Handler = fakessm.Basic(closedPort(t), false)
	})
	f, err := client.Forward(ctx, &ssmsession.ForwardInput{Target: target, Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	// The session may end before or after Dial.
	conn, err := f.Dial(ctx)
	if err == nil {
		_, err = conn.Read(make([]byte, 1))
	}
	if !errors.Is(err, ssmsession.ErrConnectionRefused) {
		t.Errorf("Forward = %v", err)
	}
}

func TestForwardServeEndsWithSession(t *testing.T) {
	addr := echoServer(t)
	srv, client, ctx := newClient(t, func(s *fakessm.Server) {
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
	errc := make(chan error, 1)
	go func() { errc <- f.Serve(ctx, l) }()
	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	checkEcho(t, conn, 100)
	id := f.ID()
	if _, err := srv.TerminateSession(ctx, &ssm.TerminateSessionInput{SessionId: &id}); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("Serve = %v", err)
	}
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Error("the connection is still open")
	}
}

func TestForwardInvalid(t *testing.T) {
	_, client, ctx := newClient(t, port(map[string]string{"portNumber": "22"}))
	if _, err := client.Forward(ctx, &ssmsession.ForwardInput{Target: target}); err == nil {
		t.Error("Forward accepted port 0")
	}
	if _, err := client.Forward(ctx, &ssmsession.ForwardInput{Target: target, Port: 1}); err == nil || !strings.Contains(err.Error(), "does not support") {
		t.Errorf("Forward = %v", err)
	}
}

func TestCloseUnacknowledgedOutput(t *testing.T) {
	t.Parallel()
	denied := errors.New("denied")
	srv, client, ctx := newClient(t, func(s *fakessm.Server) { s.TerminateErr = denied })
	sh, err := client.Shell(ctx, &ssmsession.ShellInput{Target: target})
	if err != nil {
		t.Fatal(err)
	}
	srv.Agent().SetRefuse(true)
	if _, err := sh.Write([]byte("never accepted")); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := sh.Close(); !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, denied) {
			t.Errorf("Close = %v, want both flush timeout and termination error", err)
		}
	}
	if terminated(srv) != 1 {
		t.Error("expected one termination attempt")
	}
}

func TestCommandLostChannelClosed(t *testing.T) {
	t.Parallel()
	_, client, ctx := newClient(t, func(s *fakessm.Server) {
		command("EXIT_CODE: 3")(s)
		s.ToClient = func(b []byte) [][]byte {
			var m message.Message
			if m.UnmarshalBinary(b) == nil && m.Type == message.ChannelClosed {
				return nil
			}
			return [][]byte{b}
		}
	})
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := client.Command(target, "x").Output(ctx)
	var exit *ssmsession.ExitError
	if ctx.Err() != nil || !errors.As(err, &exit) || exit.Code != 3 || string(out) != "out" || string(exit.Stderr) != "err" {
		t.Errorf("Output = %q, %v (context %v)", out, err, ctx.Err())
	}
}

func TestInvalidSessionInputs(t *testing.T) {
	srv, client, ctx := newClient(t, nil)
	for _, port := range []int{-1, 65536} {
		if _, err := client.DialSSH(ctx, &ssmsession.SSHInput{Target: target, Port: port}); err == nil {
			t.Errorf("accepted port %d", port)
		}
	}
	if _, err := client.Shell(ctx, &ssmsession.ShellInput{Target: target, Cols: -1, Rows: 24}); err == nil {
		t.Error("accepted negative width")
	}
	if _, err := client.Shell(ctx, &ssmsession.ShellInput{Target: target, Cols: 65536, Rows: 24}); err == nil {
		t.Error("accepted a width that the agent truncates to zero")
	}
	if len(srv.Started) != 0 {
		t.Fatal("started sessions with invalid arguments")
	}
	sh, err := client.Shell(ctx, &ssmsession.ShellInput{Target: target})
	if err != nil {
		t.Fatal(err)
	}
	defer sh.Close()
	if err := sh.Resize(ctx, 80, -1); err == nil {
		t.Error("accepted negative height")
	}
	if err := sh.Resize(ctx, 80, 65536); err == nil {
		t.Error("accepted a height that the agent truncates to zero")
	}
	if err := sh.Resize(ctx, 65535, 65535); err != nil {
		t.Errorf("Resize = %v for the largest size", err)
	}
}

func TestForwardMalformedProperties(t *testing.T) {
	srv, client, ctx := newClient(t, port(map[string]int{"type": 1}))
	_, err := client.Forward(ctx, &ssmsession.ForwardInput{Target: target, Port: 80})
	var invalid *json.UnmarshalTypeError
	if !errors.As(err, &invalid) || terminated(srv) != 1 {
		t.Errorf("Forward = %v, terminations = %d", err, terminated(srv))
	}
}

func TestVerifyExpiredToken(t *testing.T) {
	t.Parallel()
	srv, client, ctx := newClient(t, func(s *fakessm.Server) {
		s.OnResume = func() {
			defer s.Lock()()
			s.ResumeExpired = true
		}
	})
	sh, err := client.Shell(ctx, &ssmsession.ShellInput{Target: target})
	if err != nil {
		t.Fatal(err)
	}
	defer sh.Close()
	// A retransmitted handshake would make the resumed connection active.
	srv.Agent().Drain()
	srv.Agent().Disconnect()
	select {
	case <-sh.Done():
		if !errors.Is(sh.Err(), ssmsession.ErrEnded) {
			t.Errorf("Err = %v", sh.Err())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("verification ignored expired token")
	}
}

func TestDialSSHOmittedProperties(t *testing.T) {
	_, client, ctx := newClient(t, func(s *fakessm.Server) {
		port(nil)(s)
		s.ToClient = func(b []byte) [][]byte {
			var m message.Message
			if m.UnmarshalBinary(b) == nil && m.PayloadType == message.HandshakeRequest {
				m.Payload = bytes.ReplaceAll(m.Payload, []byte(`,"Properties":null`), nil)
				b, _ = m.MarshalBinary()
			}
			return [][]byte{b}
		}
	})
	conn, err := client.DialSSH(ctx, &ssmsession.SSHInput{Target: target, DocumentName: "CustomSSH"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	checkEcho(t, conn, 64)
}

// The endpoint may only be trusted because of AWS_CA_BUNDLE, which the SDK
// applies to the client of the config.
func TestWebsocketUsesTransportOfConfig(t *testing.T) {
	t.Parallel()
	srv := fakessm.New()
	defer srv.Close()
	srv.Handler = fakessm.Echo
	started, err := srv.StartSession(t.Context(), &ssm.StartSessionInput{Target: aws.String("i-1")})
	if err != nil {
		t.Fatal(err)
	}
	backend, err := url.Parse(aws.ToString(started.StreamUrl))
	if err != nil {
		t.Fatal(err)
	}
	backend.Scheme = "http"
	proxy := httptest.NewUnstartedServer(httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: backend.Host}))
	proxy.EnableHTTP2 = true // must not be negotiated for websockets
	proxy.StartTLS()
	defer proxy.Close()
	stream := *backend
	stream.Scheme, stream.Host = "wss", proxy.Listener.Addr().String()

	roots := x509.NewCertPool()
	roots.AddCert(proxy.Certificate())
	cfg := aws.Config{
		Region: "us-east-1",
		HTTPClient: awshttp.NewBuildableClient().WithTransportOptions(func(tr *http.Transport) {
			tr.TLSClientConfig = &tls.Config{RootCAs: roots}
		}),
	}
	client := ssmsession.New(cfg, func(o *ssmsession.Options) { o.SSM, o.ReconnectTimeout = srv, 2*time.Second })
	sh, err := client.AttachShell(t.Context(), &ssmsession.AttachInput{StreamURL: stream.String(), TokenValue: aws.ToString(started.TokenValue)})
	if err != nil {
		t.Fatal(err)
	}
	if err := sh.Close(); err != nil {
		t.Error(err)
	}
}
