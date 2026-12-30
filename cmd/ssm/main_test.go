package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/bored-engineer/ssmsession"
	"github.com/bored-engineer/ssmsession/internal/fakessm"
	"github.com/bored-engineer/ssmsession/internal/message"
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

func newTestApp(srv *fakessm.Server, stdin io.Reader, stdout, stderr io.Writer) (*app, *commonOpts) {
	var captured commonOpts
	a := &app{
		stdin:  stdin,
		stdout: stdout,
		stderr: stderr,
		newClient: func(ctx context.Context, opts *commonOpts) (*ssmsession.Client, error) {
			captured = *opts
			return ssmsession.New(aws.Config{Region: "us-east-1"}, func(o *ssmsession.Options) {
				o.SSM = srv
				o.KMS = srv
				o.SendInterval = 0
			}), nil
		},
	}
	return a, &captured
}

func TestPipeInputFailure(t *testing.T) {
	for name, ended := range map[string]bool{"open": false, "ended": true} {
		t.Run(name, func(t *testing.T) {
			a := &app{
				stdin:  strings.NewReader("input"),
				stdout: io.Discard,
				stderr: io.Discard,
			}
			r := &fakeRemote{written: make(chan struct{}), closed: make(chan struct{}), ended: ended}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			err := a.pipe(ctx, r, func() { t.Error("the input did not end") })
			if ctx.Err() != nil {
				t.Fatal("pipe did not return")
			}
			if want := !ended; errors.Is(err, errInput) != want {
				t.Errorf("pipe = %v, want the input error: %v", err, want)
			}
		})
	}
}

func TestRunArgumentValidation(t *testing.T) {
	cases := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"no args", nil, "missing command"},
		{"unknown command", []string{"bogus"}, "unknown command"},
		{"version extra args", []string{"version", "extra"}, "no arguments"},
		{"help unknown", []string{"help", "bogus"}, "unknown command"},
		{"shell missing target", []string{"shell"}, "missing target"},
		{"exec missing cmd", []string{"exec", "i-123"}, "usage: ssm exec"},
		{"ssh extra args", []string{"ssh", "i-123", "22", "extra"}, "usage: ssm ssh"},
		{"ssh bad port", []string{"ssh", "i-123", "99999"}, "invalid port"},
		{"ssh both port flag and arg", []string{"ssh", "-p", "2222", "i-123", "22"}, "both as flag and argument"},
		{"ssh bad flag port", []string{"ssh", "--port", "70000", "i-123"}, "invalid port"},
		{"forward missing target", []string{"forward"}, "missing target"},
		{"forward missing ports", []string{"forward", "i-123"}, "expected <local>"},
		{"forward mix -L and positional", []string{"forward", "-L", "8080:80", "i-123", "8080", "80"}, "cannot combine -L"},
		{"bad param format", []string{"--param", "noequals", "exec", "i-123", "ls"}, "key=value"},
		{"empty param key", []string{"--param", "=val", "exec", "i-123", "ls"}, "key=value"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			a := &app{
				stdin:  strings.NewReader(""),
				stdout: &out,
				stderr: &errBuf,
				newClient: func(context.Context, *commonOpts) (*ssmsession.Client, error) {
					t.Fatal("newClient should not be called on argument error")
					return nil, nil
				},
			}
			err := a.run(t.Context(), tc.args)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("run(%v) = %v, want substring %q", tc.args, err, tc.wantErr)
			}
		})
	}
}

func TestVersionAndHelp(t *testing.T) {
	for _, args := range [][]string{
		{"version"},
		{"--version"},
		{"-h"},
		{"--help"},
		{"help"},
		{"help", "shell"},
		{"help", "exec"},
		{"help", "forward"},
		{"help", "ssh"},
		{"help", "version"},
		{"exec", "-h"},
		{"forward", "--help"},
	} {
		var out, errBuf bytes.Buffer
		a := &app{stdin: strings.NewReader(""), stdout: &out, stderr: &errBuf}
		if err := a.run(t.Context(), args); err != nil {
			t.Errorf("run(%v) = %v, want nil", args, err)
		}
		if out.Len() == 0 && errBuf.Len() == 0 {
			t.Errorf("run(%v) produced no output", args)
		}
	}
}

func TestParseForwardArgs(t *testing.T) {
	good := []struct {
		local, remote string
		want          forwardSpec
	}{
		{"8080", "80", forwardSpec{"127.0.0.1:8080", "", 80}},
		{"0", "80", forwardSpec{"127.0.0.1:0", "", 80}},
		{":8080", "80", forwardSpec{":8080", "", 80}},
		{"127.0.0.1:8080", "db.internal:5432", forwardSpec{"127.0.0.1:8080", "db.internal", 5432}},
		{"[::1]:8080", "[fd00::1]:5432", forwardSpec{"[::1]:8080", "fd00::1", 5432}},
	}
	for _, tc := range good {
		got, err := parseForwardArgs(tc.local, tc.remote)
		if err != nil || got != tc.want {
			t.Errorf("parseForwardArgs(%q, %q) = (%+v, %v), want (%+v, nil)", tc.local, tc.remote, got, err, tc.want)
		}
	}
	bad := [][2]string{
		{"notaport", "80"},
		{"8080", "0"},
		{"8080", "70000"},
		{"8080", "bad:host:5432"},
		{"127.0.0.1:99999", "80"},
	}
	for _, tc := range bad {
		if got, err := parseForwardArgs(tc[0], tc[1]); err == nil {
			t.Errorf("parseForwardArgs(%q, %q) = %+v, want error", tc[0], tc[1], got)
		}
	}
}

func TestParseForwardSpec(t *testing.T) {
	good := []struct {
		spec string
		want forwardSpec
	}{
		{"8080:80", forwardSpec{"127.0.0.1:8080", "", 80}},
		{"0:80", forwardSpec{"127.0.0.1:0", "", 80}},
		{":8080:80", forwardSpec{":8080", "", 80}},
		{"127.0.0.1:8080:80", forwardSpec{"127.0.0.1:8080", "", 80}},
		{"[::1]:8080:80", forwardSpec{"[::1]:8080", "", 80}},
		{"8080:db.internal:5432", forwardSpec{"127.0.0.1:8080", "db.internal", 5432}},
		{"8080:[fd00::1]:5432", forwardSpec{"127.0.0.1:8080", "fd00::1", 5432}},
		{"127.0.0.1:8080:db.internal:5432", forwardSpec{"127.0.0.1:8080", "db.internal", 5432}},
		{":8080:db.internal:5432", forwardSpec{":8080", "db.internal", 5432}},
		{"[::1]:8080:[fd00::1]:5432", forwardSpec{"[::1]:8080", "fd00::1", 5432}},
	}
	for _, tc := range good {
		got, err := parseForwardSpec(tc.spec)
		if err != nil || got != tc.want {
			t.Errorf("parseForwardSpec(%q) = (%+v, %v), want (%+v, nil)", tc.spec, got, err, tc.want)
		}
	}
	bad := []string{
		"",
		"8080",
		"8080:0",
		"8080:70000",
		"8080:9090:80",
		"127.0.0.1:db.internal:80",
		"[::1:8080:80",
		"[::1]8080:80",
		"a:b:c:d:e",
	}
	for _, s := range bad {
		if got, err := parseForwardSpec(s); err == nil {
			t.Errorf("parseForwardSpec(%q) = %+v, want error", s, got)
		}
	}
}

func TestExecEndToEnd(t *testing.T) {
	srv := fakessm.New()
	defer srv.Close()
	srv.SessionType = message.NonInteractiveCommands
	srv.Handler = func(ctx context.Context, a *fakessm.Agent) string {
		a.Send(message.Output, []byte("hello out\n"))
		a.Send(message.StdErr, []byte("hello err\n"))
		a.Send(message.ExitCode, []byte("EXIT_CODE: 7"))
		return ""
	}

	var stdout, stderr bytes.Buffer
	a, captured := newTestApp(srv, strings.NewReader(""), &stdout, &stderr)
	err := a.run(t.Context(), []string{
		"--profile", "prod",
		"--param", "foo=bar",
		"exec",
		"--region", "us-west-2",
		"--document", "CustomDoc",
		"--reason", "audit",
		"--param", "foo=baz",
		"--fast",
		"-v",
		"i-0123456789abcdef0", "uname", "-a",
	})
	var exit *ssmsession.ExitError
	if !errors.As(err, &exit) || exit.Code != 7 {
		t.Fatalf("run = %v, want ExitError{Code: 7}", err)
	}
	if stdout.String() != "hello out\n" || stderr.String() != "hello err\n" {
		t.Fatalf("stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
	if captured.profile != "prod" || captured.region != "us-west-2" || !captured.fast || !captured.verbose {
		t.Fatalf("captured opts = %+v", captured)
	}
	if len(srv.Started) != 1 {
		t.Fatalf("started %d sessions, want 1", len(srv.Started))
	}
	req := srv.Started[0]
	if aws.ToString(req.DocumentName) != "CustomDoc" || aws.ToString(req.Reason) != "audit" {
		t.Fatalf("StartSession doc=%q reason=%q", aws.ToString(req.DocumentName), aws.ToString(req.Reason))
	}
	if !slices.Equal(req.Parameters["command"], []string{"uname -a"}) {
		t.Fatalf("command param = %v", req.Parameters["command"])
	}
	if !slices.Equal(req.Parameters["foo"], []string{"bar", "baz"}) {
		t.Fatalf("foo param = %v", req.Parameters["foo"])
	}
}

func TestShellEndToEnd(t *testing.T) {
	srv := fakessm.New()
	defer srv.Close()
	srv.SessionType = message.InteractiveCommands
	srv.Handler = fakessm.Echo

	var stdout, stderr bytes.Buffer
	a, _ := newTestApp(srv, strings.NewReader("ping"), &stdout, &stderr)
	if err := a.run(t.Context(), []string{"shell", "i-0123456789abcdef0", "cat"}); err != nil {
		t.Fatalf("run = %v", err)
	}
	if stdout.String() != "ping" {
		t.Fatalf("stdout = %q, want %q", stdout.String(), "ping")
	}
}

func TestSSHEndToEnd(t *testing.T) {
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
		_, _ = conn.Write([]byte("SSH-2.0-test\r\n"))
		_, _ = io.Copy(conn, conn)
	}()

	srv := fakessm.New()
	defer srv.Close()
	srv.SessionType = message.Port
	srv.Handler = fakessm.Basic(backend.Addr().String(), true)

	stdinR, stdinW := io.Pipe()
	stdoutR, stdoutW := io.Pipe()
	var stderr bytes.Buffer
	a, _ := newTestApp(srv, stdinR, stdoutW, &stderr)

	done := make(chan error, 1)
	go func() {
		// Verify interspersed -p flag after target works with pflag.
		done <- a.run(t.Context(), []string{"ssh", "i-0123456789abcdef0", "-p", "2222"})
	}()

	line, err := bufio.NewReader(stdoutR).ReadString('\n')
	if err != nil || line != "SSH-2.0-test\r\n" {
		t.Fatalf("banner = %q, %v", line, err)
	}
	_ = stdinW.Close()
	if err := <-done; err != nil {
		t.Fatalf("run = %v", err)
	}
	if !slices.Equal(srv.Started[0].Parameters["portNumber"], []string{"2222"}) {
		t.Fatalf("portNumber = %v", srv.Started[0].Parameters["portNumber"])
	}
}

func TestForwardEndToEndMultipleSpecs(t *testing.T) {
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

	stderrR, stderrW := io.Pipe()
	a, _ := newTestApp(srv, strings.NewReader(""), io.Discard, stderrW)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		// Verify interspersed -L and --local flags after target work with pflag.
		done <- a.run(ctx, []string{
			"forward",
			"i-0123456789abcdef0",
			"-L", "127.0.0.1:0:80",
			"--local", "127.0.0.1:0:db.internal:5432",
		})
	}()

	scanner := bufio.NewScanner(stderrR)
	var addrs []string
	for len(addrs) < 2 && scanner.Scan() {
		line := scanner.Text()
		if rest, ok := strings.CutPrefix(line, "listening on "); ok {
			addr, _, _ := strings.Cut(rest, " -> ")
			addrs = append(addrs, addr)
		}
	}
	if len(addrs) != 2 {
		t.Fatalf("expected 2 listening addresses, got %v", addrs)
	}

	for _, addr := range addrs {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("dial %s: %v", addr, err)
		}
		if _, err := io.WriteString(conn, "hello"); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 5)
		if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "hello" {
			t.Fatalf("echo on %s = %q, %v", addr, buf, err)
		}
		_ = conn.Close()
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("run = %v", err)
	}
	if len(srv.Started) != 2 {
		t.Fatalf("started %d sessions, want 2", len(srv.Started))
	}
}
