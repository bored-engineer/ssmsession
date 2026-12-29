// Package live tests the library against a real managed node running Linux.
// It is skipped unless SSM_TEST_TARGET is set:
//
//	SSM_TEST_TARGET=i-0123456789abcdef0 go test -v ./live
package live

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	ssmsession "github.com/bored-engineer/go-ssm"
)

func setup(t *testing.T, optFns ...func(*ssmsession.Options)) (*ssmsession.Client, string, context.Context) {
	t.Helper()
	target := os.Getenv("SSM_TEST_TARGET")
	if target == "" {
		t.Skip("SSM_TEST_TARGET is not set")
	}
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return ssmsession.New(cfg, optFns...), target, ctx
}

func TestCommand(t *testing.T) {
	client, target, ctx := setup(t)
	cmd := client.Command(target, "sh -c 'echo out; echo err >&2; exit 3'")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run(ctx)
	var exit *ssmsession.ExitError
	if !errors.As(err, &exit) || exit.Code != 3 || stdout.String() != "out\n" || stderr.String() != "err\n" {
		t.Errorf("Run = %v, stdout %q, stderr %q", err, &stdout, &stderr)
	}
}

func TestCommandLargeOutput(t *testing.T) {
	client, target, ctx := setup(t)
	out, err := client.Command(target, "seq 1 100000").Output(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var want bytes.Buffer
	for i := range 100000 {
		fmt.Fprintln(&want, i+1)
	}
	if !bytes.Equal(out, want.Bytes()) {
		t.Errorf("received %d bytes, want %d", len(out), want.Len())
	}
}

func TestCommandMergedOutput(t *testing.T) {
	client, target, ctx := setup(t)
	cmd := client.Command(target, "sh -c 'echo out; echo err >&2; exit 3'")
	cmd.MergeOutput = true
	out, err := cmd.CombinedOutput(ctx)
	if err != nil || !strings.Contains(string(out), "out") || !strings.Contains(string(out), "err") {
		t.Errorf("CombinedOutput = %q, %v", out, err)
	}
}

func TestCommandCancel(t *testing.T) {
	client, target, _ := setup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.Command(target, "sleep 300").Run(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Run = %v", err)
	}
}

func TestShell(t *testing.T) {
	client, target, ctx := setup(t)
	sh, err := client.Shell(ctx, &ssmsession.ShellInput{Target: target, Cols: 123, Rows: 45, Reason: "go-ssm test"})
	if err != nil {
		t.Fatal(err)
	}
	defer sh.Close()
	t.Logf("handshake: %+v", sh.Handshake())
	if _, err := io.WriteString(sh, "stty size; exit\r"); err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(sh)
	if err != nil || !strings.Contains(string(out), "45 123") {
		t.Errorf("output = %q, %v", out, err)
	}
	t.Logf("close reason: %q", sh.CloseReason())
	if err := sh.Close(); err != nil {
		t.Error(err)
	}
}

func TestInteractiveCommand(t *testing.T) {
	client, target, ctx := setup(t)
	sh, err := client.Shell(ctx, &ssmsession.ShellInput{Target: target, Command: "tty"})
	if err != nil {
		t.Fatal(err)
	}
	defer sh.Close()
	if out, err := io.ReadAll(sh); err != nil || !strings.Contains(string(out), "/dev/pts/") {
		t.Errorf("output = %q, %v", out, err)
	}
}

func TestDialSSH(t *testing.T) {
	client, target, ctx := setup(t)
	conn, err := client.DialSSH(ctx, &ssmsession.SSHInput{Target: target})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	banner := make([]byte, 8)
	if _, err := io.ReadFull(conn, banner); err != nil || string(banner) != "SSH-2.0-" {
		t.Errorf("banner = %q, %v", banner, err)
	}
	if err := conn.Close(); err != nil {
		t.Error(err)
	}
}

func TestForward(t *testing.T) {
	client, target, ctx := setup(t)
	f, err := client.Forward(ctx, &ssmsession.ForwardInput{Target: target, Port: 22})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	t.Logf("agent %s", f.Handshake().AgentVersion)
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			conn, err := f.Dial(ctx)
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			banner := make([]byte, 8)
			if _, err := io.ReadFull(conn, banner); err != nil || string(banner) != "SSH-2.0-" {
				t.Errorf("banner = %q, %v", banner, err)
			}
		})
	}
	wg.Wait()
}

func TestForwardRefused(t *testing.T) {
	client, target, ctx := setup(t)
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

func TestForwardRemoteHost(t *testing.T) {
	client, target, ctx := setup(t)
	f, err := client.Forward(ctx, &ssmsession.ForwardInput{Target: target, Host: "checkip.amazonaws.com", Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	hc := http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return f.Dial(ctx) },
	}}
	defer hc.CloseIdleConnections()
	resp, err := hc.Get("http://checkip.amazonaws.com/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || net.ParseIP(strings.TrimSpace(string(body))) == nil {
		t.Errorf("body = %q, %v", body, err)
	}
}

// TestReconnect uploads through a shell while its websocket is being cut.
func TestReconnect(t *testing.T) {
	var (
		mu    sync.Mutex
		conns []net.Conn
	)
	client, target, ctx := setup(t, func(o *ssmsession.Options) {
		o.HTTPClient = &http.Client{Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, err := new(net.Dialer).DialContext(ctx, network, addr)
				if err == nil {
					mu.Lock()
					conns = append(conns, conn)
					mu.Unlock()
				}
				return conn, err
			},
		}}
	})
	sh, err := client.Shell(ctx, &ssmsession.ShellInput{Target: target})
	if err != nil {
		t.Fatal(err)
	}
	defer sh.Close()
	cut := func() {
		mu.Lock()
		defer mu.Unlock()
		conns[len(conns)-1].Close()
	}
	time.AfterFunc(500*time.Millisecond, cut)
	time.AfterFunc(4*time.Second, cut)

	// Lines are short because of the terminal's canonical mode.
	var data bytes.Buffer
	for i := range 3000 {
		fmt.Fprintf(&data, "line %06d\n", i)
	}
	if _, err := io.WriteString(sh, "stty -echo; echo rea''dy; sha256sum; exit\r"); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	buf := make([]byte, 4096)
	for !strings.Contains(out.String(), "ready") {
		n, err := sh.Read(buf)
		if err != nil {
			t.Fatalf("%v after %q", err, &out)
		}
		out.Write(buf[:n])
	}
	go func() {
		for line := range bytes.Lines(data.Bytes()) {
			if _, err := sh.Write(line); err != nil {
				return
			}
		}
		_, _ = sh.Write([]byte{4})
	}()
	rest, err := io.ReadAll(sh)
	sum := sha256.Sum256(data.Bytes())
	if err != nil || !strings.Contains(string(rest), hex.EncodeToString(sum[:])) {
		t.Errorf("output = %q, %v", rest, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(conns) < 2 {
		t.Error("the connection was not cut")
	}
	t.Logf("%d connections", len(conns))
}
