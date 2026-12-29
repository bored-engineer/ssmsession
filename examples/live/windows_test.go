package live

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	ssmsession "github.com/bored-engineer/go-ssm"
)

const (
	windowsTarget = "SSM_TEST_WINDOWS_TARGET"
	// Commands are run by PowerShell.
	windowsCommand = "Write-Output out; [Console]::Error.WriteLine('err'); exit 3"
)

var windowsMu sync.Mutex

func TestWindowsCommand(t *testing.T) {
	client, target, ctx := setupTarget(t, windowsTarget)
	out, err := client.Command(target, windowsCommand).Output(ctx)
	var exit *ssmsession.ExitError
	if !errors.As(err, &exit) || exit.Code != 3 || string(out) != "out\r\n" || string(exit.Stderr) != "err\r\n" {
		t.Errorf("Output = %q, %#v", out, err)
	}
}

func TestWindowsCommandLargeOutput(t *testing.T) {
	client, target, ctx := setupTarget(t, windowsTarget)
	out, err := client.Command(target, "1..20000").Output(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var want bytes.Buffer
	for i := range 20000 {
		fmt.Fprintf(&want, "%d\r\n", i+1)
	}
	if !bytes.Equal(out, want.Bytes()) {
		t.Errorf("received %d bytes, want %d", len(out), want.Len())
	}
}

func TestWindowsCommandCancel(t *testing.T) {
	client, target, _ := setupTarget(t, windowsTarget)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := client.Command(target, "Start-Sleep 300").Run(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Run = %v", err)
	}
}

func TestWindowsShell(t *testing.T) {
	client, target, ctx := setupTarget(t, windowsTarget)
	sh, err := client.Shell(ctx, &ssmsession.ShellInput{Target: target, Cols: 123, Rows: 45})
	if err != nil {
		t.Fatal(err)
	}
	defer sh.Close()
	if _, err := io.WriteString(sh, "\"width=$($Host.UI.RawUI.WindowSize.Width)\"\rexit\r"); err != nil {
		t.Fatal(err)
	}
	if out, err := io.ReadAll(sh); err != nil || !strings.Contains(string(out), "width=123") {
		t.Errorf("output = %q, %v", out, err)
	}
	if err := sh.Close(); err != nil {
		t.Error(err)
	}
}

func TestWindowsInteractiveCommand(t *testing.T) {
	client, target, ctx := setupTarget(t, windowsTarget)
	sh, err := client.Shell(ctx, &ssmsession.ShellInput{Target: target, Command: "Write-Output hello"})
	if err != nil {
		t.Fatal(err)
	}
	defer sh.Close()
	if out, err := io.ReadAll(sh); err != nil || !strings.Contains(string(out), "hello") {
		t.Errorf("output = %q, %v", out, err)
	}
}

// TestWindowsForward talks to WinRM, which is enabled by default on servers.
func TestWindowsForward(t *testing.T) {
	client, target, ctx := setupTarget(t, windowsTarget)
	f, err := client.Forward(ctx, &ssmsession.ForwardInput{Target: target, Port: 5985})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	hc := http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return f.Dial(ctx) },
	}}
	defer hc.CloseIdleConnections()
	for range 3 {
		resp, err := hc.Get("http://localhost:5985/wsman")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if server := resp.Header.Get("Server"); !strings.Contains(server, "Microsoft") {
			t.Errorf("status %s from server %q", resp.Status, server)
		}
	}
}

func TestWindowsForwardRefused(t *testing.T) {
	client, target, ctx := setupTarget(t, windowsTarget)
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
