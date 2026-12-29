package live

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	ssmsession "github.com/bored-engineer/go-ssm"
)

// countingKMS proves that a session negotiated a key.
type countingKMS struct {
	ssmsession.KMSAPI
	calls atomic.Int64
}

func (c *countingKMS) GenerateDataKey(ctx context.Context, in *kms.GenerateDataKeyInput, optFns ...func(*kms.Options)) (*kms.GenerateDataKeyOutput, error) {
	c.calls.Add(1)
	return c.KMSAPI.GenerateDataKey(ctx, in, optFns...)
}

func newCountingKMS(t *testing.T) *countingKMS {
	t.Helper()
	cfg, err := config.LoadDefaultConfig(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return &countingKMS{KMSAPI: kms.NewFromConfig(cfg)}
}

func TestEncryptedShell(t *testing.T) {
	for name, target := range map[string]string{"linux": "SSM_TEST_TARGET", "windows": "SSM_TEST_WINDOWS_TARGET"} {
		t.Run(name, func(t *testing.T) {
			document := env(t, "SSM_TEST_KMS_SHELL_DOCUMENT")
			keys := newCountingKMS(t)
			client, target, ctx := setupTarget(t, target, func(o *ssmsession.Options) { o.KMS = keys })
			sh, err := client.Shell(ctx, &ssmsession.ShellInput{Target: target, DocumentName: document, Cols: 120, Rows: 40})
			if err != nil {
				t.Fatal(err)
			}
			defer sh.Close()
			t.Logf("message %q, agent %s", sh.Handshake().CustomerMessage, sh.Handshake().AgentVersion)
			if !sh.Handshake().Encrypted || keys.calls.Load() != 1 {
				t.Errorf("Encrypted = %v after %d KMS calls", sh.Handshake().Encrypted, keys.calls.Load())
			}
			// The quotes keep the echoed input from matching.
			if _, err := io.WriteString(sh, "echo sec''ret\rexit\r"); err != nil {
				t.Fatal(err)
			}
			if out, err := io.ReadAll(sh); err != nil || !strings.Contains(string(out), "secret") {
				t.Errorf("output = %q, %v", out, err)
			}
		})
	}
}

func TestEncryptedCommand(t *testing.T) {
	for name, tc := range map[string]struct{ target, command string }{
		"linux":   {"SSM_TEST_TARGET", "sh -c 'echo out; echo err >&2; exit 3'"},
		"windows": {"SSM_TEST_WINDOWS_TARGET", windowsCommand},
	} {
		t.Run(name, func(t *testing.T) {
			document := env(t, "SSM_TEST_KMS_COMMAND_DOCUMENT")
			keys := newCountingKMS(t)
			client, target, ctx := setupTarget(t, tc.target, func(o *ssmsession.Options) { o.KMS = keys })
			cmd := client.Command(target, tc.command)
			cmd.DocumentName = document
			out, err := cmd.Output(ctx)
			var exit *ssmsession.ExitError
			if !errors.As(err, &exit) || exit.Code != 3 || strings.TrimSpace(string(out)) != "out" || strings.TrimSpace(string(exit.Stderr)) != "err" {
				t.Errorf("Output = %q, %v", out, err)
			}
			if n := keys.calls.Load(); n != 1 {
				t.Errorf("%d KMS calls", n)
			}
		})
	}
}
