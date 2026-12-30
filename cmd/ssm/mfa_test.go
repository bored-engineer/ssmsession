package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
)

func TestReadMFACode(t *testing.T) {
	for in, want := range map[string]string{"123456\n": "123456", " 123456\r\n": "123456", "123456": "123456", "\n": "", "": ""} {
		var prompt bytes.Buffer
		got, err := readMFACode(t.Context(), io.NopCloser(strings.NewReader(in)), &prompt, "arn:mfa/me")
		if got != want || (err == nil) != (want != "") {
			t.Errorf("readMFACode(%q) = %q, %v, want %q", in, got, err, want)
		}
		if !strings.Contains(prompt.String(), "arn:mfa/me") {
			t.Errorf("prompt = %q", prompt.String())
		}
	}

	// Ctrl-C only cancels the context, and must not wait for the input.
	r, w := io.Pipe()
	defer w.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := readMFACode(ctx, r, io.Discard, "arn:mfa/me"); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want %v", err, context.Canceled)
	}
}

func TestAssumeRoleOptions(t *testing.T) {
	apply := (&app{stderr: io.Discard}).assumeRoleOptions(t.Context())
	var plain stscreds.AssumeRoleOptions
	apply(&plain)
	if plain.TokenProvider != nil || plain.Duration != 0 {
		t.Errorf("changed a role without MFA: %+v", plain)
	}
	mfa := stscreds.AssumeRoleOptions{SerialNumber: aws.String("arn:mfa/me")}
	apply(&mfa)
	if mfa.TokenProvider == nil || mfa.Duration != time.Hour {
		t.Errorf("Duration = %v, TokenProvider set: %v", mfa.Duration, mfa.TokenProvider != nil)
	}
	configured := stscreds.AssumeRoleOptions{SerialNumber: aws.String("arn:mfa/me"), Duration: 2 * time.Hour}
	apply(&configured)
	if configured.Duration != 2*time.Hour {
		t.Errorf("Duration = %v, want the configured one", configured.Duration)
	}
}
