package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
)

// assumeRoleOptions lets profiles with mfa_serial ask for a code.
func (a *app) assumeRoleOptions(ctx context.Context) func(*stscreds.AssumeRoleOptions) {
	return func(o *stscreds.AssumeRoleOptions) {
		if o.SerialNumber == nil {
			return
		}
		if o.Duration == 0 {
			// Every role allows an hour, which is also the default of the AWS CLI.
			// The SDK would only ask for 15 minutes.
			o.Duration = time.Hour
		}
		serial, asked := aws.ToString(o.SerialNumber), false
		o.TokenProvider = func() (string, error) {
			if asked {
				// The terminal belongs to the session by now.
				return "", errors.New("the credentials expired and need another MFA code")
			}
			asked = true
			// stdin and stdout may carry data, such as the SSH protocol.
			name := "/dev/tty"
			if runtime.GOOS == "windows" {
				name = "CONIN$"
			}
			tty, err := os.OpenFile(name, os.O_RDWR, 0)
			if err != nil {
				return "", fmt.Errorf("an MFA code is required, but there is no terminal to ask for it: %w", err)
			}
			return readMFACode(ctx, tty, a.stderr, serial)
		}
	}
}

// readMFACode closes tty once reading ends, which may be after ctx is done.
func readMFACode(ctx context.Context, tty io.ReadCloser, prompt io.Writer, serial string) (string, error) {
	fmt.Fprintf(prompt, "Enter MFA code for %s: ", serial)
	type result struct {
		line string
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		defer tty.Close()
		line, err := bufio.NewReader(tty).ReadString('\n')
		ch <- result{strings.TrimSpace(line), err}
	}()
	select {
	case r := <-ch:
		if r.line == "" {
			return "", errors.Join(errors.New("no MFA code entered"), r.err)
		}
		return r.line, nil
	case <-ctx.Done():
		fmt.Fprintln(prompt)
		return "", ctx.Err()
	}
}
