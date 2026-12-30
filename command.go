package ssmsession

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"strconv"
	"strings"
	"time"

	"github.com/bored-engineer/ssmsession/internal/message"
)

// ErrNoExitStatus is returned by [Cmd.Run] if the session ended without
// reporting the exit status of the command.
var ErrNoExitStatus = errors.New("ssmsession: command ended without an exit status")

// The agent normally ends the session right after reporting the exit status. If
// it could not start the command, it reports a failure first and the reason on
// stderr a second later.
const (
	exitGrace    = 250 * time.Millisecond
	failureGrace = 3 * time.Second
)

// ExitError is returned by [Cmd.Run] if the command exits unsuccessfully.
type ExitError struct {
	Code int
	// Stderr is only set by [Cmd.Output], and only if Cmd.Stderr was nil.
	Stderr []byte
}

func (e *ExitError) Error() string { return "ssmsession: exit status " + strconv.Itoa(e.Code) }

// Cmd is a non-interactive command, modeled after [exec.Cmd]. The agent does
// not support standard input for these, use [Client.Shell] if it is needed.
//
// The agent treats output as UTF-8 text and may alter other data, so binary
// output should be encoded, for example with base64.
//
// On Windows, commands are run by PowerShell and double quotes are removed by
// the agent unless they are escaped with a backslash. The agent also resets the
// password of the user running the session whenever one starts, so sessions
// started at the same time on one node may fail with "The user name or password
// is incorrect" before running the command.
//
// AWS requires agent 3.1.1511.0 or later, or 3.0.1124.0 with MergeOutput.
//
// A Cmd must be created with [Client.Command].
type Cmd struct {
	// Target is the managed node, see [ShellInput].
	Target string
	// Command is the command line to run. On Linux and macOS the agent splits
	// it with shell-like quoting and executes it directly without a shell; wrap
	// it in sh -c for shell features such as pipes or redirects. On Windows it
	// is passed to PowerShell.
	Command string
	// Stdout and Stderr receive the output. They are never written to
	// concurrently. Output is discarded if they are nil.
	Stdout, Stderr io.Writer
	// MergeOutput requests the agent's legacy mode, in which stderr is sent as
	// stdout. The exit status is not reported in this mode, so Run returns nil
	// regardless of it, unless the agent gives a reason for ending the session,
	// such as a failure to run the command. It is needed for documents that do
	// not support separate output streams, and for agents older than
	// 3.1.1511.0.
	MergeOutput bool
	// DocumentName defaults to AWS-StartNonInteractiveCommand.
	DocumentName string
	// Parameters are additional document parameters. If supplied, command must match
	// Command and separateOutputStream must match the inverse of MergeOutput.
	// Each must contain exactly one value.
	Parameters map[string][]string
	// Reason is recorded in the session history.
	Reason string

	client *Client
}

// Command returns a [Cmd] to run command on target.
func (c *Client) Command(target, command string) *Cmd {
	return &Cmd{Target: target, Command: command, client: c}
}

// Run runs the command and waits for it to complete. Cancelling ctx terminates
// the session, which kills the command. Run still waits for any call to
// Stdout.Write or Stderr.Write to return. A Cmd may be run several times.
func (c *Cmd) Run(ctx context.Context) (err error) {
	document := c.DocumentName
	if document == "" {
		document = documentNonInteractive
	}
	params := maps.Clone(c.Parameters)
	if err := setParameter(&params, "command", c.Command); err != nil {
		return err
	}
	// Legacy documents may not accept this parameter at all.
	if _, supplied := params["separateOutputStream"]; supplied || !c.MergeOutput {
		if err := setParameter(&params, "separateOutputStream", strconv.FormatBool(!c.MergeOutput)); err != nil {
			return err
		}
	}
	s, err := c.client.start(ctx, startInput(c.Target, document, c.Reason, params), message.NonInteractiveCommands)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = s.Close() })
	var exit *ExitError // set once the exit status is known
	defer func() {
		stop()
		closeErr := s.Close()
		if closeErr == nil {
			return // err must remain an *ExitError
		}
		if exit != nil {
			// The command is done, so this doesn't change its result.
			c.client.opts.Logger.Warn("closing session", "session_id", s.id, "error", closeErr)
			return
		}
		err = errors.Join(err, closeErr)
	}()

	result := func() error {
		if exit.Code != 0 {
			return exit
		}
		return nil
	}
	receive := func() (message.PayloadType, []byte, error) {
		if exit == nil {
			return s.ch.Receive(ctx)
		}
		// Don't wait indefinitely for a lost channel_closed.
		grace := exitGrace
		if exit.Code != 0 {
			grace = failureGrace
		}
		ctx, cancel := context.WithTimeout(ctx, grace)
		defer cancel()
		return s.ch.Receive(ctx)
	}
	for {
		typ, data, err := receive()
		if exit != nil && err != nil {
			return result()
		}
		if ctx.Err() != nil && exit == nil {
			return ctx.Err()
		}
		if err == io.EOF {
			if c.MergeOutput {
				if s.CloseReason() != "" {
					return s.closedError()
				}
				return nil
			}
			return fmt.Errorf("%w: %w", ErrNoExitStatus, s.closedError())
		} else if err != nil {
			return err
		}
		var w io.Writer
		switch typ {
		case message.Output:
			w = c.Stdout
		case message.StdErr:
			w = c.Stderr
		case message.ExitCode:
			if exit != nil {
				continue
			}
			code, err := parseExitCode(data)
			if err != nil {
				return err
			}
			exit = &ExitError{Code: code}
		}
		if w != nil {
			if _, err := w.Write(data); err != nil {
				if exit != nil && exit.Code != 0 {
					return exit
				}
				return err
			}
		}
	}
}

// Output runs the command and returns its standard output.
func (c *Cmd) Output(ctx context.Context) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	cmd := *c
	cmd.Stdout = &stdout
	if c.Stderr == nil {
		cmd.Stderr = &stderr
	}
	err := cmd.Run(ctx)
	if exit := (*ExitError)(nil); errors.As(err, &exit) {
		exit.Stderr = stderr.Bytes()
	}
	return stdout.Bytes(), err
}

// CombinedOutput runs the command and returns its combined standard output and
// standard error.
func (c *Cmd) CombinedOutput(ctx context.Context) ([]byte, error) {
	var buf bytes.Buffer
	cmd := *c
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err := cmd.Run(ctx)
	return buf.Bytes(), err
}

// parseExitCode parses the agent's "EXIT_CODE: <n>" payload.
func parseExitCode(b []byte) (int, error) {
	s, ok := strings.CutPrefix(strings.TrimSpace(string(b)), "EXIT_CODE:")
	code, err := strconv.Atoi(strings.TrimSpace(s))
	if !ok || err != nil {
		return 0, fmt.Errorf("ssmsession: malformed exit code payload %q", b)
	}
	return code, nil
}
