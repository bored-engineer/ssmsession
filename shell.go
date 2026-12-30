package ssmsession

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/bored-engineer/ssmsession/internal/datachannel"
	"github.com/bored-engineer/ssmsession/internal/message"
)

// AWS-managed session documents used by this package.
const (
	documentInteractive    = "AWS-StartInteractiveCommand"
	documentNonInteractive = "AWS-StartNonInteractiveCommand"
	documentSSH            = "AWS-StartSSHSession"
	documentPort           = "AWS-StartPortForwardingSession"
	documentRemotePort     = "AWS-StartPortForwardingSessionToRemoteHost"
)

// ShellInput configures [Client.Shell].
type ShellInput struct {
	// Target is the managed node, such as an EC2 instance ID, a hybrid node
	// ID or ecs:<cluster>_<task>_<runtime ID>.
	Target string
	// Command is run instead of a login shell if set.
	Command string
	// Cols and Rows are the initial terminal size, if set. Neither may exceed
	// 65535.
	Cols, Rows int
	// DocumentName overrides the session document. It defaults to
	// AWS-StartInteractiveCommand if Command is set, and otherwise to the
	// account's Session Manager preferences.
	DocumentName string
	// Parameters are additional document parameters. When Command is set, a
	// supplied command parameter must contain only that value.
	Parameters map[string][]string
	// Reason is recorded in the session history.
	Reason string
}

// Shell is an interactive session attached to a remote pseudo-terminal.
//
// Callers connecting it to a local terminal should put that terminal into raw
// mode, so that keys such as Ctrl-C are sent to the remote side.
type Shell struct {
	*session
	r payloadReader
}

// Shell starts an interactive session.
func (c *Client) Shell(ctx context.Context, in *ShellInput) (*Shell, error) {
	if in == nil {
		return nil, errors.New("ssmsession: ShellInput is required")
	}
	if (in.Cols != 0 || in.Rows != 0) && !validSize(in.Cols, in.Rows) {
		return nil, fmt.Errorf("ssmsession: invalid terminal size %dx%d", in.Cols, in.Rows)
	}
	params, document := maps.Clone(in.Parameters), in.DocumentName
	if in.Command != "" {
		if document == "" {
			document = documentInteractive
		}
		if err := setParameter(&params, "command", in.Command); err != nil {
			return nil, err
		}
	}
	s, err := c.start(ctx, startInput(in.Target, document, in.Reason, params),
		message.StandardStream, message.InteractiveCommands)
	if err != nil {
		return nil, err
	}
	sh := &Shell{session: s, r: payloadReader{s: s}}
	if in.Cols > 0 && in.Rows > 0 {
		// A short command may have ended already, its output is still readable.
		if err := sh.Resize(ctx, in.Cols, in.Rows); err != nil && s.ch.Err() != io.EOF {
			return nil, errors.Join(err, s.Close())
		}
	}
	return sh, nil
}

// Read reads terminal output. It returns [io.EOF] once the session has ended.
// It must not be called concurrently.
func (s *Shell) Read(p []byte) (int, error) {
	if s.closing.Load() {
		s.r.buf = nil
		return 0, datachannel.ErrClosed
	}
	n, err := s.r.Read(p)
	return n, s.closeError(err)
}

// Write sends terminal input. It fails with an error matching [net.ErrClosed]
// once Close was called, which delivers the input accepted before.
func (s *Shell) Write(p []byte) (int, error) {
	n, err := s.ch.Write(p)
	return n, s.sendError(err)
}

// sendError replaces io.EOF, which only makes sense for reads.
func (s *Shell) sendError(err error) error {
	if err == io.EOF && !s.closing.Load() {
		return s.closedError()
	}
	return s.closeError(err)
}

// validSize rejects sizes that the agent would truncate to 16 bits.
func validSize(cols, rows int) bool {
	return cols > 0 && rows > 0 && cols <= math.MaxUint16 && rows <= math.MaxUint16
}

// Resize sets the size of the remote terminal. Neither dimension may exceed
// 65535.
func (s *Shell) Resize(ctx context.Context, cols, rows int) error {
	if !validSize(cols, rows) {
		return fmt.Errorf("ssmsession: invalid terminal size %dx%d", cols, rows)
	}
	b, err := json.Marshal(message.SizeData{Cols: uint32(cols), Rows: uint32(rows)})
	if err != nil {
		return err
	}
	return s.sendError(s.ch.Send(ctx, message.Size, b))
}

// payloadReader adapts Output and StdErr payloads to an io.Reader.
type payloadReader struct {
	s   *session
	buf []byte
	// onFlag is called for Flag payloads, if set.
	onFlag func(message.FlagValue)
}

func (r *payloadReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(r.buf) == 0 {
		typ, data, err := r.s.ch.Receive(context.Background())
		if err != nil {
			return 0, err
		}
		switch typ {
		case message.Output, message.StdErr:
			r.buf = data
		case message.Flag:
			var flag message.FlagValue
			if r.onFlag != nil && flag.UnmarshalBinary(data) == nil {
				r.onFlag(flag)
			}
		}
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

func startInput(target, document, reason string, params map[string][]string) *ssm.StartSessionInput {
	in := &ssm.StartSessionInput{Target: aws.String(target), Parameters: params}
	if document != "" {
		in.DocumentName = aws.String(document)
	}
	if reason != "" {
		in.Reason = aws.String(reason)
	}
	return in
}

// setParameter rejects conflicting assignments before starting a session.
func setParameter(params *map[string][]string, name, value string) error {
	if *params == nil {
		*params = make(map[string][]string)
	}
	if v, ok := (*params)[name]; ok && (len(v) != 1 || v[0] != value) {
		return fmt.Errorf("ssmsession: conflicting document parameter %q", name)
	}
	(*params)[name] = []string{value}
	return nil
}
