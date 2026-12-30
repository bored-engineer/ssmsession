package ssmsession

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/bored-engineer/ssmsession/internal/message"
)

// AttachInput describes an SSM session that was already started out of band,
// for example by AWS CloudShell, ecs:ExecuteCommand, or an external
// ssm:StartSession call.
type AttachInput struct {
	// SessionID identifies the session. It is required if StreamURL or
	// TokenValue is empty (so they can be obtained via ssm:ResumeSession), or
	// when the session is resumed or terminated via the SSM API. When omitted
	// with a StreamURL, it is inferred from the URL path if possible.
	SessionID string
	// StreamURL and TokenValue are the data channel websocket URL and token
	// returned when the session was created. If either is empty, they are
	// fetched using ssm:ResumeSession.
	StreamURL  string
	TokenValue string
	// Target is optional and only used as the aws:ssm:TargetId KMS encryption
	// context when the session uses KMS encryption, and in [Addr] for attached
	// port sessions.
	Target string
	// Cols and Rows are the initial terminal size for [Client.AttachShell], if
	// set. Neither may exceed 65535.
	Cols, Rows int
	// HalfCloseTimeout configures [Forwarder.Serve] for [Client.AttachForward].
	// See [ForwardInput.HalfCloseTimeout].
	HalfCloseTimeout time.Duration
	// Detach disables ssm:ResumeSession and ssm:TerminateSession calls, leaving
	// session lifecycle management to the external creator (such as AWS
	// CloudShell). On Close, the websocket is closed after flushing pending
	// writes without terminating the session.
	//
	// Detach is implied when StreamURL is presigned (contains X-Amz-Signature)
	// or when the client has no AWS credentials.
	Detach bool
}

// AttachShell attaches to an already-started interactive shell or command
// session (Standard_Stream or InteractiveCommands), such as an AWS CloudShell
// or ecs:ExecuteCommand session.
func (c *Client) AttachShell(ctx context.Context, in *AttachInput) (*Shell, error) {
	if in == nil {
		return nil, errors.New("ssmsession: AttachInput is required")
	}
	if (in.Cols != 0 || in.Rows != 0) && !validSize(in.Cols, in.Rows) {
		return nil, fmt.Errorf("ssmsession: invalid terminal size %dx%d", in.Cols, in.Rows)
	}
	s, err := c.attach(ctx, in, message.StandardStream, message.InteractiveCommands)
	if err != nil {
		return nil, err
	}
	sh := &Shell{session: s, r: payloadReader{s: s}}
	if in.Cols > 0 && in.Rows > 0 {
		if err := sh.Resize(ctx, in.Cols, in.Rows); err != nil && s.ch.Err() != io.EOF {
			return nil, errors.Join(err, s.Close())
		}
	}
	return sh, nil
}

// AttachSSH attaches to an already-started raw Port session (such as
// AWS-StartSSHSession) and returns it as a [Conn].
func (c *Client) AttachSSH(ctx context.Context, in *AttachInput) (*Conn, error) {
	if in == nil {
		return nil, errors.New("ssmsession: AttachInput is required")
	}
	s, props, err := c.attachPort(ctx, in, "")
	if err != nil {
		return nil, err
	}
	port, _ := strconv.Atoi(props.PortNumber)
	return newStreamConn(s, Addr{Target: in.Target, Host: props.Host, Port: port}), nil
}

// AttachForward attaches to an already-started multiplexed Port session
// (LocalPortForwarding) and returns a [Forwarder]. It requires agent 3.0.222.0
// or later (agents without multiplexing require starting a new session per
// connection).
func (c *Client) AttachForward(ctx context.Context, in *AttachInput) (*Forwarder, error) {
	if in == nil {
		return nil, errors.New("ssmsession: AttachInput is required")
	}
	s, props, err := c.attachPort(ctx, in, "LocalPortForwarding")
	if err != nil {
		return nil, err
	}
	if !s.agentNewerThan(versionMux) {
		return nil, errors.Join(
			fmt.Errorf("ssmsession: attaching to port forwarding requires agent 3.0.222.0 or later, not %q",
				s.Handshake().AgentVersion),
			s.Close(),
		)
	}
	port, _ := strconv.Atoi(props.PortNumber)
	addr := Addr{Target: in.Target, Host: props.Host, Port: port}
	mux, err := newMuxForwarder(s, addr)
	if err != nil {
		return nil, errors.Join(err, s.Close())
	}
	return &Forwarder{
		session: s,
		mux:     mux,
		linger:  cmp.Or(in.HalfCloseTimeout, defaultHalfCloseTimeout),
	}, nil
}

type portProperties struct {
	Type       string `json:"type"`
	Host       string `json:"host"`
	PortNumber string `json:"portNumber"`
}

func (c *Client) attachPort(ctx context.Context, in *AttachInput, want string) (*session, portProperties, error) {
	s, err := c.attach(ctx, in, message.Port)
	if err != nil {
		return nil, portProperties{}, err
	}
	var props portProperties
	if raw := s.ch.Handshake().Properties; len(raw) > 0 {
		err = json.Unmarshal(raw, &props)
	}
	switch {
	case err != nil:
		err = fmt.Errorf("ssmsession: invalid port session properties: %w", err)
	case want == "" && props.Type != "":
		err = fmt.Errorf("ssmsession: attached session is not a raw SSH stream (port type %q)", props.Type)
	case props.Type != want:
		err = fmt.Errorf("ssmsession: attached session does not support port forwarding (port type %q, want %q)", props.Type, want)
	}
	if err != nil {
		return nil, portProperties{}, errors.Join(err, s.Close())
	}
	return s, props, nil
}

func (c *Client) attach(ctx context.Context, in *AttachInput, want ...message.SessionType) (*session, error) {
	hasStream := in.StreamURL != "" && in.TokenValue != ""
	presigned := isPresignedURL(in.StreamURL)
	noSSM := in.Detach || presigned || !c.hasSSM()

	if !hasStream {
		if in.SessionID == "" {
			return nil, errors.New("ssmsession: SessionID is required when StreamURL or TokenValue is empty")
		}
		if noSSM {
			return nil, errors.New("ssmsession: StreamURL and TokenValue are required when Detach is set or no AWS credentials are configured")
		}
	}

	sessionID := in.SessionID
	if sessionID == "" {
		sessionID = sessionIDFromStreamURL(in.StreamURL)
	}

	s, err := c.openSession(ctx, openParams{
		sessionID:   sessionID,
		target:      in.Target,
		streamURL:   in.StreamURL,
		tokenValue:  in.TokenValue,
		resumeFirst: !hasStream,
		noSSM:       noSSM,
		noTerminate: noSSM,
	})
	if err != nil {
		return nil, err
	}
	got := s.ch.Handshake().SessionType
	for _, typ := range want {
		if got == typ {
			return s, nil
		}
	}
	return nil, errors.Join(
		fmt.Errorf("ssmsession: attached session has unexpected type %q", got),
		s.Close(),
	)
}

func isPresignedURL(raw string) bool {
	if raw == "" {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && u.Query().Has("X-Amz-Signature")
}

// sessionIDFromStreamURL extracts the session ID from an MGS stream URL path
// of the form /v1/data-channel/<session-id>.
func sessionIDFromStreamURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	const prefix = "/v1/data-channel/"
	if rest, ok := strings.CutPrefix(u.Path, prefix); ok {
		id, _, _ := strings.Cut(rest, "/")
		return id
	}
	return ""
}
