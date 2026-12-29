// Package ssmsession is a client for AWS Systems Manager Session Manager. It
// opens shells, runs commands and forwards ports to managed nodes without the
// session-manager-plugin binary.
//
// Nothing in this package writes to the terminal, handles signals or exits the
// process: sessions are exposed as [io.ReadWriteCloser] and [net.Conn] values.
package ssmsession

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/aws-sdk-go-v2/service/ssm/types"
	"github.com/aws/smithy-go"
	"github.com/bored-engineer/go-ssm/datachannel"
	"github.com/bored-engineer/go-ssm/message"
	"github.com/google/uuid"
)

// closeTimeout bounds the graceful part of closing a session.
const closeTimeout = 5 * time.Second

// SSMAPI is the subset of [*ssm.Client] used by [Client].
type SSMAPI interface {
	StartSession(context.Context, *ssm.StartSessionInput, ...func(*ssm.Options)) (*ssm.StartSessionOutput, error)
	ResumeSession(context.Context, *ssm.ResumeSessionInput, ...func(*ssm.Options)) (*ssm.ResumeSessionOutput, error)
	TerminateSession(context.Context, *ssm.TerminateSessionInput, ...func(*ssm.Options)) (*ssm.TerminateSessionOutput, error)
}

// KMSAPI is the subset of [*kms.Client] used by [Client].
type KMSAPI interface {
	GenerateDataKey(context.Context, *kms.GenerateDataKeyInput, ...func(*kms.Options)) (*kms.GenerateDataKeyOutput, error)
}

// Options configures a [Client].
type Options struct {
	// SSM and KMS default to clients created from the [aws.Config]. KMS is
	// only used by sessions that have KMS encryption enabled.
	SSM SSMAPI
	KMS KMSAPI
	// Region and Credentials sign the websocket request and default to the
	// values of the [aws.Config]. The request is not signed if Credentials is
	// nil or the stream URL is presigned.
	Region      string
	Credentials aws.CredentialsProvider
	// HTTPClient is used to open websockets.
	HTTPClient *http.Client
	// Logger receives diagnostics. It defaults to discarding them.
	Logger *slog.Logger
	// ClientVersion is reported to the agent, which enables features based on
	// it. It defaults to [datachannel.DefaultClientVersion].
	ClientVersion string
	// ReconnectTimeout bounds the time spent resuming a session after its
	// connection is lost. It defaults to 1 minute.
	ReconnectTimeout time.Duration
}

// Client starts sessions. It is safe for concurrent use.
type Client struct {
	opts   Options
	signer *v4.Signer
}

// New returns a Client.
func New(cfg aws.Config, optFns ...func(*Options)) *Client {
	opts := Options{Region: cfg.Region, Credentials: cfg.Credentials}
	for _, fn := range optFns {
		fn(&opts)
	}
	if opts.SSM == nil {
		opts.SSM = ssm.NewFromConfig(cfg)
	}
	if opts.KMS == nil {
		opts.KMS = kms.NewFromConfig(cfg)
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	return &Client{opts: opts, signer: v4.NewSigner()}
}

// Session is an established session of any type. Most callers want the higher
// level [Client.Shell], [Client.Command], [Client.Forward] or [Client.DialSSH].
type Session struct {
	client *Client
	id     string
	ch     *datachannel.Channel

	closeOnce sync.Once
	closeErr  error
}

// Start starts a session with an arbitrary session document and waits for the
// agent to accept it. ctx only governs Start itself: the session must be
// released with [Session.Close].
func (c *Client) Start(ctx context.Context, in *ssm.StartSessionInput) (*Session, error) {
	out, err := c.opts.SSM.StartSession(ctx, in)
	if err != nil {
		return nil, fmt.Errorf("ssmsession: starting session: %w", err)
	}
	s := &Session{client: c, id: aws.ToString(out.SessionId)}
	conn := &connector{
		client:   c,
		id:       s.id,
		clientID: uuid.NewString(),
		url:      aws.ToString(out.StreamUrl),
		token:    aws.ToString(out.TokenValue),
	}
	s.ch, err = datachannel.Open(ctx, datachannel.Config{
		Connect:          conn.connect,
		Verify:           conn.verify,
		DataKey:          c.dataKey(s.id, aws.ToString(in.Target)),
		ClientVersion:    c.opts.ClientVersion,
		Logger:           c.opts.Logger.With("session_id", s.id),
		ReconnectTimeout: c.opts.ReconnectTimeout,
	})
	if err != nil {
		return nil, errors.Join(fmt.Errorf("ssmsession: session %s: %w", s.id, err), s.terminate(ctx))
	}
	return s, nil
}

// start starts a session and verifies the session type reported by the agent.
func (c *Client) start(ctx context.Context, in *ssm.StartSessionInput, want ...message.SessionType) (*Session, error) {
	s, err := c.Start(ctx, in)
	if err != nil {
		return nil, err
	}
	got := s.Handshake().SessionType
	for _, typ := range want {
		if got == typ {
			return s, nil
		}
	}
	return nil, errors.Join(
		fmt.Errorf("ssmsession: document %q started a session of type %q", aws.ToString(in.DocumentName), got),
		s.Close(),
	)
}

// ID returns the session ID.
func (s *Session) ID() string { return s.id }

// Handshake returns the information negotiated with the agent.
func (s *Session) Handshake() datachannel.Handshake { return s.ch.Handshake() }

// Send sends a payload to the agent. See [datachannel.Channel.Send].
func (s *Session) Send(ctx context.Context, typ message.PayloadType, data []byte) error {
	return s.ch.Send(ctx, typ, data)
}

// Receive returns the next payload from the agent, or [io.EOF] once the
// session has ended. See [datachannel.Channel.Receive].
func (s *Session) Receive(ctx context.Context) (message.PayloadType, []byte, error) {
	return s.ch.Receive(ctx)
}

// Done is closed when the session has ended or its connection is lost for
// good.
func (s *Session) Done() <-chan struct{} { return s.ch.Done() }

// Err returns why the session ended. See [datachannel.Channel.Err].
func (s *Session) Err() error { return s.ch.Err() }

// CloseReason returns the message sent by the remote side when it ended the
// session, if any. Agents report failures such as an unreachable port here.
func (s *Session) CloseReason() string { return s.ch.CloseReason() }

// Close delivers pending data, terminates the session and releases its
// resources. It returns an error if the session could not be terminated, for
// example because ssm:TerminateSession is denied.
func (s *Session) Close() error {
	s.closeOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
		defer cancel()
		if s.ch.Err() == nil {
			if s.Handshake().SessionType == message.Port && s.agentNewerThan(versionTerminateFlag) {
				_ = s.ch.SendFlag(ctx, message.TerminateSession)
			}
			flushCtx, cancel := context.WithTimeout(ctx, closeTimeout/2)
			_ = s.ch.Flush(flushCtx)
			cancel()
		}
		// A session that was ended by the remote side needs no termination.
		if s.ch.Err() != io.EOF {
			s.closeErr = s.terminate(ctx)
		}
		_ = s.ch.Close()
	})
	return s.closeErr
}

func (s *Session) terminate(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), closeTimeout)
	defer cancel()
	_, err := s.client.opts.SSM.TerminateSession(ctx, &ssm.TerminateSessionInput{SessionId: &s.id})
	if err == nil || alreadyEnded(err) {
		return nil
	}
	return fmt.Errorf("ssmsession: terminating session %s: %w", s.id, err)
}

// alreadyEnded reports whether ResumeSession or TerminateSession failed because
// the session has ended. The API has no dedicated error for this.
func alreadyEnded(err error) bool {
	if gone := (*types.DoesNotExistException)(nil); errors.As(err, &gone) {
		return true
	}
	var apiErr smithy.APIError
	return errors.As(err, &apiErr) && apiErr.ErrorCode() == "ValidationException" &&
		strings.Contains(apiErr.ErrorMessage(), "not in a valid state")
}

// closedError describes an unexpected end of the session.
func (s *Session) closedError() error {
	err := s.Err()
	if err == nil || err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	if reason := s.CloseReason(); strings.Contains(reason, "Unable to connect to specified port") {
		return fmt.Errorf("%w: session %s closed: %s: %w", ErrConnectionRefused, s.id, reason, err)
	} else if reason != "" {
		return fmt.Errorf("ssmsession: session %s closed: %s: %w", s.id, reason, err)
	}
	return fmt.Errorf("ssmsession: session %s closed: %w", s.id, err)
}

func (c *Client) dataKey(sessionID, target string) func(context.Context, string) ([]byte, []byte, error) {
	return func(ctx context.Context, keyID string) ([]byte, []byte, error) {
		out, err := c.opts.KMS.GenerateDataKey(ctx, &kms.GenerateDataKeyInput{
			KeyId:         &keyID,
			NumberOfBytes: aws.Int32(64),
			EncryptionContext: map[string]string{
				"aws:ssm:SessionId": sessionID,
				"aws:ssm:TargetId":  target,
			},
		})
		if err != nil {
			return nil, nil, err
		}
		return out.Plaintext, out.CiphertextBlob, nil
	}
}

// connector opens the websockets of a session. It is not safe for concurrent
// use.
type connector struct {
	client       *Client
	id, clientID string
	url, token   string
}

func (c *connector) connect(ctx context.Context, resume bool) (datachannel.Transport, error) {
	if resume {
		out, err := c.resume(ctx)
		if err != nil {
			return nil, err
		}
		c.token = aws.ToString(out.TokenValue)
		if c.token == "" {
			return nil, datachannel.Permanent(errors.New("the session has expired"))
		}
		c.url = cmp.Or(aws.ToString(out.StreamUrl), c.url)
	}
	cfg := datachannel.WebsocketConfig{
		URL:           c.url,
		Token:         c.token,
		ClientID:      c.clientID,
		ClientVersion: c.client.opts.ClientVersion,
		HTTPClient:    c.client.opts.HTTPClient,
	}
	if c.client.opts.Credentials != nil {
		cfg.Sign = c.client.sign
	}
	return datachannel.DialWebsocket(ctx, cfg)
}

func (c *connector) resume(ctx context.Context) (*ssm.ResumeSessionOutput, error) {
	out, err := c.client.opts.SSM.ResumeSession(ctx, &ssm.ResumeSessionInput{SessionId: &c.id})
	if err != nil && alreadyEnded(err) {
		return nil, datachannel.Permanent(datachannel.ErrEnded)
	} else if err != nil {
		return nil, fmt.Errorf("resuming session: %w", err)
	}
	return out, nil
}

// verify checks that the session still exists. Resuming a session does not
// disturb its current connection, and needs no additional permissions.
func (c *connector) verify(ctx context.Context) error {
	_, err := c.resume(ctx)
	return err
}

var emptyPayloadHash = func() string {
	sum := sha256.Sum256(nil)
	return hex.EncodeToString(sum[:])
}()

func (c *Client) sign(ctx context.Context, req *http.Request) error {
	if req.URL.Query().Has("X-Amz-Signature") {
		return nil
	}
	creds, err := c.opts.Credentials.Retrieve(ctx)
	if err != nil {
		return err
	}
	return c.signer.SignHTTP(ctx, creds, req, emptyPayloadHash, "ssmmessages", c.opts.Region, time.Now())
}
