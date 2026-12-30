// Package ssmsession is a client for AWS Systems Manager Session Manager. It
// opens shells, runs commands and forwards ports to managed nodes without the
// session-manager-plugin binary.
//
// Nothing in this package writes to the terminal, handles signals or exits the
// process: sessions are exposed as [io.ReadWriteCloser] and [net.Conn] values.
//
// The context passed to a method that starts a session only governs starting it.
// Sessions must be closed, for which [context.AfterFunc] can be used if they
// should end with a context. The exception is [Cmd.Run], which does so itself.
//
// The user agent of all requests includes ssmsession and its version, for example to
// find them in CloudTrail.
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
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/aws-sdk-go-v2/service/ssm/types"
	"github.com/aws/smithy-go"
	"github.com/bored-engineer/ssmsession/internal/datachannel"
	"github.com/bored-engineer/ssmsession/internal/message"
	"github.com/google/uuid"
)

const (
	defaultCloseTimeout = 5 * time.Second
	// terminateTimeout bounds the request to terminate a session. It is not
	// configurable, as the session stays open if there is no time for it.
	terminateTimeout = 5 * time.Second
)

// ErrEnded is returned if the remote side ended the session while the client was
// disconnected. Output may have been lost.
var ErrEnded = errors.New("ssmsession: the session ended while disconnected")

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
	// HTTPClient is used to open websockets. It defaults to one with the
	// transport of the [aws.Config], if that has the client of the SDK, for
	// example because AWS_CA_BUNDLE is set. Otherwise it is
	// [http.DefaultClient].
	HTTPClient *http.Client
	// Logger receives diagnostics. It defaults to discarding them.
	Logger *slog.Logger
	// ReconnectTimeout bounds the time spent resuming a session after its
	// connection is lost. It defaults to 1 minute.
	ReconnectTimeout time.Duration
	// CloseTimeout bounds the time that closing a session, connection or
	// [Forwarder] spends on handing over pending data. Up to half of it is
	// then spent on waiting for the agent to acknowledge the data. Terminating
	// the session afterwards may take another 5 seconds. Increase it if much
	// data may be pending on a slow connection. It defaults to 5 seconds.
	CloseTimeout time.Duration
	// SendInterval is the minimum delay between outgoing data messages,
	// including retries and replay after reconnecting. Acknowledgements
	// are sent without delay. New sets it to 1ms before calling its
	// optFns, which limits sending to about 1 MB/s like the official plugin.
	// Zero disables the limit. The agent paces what it sends by itself.
	SendInterval time.Duration
}

// defaultSendInterval is the interval used by the official plugin and agent.
const defaultSendInterval = time.Millisecond

// Client starts sessions. It is safe for concurrent use.
type Client struct {
	opts      Options
	region    string
	creds     aws.CredentialsProvider
	signer    *v4.Signer
	customSSM bool
}

// New returns a Client. The region and credentials of cfg are also used to sign
// the websocket requests, which are not signed if there are no credentials.
func New(cfg aws.Config, optFns ...func(*Options)) *Client {
	opts := Options{SendInterval: defaultSendInterval}
	for _, fn := range optFns {
		fn(&opts)
	}
	customSSM := opts.SSM != nil
	if opts.SSM == nil {
		opts.SSM = ssm.NewFromConfig(cfg)
	}
	if opts.KMS == nil {
		opts.KMS = kms.NewFromConfig(cfg)
	}
	if opts.HTTPClient == nil {
		if sdk, ok := cfg.HTTPClient.(*awshttp.BuildableClient); ok {
			opts.HTTPClient = &http.Client{Transport: sdk.GetTransport()}
		}
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.ReconnectTimeout <= 0 {
		opts.ReconnectTimeout = time.Minute
	}
	if opts.CloseTimeout <= 0 {
		opts.CloseTimeout = defaultCloseTimeout
	}
	return &Client{
		opts:      opts,
		region:    cfg.Region,
		creds:     cfg.Credentials,
		signer:    v4.NewSigner(),
		customSSM: customSSM,
	}
}

func (c *Client) hasSSM() bool {
	return c.customSSM || !isAnonymous(c.creds)
}

// Handshake is the information received from the agent when a session starts.
type Handshake struct {
	// AgentVersion is empty for most shells, for which the agent skips the
	// handshake.
	AgentVersion string
	// CustomerMessage is an informational message for the user.
	CustomerMessage string
	// Encrypted reports whether the session is encrypted with a KMS key in
	// addition to TLS.
	Encrypted bool
}

// session is embedded by the exported types. Its exported methods are part of
// their API, so it must not export access to the payloads they consume.
type session struct {
	client   *Client
	id       string
	ch       *datachannel.Channel
	detached bool

	closing   atomic.Bool
	closeOnce sync.Once
	closeErr  error
}

type openParams struct {
	sessionID   string
	target      string
	streamURL   string
	tokenValue  string
	resumeFirst bool
	detached    bool
	// allowUnsigned connects without a signature if there are no credentials.
	allowUnsigned bool
	// keepOnFailure is set for sessions that were not started by the client. It
	// must not end them if it fails to connect.
	keepOnFailure bool
}

// startAny starts a session and waits for the agent to accept it. ctx only
// governs startAny itself.
func (c *Client) startAny(ctx context.Context, in *ssm.StartSessionInput) (*session, error) {
	out, err := c.opts.SSM.StartSession(ctx, in, ssmUserAgent)
	if err != nil {
		return nil, fmt.Errorf("ssmsession: starting session: %w", err)
	}
	return c.openSession(ctx, openParams{
		sessionID:  aws.ToString(out.SessionId),
		target:     aws.ToString(in.Target),
		streamURL:  aws.ToString(out.StreamUrl),
		tokenValue: aws.ToString(out.TokenValue),
	})
}

func (c *Client) openSession(ctx context.Context, p openParams) (*session, error) {
	s := &session{client: c, id: p.sessionID, detached: p.detached}
	conn := &connector{
		client:      c,
		id:          s.id,
		clientID:    uuid.NewString(),
		url:         p.streamURL,
		token:       p.tokenValue,
		resumeFirst: p.resumeFirst,
		detached:    p.detached,

		allowUnsigned: p.allowUnsigned,
	}
	interval := c.opts.SendInterval
	if interval == 0 {
		interval = -1 // zero is the default of datachannel
	}
	var verify func(context.Context) error
	if !p.detached {
		verify = conn.verify
	}
	var err error
	s.ch, err = datachannel.Open(ctx, datachannel.Config{
		Connect:          conn.connect,
		Verify:           verify,
		DataKey:          c.dataKey(s.id, p.target),
		Logger:           c.opts.Logger.With("session_id", s.id),
		ReconnectTimeout: c.opts.ReconnectTimeout,
		SendInterval:     interval,
	})
	if err != nil {
		var openErr error
		if s.id != "" {
			openErr = fmt.Errorf("ssmsession: session %s: %w", s.id, err)
		} else {
			openErr = fmt.Errorf("ssmsession: %w", err)
		}
		if !s.detached && !p.keepOnFailure {
			return nil, errors.Join(openErr, s.terminate(ctx))
		}
		return nil, openErr
	}
	return s, nil
}

// start starts a session and verifies the session type reported by the agent.
func (c *Client) start(ctx context.Context, in *ssm.StartSessionInput, want ...message.SessionType) (*session, error) {
	s, err := c.startAny(ctx, in)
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
		fmt.Errorf("ssmsession: document %q started a session of type %q", aws.ToString(in.DocumentName), got),
		s.Close(),
	)
}

// ID returns the session ID.
func (s *session) ID() string { return s.id }

// Handshake returns the information received from the agent.
func (s *session) Handshake() Handshake {
	h := s.ch.Handshake()
	return Handshake{AgentVersion: h.AgentVersion, CustomerMessage: h.CustomerMessage, Encrypted: h.Encrypted}
}

// Done is closed when the session has ended or its connection is lost for
// good.
func (s *session) Done() <-chan struct{} { return s.ch.Done() }

// Err returns nil until Done is closed. It then returns [io.EOF] if the session
// was ended by the remote side, an error matching [net.ErrClosed] after Close,
// or the error that broke the session, such as [ErrEnded].
func (s *session) Err() error { return s.closeError(s.ch.Err()) }

// closeError corrects errors of the channel after Close, which makes the agent
// end the session.
func (s *session) closeError(err error) error {
	if err == io.EOF && s.closing.Load() {
		return datachannel.ErrClosed
	}
	return err
}

// CloseReason returns the message sent by the remote side when it ended the
// session, if any. Agents report failures such as an unreachable port here.
func (s *session) CloseReason() string { return s.ch.CloseReason() }

// Close delivers pending data, terminates the session and releases its
// resources. It reports unconfirmed data delivery and termination failures.
// Output that was not read yet is discarded, unless the session has ended.
func (s *session) Close() error {
	s.closeOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), s.client.opts.CloseTimeout)
		defer cancel()
		if s.ch.Err() == nil {
			s.closing.Store(true)
			// The flush below must cover all input that is ever accepted.
			s.ch.CloseInput()
			s.discardOutput(ctx)
			// This needs no API access, so it is also how detached sessions end.
			// The agent would otherwise stay connected to the destination.
			if s.ch.Handshake().SessionType == message.Port && s.agentNewerThan(versionTerminateFlag) {
				_ = s.ch.SendFlag(ctx, message.TerminateSession)
			}
			flushCtx, cancel := context.WithTimeout(ctx, s.client.opts.CloseTimeout/2)
			s.closeErr = s.ch.Flush(flushCtx)
			cancel()
		} else {
			s.closeErr = s.ch.Err()
		}
		if !s.ch.PendingOutput() {
			s.closeErr = nil
		} else if s.closeErr != nil {
			s.closeErr = fmt.Errorf("ssmsession: unacknowledged output: %w", s.closeErr)
		}
		// A session that was ended by the remote side needs no termination.
		if !s.detached && s.ch.Err() != io.EOF {
			s.closeErr = errors.Join(s.closeErr, s.terminate(ctx))
		}
		_ = s.ch.Close()
		if s.closing.Load() {
			for {
				if _, _, err := s.ch.Receive(context.Background()); err != nil {
					break
				}
			}
		}
	})
	return s.closeErr
}

// release disconnects without ending the session. It is used instead of Close
// to reject a session that was not started by the client.
func (s *session) release() {
	s.closeOnce.Do(func() { _ = s.ch.Close() })
}

// discardOutput receives until ctx or the session ends. Acknowledgements are
// queued behind output, so they are not seen while nothing receives it.
func (s *session) discardOutput(ctx context.Context) {
	go func() {
		for {
			if _, _, err := s.ch.Receive(ctx); err != nil {
				return
			}
		}
	}()
}

func (s *session) terminate(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), terminateTimeout)
	defer cancel()
	_, err := s.client.opts.SSM.TerminateSession(ctx, &ssm.TerminateSessionInput{SessionId: &s.id}, ssmUserAgent)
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
func (s *session) closedError() error {
	err := s.Err()
	if err == nil || err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	label := "session"
	if s.id != "" {
		label = "session " + s.id
	}
	if reason := s.CloseReason(); strings.Contains(reason, "Unable to connect to specified port") {
		return fmt.Errorf("%w: %s closed: %s: %w", ErrConnectionRefused, label, reason, err)
	} else if reason != "" {
		return fmt.Errorf("ssmsession: %s closed: %s: %w", label, reason, err)
	}
	return fmt.Errorf("ssmsession: %s closed: %w", label, err)
}

func (c *Client) dataKey(sessionID, target string) func(context.Context, string, string) ([]byte, []byte, error) {
	return func(ctx context.Context, keyID, challenge string) ([]byte, []byte, error) {
		ec := map[string]string{
			"aws:ssm:SessionId": sessionID,
			"aws:ssm:TargetId":  target,
		}
		if challenge != "" {
			// The agent supplies the exact string it will use for KMS Decrypt.
			ec["aws:ssm:RandomChallenge"] = challenge
		}
		out, err := c.opts.KMS.GenerateDataKey(ctx, &kms.GenerateDataKeyInput{
			KeyId:             &keyID,
			NumberOfBytes:     aws.Int32(64),
			EncryptionContext: ec,
		}, kmsUserAgent)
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
	resumeFirst  bool
	detached     bool

	allowUnsigned bool // only applies to the initial URL and token
}

func (c *connector) connect(ctx context.Context, resume bool) (datachannel.Transport, error) {
	if resume && c.detached {
		// MGS tokens are single-use.
		return nil, datachannel.Permanent(errors.New("cannot resume session without ssm:ResumeSession"))
	}
	if resume || c.resumeFirst {
		out, err := c.resume(ctx)
		if err != nil && !resume {
			// There is no session to preserve yet, and the SDK has already
			// retried errors that may be temporary. Others, such as missing
			// credentials, don't go away.
			return nil, datachannel.Permanent(err)
		} else if err != nil {
			return nil, err
		}
		c.resumeFirst = false
		c.token = aws.ToString(out.TokenValue)
		c.url = cmp.Or(aws.ToString(out.StreamUrl), c.url)
	}
	cfg := datachannel.WebsocketConfig{
		URL:        c.url,
		Token:      c.token,
		ClientID:   c.clientID,
		UserAgent:  userAgent(),
		HTTPClient: c.client.opts.HTTPClient,
	}
	if !isAnonymous(c.client.creds) {
		cfg.Sign = c.client.sign
		if c.allowUnsigned && !resume {
			cfg.Sign = c.signIfPossible
		}
	}
	return datachannel.DialWebsocket(ctx, cfg)
}

// signIfPossible leaves the request unsigned if there are no credentials, like
// the official plugin. The token is what grants access to the session.
func (c *connector) signIfPossible(ctx context.Context, req *http.Request) error {
	err := c.client.sign(ctx, req)
	if err != nil && ctx.Err() == nil {
		c.client.opts.Logger.Warn("connecting without a signature", "session_id", c.id, "error", err)
		return nil
	}
	return err
}

func isAnonymous(p aws.CredentialsProvider) bool {
	switch p.(type) {
	case nil, aws.AnonymousCredentials, *aws.AnonymousCredentials:
		return true
	}
	return false
}

func (c *connector) resume(ctx context.Context) (*ssm.ResumeSessionOutput, error) {
	out, err := c.client.opts.SSM.ResumeSession(ctx, &ssm.ResumeSessionInput{SessionId: &c.id}, ssmUserAgent)
	if err != nil && alreadyEnded(err) {
		return nil, datachannel.Permanent(ErrEnded)
	} else if err != nil {
		return nil, fmt.Errorf("resuming session: %w", err)
	}
	if aws.ToString(out.TokenValue) == "" {
		return nil, datachannel.Permanent(fmt.Errorf("%w: the session has expired", ErrEnded))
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
	creds, err := c.creds.Retrieve(ctx)
	if err != nil {
		return err
	}
	if !creds.HasKeys() {
		return nil
	}
	return c.signer.SignHTTP(ctx, creds, req, emptyPayloadHash, "ssmmessages", c.region, time.Now())
}
