package datachannel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/bored-engineer/ssmsession/internal/message"
	"github.com/coder/websocket"
	"github.com/google/uuid"
)

// maxFrameSize bounds a single websocket message. The agent sends payloads of
// about 1 KiB, handshake messages may be somewhat larger.
const maxFrameSize = 4 << 20

// Transport is a single message-oriented connection to the message gateway.
// Read is called from one goroutine at a time, all other methods may be
// called concurrently.
type Transport interface {
	Read(ctx context.Context) ([]byte, error)
	Write(ctx context.Context, b []byte) error
	// Ping verifies that the peer is responsive. It needs a concurrent Read.
	Ping(ctx context.Context) error
	Close() error
}

// WebsocketConfig configures [DialWebsocket].
type WebsocketConfig struct {
	// URL and Token are returned by the StartSession and ResumeSession APIs.
	URL, Token string
	// ClientID identifies the client. It must not change when a session is
	// resumed.
	ClientID string
	// ClientVersion defaults to [DefaultClientVersion].
	ClientVersion string
	// UserAgent is sent with the upgrade request if set.
	UserAgent string
	// HTTPClient defaults to [http.DefaultClient].
	HTTPClient *http.Client
	// Sign, if set, signs the upgrade request.
	Sign func(ctx context.Context, req *http.Request) error
}

// DialWebsocket opens and authenticates a websocket to the message gateway.
func DialWebsocket(ctx context.Context, cfg WebsocketConfig) (Transport, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil {
		return nil, Permanent(fmt.Errorf("invalid stream URL: %w", err))
	}
	if u.User != nil {
		return nil, Permanent(errors.New("refusing stream URL with userinfo"))
	}
	host := u.Hostname()
	if host == "" {
		return nil, Permanent(errors.New("invalid stream URL: missing host"))
	}
	// The token grants access to the session, never send it in the clear.
	if u.Scheme != "wss" && (u.Scheme != "ws" || !isLoopback(host)) {
		return nil, Permanent(fmt.Errorf("refusing insecure stream URL with scheme %q", u.Scheme))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.URL, nil)
	if err != nil {
		return nil, Permanent(err)
	}
	if cfg.UserAgent != "" {
		req.Header.Set("User-Agent", cfg.UserAgent)
	}
	if cfg.Sign != nil {
		if err := cfg.Sign(ctx, req); err != nil {
			return nil, fmt.Errorf("signing request: %w", err)
		}
	}
	// The signed upgrade and the token belong only to the original endpoint.
	// Copy the client so other users retain their redirect policy.
	client := cfg.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}
	upgrade := *client
	upgrade.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	conn, resp, err := websocket.Dial(ctx, cfg.URL, &websocket.DialOptions{
		HTTPClient: &upgrade,
		HTTPHeader: req.Header,
	})
	if err != nil {
		if resp != nil && resp.StatusCode >= 300 && resp.StatusCode < 500 &&
			resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode != http.StatusRequestTimeout {
			return nil, Permanent(err)
		}
		return nil, err
	}
	conn.SetReadLimit(maxFrameSize)
	version := cfg.ClientVersion
	if version == "" {
		version = DefaultClientVersion
	}
	b, err := json.Marshal(message.OpenDataChannelInput{
		MessageSchemaVersion: "1.0",
		RequestID:            uuid.NewString(),
		TokenValue:           cfg.Token,
		ClientID:             cfg.ClientID,
		ClientVersion:        version,
	})
	if err == nil {
		err = conn.Write(ctx, websocket.MessageText, b)
	}
	if err != nil {
		return nil, errors.Join(err, conn.CloseNow())
	}
	return &wsTransport{conn}, nil
}

func isLoopback(host string) bool {
	return strings.EqualFold(host, "localhost") || net.ParseIP(host).IsLoopback()
}

type wsTransport struct{ conn *websocket.Conn }

func (t *wsTransport) Read(ctx context.Context) ([]byte, error) {
	_, b, err := t.conn.Read(ctx)
	return b, err
}

func (t *wsTransport) Write(ctx context.Context, b []byte) error {
	return t.conn.Write(ctx, websocket.MessageBinary, b)
}

func (t *wsTransport) Ping(ctx context.Context) error { return t.conn.Ping(ctx) }

func (t *wsTransport) Close() error { return t.conn.CloseNow() }
