package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/bored-engineer/ssmsession"
	"github.com/spf13/pflag"
	"golang.org/x/term"
)

type attachSessionJSON struct {
	SessionID  string             `json:"SessionId"`
	StreamURL  string             `json:"StreamUrl"`
	TokenValue string             `json:"TokenValue"`
	Target     string             `json:"Target"`
	Session    *attachSessionJSON `json:"Session"`
}

var attachHintDelay = 10 * time.Second

func parseAttachJSON(data []byte) (attachSessionJSON, error) {
	var raw attachSessionJSON
	if err := json.Unmarshal(data, &raw); err != nil {
		return attachSessionJSON{}, fmt.Errorf("parsing session JSON: %w", err)
	}
	if raw.Session != nil {
		raw.SessionID = cmp.Or(raw.SessionID, raw.Session.SessionID)
		raw.StreamURL = cmp.Or(raw.StreamURL, raw.Session.StreamURL)
		raw.TokenValue = cmp.Or(raw.TokenValue, raw.Session.TokenValue)
		raw.Target = cmp.Or(raw.Target, raw.Session.Target)
		raw.Session = nil
	}
	return raw, nil
}

func (a *app) runAttach(ctx context.Context, opts *commonOpts, args []string) error {
	fs := newFlagSet("ssm attach", a.stderr)

	var (
		sessionID        string
		streamURL        string
		tokenValue       string
		target           string
		fromFile         string
		rawJSON          string
		detach           bool
		asSSH            bool
		localAddr        string
		halfCloseTimeout time.Duration
		escapeChar       string
	)
	fs.StringVar(&sessionID, "session-id", "", "SSM session ID (also accepted as positional arg or SSM_SESSION_ID)")
	fs.StringVar(&streamURL, "url", "", "data channel stream URL (or SSM_STREAM_URL)")
	fs.StringVar(&tokenValue, "token", "", "data channel token value (or SSM_TOKEN_VALUE)")
	fs.StringVar(&fromFile, "from-file", "", "read session JSON from a file")
	fs.StringVar(&rawJSON, "json", "", "inline session JSON (or SSM_SESSION_JSON)")
	fs.StringVar(&target, "target", "", "optional target ID (only needed for KMS-encrypted sessions)")
	fs.BoolVar(&detach, "detach", false, "do not call ssm:ResumeSession or ssm:TerminateSession (automatic for presigned URLs)")
	fs.BoolVar(&asSSH, "ssh", false, "attach as a raw SSH stream (for OpenSSH ProxyCommand)")
	fs.StringVarP(&localAddr, "local", "L", "", "attach as a port forwarder listening on `[bind_addr:]port`")
	fs.DurationVar(&halfCloseTimeout, "half-close-timeout", 0, "how long to wait for output after a local client stops sending (with -L)")
	fs.StringVar(&escapeChar, "escape-char", "~", escapeUsage)
	opts.registerClient(fs)
	fs.Usage = func() {
		fmt.Fprintln(a.stderr, "Usage: ssm attach [flags] [session-id]")
		fmt.Fprintln(a.stderr)
		fmt.Fprintln(a.stderr, "Attach to an SSM session created out of band (e.g. AWS CloudShell,")
		fmt.Fprintln(a.stderr, "ecs:ExecuteCommand, or an external ssm:StartSession call).")
		fmt.Fprintln(a.stderr)
		fmt.Fprintln(a.stderr, "Examples:")
		fmt.Fprintln(a.stderr, "  ssm attach user-0123456789abcdef0")
		fmt.Fprintln(a.stderr, "  ssm attach --url 'wss://...' --token '...'")
		fmt.Fprintln(a.stderr, "  ssm attach --from-file session.json")
		fmt.Fprintln(a.stderr, "  ssm attach --from-file port-session.json -L 8080")
		fmt.Fprintln(a.stderr)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, pflag.ErrHelp) {
			return nil
		}
		return err
	}
	pos := fs.Args()
	if len(pos) > 1 {
		fs.Usage()
		return errors.New("usage: ssm attach [flags] [session-id]")
	}
	if len(pos) == 1 {
		if sessionID != "" {
			return errors.New("session ID specified both as --session-id and positional argument")
		}
		sessionID = pos[0]
	}
	if fromFile != "" && rawJSON != "" {
		return errors.New("cannot specify both --from-file and --json")
	}
	if asSSH && localAddr != "" {
		return errors.New("cannot combine --ssh and -L/--local")
	}
	if opts.document != "" || opts.reason != "" || len(opts.params) > 0 {
		return errors.New("--document, --reason, and --param cannot be used with attach")
	}
	if err := opts.validate(); err != nil {
		return err
	}
	escape, err := parseEscapeChar(escapeChar)
	if err != nil {
		return err
	}

	var parsed attachSessionJSON
	var jsonBytes []byte
	explicitJSON := fromFile != "" || rawJSON != ""
	explicitIDOnly := !explicitJSON && sessionID != "" && streamURL == "" && tokenValue == ""
	switch {
	case fromFile != "":
		var err error
		if jsonBytes, err = os.ReadFile(fromFile); err != nil {
			return err
		}
	case rawJSON != "":
		jsonBytes = []byte(rawJSON)
	case !explicitIDOnly && streamURL == "" && tokenValue == "" && os.Getenv("SSM_SESSION_JSON") != "":
		jsonBytes = []byte(os.Getenv("SSM_SESSION_JSON"))
	}
	if len(jsonBytes) > 0 {
		var err error
		if parsed, err = parseAttachJSON(jsonBytes); err != nil {
			return err
		}
	}

	switch {
	case explicitJSON:
		sessionID = cmp.Or(sessionID, parsed.SessionID)
		streamURL = cmp.Or(streamURL, parsed.StreamURL)
		tokenValue = cmp.Or(tokenValue, parsed.TokenValue)
	case explicitIDOnly:
	case streamURL != "":
		tokenValue = cmp.Or(tokenValue, os.Getenv("SSM_TOKEN_VALUE"))
	default:
		sessionID = cmp.Or(sessionID, parsed.SessionID, os.Getenv("SSM_SESSION_ID"))
		streamURL = cmp.Or(streamURL, parsed.StreamURL, os.Getenv("SSM_STREAM_URL"))
		tokenValue = cmp.Or(tokenValue, parsed.TokenValue, os.Getenv("SSM_TOKEN_VALUE"))
	}
	target = cmp.Or(target, parsed.Target)

	if (streamURL == "" || tokenValue == "") && sessionID == "" {
		fs.Usage()
		return errors.New("provide a session ID, --url and --token, or --from-file/--json")
	}

	var client *ssmsession.Client
	if a.newClient == nil && streamURL != "" && tokenValue != "" && hasPresignedSig(streamURL) &&
		opts.profile == "" && opts.region == "" && target == "" {
		client = ssmsession.New(aws.Config{}, a.clientOptions(opts)...)
	} else {
		// The session only exists in the region of its URL.
		opts.region = cmp.Or(opts.region, regionFromStreamURL(streamURL))
		client, err = a.client(ctx, opts)
		if err != nil {
			return err
		}
	}

	in := &ssmsession.AttachInput{
		SessionID:        sessionID,
		StreamURL:        streamURL,
		TokenValue:       tokenValue,
		Target:           target,
		HalfCloseTimeout: halfCloseTimeout,
		Detach:           detach,
	}

	// The agent doesn't say that a session had a client before, it stays silent.
	hint := time.AfterFunc(attachHintDelay, func() {
		fmt.Fprintln(a.stderr, "ssm: still waiting for the agent. Sessions that already had a client can't be attached to.")
	})
	defer hint.Stop()

	switch {
	case asSSH:
		conn, err := client.AttachSSH(ctx, in)
		hint.Stop()
		if err != nil {
			return err
		}
		pipeCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		return a.pipe(pipeCtx, conn, cancel)

	case localAddr != "":
		addr, err := normalizeLocalAddr(localAddr)
		if err != nil {
			return fmt.Errorf("invalid local address %q: %w", localAddr, err)
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return err
		}
		fwd, err := client.AttachForward(ctx, in)
		hint.Stop()
		if err != nil {
			_ = ln.Close()
			return err
		}
		fmt.Fprintf(a.stderr, "listening on %s\n", ln.Addr())
		serveErr := fwd.Serve(ctx, ln)
		if errors.Is(serveErr, context.Canceled) {
			serveErr = nil
		}
		return errors.Join(serveErr, fwd.Close())

	default:
		fd, isTTY := terminalFD(a.stdin)
		if isTTY {
			in.Cols, in.Rows, _ = term.GetSize(a.sizeFD(fd))
		}
		sh, err := client.AttachShell(ctx, in)
		hint.Stop()
		if err != nil {
			return err
		}
		eofSeq := "\rexit\r"
		if detach {
			eofSeq = ""
		}
		return a.serveShell(ctx, sh, isTTY, fd, in.Cols, in.Rows, eofSeq, escape)
	}
}

var regionLabel = regexp.MustCompile(`^[a-z]{2,4}(-[a-z]+)+-[0-9]+$`)

// regionFromStreamURL returns the region of hosts such as
// ssmmessages.us-east-1.amazonaws.com, including FIPS and VPC endpoints.
func regionFromStreamURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	labels := strings.Split(strings.ToLower(u.Hostname()), ".")
	for i, label := range labels[:len(labels)-1] {
		if (label == "ssmmessages" || label == "ssmmessages-fips") && regionLabel.MatchString(labels[i+1]) {
			return labels[i+1]
		}
	}
	return ""
}

func hasPresignedSig(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Query().Has("X-Amz-Signature")
}
