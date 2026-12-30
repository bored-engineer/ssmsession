package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bored-engineer/ssmsession"
	"github.com/spf13/pflag"
)

type forwardSpec struct {
	local      string
	remoteHost string
	remotePort int
}

func (s forwardSpec) remoteString() string {
	if s.remoteHost == "" {
		return strconv.Itoa(s.remotePort)
	}
	return net.JoinHostPort(s.remoteHost, strconv.Itoa(s.remotePort))
}

type forwardSpecsFlag []forwardSpec

func (f *forwardSpecsFlag) String() string { return "" }

func (f *forwardSpecsFlag) Type() string { return "[bind:]local:[host:]remote" }

func (f *forwardSpecsFlag) Set(s string) error {
	spec, err := parseForwardSpec(s)
	if err != nil {
		return err
	}
	*f = append(*f, spec)
	return nil
}

func (a *app) runForward(ctx context.Context, opts *commonOpts, args []string) error {
	fs := pflag.NewFlagSet("ssm forward", pflag.ContinueOnError)
	fs.SortFlags = false
	fs.SetOutput(a.stderr)
	var specs forwardSpecsFlag
	var halfCloseTimeout time.Duration
	fs.VarP(&specs, "local", "L", "port forward spec (repeatable)")
	fs.DurationVar(&halfCloseTimeout, "half-close-timeout", 0, "how long to wait for output after a local client stops sending")
	opts.register(fs)
	fs.Usage = func() {
		fmt.Fprintln(a.stderr, "Usage:")
		fmt.Fprintln(a.stderr, "  ssm forward [flags] <target> <local> [host:]<port>")
		fmt.Fprintln(a.stderr, "  ssm forward [flags] -L <[bind:]local:[host:]remote> [-L ...] <target>")
		fmt.Fprintln(a.stderr)
		fmt.Fprintln(a.stderr, "Examples:")
		fmt.Fprintln(a.stderr, "  ssm forward i-0123456789abcdef0 8080 80")
		fmt.Fprintln(a.stderr, "  ssm forward i-0123456789abcdef0 127.0.0.1:5432 db.internal:5432")
		fmt.Fprintln(a.stderr, "  ssm forward i-0123456789abcdef0 -L 8080:80 -L 5432:db.internal:5432")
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
	if len(pos) < 1 {
		fs.Usage()
		return errors.New("missing target")
	}
	target := pos[0]
	switch {
	case len(specs) > 0 && len(pos) > 1:
		return errors.New("cannot combine -L with positional port arguments")
	case len(specs) == 0 && len(pos) == 3:
		spec, err := parseForwardArgs(pos[1], pos[2])
		if err != nil {
			return err
		}
		specs = append(specs, spec)
	case len(specs) == 0:
		fs.Usage()
		return errors.New("expected <local> [host:]<port> or -L spec")
	}

	client, err := a.client(ctx, opts)
	if err != nil {
		return err
	}

	type activeForward struct {
		spec forwardSpec
		fwd  *ssmsession.Forwarder
		ln   net.Listener
	}
	active := make([]activeForward, 0, len(specs))
	closeAll := func() error {
		for _, item := range active {
			_ = item.ln.Close()
		}
		errs := make([]error, len(active))
		var wg sync.WaitGroup
		for i, item := range active {
			wg.Go(func() {
				errs[i] = item.fwd.Close()
			})
		}
		wg.Wait()
		return errors.Join(errs...)
	}

	for _, spec := range specs {
		ln, err := net.Listen("tcp", spec.local)
		if err != nil {
			_ = closeAll()
			return err
		}
		fwd, err := client.Forward(ctx, &ssmsession.ForwardInput{
			Target:           target,
			Host:             spec.remoteHost,
			Port:             spec.remotePort,
			DocumentName:     opts.document,
			Parameters:       opts.params,
			Reason:           opts.reason,
			HalfCloseTimeout: halfCloseTimeout,
		})
		if err != nil {
			_ = ln.Close()
			_ = closeAll()
			return err
		}
		active = append(active, activeForward{spec: spec, fwd: fwd, ln: ln})
		fmt.Fprintf(a.stderr, "listening on %s -> %s\n", ln.Addr(), spec.remoteString())
	}

	serveCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		serveErr error
	)
	for _, item := range active {
		wg.Go(func() {
			err := item.fwd.Serve(serveCtx, item.ln)
			if err != nil && !errors.Is(err, context.Canceled) {
				mu.Lock()
				serveErr = errors.Join(serveErr, err)
				mu.Unlock()
				cancel()
			}
		})
	}
	wg.Wait()
	return errors.Join(serveErr, closeAll())
}

// parseForwardArgs parses the two-argument form "<local> [host:]<port>".
func parseForwardArgs(local, remote string) (forwardSpec, error) {
	localAddr, err := normalizeLocalAddr(local)
	if err != nil {
		return forwardSpec{}, fmt.Errorf("invalid local address %q: %w", local, err)
	}
	var host string
	portStr := remote
	if strings.Contains(remote, ":") {
		if host, portStr, err = net.SplitHostPort(remote); err != nil {
			return forwardSpec{}, fmt.Errorf("invalid remote address %q: %w", remote, err)
		}
	}
	port, err := parsePort(portStr, false)
	if err != nil {
		return forwardSpec{}, fmt.Errorf("invalid remote port %q: %w", remote, err)
	}
	return forwardSpec{local: localAddr, remoteHost: host, remotePort: port}, nil
}

// parseForwardSpec parses "[bind_addr:]local_port:[remote_host:]remote_port".
func parseForwardSpec(s string) (forwardSpec, error) {
	parts, err := splitForwardSpec(s)
	if err != nil {
		return forwardSpec{}, fmt.Errorf("invalid forward spec %q: %w", s, err)
	}
	switch len(parts) {
	case 2:
		localPort, err := parsePort(parts[0], true)
		if err != nil {
			return forwardSpec{}, fmt.Errorf("invalid forward spec %q: local port: %w", s, err)
		}
		remotePort, err := parsePort(parts[1], false)
		if err != nil {
			return forwardSpec{}, fmt.Errorf("invalid forward spec %q: remote port: %w", s, err)
		}
		return forwardSpec{
			local:      net.JoinHostPort("127.0.0.1", strconv.Itoa(localPort)),
			remotePort: remotePort,
		}, nil
	case 3:
		remotePort, err := parsePort(parts[2], false)
		if err != nil {
			return forwardSpec{}, fmt.Errorf("invalid forward spec %q: remote port: %w", s, err)
		}
		firstPort, err0 := parsePort(parts[0], true)
		secondPort, err1 := parsePort(parts[1], true)
		switch {
		case err0 == nil && err1 != nil:
			// local_port:remote_host:remote_port
			return forwardSpec{
				local:      net.JoinHostPort("127.0.0.1", strconv.Itoa(firstPort)),
				remoteHost: parts[1],
				remotePort: remotePort,
			}, nil
		case err0 != nil && err1 == nil:
			// bind_addr:local_port:remote_port
			return forwardSpec{
				local:      net.JoinHostPort(parts[0], strconv.Itoa(secondPort)),
				remotePort: remotePort,
			}, nil
		default:
			return forwardSpec{}, fmt.Errorf("invalid forward spec %q: ambiguous 3-part spec (use bind:local:host:remote)", s)
		}
	case 4:
		localPort, err := parsePort(parts[1], true)
		if err != nil {
			return forwardSpec{}, fmt.Errorf("invalid forward spec %q: local port: %w", s, err)
		}
		remotePort, err := parsePort(parts[3], false)
		if err != nil {
			return forwardSpec{}, fmt.Errorf("invalid forward spec %q: remote port: %w", s, err)
		}
		return forwardSpec{
			local:      net.JoinHostPort(parts[0], strconv.Itoa(localPort)),
			remoteHost: parts[2],
			remotePort: remotePort,
		}, nil
	default:
		return forwardSpec{}, fmt.Errorf("invalid forward spec %q: expected [bind:]local:[host:]remote", s)
	}
}

func normalizeLocalAddr(local string) (string, error) {
	if _, err := parsePort(local, true); err == nil {
		return net.JoinHostPort("127.0.0.1", local), nil
	}
	host, portStr, err := net.SplitHostPort(local)
	if err != nil {
		return "", err
	}
	if _, err := parsePort(portStr, true); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, portStr), nil
}

// splitForwardSpec splits s on ':' outside of IPv6 bracketed literals,
// stripping the enclosing brackets from bracketed fields.
func splitForwardSpec(s string) ([]string, error) {
	if s == "" {
		return nil, errors.New("empty spec")
	}
	var parts []string
	for {
		if strings.HasPrefix(s, "[") {
			end := strings.IndexByte(s, ']')
			if end < 0 {
				return nil, errors.New("unclosed '['")
			}
			parts = append(parts, s[1:end])
			rest := s[end+1:]
			if rest == "" {
				return parts, nil
			}
			if rest[0] != ':' {
				return nil, errors.New("expected ':' after ']'")
			}
			s = rest[1:]
			continue
		}
		before, after, found := strings.Cut(s, ":")
		if strings.ContainsAny(before, "[]") {
			return nil, errors.New("unexpected bracket")
		}
		parts = append(parts, before)
		if !found {
			return parts, nil
		}
		s = after
	}
}
