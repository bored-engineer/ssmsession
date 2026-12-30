// Command ssm is a standalone AWS Systems Manager Session Manager client.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/bored-engineer/ssmsession"
	"github.com/spf13/pflag"
	"golang.org/x/term"
)

func main() {
	ctx, stop := notifySignals(context.Background())
	defer stop()

	a := &app{stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr}
	err := a.run(ctx, os.Args[1:])
	if exit := (*ssmsession.ExitError)(nil); errors.As(err, &exit) {
		os.Exit(exitStatus(exit.Code, runtime.GOOS))
	} else if err != nil {
		fmt.Fprintln(os.Stderr, "ssm:", err)
		os.Exit(1)
	}
}

// notifyContext returns a context that ends with the first of the signals.
func notifyContext(ctx context.Context, signals ...os.Signal) (context.Context, context.CancelFunc) {
	ctx, stop := signal.NotifyContext(ctx, signals...)
	// Closing sessions may take a while, a second Ctrl-C exits immediately.
	// Other signals may arrive twice at once, for example from timeout(1).
	context.AfterFunc(ctx, func() { signal.Reset(os.Interrupt) })
	return ctx, stop
}

// exitStatus avoids reporting success for codes of Windows commands of which
// other systems only keep the lowest 8 bits, all of them zero.
func exitStatus(code int, goos string) int {
	if goos != "windows" && code != 0 && code&0xff == 0 {
		return 1
	}
	return code
}

type app struct {
	stdin     io.Reader
	stdout    io.Writer
	stderr    io.Writer
	newClient func(ctx context.Context, opts *commonOpts) (*ssmsession.Client, error)
}

type commonOpts struct {
	profile          string
	region           string
	document         string
	reason           string
	params           paramFlag
	fast             bool
	reconnectTimeout time.Duration
	closeTimeout     time.Duration
	verbose          bool
}

type paramFlag map[string][]string

func (p *paramFlag) String() string { return "" }
func (p *paramFlag) Type() string   { return "key=value" }

func (p *paramFlag) Set(s string) error {
	k, v, ok := strings.Cut(s, "=")
	if !ok || k == "" {
		return fmt.Errorf("parameter %q must have the form key=value", s)
	}
	if *p == nil {
		*p = make(map[string][]string)
	}
	(*p)[k] = append((*p)[k], v)
	return nil
}

func newFlagSet(name string, out io.Writer) *pflag.FlagSet {
	fs := pflag.NewFlagSet(name, pflag.ContinueOnError)
	fs.SortFlags = false
	fs.SetOutput(out)
	return fs
}

func (o *commonOpts) registerClient(fs *pflag.FlagSet) {
	fs.StringVar(&o.profile, "profile", o.profile, "AWS shared config profile")
	fs.StringVar(&o.region, "region", o.region, "AWS region")
	fs.BoolVar(&o.fast, "fast", o.fast, "disable the 1 MB/s outgoing send rate limit")
	fs.DurationVar(&o.reconnectTimeout, "reconnect-timeout", o.reconnectTimeout, "timeout for resuming a lost connection")
	fs.DurationVar(&o.closeTimeout, "close-timeout", o.closeTimeout, "timeout for flushing pending data on close")
	fs.BoolVarP(&o.verbose, "verbose", "v", o.verbose, "enable debug logging to stderr")
}

func (o *commonOpts) register(fs *pflag.FlagSet) {
	o.registerClient(fs)
	fs.StringVar(&o.document, "document", o.document, "SSM session document name")
	fs.StringVar(&o.reason, "reason", o.reason, "reason recorded in SSM session history")
	fs.Var(&o.params, "param", "additional document parameter (repeatable)")
}

func (o *commonOpts) validate() error {
	if o.reconnectTimeout < 0 {
		return fmt.Errorf("invalid --reconnect-timeout %v: must not be negative", o.reconnectTimeout)
	}
	if o.closeTimeout < 0 {
		return fmt.Errorf("invalid --close-timeout %v: must not be negative", o.closeTimeout)
	}
	return nil
}

func (a *app) clientOptions(opts *commonOpts) []func(*ssmsession.Options) {
	var clientOpts []func(*ssmsession.Options)
	if opts.fast {
		clientOpts = append(clientOpts, func(o *ssmsession.Options) { o.SendInterval = 0 })
	}
	if opts.reconnectTimeout > 0 {
		clientOpts = append(clientOpts, func(o *ssmsession.Options) { o.ReconnectTimeout = opts.reconnectTimeout })
	}
	if opts.closeTimeout > 0 {
		clientOpts = append(clientOpts, func(o *ssmsession.Options) { o.CloseTimeout = opts.closeTimeout })
	}
	// Warnings are the only sign of problems that don't end the session, such as
	// a forwarded connection that the destination refused.
	level := slog.LevelWarn
	if opts.verbose {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(a.stderr, &slog.HandlerOptions{Level: level}))
	return append(clientOpts, func(o *ssmsession.Options) { o.Logger = logger })
}

func (a *app) client(ctx context.Context, opts *commonOpts) (*ssmsession.Client, error) {
	if err := opts.validate(); err != nil {
		return nil, err
	}
	if a.newClient != nil {
		return a.newClient(ctx, opts)
	}
	cfgOpts := []func(*config.LoadOptions) error{config.WithAssumeRoleCredentialOptions(a.assumeRoleOptions(ctx))}
	if opts.profile != "" {
		cfgOpts = append(cfgOpts, config.WithSharedConfigProfile(opts.profile))
	}
	if opts.region != "" {
		cfgOpts = append(cfgOpts, config.WithRegion(opts.region))
	}
	cfg, err := config.LoadDefaultConfig(ctx, cfgOpts...)
	if err != nil {
		return nil, err
	}
	return ssmsession.New(cfg, a.clientOptions(opts)...), nil
}

func (a *app) run(ctx context.Context, args []string) error {
	var opts commonOpts
	var showVersion bool

	root := newFlagSet("ssm", a.stderr)
	root.SetInterspersed(false)
	opts.register(root)
	root.BoolVar(&showVersion, "version", false, "print version and exit")
	root.Usage = func() { a.rootUsage(a.stderr, root) }

	if err := root.Parse(args); err != nil {
		if errors.Is(err, pflag.ErrHelp) {
			return nil
		}
		return err
	}
	if showVersion {
		fmt.Fprintln(a.stdout, "ssm", buildVersion())
		return nil
	}
	rest := root.Args()
	if len(rest) == 0 {
		a.rootUsage(a.stderr, root)
		return errors.New("missing command")
	}
	cmd, subArgs := rest[0], rest[1:]
	switch cmd {
	case "shell":
		return a.runShell(ctx, &opts, subArgs)
	case "exec":
		return a.runExec(ctx, &opts, subArgs)
	case "forward":
		return a.runForward(ctx, &opts, subArgs)
	case "ssh":
		return a.runSSH(ctx, &opts, subArgs)
	case "attach":
		return a.runAttach(ctx, &opts, subArgs)
	case "version":
		if len(subArgs) > 0 {
			return errors.New("version takes no arguments")
		}
		fmt.Fprintln(a.stdout, "ssm", buildVersion())
		return nil
	case "help":
		return a.runHelp(subArgs)
	default:
		return fmt.Errorf("unknown command %q (run 'ssm help' for usage)", cmd)
	}
}

func (a *app) rootUsage(w io.Writer, fs *pflag.FlagSet) {
	fmt.Fprintln(w, "Usage: ssm [flags] <command> [flags] <target> [args...]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Commands:")
	fmt.Fprintln(w, "  shell    Open an interactive shell or run an interactive command")
	fmt.Fprintln(w, "  exec     Run a non-interactive command with separate stderr and exit code")
	fmt.Fprintln(w, "  forward  Forward local ports to the target or a remote host")
	fmt.Fprintln(w, "  ssh      Connect stdin/stdout to sshd (for use as OpenSSH ProxyCommand)")
	fmt.Fprintln(w, "  attach   Attach to a session started out of band (e.g. CloudShell)")
	fmt.Fprintln(w, "  version  Print version information")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Flags (accepted before or after the command):")
	fs.PrintDefaults()
}

func (a *app) runHelp(args []string) error {
	if len(args) == 0 {
		fs := newFlagSet("ssm", a.stdout)
		var opts commonOpts
		opts.register(fs)
		fs.Bool("version", false, "print version and exit")
		a.rootUsage(a.stdout, fs)
		return nil
	}
	if len(args) > 1 {
		return errors.New("usage: ssm help [command]")
	}
	sub := *a
	sub.stderr = a.stdout
	switch args[0] {
	case "shell", "exec", "forward", "ssh", "attach":
		return sub.run(context.Background(), []string{args[0], "--help"})
	case "version":
		fmt.Fprintln(a.stdout, "Usage: ssm version")
		return nil
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func (a *app) runShell(ctx context.Context, opts *commonOpts, args []string) error {
	fs := newFlagSet("ssm shell", a.stderr)
	fs.SetInterspersed(false)
	var escapeChar string
	fs.StringVar(&escapeChar, "escape-char", "~", escapeUsage)
	opts.register(fs)
	fs.Usage = func() {
		fmt.Fprintln(a.stderr, "Usage: ssm shell [flags] <target> [command...]")
		fmt.Fprintln(a.stderr)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, pflag.ErrHelp) {
			return nil
		}
		return err
	}
	pos := trimSeparator(fs.Args())
	if len(pos) < 1 {
		fs.Usage()
		return errors.New("missing target")
	}
	target, command := pos[0], strings.Join(pos[1:], " ")
	escape, err := parseEscapeChar(escapeChar)
	if err != nil {
		return err
	}

	client, err := a.client(ctx, opts)
	if err != nil {
		return err
	}
	in := &ssmsession.ShellInput{
		Target:       target,
		Command:      command,
		DocumentName: opts.document,
		Parameters:   opts.params,
		Reason:       opts.reason,
	}
	fd, isTTY := terminalFD(a.stdin)
	if isTTY {
		in.Cols, in.Rows, _ = term.GetSize(a.sizeFD(fd))
	}
	sh, err := client.Shell(ctx, in)
	if err != nil {
		return err
	}
	eofSeq := "\rexit\r"
	if command != "" {
		eofSeq = "\x04"
	}
	return a.serveShell(ctx, sh, isTTY, fd, in.Cols, in.Rows, eofSeq, escape)
}

func (a *app) serveShell(ctx context.Context, sh *ssmsession.Shell, isTTY bool, fd, cols, rows int, eofSeq string, escape byte) error {
	if msg := sh.Handshake().CustomerMessage; msg != "" {
		fmt.Fprintln(a.stderr, strings.TrimRight(msg, "\r\n"))
	}
	pipeCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	local := *a
	if isTTY {
		if runtime.GOOS == "windows" {
			local.stdin = ctrlZReader{a.stdin}
		}
		if escape != 0 {
			local.stdin = &escapeReader{r: local.stdin, char: escape, help: func() { escapeHelp(a.stderr, escape) }}
		}
		state, err := term.MakeRaw(fd)
		if err != nil {
			return errors.Join(err, sh.Close())
		}
		defer term.Restore(fd, state)
		if out, ok := terminalFD(a.stdout); ok {
			defer enableTerminalOutput(out)()
		}
		go watchResize(pipeCtx, sh.Done(), a.sizeFD(fd), cols, rows, func(c, r int) error {
			return sh.Resize(pipeCtx, c, r)
		})
	}
	err := local.pipe(pipeCtx, sh, func() {
		if eofSeq != "" {
			_, _ = io.WriteString(sh, eofSeq)
		} else {
			cancel()
		}
	})
	if reason := sh.CloseReason(); reason != "" {
		err = errors.Join(err, errors.New(reason))
	}
	if ctx.Err() != nil {
		// Being interrupted by a signal must not look like success.
		err = errors.Join(err, context.Cause(ctx))
	}
	return err
}

func (a *app) runExec(ctx context.Context, opts *commonOpts, args []string) error {
	fs := newFlagSet("ssm exec", a.stderr)
	fs.SetInterspersed(false)
	var merge bool
	var timeout time.Duration
	fs.BoolVar(&merge, "merge", false, "merge stderr into stdout (for legacy documents or agents older than 3.1.1511.0)")
	fs.DurationVar(&timeout, "timeout", 0, "maximum time to wait for the command to finish")
	opts.register(fs)
	fs.Usage = func() {
		fmt.Fprintln(a.stderr, "Usage: ssm exec [flags] <target> <command...>")
		fmt.Fprintln(a.stderr)
		fmt.Fprintln(a.stderr, "On Linux and macOS the agent executes the command directly without a shell;")
		fmt.Fprintln(a.stderr, "wrap it in sh -c '...' for shell features such as pipes or redirects.")
		fmt.Fprintln(a.stderr, "A command given as a single argument is sent as is. Otherwise, arguments after")
		fmt.Fprintln(a.stderr, "the first are quoted if needed, so that the agent does not split them again.")
		fmt.Fprintln(a.stderr)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, pflag.ErrHelp) {
			return nil
		}
		return err
	}
	pos := trimSeparator(fs.Args())
	if len(pos) < 2 {
		fs.Usage()
		return errors.New("usage: ssm exec [flags] <target> <command...>")
	}
	if timeout < 0 {
		return fmt.Errorf("invalid --timeout %v: must not be negative", timeout)
	}
	target, command := pos[0], joinCommand(pos[1:])
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	client, err := a.client(ctx, opts)
	if err != nil {
		return err
	}
	cmd := client.Command(target, command)
	cmd.Stdout = a.stdout
	cmd.Stderr = a.stderr
	cmd.MergeOutput = merge
	cmd.DocumentName = opts.document
	cmd.Parameters = opts.params
	cmd.Reason = opts.reason
	return cmd.Run(ctx)
}

func (a *app) runSSH(ctx context.Context, opts *commonOpts, args []string) error {
	fs := newFlagSet("ssm ssh", a.stderr)
	var port int
	fs.IntVarP(&port, "port", "p", 0, "remote sshd port (default 22)")
	opts.register(fs)
	fs.Usage = func() {
		fmt.Fprintln(a.stderr, "Usage: ssm ssh [flags] <target> [port]")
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
	if len(pos) < 1 || len(pos) > 2 {
		fs.Usage()
		return errors.New("usage: ssm ssh [flags] <target> [port]")
	}
	target := pos[0]
	if len(pos) == 2 {
		if fs.Changed("port") {
			return errors.New("port specified both as flag and argument")
		}
		var err error
		if port, err = parsePort(pos[1], false); err != nil {
			return fmt.Errorf("invalid port %q: %w", pos[1], err)
		}
	} else if fs.Changed("port") && (port < 1 || port > 65535) {
		return fmt.Errorf("invalid port %d", port)
	}
	client, err := a.client(ctx, opts)
	if err != nil {
		return err
	}
	conn, err := client.DialSSH(ctx, &ssmsession.SSHInput{
		Target:       target,
		Port:         port,
		DocumentName: opts.document,
		Parameters:   opts.params,
		Reason:       opts.reason,
	})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	return a.pipe(ctx, conn, cancel)
}

func (a *app) pipe(ctx context.Context, rw io.ReadWriteCloser, inputEnded func()) error {
	inc := make(chan error, 1)
	go func() {
		_, err := io.Copy(rw, a.stdin)
		if err == nil {
			inputEnded()
			return
		}
		if s, ok := rw.(interface{ Err() error }); ok && s.Err() != nil {
			return
		}
		inc <- fmt.Errorf("copying input: %w", err)
	}()
	errc := make(chan error, 1)
	go func() {
		_, err := io.Copy(a.stdout, rw)
		errc <- err
	}()
	var err error
	select {
	case err = <-errc:
	case err = <-inc:
	case <-ctx.Done():
	}
	if errors.Is(err, errDisconnected) {
		// Closing may take a few seconds if the remote side hangs.
		fmt.Fprint(a.stderr, "\r\ndisconnecting\r\n")
		err = nil
	}
	return errors.Join(err, rw.Close())
}

// trimSeparator removes a "--" between the target and the command. Parsing stops
// at the target, so it would otherwise be a part of the command.
func trimSeparator(args []string) []string {
	if len(args) > 1 && args[1] == "--" {
		return slices.Delete(slices.Clone(args), 1, 2)
	}
	return args
}

// joinCommand undoes the shell-like splitting that agents on Linux and macOS
// apply to non-interactive commands. The first argument is left alone, because
// it may be a whole command line, and PowerShell doesn't run quoted names.
func joinCommand(args []string) string {
	words := []string{args[0]}
	for _, arg := range args[1:] {
		words = append(words, quoteArg(arg))
	}
	return strings.Join(words, " ")
}

// quoteArg quotes only what the agent would otherwise change, as PowerShell
// gives a meaning to quotes too.
func quoteArg(s string) string {
	switch {
	case s != "" && !strings.ContainsAny(s, " \t\r\n\"'\\#"):
		return s
	case !strings.Contains(s, "'"):
		return "'" + s + "'"
	default:
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
	}
}

// sizeFD returns the terminal to query for its size. Windows only reports it for
// output handles.
func (a *app) sizeFD(stdin int) int {
	if out, ok := terminalFD(a.stdout); ok {
		return out
	}
	return stdin
}

// terminalFD returns the descriptor of a stream, and whether it is a terminal.
func terminalFD(stream any) (int, bool) {
	f, ok := stream.(*os.File)
	if !ok {
		return 0, false
	}
	fd := int(f.Fd())
	return fd, term.IsTerminal(fd)
}

func buildVersion() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return "devel"
	}
	if bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	for _, s := range bi.Settings {
		if s.Key == "vcs.revision" && len(s.Value) >= 7 {
			return "devel-" + s.Value[:7]
		}
	}
	return "devel"
}

func parsePort(s string, allowZero bool) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, err
	}
	minPort := 1
	if allowZero {
		minPort = 0
	}
	if n < minPort || n > 65535 {
		return 0, fmt.Errorf("port %d out of range", n)
	}
	return n, nil
}
