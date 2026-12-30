// Command ssm is a small Session Manager client.
//
//	ssm shell <target> [command]
//	ssm exec <target> <command>
//	ssm forward <target> <local address> [remote host:]<port>
//	ssm ssh <target> [port]
//
// The ssh command is meant to be used as an OpenSSH ProxyCommand:
//
//	Host i-* mi-*
//	    ProxyCommand ssm ssh %h %p
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/bored-engineer/ssmsession"
	"golang.org/x/term"
)

func main() {
	err := run(os.Args[1:])
	if exit := (*ssmsession.ExitError)(nil); errors.As(err, &exit) {
		os.Exit(exit.Code)
	} else if err != nil {
		fmt.Fprintln(os.Stderr, "ssm:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) < 2 {
		return errors.New("usage: ssm shell|exec|forward|ssh <target> ...")
	}
	// OpenSSH ends its ProxyCommand with SIGHUP. Without handling it the session
	// would stay open until it is idle for too long.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return err
	}
	client := ssmsession.New(cfg)
	target, rest := args[1], args[2:]
	switch {
	case args[0] == "shell":
		return shell(ctx, client, target, strings.Join(rest, " "))
	case args[0] == "exec" && len(rest) > 0:
		cmd := client.Command(target, strings.Join(rest, " "))
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		return cmd.Run(ctx)
	case args[0] == "forward" && len(rest) == 2:
		return forward(ctx, client, target, rest[0], rest[1])
	case args[0] == "ssh" && len(rest) <= 1:
		in := &ssmsession.SSHInput{Target: target}
		if len(rest) > 0 {
			if in.Port, err = strconv.Atoi(rest[0]); err != nil {
				return err
			}
		}
		conn, err := client.DialSSH(ctx, in)
		if err != nil {
			return err
		}
		// OpenSSH is done when it closes the standard input.
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		return pipe(ctx, conn, cancel)
	}
	return errors.New("invalid arguments")
}

func shell(ctx context.Context, client *ssmsession.Client, target, command string) error {
	in := &ssmsession.ShellInput{Target: target, Command: command}
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		in.Cols, in.Rows, _ = term.GetSize(fd)
	}
	sh, err := client.Shell(ctx, in)
	if err != nil {
		return err
	}
	if term.IsTerminal(fd) {
		state, err := term.MakeRaw(fd)
		if err != nil {
			return errors.Join(err, sh.Close())
		}
		defer term.Restore(fd, state)
		go func() {
			// Polling also works on Windows, which has no SIGWINCH.
			cols, rows := in.Cols, in.Rows
			for {
				select {
				case <-sh.Done():
					return
				case <-time.After(500 * time.Millisecond):
				}
				c, r, err := term.GetSize(fd)
				if err == nil && (c != cols || r != rows) && sh.Resize(ctx, c, r) == nil {
					cols, rows = c, r
				}
			}
		}()
	}
	err = pipe(ctx, sh, func() {
		// The remote side is a terminal, which has no end of input.
		if command == "" {
			_, _ = io.WriteString(sh, "\rexit\r")
		} else {
			_, _ = io.WriteString(sh, "\x04")
		}
	})
	if reason := sh.CloseReason(); reason != "" {
		err = errors.Join(err, errors.New(reason))
	}
	return err
}

// pipe connects the standard streams to rw until the remote side ends it or the
// input can't be copied. inputEnded is called at the end of the standard input.
func pipe(ctx context.Context, rw io.ReadWriteCloser, inputEnded func()) error {
	inc := make(chan error, 1)
	go func() {
		_, err := io.Copy(rw, os.Stdin)
		if err == nil {
			inputEnded()
			return
		}
		// Input can't be sent after the remote side ended the session, but there
		// may be more output to copy.
		if s, ok := rw.(interface{ Err() error }); ok && s.Err() != nil {
			return
		}
		inc <- fmt.Errorf("copying input: %w", err)
	}()
	errc := make(chan error, 1)
	go func() {
		_, err := io.Copy(os.Stdout, rw)
		errc <- err
	}()
	var err error
	select {
	case err = <-errc:
	case err = <-inc:
	case <-ctx.Done():
	}
	return errors.Join(err, rw.Close())
}

func forward(ctx context.Context, client *ssmsession.Client, target, local, remote string) (err error) {
	host, portStr := "", remote
	if strings.Contains(remote, ":") {
		if host, portStr, err = net.SplitHostPort(remote); err != nil {
			return err
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return err
	}
	f, err := client.Forward(ctx, &ssmsession.ForwardInput{Target: target, Host: host, Port: port})
	if err != nil {
		return err
	}
	// This reports data that could not be delivered.
	defer func() { err = errors.Join(err, f.Close()) }()
	l, err := net.Listen("tcp", local)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "listening on", l.Addr())
	if err := f.Serve(ctx, l); !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}
