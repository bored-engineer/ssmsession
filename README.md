# ssmsession [![Go Reference](https://pkg.go.dev/badge/github.com/bored-engineer/ssmsession.svg)](https://pkg.go.dev/github.com/bored-engineer/ssmsession)

A Go library and standalone CLI for [AWS Systems Manager Session Manager](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager.html): open shells, run commands, forward ports, and connect to SSH servers without the `session-manager-plugin` binary.

> [!NOTE]
> AWS does not document the post-`StartSession` wire protocol. This project follows AWS's open source [session-manager-plugin](https://github.com/aws/session-manager-plugin) and [amazon-ssm-agent](https://github.com/aws/amazon-ssm-agent).

## Library

```bash
go get github.com/bored-engineer/ssmsession
```

```go
import "github.com/bored-engineer/ssmsession"

client := ssmsession.New(cfg) // aws.Config

// Run a non-interactive command (like os/exec). Non-zero exits return *ssmsession.ExitError.
out, err := client.Command("i-0123456789abcdef0", "uname -a").Output(ctx)

// Forward a port. Connections are net.Conn values multiplexed over one session.
fwd, err := client.Forward(ctx, &ssmsession.ForwardInput{
	Target: "i-0123456789abcdef0",
	Host:   "db.internal",
	Port:   5432,
})
defer fwd.Close()
conn, err := fwd.Dial(ctx)
err = fwd.Serve(ctx, listener) // or serve any net.Listener

// Connect directly to sshd (e.g. for ssh.NewClientConn).
conn, err = client.DialSSH(ctx, &ssmsession.SSHInput{Target: "i-0123456789abcdef0"})

// Open an interactive shell (io.ReadWriteCloser with Resize).
sh, err := client.Shell(ctx, &ssmsession.ShellInput{Target: "i-0123456789abcdef0", Cols: 80, Rows: 24})

// Or attach to an out-of-band session (e.g. AWS CloudShell, ecs:ExecuteCommand).
// Presigned URLs work even with an empty aws.Config{}.
sh, err = client.AttachShell(ctx, &ssmsession.AttachInput{StreamURL: streamURL, TokenValue: token})
```

## CLI

A standalone `ssm` binary lives in [cmd/ssm](cmd/ssm):

```bash
go install github.com/bored-engineer/ssmsession/cmd/ssm@latest
```

```bash
# Interactive shell or command
ssm shell i-0123456789abcdef0

# Non-interactive command with separate stderr and exit code
ssm exec i-0123456789abcdef0 uname -a
ssm exec i-0123456789abcdef0 sh -c 'ps aux | wc -l'

# Port forwarding (two-arg form or repeatable SSH-style -L specs)
ssm forward i-0123456789abcdef0 8080 80
ssm forward i-0123456789abcdef0 -L 8080:80 -L 5432:db.internal:5432

# Attach to an out-of-band session (e.g. AWS CloudShell, ecs:ExecuteCommand, or session ID)
ssm attach --url 'wss://...' --token '...'
ssm attach --from-file session.json
ssm attach user-0123456789abcdef0
```

Use `ssm ssh` as an OpenSSH `ProxyCommand` in `~/.ssh/config`:

```sshconfig
Host i-* mi-*
    ProxyCommand ssm ssh %h %p
```

In a terminal, `ssm shell` and `ssm attach` recognize escapes at the start of a line, like OpenSSH: `~.` disconnects even if the remote side hangs, `~~` sends `~`, and `~?` shows help. Use `--escape-char` to change the character, or disable it with `none`.

Common flags (`--profile`, `--region`, `--document`, `--reason`, `--param key=value`, `--fast`, `--reconnect-timeout`, `--close-timeout`, `-v`/`--verbose`) are accepted before or after the subcommand. Run `ssm help` or `ssm help <command>` for full usage.

## Features

- Interactive shells and commands with terminal resizing
- Non-interactive commands with separate stdout/stderr and exit codes
- Multiplexed port forwarding to local or remote hosts
- Direct SSH connections (including Windows)
- Attaching to out-of-band sessions (`AttachShell`, `AttachSSH`, `AttachForward`), including presigned URLs like AWS CloudShell without AWS credentials
- KMS encryption (including random challenge encryption context)
- Automatic session resume after connection drops
- Custom SSM session documents and parameters

**Not supported:** signals for non-interactive commands (cancelling the context ends the command), target lookup by tag/name/IP, and acting as a drop-in AWS CLI `session-manager-plugin`.

## Targets

| Node | Target format |
| --- | --- |
| EC2 instance | `i-0123456789abcdef0` |
| Hybrid-activated node | `mi-0123456789abcdef0` |
| ECS container | `ecs:<cluster>_<task ID>_<runtime ID>` (ECS Exec enabled) |

Container runtime IDs are returned by `ecs:DescribeTasks`.

## IAM permissions

Required actions: `ssm:StartSession`, `ssm:ResumeSession`, `ssm:TerminateSession`, plus `kms:GenerateDataKey` for KMS-encrypted sessions. Restrictive policies may also require `ssmmessages:OpenDataChannel`.

All requests include `ssmsession/<version> (+https://github.com/bored-engineer/ssmsession)` in the user agent for CloudTrail auditing.

## Agent versions

| Feature | Minimum agent version |
| --- | --- |
| Shell | 2.3.68.0 |
| KMS encryption | 2.3.539.0 |
| Interactive commands | 2.3.672.0 |
| SSH | 2.3.672.0 |
| Port forwarding (single connection) | 2.3.714.0 |
| Port forwarding (multiplexed) | 3.0.222.0 |
| Port forwarding to a remote host | 3.1.1374.0 |
| Non-interactive commands (`MergeOutput`) | 3.0.1124.0 |
| Non-interactive commands | 3.1.1511.0 |

Each minimum was verified against the preceding release (except 3.1.1260.0 for remote-host forwarding). Agent release notes list 2.3.668.0 for interactive commands and 3.1.1188.0 for remote hosts, but AWS rejects them. Tested on Amazon Linux 2/2023, Windows Server 2022, ECS on Fargate, and weekly against the latest agent on Ubuntu, Windows, and macOS.

## Limitations

**Commands**
- Non-interactive commands have no stdin, and the agent treats output as UTF-8 (encode binary data, e.g. with base64).
- On Linux and macOS, the agent splits non-interactive commands with shell-like quoting and runs them directly without a shell; wrap in `sh -c '...'` for pipes, redirects, or expansion. On Windows, commands run through PowerShell.

**Attaching**
- The session must not have had a client before. The agent numbers messages from the start of a session, so another client can't take over. Attaching fails once the agent sends something, but waits for as long as the session is idle.

**Port forwarding**
- **No half-close:** the agent closes the destination as soon as the client stops sending. When a local client of `Forwarder.Serve` half-closes, output continues to be forwarded until the destination closes or stays idle for `ForwardInput.HalfCloseTimeout` (default `5s`; agents up to 3.0.196.0 disconnect immediately).
- **Shared flow control:** multiplexed connections share session flow control; stalling reads on one connection pauses the others once ~4 MB is buffered.
- **Connection refused attribution:** the agent reports dial errors out-of-band without a stream ID, so `ErrConnectionRefused` can be misattributed if another connection that never received data closes at the same instant.
- **Legacy agents (≤ 3.0.196.0):** no multiplexing. After an initial probe session (`Forwarder.ID()`), each `Dial` opens a dedicated session using `AWS-StartSSHSession` (so remote closes are detected), falling back to `AWS-StartPortForwardingSession` if access is denied or a custom `DocumentName`/`Parameters` is set. Set read deadlines when using that fallback, as remote closes are not signaled.

**Sessions & throughput**
- **Delivery guarantees:** check the error returned by `Close` when delivery matters; it reports unacknowledged writes and termination errors. Increase `Options.CloseTimeout` on slow links. Streams ending with a known sequence gap return an error matching `io.ErrUnexpectedEOF`.
- **Disconnects:** if a session ends while disconnected, unread output and exit status are lost and reported as `ErrEnded`.
- **Rate limits:** outgoing data defaults to ~1 MB/s to match the official plugin. Disable it via `Options.SendInterval = 0` (or `ssm --fast`). Incoming throughput is capped at ~1 MB/s per session by the agent.

**Platform quirks**
- **ECS:** if an SSH destination refuses the connection, the agent exits silently and the client times out after ~1 minute; set a read deadline on the connection.
- **Windows:** the agent resets the `ssm-user` password on every session start, so concurrent starts on the same node can fail with *"The user name or password is incorrect"*. Start Windows sessions sequentially.

## Testing

Unit tests require no AWS access:

```bash
go test ./...
```

Live tests against a running Linux node:

```bash
cd examples && SSM_TEST_TARGET=i-0123456789abcdef0 go test -v ./live
```

See [examples/live/live_test.go](examples/live/live_test.go) for Windows and KMS test variables.

## License

[MIT](LICENSE)
