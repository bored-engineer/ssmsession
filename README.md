# ssmsession [![Go Reference](https://pkg.go.dev/badge/github.com/bored-engineer/ssmsession.svg)](https://pkg.go.dev/github.com/bored-engineer/ssmsession)

A Go client for [AWS Systems Manager Session Manager](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager.html):
open shells, run commands, forward ports and connect to SSH servers, without the `session-manager-plugin` binary.

> [!NOTE]
> AWS does not document the protocol that sessions use after they are started. This library follows AWS's open source
> [plugin](https://github.com/aws/session-manager-plugin) and [agent](https://github.com/aws/amazon-ssm-agent).
> The protocol could change without notice, although that is unlikely as it would also break existing versions of these.

## Usage

```bash
go get github.com/bored-engineer/ssmsession
```

```go
import "github.com/bored-engineer/ssmsession"

client := ssmsession.New(cfg) // an aws.Config

// Run a command, like os/exec. Failures are reported as *ssmsession.ExitError.
out, err := client.Command("i-0123456789abcdef0", "uname -a").Output(ctx)

// Forward a port. Each connection is a net.Conn, multiplexed over one session.
fwd, err := client.Forward(ctx, &ssmsession.ForwardInput{Target: "i-0123456789abcdef0", Host: "db.internal", Port: 5432})
defer fwd.Close()
conn, err := fwd.Dial(ctx)
err = fwd.Serve(ctx, listener) // or accept from any net.Listener

// Connect to sshd, for use with ssh.NewClientConn.
conn, err = client.DialSSH(ctx, &ssmsession.SSHInput{Target: "i-0123456789abcdef0"})

// Open an interactive shell, an io.ReadWriteCloser with Resize.
sh, err := client.Shell(ctx, &ssmsession.ShellInput{Target: "i-0123456789abcdef0", Cols: 80, Rows: 24})
```

## CLI

A standalone `ssm` CLI is included in [cmd/ssm](cmd/ssm) with `shell`, `exec`, `forward` and `ssh` commands:

```bash
go install github.com/bored-engineer/ssmsession/cmd/ssm@latest
```

```bash
# Interactive shell or command
ssm shell i-0123456789abcdef0

# Non-interactive command with separate stderr and exit status
ssm exec i-0123456789abcdef0 uname -a

# Port forwarding (single or multiple -L specs)
ssm forward i-0123456789abcdef0 8080 80
ssm forward i-0123456789abcdef0 -L 8080:80 -L 5432:db.internal:5432

# OpenSSH ProxyCommand (in ~/.ssh/config):
#   Host i-* mi-*
#       ProxyCommand ssm ssh %h %p
```

Common flags such as `--profile`, `--region`, `--document`, `--reason`, `--param key=value`, `--fast` and `-v`/`--verbose` are accepted before or after the subcommand. Run `ssm help` for details.

## Targets

| Node | Target |
| --- | --- |
| EC2 instance | `i-0123456789abcdef0` |
| Hybrid-activated node | `mi-0123456789abcdef0` |
| ECS container | `ecs:<cluster>_<task ID>_<runtime ID>`, for tasks started with ECS Exec enabled |

The runtime ID of a container is returned by `ecs:DescribeTasks`.

## Features

- Shells and interactive commands, with terminal resizing
- Non-interactive commands, with separate stderr and exit status
- Port forwarding to the node or a remote host, with many connections over one session
- SSH, including to Windows
- KMS encryption
- Resuming sessions after the connection is lost
- Custom session documents and parameters

Not supported are signals for non-interactive commands (cancelling the context ends the command), finding targets by
tag, name or IP address, and replacing the plugin of the AWS CLI.

## IAM permissions

`ssm:StartSession`, `ssm:ResumeSession` and `ssm:TerminateSession`, plus `kms:GenerateDataKey` if sessions are
encrypted. Policies may also require `ssmmessages:OpenDataChannel`.

The user agent of all requests includes `ssmsession/<version>`, for example to find them in CloudTrail.

## Agent versions

| Feature | Minimum agent version |
| --- | --- |
| Shell | 2.3.68.0 |
| KMS encryption | 2.3.539.0 |
| Interactive commands | 2.3.672.0 |
| SSH | 2.3.672.0 |
| Port forwarding, one connection at a time | 2.3.714.0 |
| Port forwarding, many connections | 3.0.222.0 |
| Port forwarding to a remote host | 3.1.1374.0 |
| Non-interactive commands with `MergeOutput` | 3.0.1124.0 |
| Non-interactive commands | 3.1.1511.0 |

Each minimum was tested, and the version before it does not work. The exception is 3.1.1260.0, which was not tested with
remote hosts. The release notes of the agent list 2.3.668.0 for interactive commands and 3.1.1188.0 for remote hosts, but
AWS rejects these versions.

Tested on Amazon Linux 2 and 2023, Windows Server 2022 and ECS on Fargate, and weekly with the latest agent on Ubuntu,
Windows and macOS nodes outside of EC2.

## Limitations

- Non-interactive commands have no stdin, and the agent treats their output as UTF-8: encode binary data.
- Port forwarding has no half-close. The agent closes the destination once the client stops sending. If a local client
  of `Forwarder.Serve` does so, the destination isn't told, but its output is forwarded until it closes the connection or
  sends nothing for `ForwardInput.HalfCloseTimeout`, 5 seconds by default. Agents up to 3.0.196.0 disconnect it immediately.
- Forwarded connections share the flow control of their session. If one is not read from, the others stall once about
  4 MB of its data are waiting.
- The agent does not say which connection it failed to establish, only that the next one it closes is likely to be it.
  `ErrConnectionRefused` may be attributed to another connection that never received data, if the destination closes that
  one at the same moment.
- Agents up to 3.0.196.0 support one forwarded connection at a time. After an initial session to check the
  protocol, each `Dial` starts a fresh SSM session so delayed output cannot reach the next connection.
  `Forwarder.ID()` identifies the initial session. Newer agents multiplex connections over one session.
- With these agents, connections use the `AWS-StartSSHSession` document, because `AWS-StartPortForwardingSession` doesn't
  report when the destination closes the connection. The latter is still used if access to the former is denied, or if
  `ForwardInput` has a `DocumentName` or `Parameters`. Set read deadlines in that case: reads otherwise block forever,
  and later writes reach a new connection to the destination.
- Check the error from `Close` when delivery matters. It reports unacknowledged writes and termination errors. Increase
  `Options.CloseTimeout` if much data may be pending on a slow connection.
  A stream ending with a known gap in its output reports an error matching `io.ErrUnexpectedEOF`.
- In ECS tasks, the agent disappears without a message if the destination of an SSH session refuses the connection. The
  client only gives up after about a minute, so set a read deadline on the connection.
- On Windows, sessions started at the same time on one node may fail with "The user name or password is incorrect",
  because the agent resets the password of `ssm-user` whenever a session starts. Start them one after another.
- If a session ends while the client is disconnected, the remaining output and exit status are lost. This is reported
  as `ErrEnded`.
- Sessions send at most about 1 MB/s, like the official plugin. AWS did not enforce this when tested in December 2026, so
  it can be changed with `Options.SendInterval`, for example to send as fast as possible:
  `ssmsession.New(cfg, func(o *ssmsession.Options) { o.SendInterval = 0 })`. Receiving is limited to about the same rate
  per session by the agent, which can't be changed by the client.

## Testing

`go test ./...` needs no AWS access. To test against a running Linux node, which starts sessions on it:

```bash
cd examples && SSM_TEST_TARGET=i-0123456789abcdef0 go test -v ./live
```

Windows nodes and KMS encryption need the additional variables described in
[examples/live/live_test.go](examples/live/live_test.go).

## License

[MIT](LICENSE)
