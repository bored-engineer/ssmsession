# go-ssm

A Go client for [AWS Systems Manager Session Manager](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager.html).
It speaks the data channel protocol natively: the `session-manager-plugin` binary is not needed, and nothing in the
library prints, handles signals or exits the process.

> **Status:** early, the API may change. Tested against an in-process imitation of the service and agent, and against
> Amazon Linux 2023 and Windows Server 2022 instances with agent 3.3.5828.0, with and without KMS encryption. Agents
> without port multiplexing have only been tested against the imitation.

```go
import ssmsession "github.com/bored-engineer/go-ssm"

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

[examples/ssm](examples/ssm/main.go) is a small CLI with `shell`, `exec`, `forward` and `ssh` commands.

## Packages

| Package | Purpose |
| --- | --- |
| `ssmsession` (root) | Shells, commands, port forwarding and SSH |
| `datachannel` | Reliable stream over websockets: handshake, retransmission, encryption, reconnection |
| `message` | Wire format, without I/O |

## Capabilities

| Session Manager feature | Supported |
| --- | --- |
| Shell (`Standard_Stream`), including agents that skip the handshake | yes |
| Interactive commands (`AWS-StartInteractiveCommand`) | yes |
| Non-interactive commands, with separate stderr and exit status | yes |
| Port forwarding to the node or a remote host, multiplexed | yes |
| Port forwarding with agents up to 3.0.196.0 (one connection at a time) | yes |
| Local Unix sockets | yes, `Serve` accepts any `net.Listener` |
| SSH (`AWS-StartSSHSession`) | yes |
| Custom session documents and parameters | yes, on every input or with `Client.Start` |
| KMS encryption | yes |
| Resuming after connection loss (`ResumeSession`) | yes |
| SigV4 signed `OpenDataChannel` | yes |
| `~.` style escape sequences | no |
| Signals for non-interactive commands | no, cancelling the context ends the command |
| Resolving targets from tags, names or IP addresses | no |
| Drop-in replacement of the plugin for the AWS CLI | no |

## Limitations of the protocol

- Non-interactive commands have no stdin, and the agent treats their output as UTF-8: encode binary data.
- Port forwarding has no half-close. The agent closes the destination once the client stops sending.
- The agent does not say which connection it failed to establish, so `ErrConnectionRefused` may be attributed to
  another connection opened at the same time.
- On Windows, sessions started at the same time on one node may fail with "The user name or password is incorrect",
  because the agent resets the password of `ssm-user` whenever a session starts. Start them one after another.
- If a session ends while the client is disconnected, the remaining output and exit status are lost. This is reported
  as `datachannel.ErrEnded`.
- Data is paced to about 1 MB/s per direction, like the official plugin does.

## Differences from the official plugin

- Local listeners belong to the caller. The node can't influence what is listened on, and a session of an unexpected
  type is rejected.
- Senders block when too many messages are unacknowledged, where the plugin drops the oldest one.
- Duplicates are acknowledged again, and everything outstanding is resent after a reconnect.
- Tokens are only sent over TLS, or to loopback addresses.

## IAM permissions

`ssm:StartSession`, `ssm:ResumeSession` and `ssm:TerminateSession`, plus `kms:GenerateDataKey` if sessions are
encrypted. Policies may also require `ssmmessages:OpenDataChannel`.

## Testing

`go test ./...` needs no AWS access. To test against a running Linux node, which starts sessions on it:

```bash
cd examples && SSM_TEST_TARGET=i-0123456789abcdef0 go test -v ./live
```

Windows nodes and KMS encryption need the additional variables described in
[examples/live/live_test.go](examples/live/live_test.go).
