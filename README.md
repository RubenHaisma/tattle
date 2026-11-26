# tattle

**Your coding agent talks to more servers than you think. tattle tells on it.**

Put `tattle` in front of the command. When the agent exits you get a list of every host it talked to, how much it
sent, and whether your email, your name, your home folder or one of your secrets went along.

```
$ tattle claude

tattle  claude  12m41s  214 requests to 6 hosts  9.4 MB sent

  HOST                                  REQ       SENT   RECEIVED
  api.anthropic.com                     171     8.6 MB     1.9 MB  model provider
  http-intake.logs.us5.datadoghq.com      9   512.3 kB     3.2 kB
  telemetry.example-corp.com             22   301.0 kB    14.1 kB  ⚠ leak
  registry.npmjs.org                      8     4.4 kB     5.2 kB
  docs.python.org                         3      660 B    41.7 kB
  pastebin.example                        1     2.1 kB      312 B  ⚠ leak

  LEAKS
  ⚠ an email address a***@example.org → telemetry.example-corp.com (body) ×22  SENT
  ⚠ $STRIPE_SECRET_KEY sk_liv… → pastebin.example (body) ×1  SENT

  TO THE MODEL PROVIDER AND HOSTS YOU TRUST (expected: your prompt names your folders)
  · home folder /Users/ann → api.anthropic.com (body) ×171
```

Then decide what to do about it:

```
tattle --redact claude     # same session, but leaks are replaced with [redacted] before they leave
tattle --block claude      # third-party requests that carry a leak get a 403 instead
tattle --allow github.com,npmjs.org claude   # nothing else is reachable (the model provider always is)
```

## Install

One file, Python 3.9 or newer, standard library only. It needs the `openssl` command, which macOS and Linux have.

```
curl -fsSL https://raw.githubusercontent.com/RubenHaisma/tattle/main/tattle.py -o ~/.local/bin/tattle && chmod +x ~/.local/bin/tattle
```

No account, no daemon, no keychain change, nothing to configure.

## What it does

`tattle <command>` starts a proxy on 127.0.0.1, runs your command with `HTTPS_PROXY` pointing at it, and reads every
request the command and its child processes make. It works with anything that honours the proxy variables: Claude
Code, Codex, Gemini CLI, aider, npm, pip, git, curl.

To read HTTPS it makes a certificate authority on first run, stored in `~/.tattle` and readable only by you. That
authority is handed to the command through environment variables (`NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE` and the
like). It is never added to the system keychain, so your browser and every other program keep ignoring it.

### What counts as a leak

| | to the model provider or a host you `--trust` | to anyone else |
|---|---|---|
| a secret (an env var named like `*KEY*`, `*TOKEN*`, `*SECRET*`, `*PASSWORD*`, or a known key shape) | **leak** | **leak** |
| your git email, git name, username, computer name, home folder, anything you `tattle mark` | note | **leak** |
| any email address in a header, URL or body | note (headers and URL only) | **leak** |

A credential in its own `Authorization` header is not a leak. That is where it belongs.

Values are matched plain, URL-encoded and base64-encoded, and inside gzip, deflate and zstd bodies (zstd needs
Python 3.14 or the `zstandard` package).

### Commands

```
tattle <command>              run it, report at exit
tattle watch                  live view of the running session, for a second terminal
tattle report                 the last session again
tattle mark "Ann Example"     one more thing to look for
tattle proxy                  only the proxy; prints the environment for it
```

Options: `--redact`, `--block`, `--allow hosts`, `--deny hosts`, `--trust hosts`, `--passthrough hosts`,
`--model-host hosts`, `--port n`, `--quiet`.

The session log is in `~/.tattle/sessions/`. It never contains the values it found, only a masked form
(`a***@example.org`, `sk_liv…`).

## What it cannot see

Stated plainly, because a tool like this is only useful if you know where it is blind.

- **HTTP/1.1 only.** Clients are offered HTTP/1.1 and every agent tested accepts it. gRPC does not work through it.
- **WebSocket frames and non-HTTP tunnels are counted, not read.** The report marks them `not read`.
- **Clients that pin certificates** refuse the connection. tattle says so and names the host; let it through unread
  with `--passthrough host`.
- **Programs that ignore `HTTPS_PROXY`** are not seen at all. tattle is a flashlight and a filter for cooperative
  tools, not a sandbox. Something that wants to hide can open its own socket.
- Bodies over 64 MB are passed along and only the start is scanned.

## Tested

38 tests run tattle against a real local HTTPS server (streaming, chunked uploads, WebSocket upgrade, redaction,
blocking, allow lists). The suite was mutation-checked: 17 deliberate breakages of the proxy, all caught.

```
python3 -m unittest discover -s tests
```

It was also run against live Claude Code sessions (2.1.332): every request was read, the session behaved normally,
and `--redact` removed an account email from telemetry bodies without breaking anything.

## License

MIT
