<div align="center">

<h1>tattle</h1>

**Your coding agent talks to more servers than you think. tattle tells on it.**

<a href="https://github.com/RubenHaisma/tattle/actions/workflows/test.yml"><img src="https://github.com/RubenHaisma/tattle/actions/workflows/test.yml/badge.svg" alt="tests"></a>
<a href="https://github.com/RubenHaisma/tattle/stargazers"><img src="https://img.shields.io/github/stars/RubenHaisma/tattle?style=flat-square&color=ff6b6b&label=stars" alt="GitHub stars"></a>
<img src="https://img.shields.io/badge/python-3.9%2B-3776ab?style=flat-square" alt="Python 3.9+">
<img src="https://img.shields.io/badge/dependencies-0-28c840?style=flat-square" alt="No dependencies">
<a href="#license"><img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" alt="MIT license"></a>

<table>
<tr>
<td align="center" width="25%"><h3>6 hosts</h3>in one 72-second session<br><sub><a href="#a-real-session">Claude Code fixing one bug</a>, 45 requests</sub></td>
<td align="center" width="25%"><h3>20%</h3>of the bytes sent were the conversation<br><sub>the other 80% was telemetry and logs</sub></td>
<td align="center" width="25%"><h3>1 file</h3>Python standard library<br><sub>no account, no daemon, no keychain change</sub></td>
<td align="center" width="25%"><h3>48 tests</h3>against a real HTTPS server<br><sub><a href="#tested">17 deliberate breakages</a>, all caught</sub></td>
</tr>
</table>

**[Install](#install) · [A real session](#a-real-session) · [What it does](#what-it-does) · [What counts as a leak](#what-counts-as-a-leak) · [Commands](#commands) · [What it cannot see](#what-it-cannot-see)**

<img src="docs/report.svg" alt="tattle report after a session: six hosts, bytes sent to each, an email address and a Stripe key flagged as leaks" width="820">

</div>

Put `tattle` in front of the command. When the agent exits you get a list of every host it talked to, how much it
sent, and whether your email, your name, your home folder or one of your secrets went along.

The report also says what the bytes were for, and `--keep` lets you read the prompt itself:

```
  WHAT WAS SENT
  conversation with the model   124.6 kB   11%  ███
  telemetry and logs            985.5 kB   88%  █████████████████████
  everything else                11.0 kB    1%

$ tattle --keep claude
$ tattle show prompt

POST https://api.anthropic.com/v1/messages?beta=true

model: claude-haiku-5-5

── system prompt (14.2 kB)
You are Claude Code, Anthropic's official CLI for Claude. ...

── 23 tools (61.0 kB of definitions)
Read, Edit, Bash, ...

── user (212 B)
There is a bug in calc.py. Fix it and run python3 to check add(2,3)==5.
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

## A real session

One measured run, not a benchmark: Claude Code 2.1.332 fixes a one-line bug, runs Python to check it and fetches one
docs page. 72 seconds, 45 requests, 1.7 MB sent, on a machine whose organization has usage monitoring switched on.

| Where it went | What it is | Requests | Sent | Share |
|---|---|---:|---:|---:|
| `api.anthropic.com/api/event_logging` | the agent's own usage analytics | 4 | 971 kB | 56% |
| `api.anthropic.com/v1/messages` | the conversation with the model | 7 | 342 kB | 20% |
| `http-intake.logs.us5.datadoghq.com` | diagnostic logs, hosted at Datadog | 4 | 219 kB | 13% |
| the organization's OpenTelemetry endpoint | opt-in usage monitoring, with the account email in every record | 11 | 176 kB | 10% |
| `api.anthropic.com` (other) | startup lookups: settings, plugins, model list | 12 | 7 kB | <1% |
| `registry.npmjs.org` | version checks for installed MCP servers | 4 | 2 kB | <1% |
| `mcp-proxy.anthropic.com` | a connected MCP server | 2 | 2 kB | <1% |
| `docs.python.org` | the page the agent was asked to fetch | 1 | 248 B | <1% |

The scanner found no personal identifier and no secret in the Datadog bodies. It is one short session; yours will
look different, which is the reason to run it.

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
tattle report --paths         the same, per endpoint instead of per host
tattle show                   what the last --keep session kept
tattle show prompt            the largest request to the model, as a person would read it
tattle show 12                request 12 (--raw for the headers and the body as sent, --full for no shortening)
tattle mark "Ann Example"     one more thing to look for
tattle proxy                  only the proxy; prints the environment for it
```

Options: `--keep`, `--redact`, `--block`, `--allow hosts`, `--deny hosts`, `--trust hosts`, `--passthrough hosts`,
`--model-host hosts`, `--port n`, `--quiet`.

The session log is in `~/.tattle/sessions/`. It never contains the values it found, only a masked form
(`a***@example.org`, `sk_liv…`).

`--keep` is the exception, on purpose: it stores what each request carried in a folder next to the log, readable
only by you, so that `tattle show` can print it. That is real content, your prompts included. Credentials in
`Authorization`-style headers are left out. Delete the folder when you are done with it.

### Conversation, telemetry, the rest

The split in the report is a judgement from the address, not from the content. A request counts as conversation
when its path is a model endpoint (`/v1/messages`, `/chat/completions`, `/responses`, `:generateContent` and
similar), as telemetry when it goes to a known telemetry service or to a path like `/v1/logs`, `/v1/metrics` or
`event_logging`, and as "everything else" otherwise. `tattle report --paths` lists every endpoint with its label,
so you can check the judgement yourself.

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

48 tests run tattle against a real local HTTPS server (streaming, chunked uploads, WebSocket upgrade, redaction,
blocking, allow lists, keeping and showing requests). The proxy was mutation-checked: 17 deliberate breakages, all caught.

```
python3 -m unittest discover -s tests
```

It was also run against live Claude Code sessions (2.1.332): every request was read, the session behaved normally,
and `--redact` removed an account email from telemetry bodies without breaking anything.

## License

MIT
