# Command-line reference

`caddy-rs` is one binary with a subcommand for each task. `<command> --help` and
`caddy-rs help <command>` print the same text.

```text
Usage: caddy-rs <COMMAND>

Commands:
  setup          Zero-config first-boot authentication bootstrap (ADR-0039)
  version        Print the version
  build-info     Print information about this build
  list-modules   List modules compiled into this build
  adapt          Adapt a user-facing config to Caddy JSON
  validate       Validate a configuration without running it
  run            Run the server with a configuration
  start          Start the server in the background (stock Caddy's `caddy start`)
  reload         Load a new configuration into a running server through its admin API
  stop           Stop a running server through its admin API
  respond        Simple, hard-coded HTTP responses for development and testing
  file-server    Spins up a production-ready file server
  reverse-proxy  A quick and production-ready reverse proxy
  environ        Print the environment as seen by this caddy-rs process
  fmt            Formats a Caddyfile
  completion     Generate or install a shell completion script
  manpage        Generates the manual pages for caddy-rs commands
  pki            Inspect, show and export the local certificate authority material
  trust          Install the local CA root certificate into the host trust stores
  storage        Commands for working with Caddy's storage (EXPERIMENTAL)
  help           Print this message or the help of the given subcommand(s)
```

There is no global `--version` flag; use the `version` subcommand.

The examples assume `caddy-rs` is on your `PATH`. When running from a build directory, use
`./target/release/caddy-rs` instead.

`--adapter` selects the configuration format: `caddyfile` or `json`. When it is omitted, a file
whose name starts with `Caddyfile` is read as a Caddyfile and every other file is read as JSON. Any
other adapter name is rejected with an error.

`--adapt-mode` selects how strictly the **Caddyfile** adapter treats deprecated spellings:
`compatible` (the default) accepts them and prints Caddy's deprecation warning, `warn` accepts them
as a superset of `compatible` (adding warnings for future ambiguity gates), and `strict` rejects
them with a located error naming both the deprecated and the current spelling. The mode is a caddy-rs extension (Caddy has no equivalent flag); it governs
configuration-acceptance strictness only and never relaxes a security rejection. It is available on
`adapt`, `validate` and `run`; the JSON adapter ignores it.

## setup

Zero-config first-boot authentication bootstrap (ADR-0039). `setup` generates a temporary
Caddyfile, starts `caddy-rs run` on it, and prints one activation URL per host carrying a single-use
token. It is a caddy-rs extension: stock Caddy has no `setup` subcommand.

Synopsis: `caddy-rs setup [OPTIONS] --domain <DOMAIN>`

| Option | Description | Default |
|---|---|---|
| `--domain <DOMAIN>` | Valid hostname used for the site address and activation URLs, and as the WebAuthn relying-party ID. | required |
| `--auth-method <METHOD>` | `webauthn` (WebAuthn/Passkey, FIDO2) or `totp` (time-based one-time password, RFC 6238). | `webauthn` |
| `--storage <STORAGE>` | Storage backend for credential persistence: `file_system`, `redis`, `postgres` or `consul` (validated; persistence is not implemented yet). | `file_system` |
| `--registration-timeout <DURATION>` | Activation-token TTL; must be between 5m and 60m. | `15m` |
| `--data-dir <PATH>` | Data directory. The generated Caddyfile is written to `<data-dir>/setup/Caddyfile`. | `$CADDY_RS_DATA_DIR`, else `./.caddy-rs` |
| `--host <HOST>` | Additional host name; repeatable. Each becomes a site address and an activation URL; duplicates are dropped. | none |
| `--listen-address <ADDR>` | Binds the activation listener to exactly this address. Accepted forms: `IP`, `IP:port`, `[IPv6]`, `[IPv6]:port`, `:port`. An address that names an IP binds **that IP only** and is never widened to the wildcard; a bare `IP` or `[IPv6]` means port 443; a host-less `:port` is the one form that means **all interfaces** (`0.0.0.0`). The port also appears in the activation URL (omitted when 443). See "Listen addresses" below. | `127.0.0.1:443` |
| `--acme` | Accepted but not wired: the generated configuration only omits `local_certs`; it adds no ACME issuer or automation policy, so the server falls back to automatic HTTPS's default ACME attempt (T-SETUP-014). | off |
| `--cloudflare` | Accepted but not wired: only the presence of a token source (`--cf-api-token` or `CF_API_TOKEN`) is validated; no `dns.providers.cloudflare` configuration is generated (T-SETUP-014). It also suppresses `local_certs`, so the server falls back to automatic HTTPS. | off |
| `--cf-api-token <SOURCE>` | Cloudflare API-token source: omitted reads `CF_API_TOKEN`, `/path` reads the first line of that file, `-` reads standard input. The token value is never accepted as an argument. | `CF_API_TOKEN` |

The generated Caddyfile has a global block (`admin localhost:2019`, plus `local_certs` unless
`--acme` or `--cloudflare` is given) and one `https://<host>:<port>` site per host
containing a `route /_caddy-pm/activate*` block and a catch-all `respond`. The text is adapted
before boot, so a generation bug is reported as a located error. The activation URL is
`https://<host>[:<port>]/_caddy-pm/activate?token=<hex>`.

`--data-dir` is the data directory for the whole setup boot, not only for the generated Caddyfile.
It is resolved once (`--data-dir`, else `$CADDY_RS_DATA_DIR`, else `./.caddy-rs`) and then used for
three things: the generated Caddyfile is written to `<data-dir>/setup/Caddyfile`, the booted
`caddy-rs run` child is invoked with `--data-dir <data-dir>`, and the `caddy-rs-pm` service is
started with `--data-dir <data-dir>` and `PM_DATA_DIR=<data-dir>` (the service's own default is
`/var/lib/caddy-rs`, which is read-only on a hardened host). The internal CA that issues the
activation certificate is rooted at `<data-dir>/pki/authorities/local`.

The token is 128 random bits rendered as 32 hex characters and held in memory. The token store
records a single use and rejects an elapsed TTL or a second use, and the activation route consults
it. `setup` prints, in this order: the data directory, the bound listener, the certificate's SHA-256
fingerprint, the names the certificate covers, and then each activation URL. The activation layer
itself is served in-process by `caddy-rs setup` (the generated Caddyfile is written for inspection
and for a later `run`).

### Listen addresses

`--listen-address` accepts exactly the ADR-0039 forms, and the bound socket is the address the form
names:

| Form | Binds |
|---|---|
| *(flag omitted)* | `127.0.0.1:443` — loopback, the safe default for a live single-use token |
| `192.0.2.7` | `192.0.2.7:443` |
| `192.0.2.7:18443` | `192.0.2.7:18443` |
| `[2001:db8::1]` | `[2001:db8::1]:443` |
| `[2001:db8::1]:8443` | `[2001:db8::1]:8443` |
| `[::1]` / `[::1]:8443` | `[::1]:443` / `[::1]:8443` |
| `:8443` | `0.0.0.0:8443` — **all interfaces**, the one spelling that means that |

An address that names an IP is never widened to the wildcard, and a host-less `:port` is the only
way to bind every interface. A malformed address (an unknown host, a non-numeric or out-of-range
port, an empty string) is a located error naming the value.

### TLS and the printed fingerprint

The activation endpoint is TLS with a certificate issued by the **internal CA** — the same
`Caddy Local Authority` that `local_certs` uses, rooted at `<data-dir>/pki/authorities/local`. One
leaf covers `--domain` and every `--host`, so a single fingerprint covers every printed URL and the
`--host` sites reuse it rather than minting their own. Before printing any URL, `setup` prints the
leaf's **SHA-256** fingerprint in the form `openssl x509 -fingerprint -sha256` uses (uppercase hex,
colon-separated, 32 bytes):

```
caddy-rs setup: activation certificate SHA-256 fingerprint (leaf, compare with `openssl x509 -fingerprint -sha256`): AB:CD:...
```

Compare it against the certificate the listener actually presents before redeeming the token:

```sh
echo | openssl s_client -connect 127.0.0.1:18443 -servername localhost 2>/dev/null \
  | openssl x509 -noout -fingerprint -sha256
```

### The activation endpoint

A setup boot serves `GET`/`POST /_caddy-pm/activate` on the activation listener **over TLS**,
loopback by default. The token is read from the `token` query parameter, for example
`https://127.0.0.1:<port>/_caddy-pm/activate?token=<32 hex chars>`; if the parameter repeats, the first
occurrence wins. The endpoint serves the scheme its printed URL advertises: the listener terminates
TLS with an internal-CA leaf (see "TLS and the printed fingerprint" below), so `curl -k` — or a
browser after accepting the self-signed CA — is how it is reached. The endpoint is a single-use hand-off: a valid token returns `200` and is consumed, so
a replay of the same token is rejected. A token value is never written to a log line; the response body
of every outcome is checked by test to be token-free.

| Outcome | Status | `error` code |
|---|---|---|
| first use of a live token | `200` | — |
| token past its TTL | `410` | `token_expired` |
| token not in the store, or replay after use | `404` | `token_unknown` |
| no `token` parameter | `400` | `token_missing` |
| `token` that is not 32 lowercase hex characters | `400` | `token_malformed` |
| any path other than `/_caddy-pm/activate` | `404` | `not_found` |
| a method other than `GET`/`POST` | `405` | `method_not_allowed` |

Tokens stay process-local until T-SETUP-005 gives them shared storage, so a restart discards any
outstanding token and the operator must mint a new one.

### First-boot enrollment

With `--auth-method totp`, redeeming the activation link opens a two-step enrollment behind that same
single-use token (T-SETUP-003):

```sh
# 1. Mint the secret. Returns the otpauth:// URI to scan, once per activation.
curl -k "https://127.0.0.1:<port>/_caddy-pm/activate?token=<token>&step=begin"
# 2. Prove possession. A correct code enrols the credential and closes the window.
curl -k "https://127.0.0.1:<port>/_caddy-pm/activate?token=<token>&step=verify&code=<6 digits>"
```

The link admits the *session*, not each request: the first step consumes the token and only that same
token may continue the session, so a second minted token cannot join it. A successful `verify`
enrols exactly one admin credential and disables the endpoint — every later request, with any token,
is refused with `409 already_enrolled`, because closing the window is the point of enrolling. The
`begin` step is idempotent within an activation so a browser refresh cannot invalidate a secret the
operator has already scanned.

| Refusal | Status | `error` |
|---|---|---|
| already enrolled | `409` | `already_enrolled` |
| `--auth-method webauthn` in this build | `501` | `method_unsupported` |
| missing, repeated or unknown `step`, or `verify` before `begin` | `400` | `invalid_step` |
| `code` absent, not 6 digits, or repeated | `400` | `invalid_code` |
| well-formed but wrong code | `401` | `code_rejected` |
| correct for a step already used | `401` | `code_replayed` |

A well-formed code from an out-of-window step is refused rather than reported as a typo: a correct
code for a stale step is a captured code being replayed, not a mistype. The TOTP secret is returned
once and never logged.

Documented limits of this build (T-SETUP-003/T-SETUP-004/T-SETUP-005):

* `--auth-method totp` enrols a TOTP credential; `--auth-method webauthn` does not enrol anything yet
  and every enrollment request is refused with `501 method_unsupported` naming T-SETUP-010, rather
  than pretending to enrol. There is no HTML enrollment page for either method: the flow is the two
  endpoint steps described above.
* The enrolled credential is held in process memory for the activation window and does not survive a
  restart (T-SETUP-005 owns persistence); DIV-0152 records the gap.
* The activation certificate is signed by the **internal CA**, which no browser trusts until the
  `Caddy Local Authority` root is installed in its store; the browser warning is expected, and the
  printed SHA-256 fingerprint is what to compare it against (see below).
* `setup` does not spawn `caddy-rs-pm`; only `caddy-rs` itself is started.
  Per-backend credential persistence is not implemented.
* In the stock-compatibility profile (`CADDY_RS_STOCK_COMPAT=1`, `true` or `yes`) `setup` is
  rejected as an unknown command, because stock Caddy has no `setup` subcommand.

See [AUTHN.md](AUTHN.md), [TOTP.md](TOTP.md), [WEBAUTHN.md](WEBAUTHN.md) and [INSTALL.md](INSTALL.md).

## version

Prints the build version and the Caddy configuration baseline it targets.

Synopsis: `caddy-rs version [OPTIONS]`

| Option | Description | Default |
|---|---|---|
| `--json` | Machine-readable output. | off |

```sh
caddy-rs version
```

```text
caddy-rs 0.1.0-trial.7 (Caddy configuration baseline v2.11.9)
```

```sh
caddy-rs version --json
```

```json
{"caddy_compat_baseline":"v2.11.9","version":"0.1.0-trial.7"}
```

Exit status is 0.

## list-modules

Lists the modules compiled into this build, by module id.

Synopsis: `caddy-rs list-modules [OPTIONS]`

| Option | Description | Default |
|---|---|---|
| `--json` | Machine-readable output. | off |

```sh
caddy-rs list-modules
```

The plain form prints one module id per line, for example `http.handlers.reverse_proxy`. The JSON
form prints one object with a `modules` array; each entry has `id`, `json_key`, `kind` and
`summary`:

```sh
caddy-rs list-modules --json > modules.json
```

Exit status is 0.

## adapt

Converts a configuration to Caddy JSON and writes it to standard output or to a file. Adapter
warnings are printed to standard error as `warning: ...`.

Synopsis: `caddy-rs adapt [OPTIONS] --config <CONFIG>`

| Option | Description | Default |
|---|---|---|
| `-c, --config <CONFIG>` | Configuration file to read. | required |
| `--adapter <ADAPTER>` | `caddyfile` or `json`; inferred from the file name when omitted. | inferred |
| `--envfile <PATH>` | Environment file(s) in `KEY=VALUE` form, loaded before adaptation; repeatable. | none |
| `--adapt-mode <MODE>` | Caddyfile acceptance mode: `compatible`, `warn` or `strict`. | `compatible` |
| `--pretty` | Indent the JSON output. | off |
| `-o, --output <OUTPUT>` | Write the JSON to a file instead of standard output. | standard output |

```sh
caddy-rs adapt --config ./Caddyfile --adapter caddyfile --pretty --output ./caddy.json
```

The command converts the input; it does not check that the result can run. Use `validate` on the
adapted file for that.

Exit status is 0 on success, 1 when the file cannot be read or adapted, and 2 for a usage error.

## fmt

Formats a Caddyfile the way `caddy fmt` does: it rewrites bracing, indentation and inter-token
spacing, while leaving words, comments, quoted and backticked strings, escaped characters and
heredocs untouched. The formatter is a port of the pinned Caddy v2.11.9 implementation, and its
output is byte-identical to the oracle for the upstream formatter test corpus and the differential
probe in `.scratch/logs/t-cli-005-oracle/`.

Synopsis: `caddy-rs fmt [--overwrite] [--diff] [<path>]`

| Option | Description | Default |
|---|---|---|
| `-c, --config <CONFIG>` | Configuration file to format. | `Caddyfile` |
| `-w, --overwrite` | Write the formatted result back to the file instead of printing it. | off |
| `-d, --diff` | Print a line diff instead of the formatted file. | off |
| `<path>` | Caddyfile path; `-` reads standard input. | `./Caddyfile` |

```sh
caddy-rs fmt ./Caddyfile                 # preview; fails if the file was not formatted
caddy-rs fmt --overwrite ./Caddyfile     # rewrite in place, exit 0
caddy-rs fmt --diff ./Caddyfile          # show the changes, fail if any
curl -s https://example.com/Caddyfile | caddy-rs fmt -   # stdin -> stdout
```

Behaviour matches Caddy's `cmdFmt`:

- With `--overwrite`, the file is rewritten (mode unchanged) and the command exits 0 without the
  "not formatted" check. `--overwrite` wins over `--diff`.
- With `--diff`, every line is printed with a two-space prefix when unchanged, `- ` when only in
  the input and `+ ` when only in the output. This is not a valid patch format, matching Caddy.
- A path of `-` reads stdin, prints to stdout, and ignores `--overwrite`/`--diff`; the
  "not formatted" check is skipped and the exit status is 0.
- An empty `--config` value or an empty positional path is treated as unset, as in Caddy's
  `cmdFmt`: `caddy-rs fmt -c ''` and `caddy-rs fmt ''` both format `./Caddyfile`.
- Otherwise the formatted result is printed first. If the input was not already formatted, the
  command then fails with exit 1 and a located message:

  ```text
  caddy-rs: error: ./Caddyfile:3: Caddyfile input is not formatted; Tip: use '--overwrite' to update your Caddyfile in-place instead of previewing it. Consult '--help' for more options
  ```

  The line number is the first byte at which the normalized input (CRLF is compared as LF) differs
  from its formatted form.
- A missing/unreadable file fails with Caddy's `reading input file: open <path>: <reason>` wording;
  more than one input (positional or `--config` plus a positional) fails with Caddy's
  `fmt does not support multiple files ...`.

Exit status is 0 on success (including `--overwrite`), 1 when the file cannot be read, when the
input is not formatted, or when multiple inputs are given, and 2 for a clap usage error.

## validate

Checks a configuration without starting the server. The command adapts and parses the file,
validates the result, then builds the serving generation and provisions its modules without binding
sockets or obtaining certificates. A successful check prints `Valid configuration`.

Like Caddy, `validate` provisions the PKI app: a client-auth CA pool that references the implicit
default `local` authority creates (or reuses) `<data-dir>/pki/authorities/local` under the resolved
data directory (`--data-dir`, `storage.root`, `CADDY_RS_DATA_DIR`, or Caddy's XDG data path) even
though no listener is bound.

Synopsis: `caddy-rs validate [OPTIONS] --config <CONFIG>`

| Option | Description | Default |
|---|---|---|
| `-c, --config <CONFIG>` | Configuration file to read. | required |
| `--adapter <ADAPTER>` | `caddyfile` or `json`; inferred from the file name when omitted. | inferred |
| `--adapt-mode <MODE>` | Caddyfile acceptance mode: `compatible`, `warn` or `strict`. | `compatible` |

```sh
caddy-rs validate --config ./caddy.json --adapter json
```

Exit status is 0 when the configuration is valid and 1 when it is not. Validation errors name the
file and the offending line or field.

## run

Starts the server with a configuration and keeps running in the foreground.

Synopsis: `caddy-rs run [OPTIONS]`

| Option | Description | Default |
|---|---|---|
| `-c, --config <CONFIG>` | Configuration file to read. | none |
| `--adapter <ADAPTER>` | `caddyfile` or `json`; inferred from the file name when omitted. | inferred |
| `--adapt-mode <MODE>` | Caddyfile acceptance mode: `compatible`, `warn` or `strict`. | `compatible` |
| `-r, --resume` | Load the last autosave file, preferring it over `--config`. | off |
| `--autosave-path <PATH>` | Autosave file to write, and to load with `--resume`. | `$XDG_CONFIG_HOME/caddy/autosave.json`, else `$HOME/.config/caddy/autosave.json`, else `./caddy/autosave.json`; a legacy caddy-rs autosave is used only when the Caddy path is absent |
| `--data-dir <PATH>` | Certificate/account/pki data directory. | Caddy's `$XDG_DATA_HOME/caddy`/`$HOME/.local/share/caddy`, with legacy `.caddy-rs` fallback |
| `--envfile <PATH>` | Load `KEY=VALUE` environment file(s) before adaptation. | none |
| `-e, --environ` | Print the environment before starting. | off |
| `--pingback <ADDR>` | Echo the confirmation bytes read from standard input to this address on success; used by `start`'s handshake (stock Caddy registers the same flag). | none |

```sh
caddy-rs run --config ./Caddyfile --adapter caddyfile
```

With no `--config`, `run` loads `./Caddyfile` when it exists, matching stock Caddy. Pass
`--config`, or `--resume` when an autosave file exists. `--resume` loads the autosave file when one
exists and warns that it is ignoring `--config` if you passed both. A missing autosave file is not
an error; `run` falls back to `--config`.

After a configuration loads, `run` writes the exact JSON it loaded to the autosave file and prints
that path. It also prints the active generation, every listening address and the admin API address
to standard error.

The first SIGINT or SIGTERM starts a graceful shutdown; a second signal closes connections
immediately. `caddy-rs stop` shuts the process down through the admin API. The Caddyfile global
option `admin off` (or `admin.disabled: true` in JSON) turns the admin API off.

Exit status is 0 after a clean shutdown and 1 when the configuration cannot be loaded or a listener
cannot be started.

## start

Starts the server in the background and returns once it is running.

Synopsis: `caddy-rs start [OPTIONS]`

| Option | Description | Default |
|---|---|---|
| `-c, --config <CONFIG>` | Configuration file passed to the background `run` process. | none |
| `-a, --adapter <ADAPTER>` | `caddyfile` or `json`; inferred from the file name when omitted. | inferred |
| `--envfile <PATH>` | Environment file(s) in `KEY=VALUE` form, loaded by the background process; repeatable. | none |
| `-w, --watch` | Rejected: config file watching is not implemented. | n/a |
| `--pidfile <PATH>` | Rejected: PID file writing is not implemented. | n/a |

```sh
caddy-rs start --config ./Caddyfile --adapter caddyfile
```

On success it prints exactly:

```text
Successfully started Caddy (pid=12345) - Caddy is running in the background
```

`start` mirrors stock Caddy's `start`: it binds a loopback listener, spawns `caddy-rs run` with the
internal `--pingback <address>` flag, writes a random 32-byte token to the child's standard input, and
reports success only after the child connects back and echoes that token. The child inherits
standard output and standard error, so its startup lines (listeners, admin API address, autosave)
appear on the same terminal; its standard input is the handshake pipe.

Exit status is 0 when the child confirms it is running, and 1 when the child exits before the
handshake (`caddy process exited with error: <status>`, printed after the child's own error line) or
when an unsupported flag is rejected. A connection that sends the wrong confirmation bytes (another
local process racing the handshake) is logged and ignored, exactly as stock Caddy does: `start` keeps
waiting for the child's own confirmation or exit.

Documented limitations in this build:

* `--watch` and `--pidfile` are rejected as unsupported before anything is spawned
  (`--watch is not supported: caddy-rs run does not implement config file watching`,
  `--pidfile is not supported: caddy-rs run does not implement PID file writing`), because `run`
  implements neither config file watching nor PID file writing.
* `start` has no `--resume`. Without `--config` it loads `./Caddyfile` from the working directory
  when that file exists (the same special case as `run`); otherwise the child exits 1 with
  `no configuration to load: pass --config <path> or use --resume ...`, which `start` reports as
  `caddy process exited with error: exit status: 1`. Stock Caddy would instead start an empty
  configuration; this is a documented CLI limitation.
* `--pingback` is visible in `run --help` because stock Caddy v2.11.9 registers it without hiding it;
  it is an internal handshake flag used by `start`, not a supported way to run a server.

## reload

Loads a new configuration into a running server through its admin API.

Synopsis: `caddy-rs reload [OPTIONS] --config <CONFIG>`

| Option | Description | Default |
|---|---|---|
| `-c, --config <CONFIG>` | Configuration file to read. | required |
| `--adapter <ADAPTER>` | `caddyfile` or `json`; inferred from the file name when omitted. | inferred |
| `--admin <ADMIN>` | Admin API address. | `localhost:2019` |

```sh
caddy-rs reload --config ./Caddyfile --adapter caddyfile
```

The new configuration is validated locally first, then posted to `/load` on the admin API. The
running server keeps listeners whose address did not change, so a reload does not create a
listening gap. On success the command prints `configuration reloaded` to standard error.

`--admin` takes a `host:port` pair; an `http://` prefix is accepted. Use it when the server's
`admin.listen` is not the default.

Exit status is 0 when the server accepts the configuration and 1 when the configuration is invalid,
the admin API cannot be reached, or the server rejects the load.

## stop

Stops a running server through its admin API.

Synopsis: `caddy-rs stop [OPTIONS]`

| Option | Description | Default |
|---|---|---|
| `--admin <ADMIN>` | Admin API address. | `localhost:2019` |

```sh
caddy-rs stop
```

The command posts to `/stop` and prints `server stopped` to standard error.

Exit status is 0 when the server accepts the request and 1 when the admin API cannot be reached or
rejects it.

## respond

Starts a fixed-response HTTP server for development and testing, like Caddy's `caddy respond`. The
command builds a one-route `static_response` configuration in memory, serves it with the same
runtime as `caddy-rs run` (the admin endpoint is disabled), prints the actual listener address, and
blocks until interrupted.

Synopsis: `caddy-rs respond [--status <code>] [--body <content>] [--listen <addr>] [--access-log] [--header "Field: value"] <body|status>`

| Option | Description | Default |
|---|---|---|
| `-l, --listen <ADDR>` | Address to bind (`[network/]host[:port[-end]]`). | `:0` |
| `-s, --status <CODE>` | Response status code (200-999; 1xx interim statuses are rejected). | `200` |
| `-b, --body <CONTENT>` | Response body. | empty |
| `-H, --header <FIELD: VALUE>` | Add a response header; repeat for several headers. | none |
| `--access-log` | Enable the access log (written to standard error). | off |
| `--debug` | Rejected by this build; see below. | off |
| `<body\|status>` | A 3-digit number is the status, anything else is the body. | none |

```sh
caddy-rs respond                       # random port, empty 200
caddy-rs respond 404                   # status 404
caddy-rs respond --body "hello"        # 200 text/plain
caddy-rs respond --status 200 404      # body literally "404", status 200
caddy-rs respond -l 127.0.0.1:8080 -H "X-Env: dev" --body '{"ok":true}'
caddy-rs respond -l 127.0.0.1:8000-8001 --body 'server {{.N}} on {{.Port}}'
echo 'from stdin' | caddy-rs respond
```

The listen address is always printed to standard output as `Server address: <addr>` (the bound
address, so `:0` and omitted ports report the actual port). A port range starts one server per port,
matching Caddy. The `tcp4/`, `tcp6/`, `udp/`, `udp4/` and `udp6/` prefixes are accepted and map to
the same plain TCP listener Caddy ends up with (Caddy's `JoinHostPort` drops the prefix). `unix/`
takes an absolute stream-socket path; relative paths, `unixpacket/`, `unixgram/`, `fd/` and Unix
permission suffixes are rejected naming `--listen`. `respond` ignores `LISTEN_FDS`/`LISTEN_PID`:
it builds its own listeners, so an inherited systemd socket never affects it.

The body supports Caddy's three documented template variables — `{{.N}}` (server number),
`{{.Port}}` (configured port) and `{{.Address}}` (configured address). Caddy evaluates the body
with Go's full `text/template`; this build supports only those three variables and rejects any
other template construct with an error naming where the body came from. A body may come from
`--body`, the unnamed argument, or a pipe on standard input (a regular-file redirect is not read,
matching Caddy).

`--header` uses Caddy's `Field: value` syntax; an empty field or value is an error and a repeated
field name replaces the earlier value. A field name Go's writer rejects (`Bad Header`) is dropped
and the server starts, matching Caddy. CR/LF in a value become spaces (Go's writer behaviour); the
other control bytes the Rust HTTP stack cannot carry also become spaces instead of turning every
request into a 500.

The server applies Caddy's `buildHTTPServer` read-header timeout (10 s) and idle timeout (30 s).
`max_header_bytes` is set to Caddy's 10 KiB, but this build uses it as the HTTP/1 read-buffer cap,
not Go's post-parse header-size limit: a 16,000-byte request head gets 200 where Caddy returns 431
(12,000 and 20,000 bytes match). That residual is recorded in
[`compatibility/T-CLI-008.md`](compatibility/T-CLI-008.md).

Differences from Caddy v2.11.9 are recorded in
[`compatibility/T-CLI-008.md`](compatibility/T-CLI-008.md):

- `--debug` is rejected with a located error naming the flag. This build has no debug-level
  internal logging, so accepting the flag would silently do nothing.
- 1xx statuses (`--status 100`, `102`, `103`, `199`) are rejected at startup naming `--status`;
  Caddy sends an interim response and then a final 200. A status outside 100-999 (`--status 99`,
  `--status 1000`) is also rejected naming `--status`; Caddy starts and then panics per request.
- Relative Unix socket paths, `unixpacket/`, `unixgram/`, `fd/` and Unix permission suffixes are
  rejected naming `--listen`; this build serves plain HTTP/1.1 over TCP or an absolute Unix stream
  socket.
- The maximum-header-size field is not equivalent to Go's `MaxHeaderBytes` (measurements above).
- Header names are emitted lower-case (the Rust HTTP stack) and the `Server: Caddy` header is not
  set; both are HTTP/1.1 case-insensitive or already registered CLI/server divergences. The
  access-log line format is this build's documented access-log format. Help text follows the CLI's
  clap layout (`-h` is short help, no `[flags]` suffix), tracked under DIV-0023.

Exit status is 0 while the server runs and exits cleanly on `SIGINT`/`SIGTERM`. Invalid flags,
unsupported capabilities and bind failures exit 1 with a message; clap usage errors exit 2.

## file-server

Serves a directory of static files, like Caddy's `caddy file-server`. The command builds the same
in-memory configuration as Caddy (admin endpoint disabled with `config.persist=false`, one server
named `static` with Caddy's quick-server limits, and one route with `encode`, optional `templates`
and `file_server` handlers), starts it with the same runtime as `caddy-rs run`, logs
`Caddy serving static files on <listen>` to standard error, and blocks until interrupted.

Synopsis: `caddy-rs file-server [--domain <example.com>] [--root <path>] [--listen <addr>] [--browse] [--reveal-symlinks] [--access-log] [--precompressed]`

| Option | Description | Default |
|---|---|---|
| `-r, --root <PATH>` | The path to the root of the site. | current directory |
| `-l, --listen <ADDR>` | The address to which to bind the listener. | `:80` |
| `-b, --browse` | List directories that have no index file. | off |
| `-t, --templates` | Render responses as templates (needs the `templates` feature). | off |
| `-a, --access-log` | Enable the access log (written to standard error). | off |
| `--no-compress` | Disable the Zstandard and Gzip `encode` handler. | compression on |
| `-p, --precompressed <EXT>` | Precompressed sidecar formats, in preference order; repeatable or comma-separated (`gzip`, `br`, `zstd`). | none |
| `-d, --domain <DOMAIN>` | Rejected by this build; see below. | none |
| `--reveal-symlinks` | Rejected by this build; see below. | off |
| `-f, --file-limit <N>` | Rejected by this build; see below. | none |
| `-v, --debug` | Rejected by this build; see below. | off |

```sh
caddy-rs file-server --root ./public --listen 127.0.0.1:8080
caddy-rs file-server -r ./public -b                 # directory listings
caddy-rs file-server -r ./site -p zstd,gzip        # serve .zst/.gz sidecars
caddy-rs file-server -r ./site -t -a               # template rendering + access log
```

The server applies Caddy's `buildHTTPServer` read-header timeout (10 s), idle timeout (30 s) and
`max_header_bytes` 10 KiB, matching the limits the `run` server uses. Compression is on by default
with Caddy's `zstd`, `gzip` preference order; `--no-compress` omits the `encode` handler entirely.
`--precompressed` accepts exactly the formats this build's `file_server` ships with (`gzip`, `br`,
`zstd`); the flag order is emitted as `precompressed_order`, matching stock.

Flags whose capability this build does not have are rejected **before any listener is started**,
with an exit status of 1 and a located error naming the flag and the missing module or feature.
None of them is silently ignored:

- `--domain` — stock changes the default listener to `:443` and relies on Caddy's implicit
  automatic HTTPS for the host matcher; caddy-rs activates automatic HTTPS only from an explicit
  `apps.tls.automation` configuration (DIV-0001), which this quick command does not build. It must
  not silently serve plaintext on `:80` instead, so it fails with a located `--domain:` error. Use
  a Caddyfile/JSON configuration with a site address for HTTPS.
- `--reveal-symlinks` — the browse page lists entry names only; it cannot show symlink targets.
- `--file-limit` — the browse implementation has no directory-entry cap. Note the related
  divergence: stock caps a listing at 10,000 entries by default, while this build's browse page is
  unbounded.
- `--debug` — this build has no debug-level internal logging.
- `--templates` in a minimal build (`--no-default-features`) — the error names the missing
  `http.handlers.templates` module.
- compression in a minimal build — the error names the missing `http.handlers.encode` module and
  suggests `--no-compress`.

The browse page itself is this build's `file_server` browse output (a simple HTML listing), not
Caddy's browse template, so it has no sort/search controls and no custom template support. The
`file_server` handler is shared with `run`; its other divergences are documented in
[`FEATURES.md`](FEATURES.md).

## reverse-proxy

Shuttles HTTP(S) traffic from a downstream address to one or more upstreams, like Caddy's
`caddy reverse-proxy`. The command builds the same in-memory configuration as Caddy (admin endpoint
disabled with `config.persist=false`, one server named `proxy` listening on `:<port>`, one route
with a `host` matcher when `--from` names a host and a `reverse_proxy` handler), starts it with the
same runtime as `caddy-rs run`, logs `caddy proxying from=<addr> to=[<upstream>...]` (plus
`using default load balancing policy random` when more than one upstream is configured) to standard
error, and blocks until interrupted.

Synopsis: `caddy-rs reverse-proxy [--from <addr>] [--to <addr>] [--change-host-header] [--insecure] [--internal-certs] [--disable-redirects] [--header-up "Field: value"] [--header-down "Field: value"] [--access-log] [--debug]`

| Option | Description | Default |
|---|---|---|
| `-f, --from <ADDR>` | Address on which to receive traffic (a path is rejected). | `localhost` |
| `-t, --to <ADDR>` | Upstream address(es) to which traffic should be sent; repeatable or comma-separated. | required |
| `-H, --header-up <FIELD: VALUE>` | Set a request header sent to the upstream; repeatable. | none |
| `-d, --header-down <FIELD: VALUE>` | Set a response header sent back to the client; repeatable. | none |
| `--insecure` | Skip TLS verification with HTTPS upstreams. | off |
| `-r, --disable-redirects` | Keep automatic HTTPS but do not bind the HTTP redirect listener. | off |
| `-i, --internal-certs` | Issue the HTTPS certificate from the local CA (needs a host in `--from`). | off |
| `--access-log` | Enable the access log (written to standard error). | off |
| `-c, --change-host-header` | Rejected by this build; see below. | off |
| `-v, --debug` | Rejected by this build; see below. | off |

```sh
caddy-rs reverse-proxy --from :8080 --to 127.0.0.1:9000
caddy-rs reverse-proxy -f http://127.0.0.1:8080 -t localhost:9000 -t localhost:9001
caddy-rs reverse-proxy -f :8080 -t unix//run/app.sock -H "X-Forwarded-Proto: http"
caddy-rs reverse-proxy -f :8080 -t 127.0.0.1:9000 -d "X-Served-By: caddy-rs" --access-log
caddy-rs reverse-proxy -f https://localhost:8443 -i -r -t 127.0.0.1:9000
```

`--from` is parsed like Caddy's `httpcaddyfile.ParseAddress` plus stock's inference: a path is
rejected; with no scheme, an explicit port 80 or an empty host means `http`, anything else means
`https`; an empty port becomes 80 for HTTP and 443 for HTTPS. `--to` is parsed like
`parseUpstreamDialAddress`: `host[:port]` (port 80 when omitted), `http://host[:port]`,
`https://host[:port]`, `unix//path`, and a numeric port range (`host:8000-8005`), which expands to
one upstream per port. Mixing schemes uses the first defined scheme, exactly like stock. HTTPS
upstreams set the HTTP transport's `tls` object (`insecure_skip_verify` with `--insecure`); stock's
default random load-balancing policy is used and, like stock, no `load_balancing` object is
emitted. `--header-up`/`--header-down` become the handler's inline
`headers.request.set`/`headers.response.set`.

Flags and values whose capability this build does not have are rejected **before any listener is
started**, with an exit status of 1 and a located error naming the flag and the missing feature.
None of them is silently ignored:

- `--from` resolving to HTTPS but naming no host (e.g. `https://:8443`) — a certificate needs a
  name to be issued for, so the handshake could never succeed.
- `--change-host-header` — it is a shortcut for `--header-up "Host:
  {http.reverse_proxy.upstream.hostport}"`, and this build's replacer does not implement the
  `http.reverse_proxy.*` placeholder namespace (DIV-0007), so the Host header could not name the
  selected upstream.
- `--header-up`/`--header-down` values containing an `http.reverse_proxy.*` placeholder, for the
  same reason.
- `--debug` — this build has no debug-level internal logging.

HTTPS downstreams follow stock without an explicit TLS app: the server is built with the `host`
matcher on a non-HTTP port, and caddy-rs derives automatic HTTPS from that matcher, exactly like
Caddy. Implicit provisioning covers local/internal names offline (a `--from` of
`https://localhost:8443` gets a certificate from the local CA) and uses the default ACME issuer for
public names, which needs a reachable ACME server; offline, that issuance fails closed — the
DIV-0001 divergence, not something this command works around. For public certificates, use a
Caddyfile/JSON configuration. `--internal-certs` additionally emits stock's
`apps.tls.automation.policies` entry `{subjects:[host], issuers:[{"module":"internal"}]}`, which
forces the internal issuer for any host (local or not). `--disable-redirects` keeps automatic HTTPS
but sets `automatic_https.disable_redirects` (stock's `AutoHTTPS.DisableRedir`), so the HTTP
redirect listener is not bound; for a cleartext `--from`, automatic HTTPS is disabled outright
(`automatic_https.disable`, stock's `AutoHTTPS.Disabled`). Without `--disable-redirects`, an HTTPS
`--from` also binds the HTTP redirect listener on port 80, like stock.

## pki

Inspects and exports the local certificate authority material stored in the data directory. These
commands only read the data directory; the CA is created by the server when it issues a certificate
with the internal issuer.

`caddy-rs pki` is a caddy-rs extension. Stock Caddy v2.11.9 has no `pki` CLI (`cmd/pki*.go` does not
exist); Caddy's CA surface is the admin API `GET /pki/ca/<id>` and `GET /pki/ca/<id>/certificates`
(`modules/caddypki/adminapi.go`). The storage layout is Caddy's `caddypki` layout
(`<data-dir>/pki/authorities/<id>/{root,intermediate}.{crt,key}`), the `--json` CA fields use
Caddy's `caInfo` names, and chains are ordered intermediates first, root last, exactly like
`/pki/ca/<id>/certificates`.

The data directory is resolved exactly as the server resolves it: a configured `storage.root` from
`--config` (the storage the server writes), then `--data-dir`, then `$CADDY_RS_DATA_DIR`, then
Caddy's `AppDataDir()` (`$XDG_DATA_HOME/caddy`, `$HOME/.local/share/caddy`, platform variants), with
the legacy `.caddy-rs` working-directory directory when it already exists. A missing or unreadable
data directory is an error that names the path and how it was chosen; an existing but empty one is
the normal "no CA provisioned yet" state.

Synopsis: `caddy-rs pki <COMMAND>`

| Command | Purpose |
|---|---|
| `list` | List the local certificate authorities. |
| `show <ID>` | Show one CA: subjects, validity, key files and trust state. |
| `export <ID>` | Export one CA certificate or chain as PEM. |

### pki list

Prints one row per certificate authority, with the columns `ID`, `ROOT_CN`, `INTERMEDIATE_CN`,
`ROOT_EXPIRES`, `INTERMEDIATE_EXPIRES` and `TRUST`.

`TRUST` is the read-only state of the platform trust store for the CA root: `installed` (the
platform install target contains this exact root certificate and, on Linux, the generated
`/etc/ssl/certs/ca-certificates.crt` bundle does not contradict it), `missing` (the target does not
contain it, or the bundle is stale), `disabled` (the supplied configuration has
`apps.pki.certificate_authorities.<id>.install_trust: false`) or `unknown` (the platform store
cannot be inspected without installing, as on macOS, or the platform tool is
unavailable). On Windows the state comes from a read-only `certutil -user -store Root <thumbprint>`
lookup of the root's SHA-1 thumbprint in the current user's Trusted Root store. On Linux the checked install target is
`/usr/local/share/ca-certificates/caddy-rs-<id>.crt`. NSS/Firefox and Java stores are not queried by
`list`; use `caddy-rs trust --dry-run` to see every target.

Synopsis: `caddy-rs pki list [OPTIONS]`

| Option | Description | Default |
|---|---|---|
| `--data-dir <DATA_DIR>` | Data directory containing `pki/authorities`. | server resolution (see above) |
| `--config <CONFIG>` | Configuration whose `storage.root` and `apps.pki` `install_trust` settings apply. | none |
| `--adapter <ADAPTER>` | Adapter for `--config`. | inferred |
| `--json` | Machine-readable JSON output. | off |

```sh
caddy-rs pki list
caddy-rs pki list --json
caddy-rs pki list --config /etc/caddy/Caddyfile
```

An empty authorities directory prints
`no local certificate authorities under <authorities-dir> (data directory <data-dir>)` and exits 0.

The JSON form includes `data_dir`, `authorities_dir` and an `authorities` array. Each entry has
`id`, `directory`, `root_common_name`, `intermediate_common_name`, `root_not_after`,
`intermediate_not_after`, `has_intermediate` and `trust` (`state` and `install_trust`).

Exit status is 0 on success, 1 when the data directory is missing/unreadable or cannot be listed,
and 2 for usage errors.

### pki show

Shows one CA in detail: the CA id, name (Caddy's configured `apps.pki...name` when `--config` is
supplied, otherwise the id), directory, platform trust state, the root certificate's subject,
issuer, serial, validity and key file, and each intermediate certificate with the same fields.
`key` reports whether `<ca>/root.key` / `<ca>/intermediate.key` exists; the key material itself is
never read or printed.

Synopsis: `caddy-rs pki show [OPTIONS] <ID>`

| Option | Description | Default |
|---|---|---|
| `<ID>` | CA identifier, for example `local`. | required |
| `--data-dir <DATA_DIR>` | Data directory containing `pki/authorities`. | server resolution (see above) |
| `--config <CONFIG>` | Configuration whose `storage.root`, CA name and `install_trust` settings apply. | none |
| `--adapter <ADAPTER>` | Adapter for `--config`. | inferred |
| `--json` | Machine-readable JSON output. | off |

```sh
caddy-rs pki show local
caddy-rs pki show local --json
```

`--json` prints Caddy's `caInfo` fields (`id`, `name`, `root_common_name`,
`intermediate_common_name`, `root_certificate`, `intermediate_certificate`) plus `directory`,
`root`, `intermediates` (1-based `index`, subject, issuer, serial, validity, DNS names, key path)
and `trust`. A missing CA or an unknown id is an error that reports the directory it looked in.

### pki export

Exports one certificate or certificate chain as PEM. The default is the root certificate. PEM is
written byte-for-byte, so `--out` produces the same bytes as Caddy's `root.crt`/`intermediate.crt`
(and stdout can be piped directly).

Synopsis: `caddy-rs pki export [OPTIONS] <ID>` or `caddy-rs pki export --ca <ID> ...`

| Option | Description | Default |
|---|---|---|
| `<ID>` | CA identifier, for example `local`; alternative to `--ca`. | required (one of them) |
| `--ca <ID>` | CA identifier; same as the positional `<ID>`. | required (one of them) |
| `--data-dir <DATA_DIR>` | Data directory containing `pki/authorities`. | server resolution (see above) |
| `--config <CONFIG>` | Configuration whose `storage.root` applies. | none |
| `--adapter <ADAPTER>` | Adapter for `--config`. | inferred |
| `--type <TYPE>` | `root`, `intermediate` or `chain`. | `root` |
| `--out <PATH>` | Write the PEM to a file instead of standard output. | stdout |
| `--root` | Alias for `--type root` (kept for compatibility). | — |
| `--intermediate` | Alias for `--type intermediate`. | off |
| `--chain` | Alias for `--type chain`, intermediates first and root last. | off |

`--type` cannot be combined with the alias flags, and the positional `<ID>` cannot be combined with
`--ca`. `--out` does not create missing parent directories; a missing directory is a located error
and no file is written.

```sh
caddy-rs pki export local > local-root.crt
caddy-rs pki export --ca local --type intermediate --out local-intermediate.crt
caddy-rs pki export --ca local --type chain --out local-chain.crt
```

The CA must already exist in the data directory. A missing CA is an error that reports the path it
looked in; exporting the intermediate of a root-only CA is also an error rather than an empty file.

Exit status is 0 on success, 1 when the data directory/CA is missing or the output cannot be
written, and 2 for usage errors (missing/ambiguous CA selector, unknown `--type`, conflicting
flags).

## storage

Exports and imports Caddy's storage contents as a tar archive. The two commands can be combined in
a pipeline to transfer storage directly between installations:

```sh
caddy-rs storage export --config Caddyfile.old --output - |
caddy-rs storage import --config Caddyfile.new --input -
```

The `-` argument refers to stdout and stdin, respectively.

NOTE: When importing to or exporting from file_system storage (the default), the command should be
run as the user that owns the associated root path.

EXPERIMENTAL: May be changed or removed.

This build implements the `file_system` storage module (Caddy's default), also accepted as
`caddy.storage.file_system`. There a storage key is the slash-separated path of a file below the
storage root, so the archive is the set of regular files under the root and an import recreates
them below the root. Any other configured storage module is a located error, not a silent fallback.

Neither command accepts `--adapter`: like `caddy storage`, the format of `--config` is inferred from
its name (`*.json` is JSON; a base name starting with `caddyfile`, case-insensitively, or ending in
`.caddyfile` is a Caddyfile; anything else is JSON). The configuration is adapted and decoded but
not provisioned or validated, so it only has to carry the `storage` object.

The storage root is `storage.root` from the configuration when set; otherwise it is Caddy's data
directory, resolved exactly as the server resolves it (`$CADDY_RS_DATA_DIR`, then Caddy's
`AppDataDir()` — `$XDG_DATA_HOME/caddy`, `$HOME/.local/share/caddy`, platform variants — with the
legacy `.caddy-rs` working-directory directory when it already exists). There is no `--data-dir`
flag, matching Caddy.

Synopsis: `caddy-rs storage <COMMAND>`

| Command | Purpose |
|---|---|
| `export --config <PATH> --output <PATH>` | Export the storage contents as a tarball. |
| `import --config <PATH> --input <PATH>` | Import storage contents from a tarball. |

### storage export

Writes every terminal key of the storage module to a tar archive. `file_system` storage has no
directory keys, so the archive holds every regular file below the storage root, in lexical key
order. Each entry is named after the key (slash separators), carries mode `0600` (whatever the
file's own mode is), the file's modification time in whole seconds, and the file's exact contents.

Synopsis: `caddy-rs storage export --config <PATH> --output <PATH>`

| Option | Description | Default |
|---|---|---|
| `-c, --config <CONFIG>` | Input configuration file (required). | none |
| `-o, --output <OUTPUT>` | Output path; `-` writes the archive to stdout (required). | none |

```sh
caddy-rs storage export --config /etc/caddy/Caddyfile --output storage.tar
caddy-rs storage export --config /etc/caddy/Caddyfile --output - > storage.tar
```

The keys are listed before the output file is created or truncated, so a listing failure writes
nothing and does not destroy an existing archive. A key removed after listing is reported as
`warning: key: <key> removed while export is in-progress` and skipped. An empty storage root
produces a valid empty tar archive.

Exit status is 0 on success; 1 when a required flag is missing, `--config` cannot be read, adapted
or decoded, the storage module is unsupported, the storage root cannot be listed, or the output
cannot be opened; 3 when reading a key or writing the archive fails. Usage errors exit 2.

### storage import

Stores every entry of a tar archive in the storage module. The entry name is the key; its contents
are written below the storage root with missing parent directories created and mode `0600`, so a
re-import also resets an existing key's mode. An empty archive is a successful no-op. Entry names
that are empty, absolute, or contain `..` components are refused with exit 3 before anything is
written, so an archive cannot escape the storage root by name; a `./` prefix is cleaned away as
Go's `filepath.Join` would.

Synopsis: `caddy-rs storage import --config <PATH> --input <PATH>`

| Option | Description | Default |
|---|---|---|
| `-c, --config <CONFIG>` | Configuration file to load (required). | none |
| `-i, --input <INPUT>` | Tar of assets to load; `-` reads stdin (required). | none |

```sh
caddy-rs storage import --config /etc/caddy/Caddyfile --input storage.tar
caddy-rs storage import --config /etc/caddy/Caddyfile --input - < storage.tar
```

On success the command prints `Successfully imported storage`.

Exit status is 0 on success; 1 when a required flag is missing, `--config` cannot be read, adapted
or decoded, the storage module is unsupported, or the input cannot be opened; 3 when reading the
archive or storing a key fails. Usage errors exit 2.

## trust

Installs the local CA root certificate into host trust stores. The command works directly from the
data directory, so no running server is required. The CA must already exist in the data directory;
`trust` never creates it. The command plans an update for the platform store, each discovered
NSS/Firefox database and each discovered Java `cacerts` keystore.

Synopsis: `caddy-rs trust [OPTIONS]`

| Option | Description | Default |
|---|---|---|
| `--data-dir <DATA_DIR>` | Data directory containing `pki/authorities`. | server resolution (same as `pki`) |
| `--ca <CA>` | CA identifier. | `local` |
| `--config <CONFIG>` | Configuration whose `apps.pki` `install_trust` and `storage.root` settings apply. | none |
| `--adapter <ADAPTER>` | Adapter for `--config`. | inferred |
| `--dry-run` | Print the exact commands and paths without modifying any trust store. | off |

```sh
caddy-rs trust --dry-run
```

Review the printed commands, then install:

```sh
sudo caddy-rs trust
```

On Linux the platform store is updated with `update-ca-certificates`, so the command needs the
privileges of the printed commands. Stores whose tool is missing are reported with their
limitation. With `--config`, a CA configured with
`apps.pki.certificate_authorities.<id>.install_trust: false` is a no-op with a message, and the
configured `storage.root` is used as the data directory.

On Windows the platform target is the current user's Trusted Root store, installed with
`certutil -user -addstore -f Root <root.crt>` (no elevation needed; this is the store Caddy's
`truststore` also uses). Windows shows a confirmation dialog when a root is added to that store, so
the install must run in an interactive session and cannot complete from a service or a scheduled
task. An already-installed root is detected by its SHA-1 thumbprint and reported as installed
without a second prompt; only the current user's store is probed, so a root an administrator added
to the machine store still shows as `missing` and `trust` adds a user-store copy, and a root file
whose thumbprint cannot be computed (not PEM) is installed on every run. For a machine-wide store run the same command from an elevated prompt
without `-user`. NSS/Firefox databases are not discovered on Windows (Firefox there can use the
Windows store through its enterprise-roots setting); Java keystores are handled as on other
systems when `keytool` is available.

Exit status is 0 on success, including `--dry-run` and the `install_trust: false` no-op, and 1 when
no trust store could be updated or the CA does not exist.

## completion

Generates and installs shell completion scripts. The scripts are produced from this binary's clap
command tree, so every compiled subcommand and flag is covered.

```text
caddy-rs completion bash|zsh|fish|powershell   # print the script on stdout
caddy-rs completion install                    # install every detected shell
caddy-rs completion install --shell zsh        # install one shell (repeatable or comma-separated)
caddy-rs completion uninstall                  # remove files installed by this tool
caddy-rs completion uninstall --shell zsh      # remove one shell's file
caddy-rs completion status                     # show detection, target paths and state
```

`--shell` accepts `bash`, `zsh`, `fish` and `powershell` (case-insensitive) and may be repeated or
given a comma-separated list (`--shell bash,zsh`). An unknown value is a usage error that names the
accepted set. Without `--shell`, `install` covers every **detected** shell and `uninstall` visits
every known target path, so a file remains removable after the shell configuration that led to its
installation is gone. Both commands accept `--dry-run`, which prints the same `would install`,
`would update`, `already up to date`, `would remove` and `not installed` lines without creating,
updating or deleting anything.

### Install locations

`XDG_DATA_HOME` and `XDG_CONFIG_HOME` are used when set; otherwise the conventional home paths:

| Shell | Target path |
|---|---|
| bash | `${XDG_DATA_HOME:-$HOME/.local/share}/bash-completion/completions/caddy-rs` |
| zsh | `${XDG_DATA_HOME:-$HOME/.local/share}/zsh/site-functions/_caddy-rs` |
| fish | `${XDG_CONFIG_HOME:-$HOME/.config}/fish/completions/caddy-rs.fish` |
| powershell | `${XDG_CONFIG_HOME:-$HOME/.config}/powershell/Completions/caddy-rs.ps1` |

Parent directories are created as needed. The zsh default is the per-user `site-functions`
directory. Stock zsh does **not** put that directory on `$fpath` — it only adds the system
`site-functions` (for example `/usr/share/zsh/site-functions`) — so zsh completions are not loaded
until the user adds it before `compinit`, for example in `~/.zshrc`:

```zsh
fpath=("${XDG_DATA_HOME:-$HOME/.local/share}/zsh/site-functions" $fpath)
```

`completion install` never edits `~/.zshrc`. Oh My Zsh users may instead need
`~/.oh-my-zsh/completions/_caddy-rs`; the command detects `~/.oh-my-zsh` as evidence that zsh is in
use but deliberately keeps `site-functions` as the write target. PowerShell users must dot-source
the installed file from their own `$PROFILE`, for example:

```powershell
. "$HOME/.config/powershell/Completions/caddy-rs.ps1"
```

`completion install` never edits `$PROFILE`, `.bashrc`, `.zshrc` or any other shell rc file, and
`completion uninstall` never reads them either.

### Detection rules

A shell is detected when the first matching rule below applies. `status` prints the rule that
matched. A shell binary on `PATH` is **not** evidence for bash, zsh or fish: a binary without a
configuration would produce a file the shell never loads.

| Shell | Rules, in order |
|---|---|
| bash | basename of `$SHELL` is `bash`; `~/.bashrc` exists; `~/.bash_completion` exists |
| zsh | basename of `$SHELL` is `zsh`; `~/.oh-my-zsh` exists; `~/.zshrc` exists |
| fish | basename of `$SHELL` is `fish`; the fish config directory exists (`$XDG_CONFIG_HOME/fish`, else `~/.config/fish`) |
| powershell | basename of `$SHELL` is `pwsh` or `powershell`; an executable `pwsh` is on `PATH`; the PowerShell config directory exists (`$XDG_CONFIG_HOME/powershell`, else `~/.config/powershell`) |

The `pwsh`-on-`PATH` rule is the one deliberate binary exception: `pwsh` only appears after an
explicit PowerShell installation.

### Ownership marker and status states

Every installed file starts with this first line:

```text
# generated by caddy-rs completion install; safe to delete with 'caddy-rs completion uninstall'
```

`install` is idempotent: re-running over identical bytes reports `already up to date` and writes
nothing; a file whose first line is not the marker is never overwritten (exit 1, naming the path).
`install` also refuses a target path that is a symbolic link — including a dangling link, which
would otherwise cause the write to create the file at the link's destination — with exit 1 and a
message naming the link. A write goes to a temporary sibling file that is renamed over the target,
so an interrupted or failed write cannot leave a partial file that `status`/`uninstall` would later
misread as foreign.
`uninstall` removes a file only when that marker is its first line; otherwise it refuses with exit 1
and prints `refusing to remove <path>: not installed by caddy-rs`. A refused file is left untouched,
and a bare `uninstall` still removes the other owned files it finds.

`status` prints, for each of the four shells, whether it was detected and the matching rule, the
target path, and one of these states:

| State | Meaning |
|---|---|
| `not installed` | no owned file exists at the target path (a foreign file is called out in a `note:`) |
| `installed` | the file starts with the marker and its bytes equal the current generated script |
| `stale` | the file starts with the marker but differs from the current generated script, typically after a binary upgrade; re-run `install` to refresh it |

`status` exits 0 unless a target path cannot be read.

### Installer guidance

Any future installer — a distribution package, container image or desktop app — should call
`caddy-rs completion install` as the user who will use the shell instead of hard-coding one shell.
That covers every detected shell and preserves the marker/ownership contract that makes
`uninstall` safe. Running the command with elevated privileges (`sudo`, `docker exec -u root`)
installs into root's home, not the user's; run it as the target user.

Exit status is 0 on success and 1 for an operational failure (no detected shell, an unwritable
directory, refusal to overwrite or remove a non-owned file) or an unknown `--shell` value. A
`--shell` or `--dry-run` flag used with plain script generation or with `status` is also a usage
error.

## Exit codes and errors

| Code | Meaning |
|---|---|
| 0 | The command succeeded. |
| 1 | The command failed: invalid configuration, unreachable admin API, missing CA, failed trust-store update, and similar. |
| 2 | Command-line usage error: missing required argument, unknown option, or conflicting options. |
| 3 | The command started but processing failed: `storage export` could not write the archive, or `storage import` could not read it or store a key. |

Errors from the configuration model are printed as:

```text
caddy-rs: error[<code>]: <message>
```

The code is stable and machine-readable, for example:

```text
caddy-rs: error[config.invalid]: cannot adapt `./Caddyfile`: invalid configuration at `Caddyfile line 2`: unterminated quoted string before newline
caddy-rs: error[module.unknown]: `./caddy.json` is not a valid configuration: unknown HTTP handler module `nope` at `apps.http.servers.srv0.routes[0].handle[0].handler`
```

The codes include `config.invalid`, `config.unsupported`, `config.json`, `config.io`,
`listen.invalid`, `module.unknown`, `module.duplicate`, `module.key_conflict`,
`module.invalid_definition`, `not_implemented`, and the `lifecycle.*` codes.

Other failures are printed without a code:

```text
caddy-rs: error: cannot read config `./missing.json`: No such file or directory (os error 2)
caddy-rs: error: unsupported adapter `yaml`; supported adapters are caddyfile and json
```

Warnings go to standard error and do not change the exit status.

## Environment

| Variable | Read by | Effect |
|---|---|---|
| `CADDY_RS_DATA_DIR` | `run`, `pki`, `trust`, `storage` | Data directory when `--data-dir` is absent; `storage` uses it when the config sets no `storage.root`. |
| `CADDY_RS_STOCK_COMPAT` | `setup` | Stock-compatibility profile for the CLI: `1`, `true` or `yes` (case-insensitive, surrounding whitespace ignored) makes `setup` refuse as an unknown command, because stock Caddy has no `setup` subcommand. Unset or any other value means off. |
| `CF_API_TOKEN` | `setup` | Cloudflare API token used by `--cloudflare` when `--cf-api-token` is omitted; if both are absent, `setup` fails before starting the server. |
| `XDG_DATA_HOME` | `run`, `completion`, `storage` | Base for Caddy's default data directory; bash/zsh completion install location. |
| `XDG_CONFIG_HOME` | `run`, `completion` | Base for the default autosave path; fish/PowerShell completion install location. |
| `HOME` | `run`, `trust`, `completion`, `storage` | Fallback base for the autosave path; home directory for NSS/Firefox discovery in `trust`; base for completion paths and detection dot-directories. |
| `SHELL` | `completion` | Detection rule: its basename names the shell in use. |
| `CADDY_RS_TRUST_PREFIX` | `trust` | Prefix for platform trust-store paths, default `/`. Intended for tests and containers. |
| `JAVA_HOME` | `trust` | Java installation whose keystore is discovered. |
| `PATH` | `trust`, `completion` | Locates the tools used to update trust stores; finds an executable `pwsh` for PowerShell detection. |
| `LISTEN_PID`, `LISTEN_FDS`, `LISTEN_FDNAMES` | `run` | systemd socket activation; `respond` deliberately ignores them. |

The configuration's `storage.root` also sets the data directory for `run`, and for `trust` and
`storage export`/`storage import` when `--config` is given.
