# One plugin's marketplace review, round by round

Omaprox (a Proxmox dashboard with SSH and RDP consoles) went through four
review rounds by HANCORE-linux on `omacom/omarchy-plugin-marketplace#16482`.
They covered 0.3.3 to 0.3.6, raised nine Medium findings in all, and ended
with 0.3.7 approved on 2026-12-05.

Each finding below gives:
- HANCORE's words, verbatim;
- what was really wrong;
- how it was reproduced;
- the fix that was accepted;
- the rule to apply to any plugin.

Read this next to `maintainer-findings.md` (what he raises across all plugins)
and `omaprox-findings.md` (what the self-audits found).

## What the rounds teach about the process

- **Each round goes deeper into the same feature.** RDP alone took four rounds:
  - no verification;
  - a saved password used before the certificate was confirmed;
  - other trust sources besides the pin;
  - the system-wide policy, and a login never proven.

  Fixing one layer exposes the next. Before replying, ask what else could
  still accept, read or send the thing you just protected.
- **He reads the fix, not the reply.** A reply that describes code the commit
  doesn't contain is caught (see #3263 in `maintainer-findings.md`). Link exact
  lines at the commit the request points at.
- **Reproduce before fixing.** Every finding here was confirmed by
  experiment first. The experiments found the real mechanism, and twice they
  found that the obvious fix was itself broken (see the tool traps below).
- **Approval can be silent.** 0.3.7 got `approved-and-verified` with no
  comment, and publication followed automatically
  (`marketplace-process.md`).

---

## Round 1, 0.3.3 (`619f17b`): two Mediums

> Proxmox requests can transmit credentials without verifying the server’s
> identity, and certificate verification is disabled by default.

- **What it was:** a `verifyTls` setting, off by default, became curl
  `insecure`.
- **Fix (0.3.4):** the setting is removed. A stock Proxmox is verified against
  its own cluster CA (`/etc/pve/pve-root-ca.pem`, copied next to the token
  file). Until the CA is there, the panel shows the copy command instead of
  connecting unverified.
- **Rule:** there's no "insecure" option at all. Support self-signed servers
  through an explicit CA or a pin.

> RDP connections pass saved credentials with certificate verification
> disabled.

- **What it was:** `xfreerdp3 /cert:ignore`.
- **Fix (0.3.4):** trust on first use with `/cert:tofu,deny`.
  Round 2 found this still wasn't enough.

## Round 2, 0.3.4 (`e5fe6df`): two Mediums

> An explicitly configured HTTP endpoint still receives the API token, and curl
> still loads its default user configuration.

- **What it was:** an `http://` host was accepted. Separately, `curl -K -`
  still read `~/.curlrc`, where a line like `insecure` turns verification back
  off. Reproduced with a curlrc that contained `insecure`.
- **Fix (0.3.5):**
  - the host must be plainly HTTPS (`Api.hostError`);
  - `proto = "=https"` is set inside curl as well;
  - `curl -q` skips the user's config. It must be the very first argument.
- **Rule:** every authenticated client ignores user-level configuration and
  pins the protocol.

> An existing saved password can be sent on the first upgraded connection
> before the RDP peer is independently verified.

- **What it was:** trust on first use accepted the first certificate silently,
  and a password saved by an older version went out on that same connection.
- **Fix (0.3.5):**
  - a fingerprint probe runs with placeholder credentials, so nothing real is
    sent;
  - the user explicitly confirms the fingerprint, with a PowerShell line that
    shows the same value on the Windows side;
  - after that, the pin is enforced with
    `/cert:fingerprint:sha256:<pin>,deny`;
  - a saved password is never read for an address that has no pin.
- **Rule:** a stored secret is released only to a peer the user has
  confirmed. An upgrade must not grandfather in old trust.

## Round 3, 0.3.5 (`d2cba35`): two Mediums

> FreeRDP can still accept a different certificate through configured CA or
> certificate-store trust, bypassing Omaprox's promised per-address pin.

- **What it was:** FreeRDP checks the chain and its own stores *before* the
  fingerprint list. Four sources were each measured accepting a certificate
  the pin didn't match, against FreeRDP's sample server:
  - the system CA file;
  - the system CA folder;
  - `$XDG_CONFIG_HOME/freerdp/certs`;
  - the known-hosts store in `$XDG_CONFIG_HOME/freerdp/server`.
- **Fix (0.3.6):** FreeRDP runs in an isolated home
  (`XDG_CONFIG_HOME=~/.config/omaprox/freerdp`), with those stores emptied
  before each launch. `SSL_CERT_FILE` and `SSL_CERT_DIR` point at an empty
  file and folder. `/cert:…,name:omaprox-pinned` keeps a separate
  known-hosts name.
- **Rule:** pinning in a client you didn't write is only as strong as every
  *other* way that client can accept. List them by measurement, not from the
  documentation.

> The quoting does not preserve the data/code boundary when a supported
> template places the placeholder inside its own shell quotes.

- **What it was:** user-editable console templates (`ssh … pct enter {vmid}`)
  went through `bash -c` with every value single-quoted. Inside the template's
  own `"…"` or `'…'`, that quoting no longer separates data from code.
- **First fix, rejected by our own code review:** positional parameters
  (`"$1"`). They broke real templates.
- **Fix (0.3.6):** two parts.
  - **Quoting by context:** each value is quoted for where it sits. Bare
    values get single quotes, values inside double quotes get `\ " $ \``
    escaped, and values inside single quotes get `'\''`.
  - **Plain values only:** every value the cluster supplies (vmid, guest and
    node names, addresses) must match a plain grammar before any launch, or
    the launch is refused.

  The default consoles use argv arrays and no template at all.
- **Rule:** if you must template shell, quote for the context and also
  restrict the input's grammar. Either one alone has failed.
- **Also measured:** `uwsm-app` substitutes `${VAR}` and `$$` and drops `$(…`
  words in argv before the terminal sees them. The plain-value rule makes this
  moot.

## Round 4, 0.3.6 (`e0d8975`): three Mediums

> FreeRDP can accept a certificate through system-wide policy after an
> Omaprox pin mismatch. Enforce the confirmed pin before handing over saved
> credentials and stop if trust cleanup fails.

- **What it was:** `/etc/FreeRDP/certificates.json` is read before any user
  configuration. `"ignore": true`, or a listed hash, accepts a certificate
  whatever the pin says. `settings-defaults-client.json` can set
  `IgnoreCertificate`.
- **Finding the path:** it's compiled in, so no environment variable moves
  it. It was found by asking FreeRDP itself, with a 10-line C program calling
  `freerdp_GetConfigFilePath(TRUE, "certificates.json")`. Every file FreeRDP
  opens was then listed with an `LD_PRELOAD` shim logging `open`/`fopen`,
  because there was no strace.
- **Reproduced:** the same wrong certificate was refused without the file and
  accepted with `{"ignore": true}`.
- **Fix (0.3.7):**
  - refuse to start FreeRDP, or read a saved password, while either file
    exists, and say which;
  - also remove the per-user `certificates.json` and
    `settings-defaults-client.json` from the isolated home;
  - after `rm`, **check** every trust path is gone, and stop if one isn't.
- **Rule:** a client's system-wide policy outranks your arguments. If you
  can't override it, detect it and refuse. Cleanup that "should" succeed must
  be verified.

> The RDP client retains an unbounded log even after its path is removed.

- **What it was:** `xfreerdp3 >log` kept writing to the unlinked file in
  `$XDG_RUNTIME_DIR` (which is RAM) for the whole session.
- **Fix (0.3.7):** the output goes through a byte-exact streaming cap, then a
  drain: `dd bs=1 count=65536 >log; exec cat >/dev/null`. The file stops at
  64 KiB, and FreeRDP never blocks or gets SIGPIPE.
- **Rule:** cap a long-running child's output while it runs, not when you
  read it. See the tool traps: the obvious caps are wrong.

> The launcher can report success and save credentials without confirming
> authentication.

- **What it was:** "still connected after six seconds" was taken as a
  successful login.
- **Measured** against `freerdp-shadow-cli3`, which does NLA against a SAM
  file made with `winpr-hash3`:
  - right password: walked every state to `CONNECTION_STATE_ACTIVE`;
  - wrong password: stopped in `CONNECTION_STATE_NLA` with
    `ERRCONNECT_LOGON_FAILURE`.
- **Fix (0.3.7):** run FreeRDP with `WLOG_FILTER=com.freerdp.core.rdp:DEBUG`.
  It logs the states and never the password; the username appears only in
  FreeRDP's own Kerberos errors.
  - `CONNECTION_STATE_NLA --> CONNECTION_STATE_MCS_CREATE_REQUEST` is the
    only success, and only then is the password saved.
  - `NEGO --> MCS_CREATE_REQUEST` means a machine without NLA: it connects,
    but nothing is saved.
  - No verdict within 30 seconds, or FreeRDP ending without one, also saves
    nothing.
- **Rule:** save a credential only on a positive, protocol-level
  confirmation. Never treat the absence of a failure as success.

> Startup reads the credential, CA and console-store files without a byte
> cap. Bound those reads and use a metadata check where only file presence is
> needed.

- **What it was:** Quickshell `FileView` reads a whole file.
- **Fix (0.3.7):**
  - one `stat -L --printf` of all four files every three seconds;
  - a changed file is read with `timeout 2 head -c N+1`: 4 KiB for the token,
    64 KiB for a store;
  - anything larger, a FIFO, or anything else that isn't a regular file is
    reported and not read;
  - the CA is never read, only checked to be a non-empty regular file,
    because curl reads it itself.

  Polling also removed `FileView`'s watcher blind spots: a file whose parent
  directory didn't exist yet, and editors that save by renaming.
- **Rule:** read local files capped and with a timeout. If you only need to
  know a file exists, don't open it.

---

## Found by our own pass before submitting 0.4.0 (power actions)

These are the plugin's first write requests, checked against the rules above
before HANCORE saw them:
- **Session binding.** A new host or token used to reset the permissions
  only. An action in flight would have polled its task on the *new* host with
  the *new* token. Now a session counter moves on with every change, and each
  power answer (the action, its task and the permissions) checks it. Measured
  in a VM: once the change was noticed, no task request went out under either
  token.
- **Server-supplied ids in request paths.** The UPID a power `POST` returns
  goes into the next URL, so it's validated as Proxmox's UPID shape for the
  node the action went to.
- **Cluster names in paths.** A power URL's node must be a plain name. Encoding
  alone leaves `..`, which curl collapses.

---

## Tool traps, measured

Each of these broke a fix that looked right.

- **GNU `head -c N` holds what it has read until a whole block arrives** (it
  uses full reads). A verdict line sat unseen while FreeRDP was quiet, and the
  stand-in test took 5.2 s instead of 0.3 s.
- **`dd bs=4096 count=N iflag=count_bytes` counts every short read as a
  block.** FreeRDP writes one line per `write`, so a 64 KiB count ran out
  after 16 lines and dropped the verdict, three runs out of four. Use
  `dd bs=1 count=N`: it's exact and immediate. A test that writes many short
  lines before the verdict catches this.
- **FreeRDP 3.33 ends itself with SIGTERM (exit 143) after refusing a
  certificate,** and output still in flight can be lost. Wait briefly once it's
  gone, then check every verdict pattern again.
- **A background job in a non-interactive bash gets `/dev/null` as stdin.**
  Give `xfreerdp3 /args-from:stdin &` its input explicitly (`<&3`). A wrapper
  shell that `wait`s must put its own stdio on `/dev/null`, or it keeps the
  caller's terminal or pipe open.
- **`wl-copy` stays running to serve the clipboard.** Redirect its output, or
  an SSH command never returns.
- **Qt prints its locale warning on stdout** when `LANG` is unset over SSH, and
  that breaks JSON from `omarchy-shell … diagnose`.
- **`pkill -f` matches its own command line** when the pattern appears in it,
  and kills the calling shell. Use `pgrep -x`, or a pid file.
- **The marketplace bot prints commits shortened (`d3118e4…`).** Match the
  short form when waiting for its reports.
- **`stat %F` is translated.** Found by a user on a French system a week after
  0.3.7 was approved, not by review: the token file was "not a regular file"
  because `stat` printed "fichier". It broke for every non-English language,
  and `LANGUAGE` alone triggered it. The fix (0.3.8, contributed) is
  `env LC_ALL=C stat …`. The first test only reproduced it with a French
  locale installed, so it passed on CI either way. The second sets
  `LANGUAGE=fr` and skips where no catalogue translates.
