# What the marketplace maintainer actually raises

Collected 2026-12-04 from HANCORE-linux's comments on 950 issues in
`omacom/omarchy-plugin-marketplace` that match Omaprox-like keywords (rdp,
proxmox, xfreerdp, ssh, sshpass, StrictHostKeyChecking, kubectl, insecure,
secret-tool, RichText, IpcHandler, and others):
- 2,660 comments in total;
- 441 blocking-style comments, on 341 issues, sorted by theme below.

Quotes are verbatim; `…` marks an elision. `#n` is the marketplace issue
number. Each theme ends with the fix that was **accepted**, quoted from the
comment that cleared it, and where the theme lands in Omaprox.

Omaprox's own review (#16482, four rounds, nine Medium findings, approved as
0.3.7 on 2026-12-05) is told round by round in `omaprox-review-rounds.md`.
Its findings are cited under the themes below as "#16482".

## How the reviews read

- **They review source, not behaviour.** Comments open "Reviewed <sha>; all 25
  repository files were inspected" and cite exact `file:line` ranges.
- **Anything not plainly impossible counts.** "Medium, conditional" findings
  (true only on some Qt builds or umasks) still block.
- **Each round looks again.** A re-review can raise new things in unchanged
  files. Expect 2–5 rounds for a plugin that spawns processes or holds
  credentials.
- **A claimed fix must be in the target commit.** "the claimed verified-TLS fix
  is not present as described" (#3263) blocked a plugin whose reply described
  code the commit didn't contain.
- **Existing safe patterns get pointed to.** "your own `oma-kasm` plugin already
  does it the right way" (#3263). Citing an accepted pattern in a reply helps.

---

## 1. Work in the shell without a bound (time, kill, cleanup)

> "…waits for controller processes without a wall-clock watchdog." (#12239)
>
> "Please add curl connect/overall timeouts plus bounded TERM-to-KILL cleanup" (#2452)

**Accepted fix:** "Runtime process signalling verifies PID start time before
TERM/KILL escalation; no blocking finding." (#3007)

**Rule:** every `Process` has a deadline, a kill path, and a reason it can't
outlive the panel. A helper that waits for input or a lock needs its own
timeout.

**Omaprox:** curl has `max-time`. `Service.qml` has a request watchdog, and
`omaprox-rdp` kills the hung FreeRDP probe. Re-check this for every new
`Process` (power `taskReq`, `permReq`).

## 2. Unbounded data in the shared shell

This is the most frequent class after timeouts, and it has four forms.

**a. Responses and subprocess output.**

> "…only truncates stdout/stderr after the child exits. The full output is
> therefore accumulated in memory first" (#6449)

Cap in the transfer (`max-filesize`) **and** on the way in (`head -c`).
`StdioCollector` buffers everything it is given.

**b. Collections: cap before you sort or keep.**

> "The backend still materializes and sorts every server-supplied member before
> applying the cap, so a response within the transport limit can consume
> substantial memory and delay polling." (#16458, ProxView: Proxmox)
>
> "Please enforce the total limit before retaining any member" (#16458)
>
> "…call sorted() on the complete rglob/glob result before incrementing
> MAX_SOURCE_FILES." (#8633)

A byte cap on the response isn't accepted as the bound on items: 8 MiB of JSON
is still tens of thousands of objects. Count while parsing and stop retaining
at the limit. If you need "the lowest N", keep a bounded selection, not a full
sort.

**c. Clipboard into editable fields (Qt 6.12 + Wayland).** This is raised on
almost every plugin with a `TextField` since #13587.

> "…keeps native writable login/search fields instantiated when their rows or
> panel are hidden." (#14287)
>
> "…native editable fields use synchronous paste reception without an aggregate
> byte/time budget. A hostile Wayland clipboard owner can stall or exhaust the
> shared shell during explicit paste." (#14259)
>
> "The native editor can still receive a primary-selection release outside the
> bounded helper." (#14850)

**Accepted fixes** (#14259, #14850):
- "closed/hidden fields are now read-only";
- "The read-only fields and bounded clipboard handling are confirmed";
- "The setup field now routes paste through bounded handling."

**The pattern:**
- the field is `readOnly` whenever it isn't being typed into, and isn't
  instantiated when hidden (a `Loader`);
- paste (Ctrl+V, Shift+Insert, the context menu, middle-click / primary
  selection) is intercepted and routed through a helper such as
  `wl-paste --no-newline | head -c N`, under a time limit;
- the context menu is removed.

Builds carrying Qt's upstream clipboard-availability fix are excluded from the
*automatic*-read part, but explicit paste still needs the bound.

**d. Server-supplied identifiers reaching Qt as URLs.**

> "Server-supplied cover-art IDs can reach Qt as local file URLs. Treat server
> IDs as opaque identifiers" (#14287)

**Omaprox:**
- **a.** Already capped twice.
- **b.** Fixed on `review-fixes` (`4d2a448`): `Model.lowest` caps while
  reading. See `omaprox-findings.md`, Finding 7.
- **c.** Fixed on `review-fixes` (`db60638`): the filter is a key-fed line,
  not a text field, and paste is bounded. See Finding 6.
- **d.** Not applicable, because Omaprox loads no images from the server.

**Raised on Omaprox in #16482, round 4, and fixed in 0.3.7:** two more forms
of this theme.

> "The RDP client retains an unbounded log even after its path is removed."
>
> "Startup reads the credential, CA and console-store files without a byte
> cap. Bound those reads and use a metadata check where only file presence is
> needed."

- **Child logs:** capped while the child runs, with `dd bs=1 count=N` and
  then `cat >/dev/null`. Not `head -c`, and not `dd` with a block size: see the
  tool traps in `omaprox-review-rounds.md`.
- **Local files:** one `stat` poll, capped reads with a timeout, and the CA is
  never opened.

## 3. Predictable paths, symlinks, and when permissions are applied

> "…when `XDG_RUNTIME_DIR` is absent—which is common in noninteractive SSH
> sessions—it uses the shared predictable directory `/tmp/fleet-shepherd`."
> (#2880)
>
> "An existing symlink there makes an ordinary window-open event truncate its
> target, potentially destroying an unrelated user file" (#9165)
>
> "…still tightens config-file permissions after saving reusable credentials.
> Under a permissive umask and traversable config directory, another local
> account can read the file before chmod completes." (#14287)

**Accepted fixes:**
- "Create and verify a user-owned, non-symlink mode-0700 state directory,
  atomically create every state file as mode 0600" (#7527);
- "the new `mkstemp` write closes the reported temporary-file disclosure and
  symlink path" (#8633);
- "the root directory fix uses descriptor-based checks and fchmod" (#11998).

**Rule:**
- Never fall back to `/tmp`. Refuse to run instead.
- Create the directory with `umask 077` and verify owner, type and mode.
- Write with `mktemp` in the same directory, then `mv`.
- Never write first and `chmod` afterwards.

**Omaprox:**
- Stores are rewritten with `mktemp` next to the file, then `mv`.
- The helpers' scratch files (`omaprox-rdp` log, args, pid; `omaprox-ssh` probe
  error) use `mktemp "${XDG_RUNTIME_DIR:-/tmp}/…"`. That is random-named,
  `O_EXCL` and 0600, so safe in practice, but it's the `/tmp` fallback pattern
  HANCORE dislikes. See Finding 10.

## 4. Secrets in argv, including the indirect routes

> "`/proc/<pid>/cmdline` is world-readable on Linux, so while that process
> runs every user on the machine can read those credentials" (#3263)
>
> "…puts it into the FreeRDP process arguments as `/p:<password>`; this can
> expose the credential to local process-list observers, even if the client
> later masks arguments." (#9748)
>
> "Using `$1` prevents shell injection, but it does not keep the secret out of
> argv." (#6759)
>
> "…RDP password Copy passes the credential to `wl-copy` in [process
> arguments]" (#13080)
>
> "…passes saved and SSH-fetched credentials in jq process arguments" (#16221)

**Accepted fixes:**
- "RDP credentials are sent to FreeRDP through a file descriptor rather than
  argv" (#9008);
- "Passwords stay in the keyring and private input pipe" (#8809);
- "RDP credentials travel through stdin" (#11998).

**Rule:** a secret never appears in any process's argv. That includes an
intermediate `bash -c '…' _ "$secret"`, `jq --arg`, `wl-copy <text>`,
`sshpass -p`, `/p:`, `curl -H` and `-u`. Use stdin, an fd, or a 0600 file
unlinked once opened.

**Omaprox:**
- The token goes through `curl -K -` on stdin.
- The RDP password is read with `/args-from:stdin`.
- The clipboard text goes to `wl-copy` on stdin.
- Keep checking every new helper against this list.

## 5. Secrets at rest, and which credential goes where

> "…editing a keyring-backed service from server A to differently authorized B
> replaces its key before saving the new URL…" (#15675)
>
> "…can reuse a previous session after credentials are changed or removed
> because the cached session is keyed independently of the current
> credentials." (#16221)
>
> "Sign-out leaves authenticated requests in the queue, where they can still
> run with the previous token." (#14603)

**Accepted fix:** "saving switches configuration only after the new key is
stored" (#15675).

**Rule:**
- Bind each in-flight request and each cached session to the host and
  credential that started it.
- When either changes, discard the results that arrive afterwards.
- Never send credential A to host B while switching.

**Omaprox:** 0.4.0 binds every power answer (the action, its task polling and
the permissions) to a session that a host change, a token change or a
rejected token moves on. A running action then stops being watched. Measured
in a VM: no task request went out under either token once the change was
noticed. The read-only requests (`pveReq`, `configReq`) still only check the
selected key.

## 5b. Prove the login before keeping the credential

Raised on Omaprox in #16482 (round 4), and the reason the RDP fix took two
rounds:

> "The launcher can report success and save credentials without confirming
> authentication." (#16482)
>
> "An existing saved password can be sent on the first upgraded connection
> before the RDP peer is independently verified." (#16482)

**Accepted fix:** 0.3.7 was approved with these changes.
- **Confirmation:** a password is saved only when FreeRDP's own connection
  states show NLA accepted it
  (`CONNECTION_STATE_NLA --> CONNECTION_STATE_MCS_CREATE_REQUEST`, logged with
  `WLOG_FILTER=com.freerdp.core.rdp:DEBUG`).
- **Never read early:** a saved password is never read for an address whose
  certificate the user hasn't confirmed.

**Rule:**
- "Still connected after a few seconds" or "no error seen" is not success.
- Keep a credential only on a positive, protocol-level confirmation.
- Release a stored one only to a peer the user confirmed.

## 6. TLS: verify by default, no fallback, constrain the origin

> "Please use normal certificate and hostname verification by default and
> support self-signed Proxmox installations through an explicit trusted CA or
> certificate/public-key fingerprint pin." (#5165, Proxmox)
>
> "…any certificate-verification failure automatically retries the same request
> through that unverified context" (#3263)
>
> "Require HTTPS whenever a credential is present; if local development must
> support HTTP, restrict it to validated loopback literals only." (#3264)
>
> "…the helper still inherits the user’s curl configuration. Inherited settings
> can override certificate verification or allow redirects to carry the session
> header beyond the saved origin." (#14850)
>
> "…the documented CLI derives its pin and displayed fingerprint from separate
> TLS connections" (#15675)

**Accepted fix:** "fingerprint and pin use one certificate connection" (#15675).

**Rule:**
- No `-k`, `CERT_NONE` or `/cert:ignore`, and no "insecure" setting.
- Never retry without verification after a verification failure.
- `curl -q` stops `~/.curlrc` loading.
- Only `https` when a credential is sent.
- Don't follow redirects, or confirm the final origin.
- The fingerprint shown to the user must be the one pinned.

**Raised on Omaprox in #16482:** every round touched this theme.

> "Proxmox requests can transmit credentials without verifying the server’s
> identity" (#16482, round 1)
>
> "An explicitly configured HTTP endpoint still receives the API token, and
> curl still loads its default user configuration." (#16482, round 2)
>
> "FreeRDP can still accept a different certificate through configured CA or
> certificate-store trust, bypassing Omaprox's promised per-address pin"
> (#16482, round 3)
>
> "FreeRDP can accept a certificate through system-wide policy after an
> Omaprox pin mismatch. … stop if trust cleanup fails." (#16482, round 4)

**Omaprox:**
- **Proxmox API:** `curl -q`, `proto = "=https"`, `cacert` and no
  `insecure`, since 0.3.4/0.3.5.
- **RDP:** pinned, inside an isolated FreeRDP home.
  - The CA variables point at an empty file and folder.
  - FreeRDP's own stores and the home's `certificates.json` and
    `settings-defaults-client.json` are removed before each launch, and the
    removal is checked.
  - Nothing starts while `/etc/FreeRDP/certificates.json` or
    `settings-defaults-client.json` exists (0.3.7).
- **Probe:** its fingerprint is the pin that gets written.

## 7. SSH host keys and probes

> "…forces `StrictHostKeyChecking=accept-new`, overriding stricter SSH
> configuration and sending the entered password without a separate decision
> about an unknown server key." (#13059)
>
> "…opening the panel automatically probes every saved host … with
> `StrictHostKeyChecking=accept-new` … adding previously unknown keys to
> known_hosts without confirmation." (#11652)

**Accepted fix:** "The automatic SSH probe now enforces strict host-key checking
and disables agent, X11, and port forwarding for the target." (#11652)

**Rule:**
- No `accept-new` and no `StrictHostKeyChecking=no`.
- An unknown key needs an explicit user decision.
- Every non-interactive probe sets `ForwardAgent=no`, `ForwardX11=no` and
  `ClearAllForwardings=yes`.

**Omaprox:**
- Strict checking with an explicit confirmation step, since 0.3.5.
- **Open, low:** the probes in `omaprox-ssh` don't disable forwarding. See
  Finding 8.

## 8. Rendering remote text

> "`Panel.qml`, `BarWidget.qml` and `SettingsView.qml` set `textFormat`
> nowhere, so the default `Text.AutoText` applies." (#3264)
>
> "…a sender can supply an `<img>` URL and cause [Qt to load it over the
> network]" (#9476)

**Accepted fix:** "pins all `Text` surfaces in `Panel.qml` to `Text.PlainText`"
(#3478).

HANCORE praised a CI check: "**The AutoText class is enforced in CI, not left
to review.** `tests/check-plaintext.awk` fails the build unless every `Text`
block declares `textFormat: Text.PlainText`" (#3763).

**Omaprox:**
- Every `Text` is plain.
- The audit also covered Omarchy's own `PanelActionButton` and tooltips.
- Consider adding the CI check to `npm run check`.

## 9. Local IPC, sockets and process control

> "Another local user can pre-bind it and receive account input sent through the
> IPC client; this needs to be fixed before listing." (#9049, a `/tmp` socket
> fallback)
>
> "Please use Quickshell's direct Hyprland IPC/dispatch API … or a trusted
> absolute executable with argv-based execution and fail-closed resolution."
> (#6340)

**Rule:**
- `IpcHandler` methods are a public local API.
- Never expose mutations: Omaprox keeps power actions out of IPC.
- Sockets go in `$XDG_RUNTIME_DIR`, with an owner check.

## 10. Installers, uninstallers, and other people's files

> "…unconditionally installs over `~/.local/bin/upssh` … If the user already has
> an unrelated command there, installation destroys it" (#8598)
>
> "…discard all subsequent lines of `omarchy-menu.jsonc` when an existing upSSH
> opening marker has no closing marker" (#8598)

**Accepted fix:** "The revised uninstaller requires a valid plugin ownership
marker plus an exact checksum record before stopping the service or removing
managed files; missing or altered state leaves them untouched." (#9028)

**Omaprox:** not applicable, because nothing is installed outside the plugin
folder. Keep the README promise "no hooks, no sudo, no files elsewhere".

## 11. Sharing local state with the remote (clipboard, agents, drives)

> "…opens Gliff bookmarks with clipboard sharing enabled and no separate
> disclosure or choice." (#16634, Uplink)
>
> "Disable sharing by default and let the user opt in per bookmark." (#16634)

Later rounds of #16634 also required:
- clearing the opt-in when the endpoint changes, on import, and when
  `~/.ssh/config` resolves to a different host;
- keeping the grant out of exports.

**Omaprox:**
- FreeRDP's defaults decide clipboard, drive and device redirection.
- If redirection options are ever added, make them per-guest opt-in, bound to
  the pinned fingerprint.

## 12. Destructive actions

Never raised as a blocker for Omaprox-like plugins when done this way:

> "…the actual privileged path is the fixed, user-initiated `omarchy-windows-vm
> stop` command after the panel's two-click confirmation." (#9008)

**Omaprox 0.4.0:**
- Shut down, reboot and suspend ask once.
- Power actions are never available through IPC.
- Proxmox enforces `VM.PowerMgmt` on every request.

## 13. Supply chain

> "…downloads SVGs from jsDelivr GitHub URLs that omit an `@<commit>` revision,
> then persists the returned bytes for QML rendering" (#3263)
>
> "…downloads its build root filesystem over unauthenticated HTTP and executes
> it without a checksum or signature check." (#10678)

**Rule:**
- Vendor assets, or pin full 40-character commits.
- Verify downloads by signature or checksum.
- Never run unverified downloaded code.

**Omaprox:** no downloads at runtime. `dev/` dependencies are pinned and dev-only.

## Raised in older reviews, not lately: executables resolved through `PATH`

> "…resolves `secret-tool` and `rclone` through the inherited `PATH`, then
> sends the OAuth token to those executables" (#6930)

This blocked plugins around #6229–#6930 and hasn't appeared in a blocking
comment since. It may come back. Omaprox runs `curl`, `ssh`, `xfreerdp3`,
`secret-tool` and `wl-copy` by bare name (Finding 9).
