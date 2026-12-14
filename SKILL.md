---
name: omarchy-plugin-security
description: >
  Security review and secure authoring of Omarchy 4 (Quattro) Quickshell bar plugins.
  Use when writing, reviewing, or auditing a plugin under ~/.config/omarchy/plugins/,
  its Panel.qml / Service.qml / Api.js, or its bin/ helper scripts — and before
  submitting one to the omarchy-plugin-marketplace. Triggers: plugin security,
  plugin audit, Quickshell plugin review, execDetached, Quickshell.execDetached,
  shellQuote, IpcHandler, secrets in a plugin, API token in shell.json, secret-tool
  in a plugin, guest/remote data rendered in QML, plugin argv injection, marketplace
  submission review, marketplace review, security-review-required, needs-fixes,
  HANCORE-linux findings, approved-and-verified, verify request. Covers plugins
  that shell out, hold credentials, or display data fetched from a network
  service, and what the marketplace maintainer requires before listing them.
---

# Omarchy plugin security

An Omarchy plugin is **unsandboxed code inside the shell process**. It runs with
the user's full permissions, in the same process that draws their entire desktop.
There is no privilege boundary between a plugin and the user's session, so the
usual "it's just a widget" calibration is wrong twice over:

- **Blast radius is the whole desktop.** A plugin that leaks memory, blocks, or
  crashes takes the bar, the menu, and every panel with it — not just its own
  widget.
- **The plugin is a confused deputy.** It holds the user's credentials and can
  spawn processes as them, while displaying and acting on data from a service
  that the user does not necessarily control.

The threat model that actually matters follows from the second point, and it is
the one most plugin authors skip:

> **Anything the remote service reports is attacker-controlled input.** A
> hostname, a VM name, a container label, a version string, a JSON field — none
> of it is validated by the service, and any of it may be chosen by whoever
> compromised one machine on the network.

Everything below is a consequence of that sentence.

`references/omaprox-findings.md` holds the worked case studies these rules were
derived from — real vulnerabilities found in a real plugin, with the reasoning
and the fix for each. Read it when you want the *why* behind a rule, or a
concrete template for writing up a finding.

Three more references cover the marketplace itself:
- **`references/marketplace-process.md`:**
  - how review works: the bot reports, exact-SHA binding, labels, how to
    retarget, the 7-day closing rule;
  - every validator rule id;
  - the security baseline's findings and capabilities.
- **`references/maintainer-findings.md`:** what HANCORE-linux, the maintainer
  who approves listings, raises across about 950 reviews, grouped by theme. It
  gives verbatim quotes, issue numbers and the fix that was accepted.
- **`references/approved-relatives.md`:** Proxmox, RDP and SSH plugins, how
  their reviews went, and why an old approval isn't a standard to copy.
- **`references/omaprox-review-rounds.md`:** one plugin's four review rounds,
  with nine findings. It gives his words, the reproduction, the accepted fix
  and the general rule for each. It also lists measured tool traps
  (`head -c`, `dd`, FreeRDP's self-SIGTERM) that broke fixes which looked
  right.

Read the last three before submitting or replying to a review.

---

## Review order

Work outside-in. Each stage assumes the one before it held.

1. **Where does remote data enter?** — every field read off an API response.
2. **Where does it leave the process?** — argv, shell strings, files, keyring
   lookups, URLs, rendered text.
3. **What is held in memory, and is it bounded?**
4. **Where do secrets live at rest and in flight?**
5. **What can a *local* process reach?** — IPC handlers, world-readable state.

---

## 1. Data crossing into a shell

This is where the severe bugs are. Command execution in a bar widget is not
theoretical; it has shipped.

### Prefer argv arrays; never build shell strings from remote data

`Quickshell.execDetached([...])` with an **array** does not involve a shell, and
is the safe default. The moment a command becomes a single string — or an array
whose first element is `bash -c` — every element of the remote data in it is
code.

```qml
// GOOD — array form, no shell, no quoting problem to get wrong
Quickshell.execDetached([helper, "--vmid", String(guest.vmid), "--", address])

// DANGEROUS — one string; `address` is now shell source
Quickshell.execDetached(["bash", "-c", "helper " + address])
```

When a shell genuinely is required (a user-supplied command template, a pipeline
you need `pipefail` for), then:

- Quote **every** interpolated value with a `shellQuote` that wraps in single
  quotes and escapes embedded ones: `"'" + String(v).replace(/'/g, "'\\''") + "'"`.
- Keep the command *text* a constant with nothing interpolated into it, and pass
  variable data as positional arguments (`bash -c 'script' _ "$1" "$2"`).
- Never quote a value and then let something downstream re-parse the result.
  Quoting protects one level of parsing only.

### Terminate option lists with `--`, on both sides

A positional argument that begins with `-` is parsed as an option by any
hand-rolled `while [[ $1 == --* ]]` loop. If that positional is remote data, the
attacker chooses which option your script thinks it received, and the argument
after it becomes that option's *value*.

Emit the terminator from the caller **and** honour it in the script:

```qml
Quickshell.execDetached([helper, "--vmid", String(vmid), "--", address, name])
```

```bash
while [[ ${1:-} == --* ]]; do
  case $1 in
    --) shift; break ;;                       # everything after this is data
    --vmid)
      [[ $# -ge 2 ]] || { echo "--vmid needs a value" >&2; exit 2; }
      VMID=$2; shift 2 ;;
    *) break ;;
  esac
done
```

Also require a value explicitly (`[[ $# -ge 2 ]]`). `${2:-}` silently accepts a
missing one and shifts past the end.

### Validate identifiers against their real grammar, at the boundary

If a value is documented as an integer, enforce that it is an integer — at entry,
before it reaches anything that interprets text:

```bash
if [[ -n $VMID && ! $VMID =~ ^[0-9]+$ ]]; then
  echo "refusing a non-numeric id" >&2; exit 2
fi
```

This is cheap, and it is the check that survives a mistake in the two rules
above.

### Never interpolate untrusted text into a `sed`/`awk`/regex program

Building a script out of data makes the data code. `sed` is especially sharp:
`/` closes an `s///`, and **GNU sed's `e` flag executes the result in a shell**.

```bash
# DANGEROUS — $KEY is spliced into a sed program
sed -n "s/^${KEY} *= *//p" "$file"

# SAFE — awk -v passes the key as a string variable, compared literally
awk -v k="$KEY" '
  { eq = index($0, "=")
    if (eq == 0) next
    key = substr($0, 1, eq - 1); val = substr($0, eq + 1)
    gsub(/^[ \t]+|[ \t]+$/, "", key); sub(/^[ \t]+/, "", val)
    if (key == k) out = val }
  END { if (out != "") print out }' "$file"
```

The same applies to `grep -E "$PATTERN"`. Use `grep -F -- "$LITERAL"` when you
mean a literal, and prefer `awk -v` when you mean a field comparison.

### Parse only output that is never translated

A tool's human-readable output is in the user's language. GNU coreutils,
util-linux, grep, sed, bash and libsecret all ship translations, and GNU gettext
honours `LANGUAGE` under any locale but C, so even an English locale can return
translated text. `stat --printf=%F` says "fichier", "Datei" or "fitxer
ordinari", and a plugin matching "regular file" breaks for every non-English
user (Omaprox 0.3.7: measured broken in all 46 languages coreutils is
translated into).

- Run any tool whose output you parse as `env LC_ALL=C tool …`. In the C
  locale, gettext ignores `LANGUAGE` as well.
- Or read a field that is never translated: `stat %f` (raw mode bits) instead
  of `%F`, exit codes instead of messages.
- Keep the user's language for what they read themselves, such as SSH or
  FreeRDP prompts in a terminal. Only what the plugin parses needs C.
- Test it with `LANGUAGE=fr` (or another language) rather than a translated
  locale, which CI rarely has. Skip with a reason where nothing is translated,
  rather than passing on nothing.

---

## 2. Data crossing into files, keyrings, and URLs

### Reject delimiters before writing to a flat store

A `key = value` file has newline as its record separator. A value containing one
forges a record:

```bash
case $VALUE in
  *$'\n'* | *$'\r'*) echo "refusing a multi-line value" >&2; return 1 ;;
esac
```

Skipping this lets remote data pin an entry for a key nobody touched — which, in
a plugin that stores connection targets, redirects a later session (and the
credential prompt attached to it) to a host of the attacker's choosing.

Generalise: **whatever character separates records in your format is the
character you must refuse in a value** — newline for line-based, `=` in a key,
NUL for `find -print0` streams.

### Never aim a destructive keyring/file operation at an unverified name

`secret-tool clear`, `rm`, and friends take a key. If that key falls back to a
remote-supplied name when nothing real resolved, the operation lands on
*whatever else answers to that name*. Pass the key only when it genuinely
resolved, and make "unresolved" an explicit state rather than a hopeful string:

```qml
// resolve() returns { address, known } — `known` is the whole point
forgetReq.command = resolved.known
  ? [helper, String(vmid), resolved.address]
  : [helper, String(vmid)]
```

Beware of a comment that *claims* a protection the code does not implement. That
combination is worse than no comment.

### Allow-list URL schemes

Any value that reaches `xdg-open`, a browser launcher, or a QML URL must be
scheme-checked against `http`/`https`. `javascript:`, `file:`, and `data:` are
the ones that bite. Refuse an unknown scheme rather than guessing — but parse
carefully, because `host:8006` and `scheme:rest` share a grammar up to the colon:

```js
if (/^https?:\/\//i.test(url)) return url;
if (/^[a-z][a-z0-9+.-]*:\d+(?:[\/?#]|$)/i.test(url)) return "https://" + url; // host:port
if (/^[a-z][a-z0-9+.-]*:/i.test(url)) return "";                              // some other scheme — refuse
return "https://" + url;
```

---

## 3. Data rendered back into the UI

### Set `textFormat: Text.PlainText` on every `Text` showing remote data

QML `Text` defaults to `Text.AutoText`, which **auto-detects and renders rich
text**. `String(value)` does not protect you — it fixes the type, not the
format.

Verified on this machine, not assumed (exit 42 = markup was interpreted):

```bash
cat > /tmp/t.qml <<'EOF'
import QtQuick
Item {
  Text { id: a; text: "<b>x</b>y" }
  Text { id: b; text: "<b>x</b>y"; textFormat: Text.PlainText }
  Component.onCompleted: Qt.exit(a.contentWidth !== b.contentWidth ? 42 : 7)
}
EOF
QT_QPA_PLATFORM=offscreen qml6 /tmp/t.qml; echo "exit=$?"
```

Consequences, in ascending order of severity:

- **Spoofing.** A name can hide itself, fake a status pill, or impersonate
  another row. A dashboard exists to be trusted at a glance; that is exactly the
  trust this breaks.
- **Local file access.** `<img src="file:///path">` in a name causes Qt to
  resolve and load that file — confirmed by the same method. Rendered geometry
  then differs by whether the file exists, which is a file-existence oracle.
- **Outbound requests.** An `<img src="http://…">` is a request made by the shell
  process, on the user's network, revealing that the panel rendered that row.

Fix every binding that shows a remote-derived string:

```qml
Text {
  text: String(row.name || "")
  textFormat: Text.PlainText     // names come from the cluster
}
```

Audit with `grep -nE '^\s*text:' Panel.qml` and check each hit for a nearby
`textFormat`.

---

## 4. Resource limits

A plugin is long-lived and shares a process with the desktop, so "it'll get
garbage collected" and "the request will finish eventually" are not answers.
Resource exhaustion is frequently declared out of scope by audit rules written
for short-lived CLIs — **that rule is wrong here.**

### Bound response size, not just time

A timeout does not stop a fast endless body. Cap both, and cap size twice —
once in the transfer, once on the way into memory:

```js
var MAX_RESPONSE_BYTES = 8 * 1024 * 1024;

// in the curl config
"max-time = 20",
"max-filesize = " + MAX_RESPONSE_BYTES,   // curl 8 enforces during transfer

// and on the receiving side, because the curl on PATH may not be the one assumed
["bash", "-c", "set -o pipefail; curl -K - | head -c " + MAX_RESPONSE_BYTES]
```

`pipefail` preserves curl's exit code so an over-cap response surfaces as a
transport failure rather than as truncated JSON that might still parse into
something plausible. Keep that command text constant.

Also bound: how many rows are built from one response, how much of a subprocess's
stdout a collector buffers, and how long a helper may run before it is abandoned.

---

## 5. Secrets

### Never in argv

`/proc/<pid>/cmdline` is world-readable. Any argument is visible to every process
on the machine for the lifetime of the process.

| Instead of | Use |
|---|---|
| `curl -H "Authorization: …"` | `curl -K -` with the header in config on **stdin** |
| `xfreerdp /p:password` | `/args-from:stdin`, or a `0600` file unlinked once open |
| `mysql -p<pass>`, `ssh -o …=secret` | a config file, an env var, or stdin |

The unlink-after-open pattern keeps a secret on disk for as little time as
possible:

```bash
emit_args … >"$args_file"     # shell builtin: no child process, so no cmdline
setsid bash -c 'exec 0<"$1"; rm -f "$1"; xfreerdp3 /args-from:stdin' _ "$args_file"
```

Create such files with `mktemp` (`0600` by default) under `$XDG_RUNTIME_DIR`, not
`/tmp`, when one is available.

### Never in `shell.json`

`~/.config/omarchy/shell.json` is a file people paste into bug reports and copy
between machines. A credential must not travel with it. Put secrets in a
separate `0600` file under `~/.config/<plugin>/`, or in the login keyring via
`libsecret`, and let the config hold only a *path*.

Prefer the keyring for anything interactive. Gotcha: `secret-tool search` splits
its output — label and secret to **stdout**, attributes to **stderr** — so
reading an attribute needs `2>&1 >/dev/null`.

### Prefer authorization the remote can revoke

Do not store a password when the protocol offers something better. For SSH, offer
`ssh-copy-id` once: a key is remembered by the server, survives password changes,
is independently revocable, and is never transmitted. Storing a password is a
strictly worse version of what SSH already solves.

### Ask for least privilege, and say so

If the plugin only reads, tell the user to create a **read-only** token, name the
exact role, and document why. A token that cannot mutate cannot mutate by
accident — and it caps what a bug in your plugin can do. Make the read-only
promise checkable: no code path should issue a write, and the README should say
so plainly.

---

## 6. Local attack surface

### `IpcHandler` is reachable by any local process

`omarchy-shell <plugin-id> <method>` is not privileged. Treat every exported
function as a public API:

- A `diagnose()`-style dump is genuinely useful — keep it, but keep **secrets
  out of it**. Report `hasToken: true`, a path, a boolean, a count. Never the
  token, and be deliberate about hostnames and usernames.
- Exported methods must validate arguments exactly like the shell helpers do.
- Do not export anything that mutates state a caller shouldn't reach.

### State files and permissions

Anything under `~/.config/<plugin>/` holding a secret is `0600`, created with a
tight umask rather than fixed afterwards. Non-secret stores (cached addresses)
are still worth treating as integrity-sensitive: they steer later connections,
which is why the newline rule in §2 matters.

### Directory-existence gotcha

`FileView { watchChanges: true }` silently fails to watch a file whose parent
directory does not exist when it is constructed — `QFileSystemWatcher::addPath`
fails with no signal. Create the directory first (a sibling `Process` running
`mkdir -p`). Not a vulnerability, but it makes a config change appear to have
been ignored, which people work around in insecure ways.

---

## 7. Supply chain and distribution

- `omarchy plugin add <url>` clones and runs code with the user's permissions.
  A plugin README should say that plainly rather than implying a sandbox exists.
- State honestly what the plugin touches outside its own directory. "No hooks,
  no sudo, no files elsewhere" is a promise worth making and worth keeping.
- **Symlinks are rejected inside a plugin folder** by the marketplace validator.
  A vendored `node_modules` in a demo subfolder will fail validation even though
  a clean clone is fine — check with `omarchy plugin validate .` before
  submitting.
- Pin or vendor nothing you cannot audit. Every dependency runs in the desktop
  process.

---

## 8. What marketplace review adds on top

The bot checks are static and narrow. A human reviewer reads every file at the
exact commit and finds what the rules above would. They also enforce several
things this skill didn't originally state. Details and quotes are in
`references/maintainer-findings.md`.

- **Every process is bounded:** a wall-clock deadline, TERM then KILL, and
  nothing outliving the panel.
- **Item caps apply before sort or retain.** A byte cap isn't accepted as the
  bound on how many objects are built (ProxView #16458).
- **Native text fields and the clipboard (Qt 6.12 + Wayland):**
  - a writable `TextInput`/`TextField` reads foreign clipboard offers with no
    cap;
  - keep fields unloaded or `readOnly` when not in use;
  - route every paste gesture through a byte- and time-bounded helper.

  This has been raised on nearly every plugin with a text field since #13587.
- **TLS:**
  - never retry without verification after a verification failure;
  - HTTPS whenever a credential is sent;
  - `curl -q` against `~/.curlrc`;
  - redirects off or confined to the origin;
  - the fingerprint shown is the one pinned, from one connection.
- **SSH probes:** strict host-key checking, and no agent, X11 or port
  forwarding.
- **Third-party clients you drive (FreeRDP, curl, ssh) trust more than their
  arguments say.** Pinning is only as strong as every *other* way the client
  can accept a certificate:
  - CA files and folders;
  - its own stores;
  - user config (`~/.curlrc`);
  - **system-wide policy it reads first** (`/etc/FreeRDP/certificates.json`).

  Isolate what you can, check the cleanup, and refuse to run when a policy
  you can't override is present. Find the list by measuring (an `LD_PRELOAD`
  open-logger, asking the library for its own paths), not from docs.
  (`omaprox-review-rounds.md`, rounds 3–4.)
- **A stored secret goes only to a peer the user has confirmed,** and is
  saved only after a positive protocol-level confirmation that it worked (for
  RDP, FreeRDP's NLA state). A connection that is merely still running proves
  nothing. An upgrade must not grandfather in old trust.
- **Server-supplied ids that go into request paths are validated** (a task id,
  a node name), not just URL-encoded: encoding leaves `..`.
- **Long-running child output is capped while it runs** (`dd bs=1 count=N`,
  then `cat >/dev/null`), and **local files are read capped with a timeout**,
  or only `stat`ed when their presence is all you need.
- **Credential switches:**
  - in-flight requests and cached sessions are bound to the host and
    credential that started them;
  - the new key is stored before the new URL is used.
- **No `/tmp` fallback.** Use an owner-checked 0700 directory and files created
  0600, never chmodded after writing.
- **Install and uninstall only touch files they can prove are theirs**, by
  marker plus checksum.
- **Destructive actions** take an explicit confirmation and are never reachable
  over IPC.
- **Exact SHA:**
  - don't push the default branch while a request is pending;
  - retarget by editing the issue;
  - answer every finding within 7 days.

---

## Pre-submission checklist

```
[ ] Every execDetached uses an array; no remote data in any shell string
[ ] Option lists terminated with `--`, emitted by the caller and honoured by the script
[ ] Every id validated against its grammar at the boundary (integers are integers)
[ ] Tool output that is parsed comes from `env LC_ALL=C` or an untranslated field
[ ] No untrusted value interpolated into sed/awk/grep -E programs (awk -v instead)
[ ] Newlines/delimiters refused before any write to a flat store
[ ] Destructive keyring/file ops keyed only on values that actually resolved
[ ] URL schemes allow-listed to http/https
[ ] textFormat: Text.PlainText on every Text showing remote data
[ ] Response size capped twice (max-filesize + head -c), pipefail preserved
[ ] No secret in argv, in shell.json, or in diagnose() output
[ ] Secret files 0600, under XDG_RUNTIME_DIR where transient
[ ] Least-privilege credential documented, and the read-only claim actually true
[ ] IpcHandler methods validate input and leak nothing
[ ] `omarchy plugin validate .` passes (watch for symlinks)

Marketplace review (references/maintainer-findings.md):
[ ] Every Process has a deadline and a TERM→KILL path; none outlives the panel
[ ] Item counts capped while parsing, before any sort or retention
[ ] Text fields unloaded or readOnly when idle; every paste gesture byte/time-bounded
[ ] TLS verified by default; no "insecure" option; no unverified retry
[ ] HTTPS whenever a credential is sent; curl -q; redirects off or origin-confined
[ ] Pinned fingerprint and the one shown come from the same connection
[ ] SSH: StrictHostKeyChecking=yes, explicit decision for unknown keys,
    probes with ForwardAgent=no ForwardX11=no ClearAllForwardings=yes
[ ] Requests/sessions bound to the host+credential that started them
[ ] No /tmp fallback; 0700 owner-checked dirs; files 0600 from creation
[ ] Install/uninstall touch only marker+checksum-proven files
[ ] Destructive actions confirmed and absent from IPC
[ ] No non-negated sudo/pkexec/systemctl/systemd-run text unless intended
    (it adds review capabilities)
[ ] Request targets the exact HEAD; HEAD unchanged until approval

Raised on Omaprox in review (references/omaprox-review-rounds.md):
[ ] Every way a driven client can accept a certificate is listed by measurement
    and closed: CA env, its stores, user config, system-wide policy
[ ] A system policy you cannot override is detected and stops the launch
[ ] Trust cleanup verified after rm; anything left stops the launch
[ ] A saved secret is read only for a confirmed peer, and saved only on positive
    confirmation (never "still running", never "no error seen")
[ ] Template placeholders quoted for their context AND cluster values held to a
    plain grammar before any launch (or no shell at all)
[ ] Server-supplied ids validated before they go into a request path
[ ] Child process logs capped while the process runs, drained after the cap,
    with a test that writes many short lines before the line you wait for
[ ] Local files: stat for metadata, capped reads with a timeout, FIFOs refused,
    presence-only files never opened
```

---

## Writing up a finding

Match the style in `references/omaprox-findings.md`: state the reachable
consequence first, then the mechanism, then the fix — and prefer **defence in
depth over a single fix**, because relying on one control means relying on the
shape of an input you do not control. When three independent changes each close a
hole, make all three and say why.

Claims about behaviour that is easy to get wrong should ship with the command
that re-verifies them, not an assertion. Several rules above were confirmed by
running the code, and the reproduction is included precisely so the next person
does not have to trust this document.
