# Security findings from building omaprox

Worked case studies behind `SKILL.md`. Every one of these was found in a real
Omarchy plugin ([omaprox](https://github.com/AndresSM415/omaprox), a read-only
Proxmox VE dashboard), most of them after the code was written and believed
correct.

They are recorded with their reasoning intact because the rules in `SKILL.md`
are only memorable if you have seen what they prevent.

## The unifying mistake

Every finding below is one error wearing different clothes:

> **Data supplied by the monitored service was treated as trustworthy because
> the service is trusted.**

A Proxmox cluster is trusted infrastructure. But a *guest* on it is a VM that may
already be compromised, and a guest controls its own name, its own hostname, and
whatever its guest agent reports. Nothing in Proxmox validates that a VM's name
looks like a name or that an agent-reported address looks like an address.

So the trust boundary is not "my cluster vs. the internet". It is **"the shell
process vs. every string that arrived over the wire"** — and it runs right
through the middle of infrastructure the user genuinely does own.

---

## Finding 1 — Arbitrary command execution via argv confusion into `sed`

**Severity:** critical. Reachable by clicking the console button on a guest.
**Fixed in:** `dcaea57` (pre-release audit).

### Chain

Four independently-reasonable decisions composed into code execution.

1. The panel launched the RDP helper with a fixed argv shape:

   ```qml
   Quickshell.execDetached([helper, "--vmid", String(vmid), address, name])
   ```

2. The helper parsed options in a loop with **no `--` terminator**:

   ```bash
   while [[ ${1:-} == --* ]]; do
     case $1 in
       --vmid) VMID=${2:-}; shift 2 ;;
       *) break ;;
     esac
   done
   ```

3. A guest agent may report **any string** as its address — nothing requires
   that field to be an address. An address of the literal text `--vmid`
   re-entered the parse loop, and `VMID` was assigned from the argument after
   it: **the guest's own name**.

4. `VMID` was then interpolated into a `sed` program to look up a stored value:

   ```bash
   v=$(sed -n "s/^[[:space:]]*${VMID}[[:space:]]*=[[:space:]]*//p" "$1")
   ```

   A `/` in the name closes the `s///` command. **GNU sed's `e` flag executes
   the remainder in a shell.**

Net: a VM that sets its agent address to `--vmid` and its name to a crafted
`sed` fragment gets arbitrary command execution on the *viewer's* desktop, as
the viewer, the moment they click that guest's console button.

Note that the victim is the person **monitoring** the compromised machine. This
is a lateral-movement primitive that runs from a low-value guest to the admin's
workstation — a strictly better position than the one the attacker started in.

### Fix — three independent controls

Any one closes it. All three were applied, because relying on one means relying
on the shape of an argv this script does not control.

- The caller emits `--`, and the parser honours it as "everything after this is
  data".
- A non-numeric vmid is refused outright at entry.
- Every store lookup compares the key as a literal string via `awk -v`, never by
  building a regex or a `sed` program out of it.

### Transferable lessons

- **A hand-rolled option loop is a parser, and remote data reaching a parser is
  the whole problem.** Terminate with `--` on both sides.
- **`sed` is not a string function.** Interpolating into one builds a program.
  GNU's `e` flag turns that into a shell.
- **Validate identifiers against their real grammar at the boundary.** The
  `^[0-9]+$` check is trivial and would alone have broken the chain.
- **Fix the class, not the instance.** All three stores were converted to
  `awk -v`, including ones not reachable in this particular chain.

---

## Finding 2 — Entry forging via newline injection into a flat store

**Severity:** high (redirects a later session *and its credential prompt*).
**Fixed in:** `dcaea57`.

The address store is `vmid = address`, one record per line. When the first-connect
prompt was answered blank, the code fell back to the guest's name — remote data —
and wrote it unchecked.

A name containing a newline therefore wrote **two** lines, the second being a
complete forged record for a vmid the user never touched:

```
202 = evil.attacker.net
101 = 10.0.0.5
```

The consequence is not just a wrong address. The next time the user opens a
console for the forged vmid, the plugin connects to the attacker's host **and
prompts for that guest's credentials there**.

### Fix

```bash
case $VALUE in
  *$'\n'* | *$'\r'*) echo "refusing to store a multi-line value" >&2; return 1 ;;
esac
```

### Transferable lesson

Whatever character separates records in your format is the character a value must
never contain. Line-based store → refuse `\n` and `\r`. This generalises to `=`
in keys, `:` in `PATH`-like lists, and NUL in `-print0` streams.

The fallback path is the dangerous one: it is where remote data reaches a slot the
author was picturing as user input.

---

## Finding 3 — Destructive keyring operation aimed at an unverified name

**Severity:** medium. **Fixed in:** `dcaea57`.

The "forget credentials" action passed the guest's resolved address to
`secret-tool clear`. But address resolution had a **fallback to the guest's own
name** when nothing real resolved — so the clear was aimed at whatever else on
the network answered to that name, deleting an unrelated saved credential.

The code carried a comment claiming exactly this protection. The comment was
aspirational; the implementation did not match.

### Fix

Resolution returns `{ address, known }`, and the address is passed only when
`known` is true:

```qml
forgetReq.command = guest.type === "qemu" && resolved.known
  ? [helper, String(guest.vmid), resolved.address]
  : [helper, String(guest.vmid)]
```

### Transferable lessons

- **"Unresolved" must be a representable state**, not a hopeful string that is
  indistinguishable from a real answer. A bare `""`/name fallback destroys the
  caller's ability to tell the difference — encode it in the return type.
- **A comment claiming a protection that isn't implemented is worse than
  silence.** It stops the next reader from checking. When auditing, verify each
  safety comment against the code rather than reading it as evidence.

---

## Finding 4 — Unbounded response buffering as a desktop-wide DoS

**Severity:** medium. **Reported by:** marketplace maintainers reviewing `8ff92ac`.
**Fixed in:** `e531498`.

`curl` was given `max-time` but **no size limit**, and the collector buffers a
whole response in memory before anything parses it. A compromised or impersonated
endpoint could answer a routine poll with an endless body and grow the process
until it died.

The process is **the entire Omarchy desktop**, not just this widget.

### Fix — two caps, 8 MB

```js
"max-time = 20",
"max-filesize = " + MAX_RESPONSE_BYTES,   // curl 8 aborts mid-transfer, exit 63
```
```js
["bash", "-c", "set -o pipefail; curl -K - | head -c " + MAX_RESPONSE_BYTES]
```

Both, deliberately: older curl documented `max-filesize` as inert when the length
is unknown, and a limit only helps if the `curl` on `PATH` is the one you assumed.
`pipefail` preserves curl's exit code, so an over-cap response surfaces as a
transport failure rather than as truncated JSON that might still parse into
something plausible.

### Transferable lessons

- **A timeout is not a size limit.** A fast flood satisfies `max-time` happily.
- **Truncation must fail loudly.** Silently-cut JSON that still parses is worse
  than an error, because it becomes wrong data the UI presents confidently.
- **The audit rule was wrong.** Resource exhaustion was excluded from the
  pre-release audit's scope by policy. That policy is written for short-lived
  CLIs; it does not transfer to a long-lived process hosting the user's whole
  session. **Check whether your scope rules match your deployment model.**

---

## Finding 5 — Cluster-supplied names rendered as rich text

**Severity:** low–medium (spoofing; local file probing; outbound beacon).
**Status:** found while writing this skill, present in shipped `v0.3.1`.

QML `Text` defaults to `Text.AutoText`, which auto-detects and renders rich text.
`Panel.qml` binds cluster-supplied strings straight in:

```qml
text: entry.row ? String(entry.row.name || "") : ""   // no textFormat
```

`String()` fixes the *type*. It does nothing about the *format*.

### Verified, not assumed

```bash
cat > /tmp/t.qml <<'EOF'
import QtQuick
Item {
  Text { id: a; text: "<b>x</b>y" }
  Text { id: b; text: "<b>x</b>y"; textFormat: Text.PlainText }
  Component.onCompleted: Qt.exit(a.contentWidth !== b.contentWidth ? 42 : 7)
}
EOF
QT_QPA_PLATFORM=offscreen qml6 /tmp/t.qml; echo "exit=$?"   # 42 → interpreted
```

A second run with `<img src="file:///tmp/probe.png" width="80" height="80">x`
against a plain `x` also exited 42 — Qt **resolved and loaded the local file**.

### Consequences

- **Spoofing.** A guest name can hide itself, fake a status pill, or impersonate
  another row. A dashboard's entire value is being trustworthy at a glance.
- **File-existence oracle.** `<img src="file:///…">` changes rendered geometry
  depending on whether the path exists.
- **Outbound beacon.** `<img src="http://…">` is a request from the shell
  process, on the user's network, revealing that the panel rendered that row.

### Fix

`textFormat: Text.PlainText` on every `Text` bound to remote-derived data. Audit
with `grep -nE '^\s*text:' Panel.qml` and check each hit.

### Transferable lesson

**Rendering is an interpreter too.** The audit instinct covers shells, SQL, and
regex, and stops at the display layer — but a UI toolkit that auto-detects markup
is doing exactly the same "is this data or is this code?" guess, with the same
answer required: say explicitly which one it is.

---

## Findings 6–10 — found by comparing against marketplace reviews

Found on 2026-12-04 by checking `review-fixes` / `power-actions` against what
HANCORE-linux raises on other plugins (`maintainer-findings.md`). They are
listed in the order a reviewer is most likely to raise them.

**Update, 2026-12-06:** Findings 6 and 7 are fixed and shipped in 0.3.6
(`db60638`, `4d2a448`). 8–10 are still open: none of them was raised in the
four review rounds, but 8 costs nothing to fix. What the marketplace review
itself raised (nine findings, all fixed by 0.3.7) is in
`omaprox-review-rounds.md`.

### Finding 6: the filter `TextField` reads the clipboard without a bound

**Severity:** medium, conditional. **Where:** `Panel.qml`, `filterField`.
**Status:** fixed in `db60638`. The filter is now a key-fed line
(`Panel.filterKey`, Omarchy's `Util.editsFilter`), not a text field, and
Ctrl+V / Shift+Insert paste at most 256 bytes within two seconds
(`filterPaste`). Checked against stand-in `wl-paste` programs: an endless
one stopped at 256 bytes, and a hanging one was given up at 2.00 s.

- **What's there:** the field is always instantiated, only hidden with
  `visible: root.filtering`, and it is writable with native paste.
- **Why it matters:** on Qt 6.12.0, the version on this machine, a writable
  `TextInput` reads a foreign Wayland clipboard offer automatically when the
  clipboard changes, with no byte or time cap. An oversized or endless offer
  stalls the whole shell.
- **How likely a reviewer is to raise it:** this is the most consistently
  raised Medium since #13587 (#14259, #14287, #14603, #14850, #9943).
- **Fix:**
  - instantiate the field only while filtering, through a `Loader`, and keep it
    `readOnly` otherwise;
  - intercept Ctrl+V, Shift+Insert, the context menu and middle-click;
  - route the paste through `wl-paste --no-newline` with `head -c` under a
    timeout;
  - a filter needs a few dozen characters at most.

### Finding 7: every guest is sorted before the cap

**Severity:** medium. **Where:** `Model.splitResources`, the `guests.sort(…)`
followed by `slice(0, MAX_GUESTS)`.
**Status:** fixed in `4d2a448`. `Model.lowest` holds at most twice the cap,
and a record that can't make the cut is never built (tested with 50,000
ascending vmids: 4,000 built).

- **What's there:** the cap is applied after every server-supplied guest has
  been built and sorted.
- **Why it matters:** an 8 MiB response still yields tens of thousands of
  objects, built and sorted on every poll. HANCORE gave ProxView exactly this
  finding: "materializes and sorts every server-supplied member before applying
  the cap" (#16458).
- **Fix:**
  - stop retaining at a hard ceiling while parsing, counting what was dropped;
  - if "lowest vmids" must survive, keep a bounded max-heap or insertion window
    of `MAX_GUESTS` rather than a full sort;
  - treat nodes the same way.

### Finding 8: SSH probes don't disable forwarding

**Severity:** low. **Where:** `bin/omaprox-ssh`, the `BatchMode=yes` trusted
check and the `PreferredAuthentications=none` key fetch.

- **What's there:** neither probe sets `ForwardAgent=no`, `ForwardX11=no` or
  `ClearAllForwardings=yes`. A user's `~/.ssh/config` that enables agent
  forwarding applies to them.
- **Why the risk is small:** the first probe only reaches a key already in
  `known_hosts`, and the second never authenticates.
- **Why fix it anyway:** HANCORE required these exact options of SSHDrops
  (#11652), and they cost nothing.

### Finding 9: tools are found through `PATH`

**Severity:** informational; may be raised.

- **What's there:** `curl`, `ssh`, `xfreerdp3`, `secret-tool`, `wl-copy` and
  `bash` are run by bare name.
- **How likely a reviewer is to raise it:** this blocked plugins around
  #6229–#6930 but hasn't appeared in recent reviews.
- **If it's raised:** resolve absolute paths once (`/usr/bin/…`) and refuse to
  run when one is missing.

### Finding 10: `/tmp` fallback for helper scratch files

**Severity:** informational. **Where:** `omaprox-rdp` (log, args, pid files) and
`omaprox-ssh` (probe error file) use `mktemp "${XDG_RUNTIME_DIR:-/tmp}/…"`.

- **Why it's safe in practice:** `mktemp` creates a random name with `O_EXCL`
  and mode 0600, and `/tmp` is sticky, so another user can neither pre-create
  nor swap the file.
- **Why it may still be raised:** HANCORE's rule is to avoid any predictable `/tmp`
  fallback (#2880, #9049). The args file briefly holds the RDP password.
- **Fix:** if `XDG_RUNTIME_DIR` is unset, use an owner-checked 0700 directory
  under `~/.cache/omaprox`, or refuse to run.

---

## Meta-lessons

**Severity is set by the process you live in.** Identical code is a nuisance in a
CLI and a desktop-wide DoS in a shell plugin. Calibrate to the blast radius, and
re-examine any scope rule inherited from a different deployment model
(Finding 4).

**The victim is often the observer.** A monitoring tool is aimed *at* untrusted
things by definition. Findings 1, 2, and 5 all move an attacker from a
low-privilege guest to the administrator's workstation — which is the whole
prize. Monitoring dashboards deserve the paranoia usually reserved for
credential handlers.

**Audits find chains, not bugs.** Finding 1 needed four separately-defensible
decisions to line up. Reviewing each file alone finds none of them. Trace a
value end to end, across language boundaries — QML → argv → bash → `sed` was
where it hid.

**Defence in depth is not belt-and-braces here.** Three fixes were applied to
Finding 1 and two caps to Finding 4, in both cases because a single control
depends on an assumption about input shape or tool version that the code does not
own.

**Verify claims about tricky behaviour; do not assert them.** The `max-filesize`
mid-transfer behaviour and the rich-text auto-detection were both *measured*.
Findings ship with their reproduction so the next reader need not trust the
write-up.

**Comments are not evidence** (Finding 3). Check each safety claim against the
code it describes.
