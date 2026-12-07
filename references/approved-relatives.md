# Plugins like Omaprox, and how their reviews went

These are close relatives in `omacom/omarchy-plugin-marketplace`: Proxmox
clients, RDP launchers and SSH tools. The status is as of 2026-12-04.

- **Outcome:** the labels on the issue.
- **What review settled:** what HANCORE-linux required or accepted, quoted or
  paraphrased from the thread. Full quotes are in `maintainer-findings.md`.

## Proxmox and homelab

| Plugin | Repo | Issue | Outcome | What review settled |
|---|---|---|---|---|
| ProxView | KushPaffer/omarchy-proxview | #16458 | listed, manual-setup | four rounds on bounds: byte caps on responses and SSH output, then a per-cycle request limit, then **cap the member list before sorting or retaining** |
| Homelab | dadoux01/omarchy-homelab | #15925, #16036, #16221 | listed; the later updates are blocked | accepted: secrets in an atomic 0600 file, passed to HTTP clients through a pipe. Updates blocked on a `/tmp` fallback, unbounded bodies, credentials in `jq` argv, and a session cache not keyed to the credentials |
| Breaker Box | absoluteKander/breakerbox | #15675 | listed | switch the URL only after the new key is stored; **pin and displayed fingerprint from one TLS connection** |
| Proxmox Client | mjtiempo/omarchy-proxmox-client | #3856 | listed, manual-setup | first round "critical blockers": `curl -sk`, secrets in argv, chmod after write, unbounded data, SPICE directive injection |
| Proxmox | safloresmo/omarchy-proxmox | #5165 | needs-fixes, closed | `CERT_NONE` with the API token. Asked for: "explicit trusted CA or certificate/public-key fingerprint pin" |
| OmaLab | Kiryuuki/oma-lab | #3263 | needs-fixes, closed | rejected: Proxmox key and secret in argv, then TLS-off with a silent unverified retry, unpinned CDN icons, HEAD drift |

## RDP

| Plugin | Repo | Issue | Outcome | What review settled |
|---|---|---|---|---|
| Remote Desktop (q7r) | q7r/omarchy-rdp | #16563 | listed, manual-setup | one Low note: a shared diagnostic log decides which saved password to forget |
| Remote Desktop (kostadinkadiev) | kostadinkadiev/omarchy-remote-desktop | #14259 | open | clipboard DoS in native fields, fixed with read-only fields plus bounded paste; manual setup must be declared |
| Remote Access | CIKR-Repos/omarchy-remote-access | #13080 | listed, manual-setup | RDP password through `wl-copy` argv and Wi-Fi PSK through `wpa_passphrase` argv, then an IronRDP pre-auth frame bound |
| Omawin | diogochaves/omawin | #12409 | approved | capabilities (`privilege`, `service-management`, `installer`) reviewed per exact commit |
| Winplug | mechanicsunlocked/winplug | #11998 | listed, manual-setup | root `lstat` then path `chmod` race, replaced by descriptor-based checks and `fchmod`; RDP credentials through stdin |
| FreeRDP Manager | ciprianotoor/omarchy-freerdp-manager | #9748 | needs-fixes, closed | `/p:<password>` from `secret-tool`; use FreeRDP's stdin or fd input |
| Remote Desktop (ylaung) | ylaung-uod/omarchy-rdp-plugin | #9028 | listed, manual-setup | installer and uninstaller need an ownership marker **plus** a checksum record before touching files |
| winvm | jonspinks/omarchy-winvm | #9008 | approved | a two-click confirmation before `stop`; RDP credentials through a file descriptor |
| RDP Manager | cahva/omarchy-rdp-manager | #8809 | approved | "Passwords stay in the keyring and private input pipe"; owner-checked runtime state; process identity checks |
| Uplink | JMThomas00/omarchy-uplink | #6759, #16634 | listed; the update is blocked | `/p:` and `sshpass -p` argv; the `bash -c … _ "$pw"` route still counts as argv. Clipboard sharing must be opt-in per destination and cleared when the endpoint changes |
| OMARemote | RFdeGroot/omarchy-omaremote | #10678 | listed, manual-setup | the release build fetched its rootfs over HTTP without verification; fixed with HTTPS plus a signature check |

## SSH

| Plugin | Repo | Issue | Outcome | What review settled |
|---|---|---|---|---|
| Omarchy Fleet | realmpastai-web/omarchy-fleet | #16318 | listed | read-only `systemctl --user --failed` accepted; key-based SSH with `BatchMode=yes` |
| SSHDrops | FlyingBassHot/omarchy-sshdrops | #11652 | listed | 0644 state file, then `accept-new` probes. Fixed: strict host-key checking, with agent, X11 and port forwarding disabled for probes |
| DGX Spark | badkangaroo/omarchy-dgx-spark-widget | #13059 | needs-fixes, closed | `accept-new` with a password, so an unknown key gets the password |
| upSSH | wegnix/upssh | #8598 | listed | installer overwrote `~/.local/bin/upssh`; an unterminated marker block erased menu entries |
| huSSH | Wizard-NetEng/huSSH | #8633 | listed | predictable `.json.tmp`, fixed with `mkstemp`; then sort before the file-count cap |
| OmaRemote (tonyrumans) | tonyrumans/omaremote | #6449 | needs-fixes, closed | inherited `PATH`/`XDG_*`; output truncated only after the child exits |
| Remote Stats | pbojan/omarchy-remote-stats | #12948 | listed | `installer` accepted for a confirmed SSH setup that installs a key restricted to one command |

## Approval isn't a standard to copy

The marketplace verifies **one commit**, and its bar has risen over time. A
scan of approved commits of several relatives in December 2026 found patterns
that would be blocked today, among them TLS verification that a setting can
switch off. The plugins aren't named here: those are other authors' live
weaknesses, and the right place for them is a private note to the author.
Run the same check on your own dependencies and examples before copying them.

**What to do with this:**
- Use the *accepted fixes* quoted in `maintainer-findings.md` as the standard,
  not what an older listed plugin happens to do.
- When answering a reviewer, cite an accepted pattern ("credentials reach
  FreeRDP via `/args-from:stdin`, as accepted in #9008/#11998"). That's
  stronger than "plugin X does the same".

## Patterns that passed review, for reuse

- **Credentials:**
  - **The keyring plus a private pipe or fd.** FreeRDP gets `/args-from:stdin`
    or an fd. curl gets `-K -`.
  - **No secret in any argv.** Intermediate shells count.
- **Files:**
  - **Atomic private files.** `mkstemp`/`mktemp` with 0600 from creation, in an
    owner-checked 0700 directory, then rename.
  - **Descriptor-based checks** (`fstat`, `fchmod`) when privileges or races are
    involved.
- **Trust:**
  - **TLS.** Verification is on by default. Self-signed certificates are
    handled with an explicit CA or a pin. No retry without verification. HTTPS
    when a credential is sent.
  - **SSH.** Strict host-key checking. The user decides about an unknown key.
    Probes run without forwarding.
- **Bounds:**
  - **Byte caps on the transfer and on intake**, and an item cap applied while
    parsing.
  - **Native text fields are read-only** unless the user is typing, and paste
    is bounded by bytes and time.
- **Interface:**
  - **Every `Text` is `Text.PlainText`**, ideally checked in CI.
  - **Destructive actions** take a two-step confirmation and are never on IPC.
  - **Install and uninstall** only touch files proven to be the plugin's own,
    by marker plus checksum.
