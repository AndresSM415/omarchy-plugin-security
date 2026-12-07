# How the Omarchy plugin marketplace reviews a plugin

Sources: `omacom/omarchy-plugin-marketplace` — `VERIFICATION.md`, `SECURITY.md`,
`SUBMISSION.md`, `scripts/security-baseline-policy.mjs`,
`site/assets/js/compat-check.js` — and the observed behaviour of ~950 review
threads (collected 2026-12-04). Re-read those files before relying on a detail
here; the marketplace changes its workflow often (it broke its own validator on
2026-12-01, see PR #16483).

> "Verification is not a security audit, certification, warranty, endorsement,
> or guarantee that a plugin is safe." — `VERIFICATION.md`

## Two separate gates

1. **Automated reports** (a bot, on every open/edit of the issue):
   - **Compatibility validation**: the static QML/repo checks below.
   - **Automated Security Baseline**: a static scan bound to one exact commit.
     It never runs plugin code.
2. **Maintainer approval**: a human with write access applies
   `approved-and-verified`. In practice that is **HANCORE-linux**, and this is
   where nearly all real security findings come from. Their comments are
   collected in `maintainer-findings.md`.

The bot reports are necessary but not sufficient. A plugin can pass both
reports and still be blocked for weeks by maintainer findings.

## Exact-SHA binding: the rule that bites most often

- **One commit is in scope.** A submission or update names one full 40-character
  commit. Validation, the baseline and the maintainer review all bind to it.
- **HEAD must still equal it** at approval time. Pushing to the default branch
  during review produces "the validated commit no longer matches the current
  default-branch HEAD", and the review stops until the request is retargeted.
  See #4983, #5842, #7254, #8019.
- **Retargeting:**
  - Edit the existing verification issue: change the title and the commit field.
    Each edit re-runs both reports.
  - Don't open a duplicate issue.
  - Mention the change in a comment so the reviewer sees it.
- **A fix commit isn't evidence** until the request points at it. "the fixes
  cannot be approved until validation, baseline, and HEAD match" (#3263).
- **Approval publishes the exact commit.** The marketplace then shows
  `Snapshot verified`. Any later upstream commit makes the listing
  `Update unverified` until a new verify request is approved.
- **Install isn't commit-bound.** `omarchy plugin add` installs the mutable
  HEAD, not the verified snapshot, so users can end up with unreviewed code.
  This is one more reason not to push to `main` between releases.

## Issue lifecycle and labels

| Label | Meaning |
|---|---|
| `submission` / `plugin-update` | new listing / newer upstream commit |
| `validated` | compatibility validation passed for the target commit |
| `security-review-required` | baseline found review capabilities (or remote-execution findings); a maintainer must accept them |
| `needs-fixes` | validation or baseline findings block it, or the maintainer asked for changes |
| `security-needs-fixes` | baseline found a sudoers/privileged-temp finding — not eligible for maintainer acceptance |
| `manual-setup` | listing requires a separately installed component (native backend, root service) |
| `approved-and-verified` | the maintainer's publish trigger; must be applied **last** |
| `maintainer-verified` | capability-only acceptance for an *existing* snapshot |
| `listed` | it is in the catalog |

- **Silence closes the issue.** Requests with no author response for **7 days**
  are closed with a templated comment. Reply to every finding, even "working on
  it".
- **Acknowledge before approving.** HANCORE usually withholds approval until each
  finding is answered, either fixed with line references or explained.

### What one update looked like end to end (#16482, Omaprox 0.3.1 → 0.3.7)

- **Timeline:** 2026-12-01 to 2026-12-05, with five retargets of the same
  issue: 0.3.2, then 0.3.3, 0.3.4, 0.3.5, 0.3.6 and 0.3.7.
- **Bot reports:** each edit re-ran both reports within minutes. They're
  **edited in place**, so a report keeps its first timestamp while its content
  moves to the new commit. They also name the commit **shortened**
  (`d3118e4…`), so a script waiting for them must match the short form.
- **HANCORE's turnaround:** he answered each retarget within hours, with
  findings at exact `file:line` ranges of the target commit.
- **Approval:** came as the `approved-and-verified` label alone, with no
  comment.
- **Publication:** a workflow run (`route` and `publish-snapshot / approve`,
  `publish`, `deploy`, `finalize`) took about 20 minutes. It then posts
  "Updated and verified **<name>**: <listing URL>" with
  "Verification method: `automated`", and closes the issue.
- **HEAD rule:** `main` has to stay on the target commit until that comment
  appears. After it, the default branch is free again.

## Compatibility validation (`compat-check.js` + `omarchy plugin validate`)

Errors block; warnings don't.

| Rule id | Level | What trips it |
|---|---|---|
| `manifest-json`, `manifest-parse-error`, `repo-manifest-missing` | error | no/invalid `manifest.json` at the repo root |
| `manifest-schema-version` | error | wrong `schemaVersion` |
| `manifest-id-format` / `-uppercase` / `-whitespace` / `-reserved` | error | id grammar (reverse-DNS, lowercase, not an Omarchy-reserved prefix) |
| `manifest-license-invalid` / `-length` / `-control-chars` | error | license field |
| `manifest-kinds`, `manifest-kinds-unsupported` | error | `kinds` missing or unknown |
| `manifest-entrypoints`, `-entrypoints-empty`, `-entrypoint-key`, `-entrypoint-path`, `-entrypoint-missing` | error | entry points absent or pointing at missing files |
| `manifest-bar-section` | error | bad `barWidget.defaultSection` |
| `bar-widget-center-section-note` | warning | `"center"` now means `centerEnd` beside the clock |
| `qt612-unqualified-color` | error | bare `Color.*` — Qt 6.12 adds its own `Color` type; use `import qs.Commons as Commons` + `Commons.Color.*` |
| `legacy-bg-fg-color-key` | error | removed short `bg`/`fg` palette keys |
| `third-party-service-restricted` | error | looking up another plugin's service or `omarchy.lock`/`.polkit`/`.fingerprint` |
| `third-party-registry-restricted` | error | touching the host `pluginRegistry` internals |
| `second-quickshell-process` | error | spawning a separate `quickshell` |
| `bar-widget-no-vertical-support` | warning | no `root.vertical` handling |
| `repo-symlinks` | error | any symlink in the tree (watch `node_modules` in demo folders) |
| `repo-readme-missing`, `repo-license-missing` | error | no README / LICENSE |
| `repo-preview-optional` | warning | no `preview.png` |
| `catalog-id-exists` | error (new submissions) | id already listed |
| `security-curl-pipe-shell`, `security-cargo-git-unpinned`, `security-sudoers-all` | error | mirrors of the baseline findings |
| `scan-unread-files`, `scan-omitted-files` | warning | partial scan; run `omarchy plugin validate` and `qmllint` locally |

Run locally before every request, on a **clean export** of the exact commit
(`git archive <sha> | tar -x -C "$(mktemp -d)"`). Untracked symlinks in the
working tree give false failures.

## Automated Security Baseline (`SECURITY.md`, policy `security-baseline-policy.mjs`)

**Scope limits:** 1,000 relevant files, 8 MiB of relevant text, and 512 KiB per
text file.

**Findings** (`needs-fixes`):
- `curl-pipe-shell`: `curl`/`wget` output piped into a shell, or saved and
  executed later without verification.
- `cargo-git-unpinned`: `cargo install --git` without a 40-character `--rev`.
- `remote-git-execution-unpinned`: building or executing external Git code not
  checked out at a full commit.
- `sudoers-dangerous-passwordless-command`: `NOPASSWD` for `ALL`, shells,
  interpreters, or broad wildcards. Adds `security-needs-fixes`.
- `privileged-process-control-from-shared-temp`: a PID read from a predictable
  `/tmp` file is fed to `sudo`/`pkexec` kill. Adds `security-needs-fixes`.

**Review capabilities** (`review-required`, which needs maintainer acceptance):
- `installer`;
- `package-manager`;
- `privilege`: non-negated `sudo`/`pkexec`. "No sudo is required" is excluded;
- `remote-build`;
- `bundled-executable-binary`;
- `service-management`: unit files, `systemctl`, `systemd-run`. Strings merely
  containing `.service` don't count;
- `sudoers-modification`.

**Outcomes:** `passed` (nothing found, verified automatically), `review-required`
(capabilities only) or `needs-fixes` (any finding).

**Meaning of the words in approval comments:**
- **Accepted capability:** HANCORE read the flagged paths, for example "I accept
  `privilege`: the reported README match states that sudo is not required"
  (#11652). The acceptance covers that exact commit only.
- **Standard installation:** `omarchy plugin add` is enough.
- **Manual setup:** a native backend, root service or package must be installed
  separately, and the listing says so.

A plain QML+JS+bash plugin that only reads an API (Omaprox 0.3.x) normally scores
`passed` with no capabilities. Avoid writing `sudo`, `systemctl` or
`systemd-run` in shipped files unless the meaning is clearly negated.
