# omarchy-plugin-security

An agent skill (and plain-text guide) for writing and reviewing **Omarchy shell
plugins** that run commands, hold credentials or show data from a network
service, and for getting them through the
[Omarchy plugin marketplace](https://omarchyplugins.com) review on the first
try.

A plugin is unsandboxed code inside the process that draws your whole desktop.
The skill starts from one rule: anything a remote service reports is
attacker-controlled input. Everything else follows from it:
- how data crosses into shells, files, URLs and the UI;
- how secrets are stored and passed;
- what has to be bounded;
- what marketplace review actually checks.

## What's inside

| File | What it holds |
|---|---|
| `SKILL.md` | The rules, the review order and a pre-submission checklist |
| `references/marketplace-process.md` | How marketplace review works: bot reports, exact-SHA binding, labels, every validator rule, the security baseline, and what one update looked like end to end |
| `references/maintainer-findings.md` | What the marketplace maintainer raised across about 950 review threads, grouped by theme, with verbatim quotes and the fix that was accepted |
| `references/approved-relatives.md` | How the reviews of comparable Proxmox, RDP and SSH plugins went, and which patterns passed |
| `references/omaprox-review-rounds.md` | One plugin's four review rounds (nine findings), each reproduced and fixed, plus the tool traps that broke fixes which looked right |
| `references/omaprox-findings.md` | Worked case studies from auditing the same plugin |

## Install

For Claude Code, clone it into your skills folder:

```bash
git clone https://github.com/AndresSM415/omarchy-plugin-security ~/.claude/skills/omarchy-plugin-security
```

It loads when you ask to write, review or audit an Omarchy plugin, or before a
marketplace submission. Without an agent, `SKILL.md` and the references read
as an ordinary guide.

## Good to know

- **It's a snapshot.** Review findings were collected in December 2026 from
  public issues on
  [`omacom/omarchy-plugin-marketplace`](https://github.com/omacom/omarchy-plugin-marketplace).
  The marketplace changes its workflow often: check its `VERIFICATION.md` and
  `SECURITY.md` before relying on a process detail.
- **It isn't official.** This isn't affiliated with Omarchy or the
  marketplace, and following it isn't a security audit. Marketplace
  verification isn't one either.
- **Credit:** the quoted review comments are by the marketplace maintainers,
  mostly HANCORE-linux, in public review threads. The case studies come from
  [Omaprox](https://github.com/AndresSM415/omaprox).

## Contributing

New review findings are the most useful addition. Open an issue or a pull
request with a link to the review comment, the fix that was accepted, and the
rule it suggests.

## License

MIT
