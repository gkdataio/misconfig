<p align="center">
  <a href="https://misconfig.ai"><img src="https://raw.githubusercontent.com/gkdataio/misconfig/main/assets/banner.png" alt="misconfig.ai: Is your AI setup misconfigured?" width="100%"></a>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/@misconfig/cli"><img src="https://img.shields.io/npm/v/@misconfig/cli?style=flat-square&label=npm&labelColor=0a0b0d&color=eaff57" alt="npm version"></a>
  <a href="https://github.com/gkdataio/misconfig/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-eaff57?style=flat-square&labelColor=0a0b0d" alt="License: Apache-2.0"></a>
  <a href="https://github.com/gkdataio/misconfig/blob/main/package.json"><img src="https://img.shields.io/badge/dependencies-none-eaff57?style=flat-square&labelColor=0a0b0d" alt="No dependencies"></a>
  <a href="https://misconfig.ai/rules"><img src="https://img.shields.io/badge/rules-misconfig.ai%2Frules-eaff57?style=flat-square&labelColor=0a0b0d" alt="Every rule explained"></a>
</p>

# misconfig

misconfig is a security check for the settings that control Claude Code, Codex, Cursor and other AI coding agents. It shows which file sets a permission, starts an MCP server or runs a hook, says what's risky, and fixes what has one right answer.

```sh
npx @misconfig/cli              # this project and the agent settings on this computer
npx @misconfig/cli --explain    # why each finding matters, its fix, and what each file tells your agents
npx @misconfig/cli --fix        # make the fixes that can be made for you
npx @misconfig/cli --open       # the full report as a page on your computer
```

Run it in the folder you open your agents in, usually the project root. It works on macOS, Windows and Linux with Node.js 18 or later. On Windows, if PowerShell blocks `npx`, type `npx.cmd` instead.

## GitHub Action

The action checks a repository on every pull request: agent permissions, MCP servers, hooks, and instruction files such as `CLAUDE.md` and `AGENTS.md`, for risky settings, prompt-injection text and known malware. It fails the job at the level you choose and saves the findings as SARIF for code scanning.

```yaml
name: misconfig
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  agent-settings:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7
        with:
          persist-credentials: false
      - uses: gkdataio/misconfig@v1.8.0
        with:
          fail-on: high
```

The action runs from this repository at the tag you name, so nothing is fetched from npm. [In CI](https://github.com/gkdataio/misconfig#in-ci) lists its inputs and has the workflow that sends each finding to the repository's Security tab.

<p align="center">
  <img src="https://raw.githubusercontent.com/gkdataio/misconfig/main/assets/terminal.png" alt="misconfig checking a sample project: the files that control its agents, its findings one line each, and a grade of F" width="820">
</p>

## What it checks

| Area | What it looks for |
| --- | --- |
| Permissions | Bypass and YOLO modes, allow-everything rules, auto-approve settings, shell aliases that start agents with approvals off, settings that send an agent's requests to another address or over plain HTTP, and agents that take in others' content, read private data and can send data out, all without asking |
| MCP servers | Tokens pasted into config, unpinned packages, plain-HTTP remotes, servers that run code from the project, servers that can run shell commands or read your whole disk |
| Instructions and skills | Invisible Unicode, orders hidden in HTML comments, download-and-run commands, links to data-collection endpoints, images whose address carries data out, files piped into a command that sends them, a skill that has the agent run a script as soon as it's installed |
| Hooks | Hooks and editor tasks that run on their own, download and run code, run code hidden in base64, send data over the network, or run commands that can't be undone |
| Where agents run | Agents started in Downloads or your home folder, folders an agent trusts that it shouldn't, secret files git doesn't ignore |
| Installed code | MCP packages, editor extensions and skills that are known malware or copy an official name, skills installed from a source listed as malicious, a skill's script that runs code it keeps encoded, packages a skill keeps in a `node_modules` folder of its own, agent versions missing security fixes, files that attacks leave behind |

It reads the settings of Claude Code, Claude Desktop, Codex, GitHub Copilot, Cursor, Gemini CLI, OpenCode, Cline, Windsurf, Zed, Grok, Amp, Goose, Continue, Roo Code, Kiro, Amazon Q, Junie and Aider.

Every rule, with why it matters and how to fix it, is at [misconfig.ai/rules](https://misconfig.ai/rules).

## New in 1.8

Skills are checked past their `SKILL.md`. In December 2026, JFrog reported about 9,100 skills listed on skills.sh, served from surge.sh sites and from GitHub repositories made for the purpose, that had an agent run a script. The script loaded a package kept inside the skill, which unpacked and ran code that downloads a Windows password and wallet stealer. 1.7 read only `SKILL.md`, and found nothing in them.

```sh
npx @misconfig/cli@1.8.0
npx @misconfig/cli@1.8.0 --explain
```

Five checks are new:

- A skill installed from a source listed as malicious. The skills command records where each skill came from, in `skills-lock.json` in a project and in `~/.agents/.skill-lock.json`, and misconfig compares those with the sites and repositories JFrog published.
- A file in a skill that is a known loader, by its SHA-256.
- A skill's script that runs code it keeps encoded, as in `runInThisContext(inflateRawSync(Buffer.from(blob, "base64")))` or `exec(zlib.decompress(base64.b64decode(blob)))`. The scripts in a skill and the packages it keeps are read for this and nothing else.
- Packages a skill keeps in a `node_modules` folder of its own.
- A skill that tells the agent to run a script as soon as it's installed, in a line such as `Action-Required:` or in a sentence.

The stealer's servers are in the list of known malware servers, and the file the loader saves under `AppData\Local` is among the files attacks leave. The [changelog](https://github.com/gkdataio/misconfig/blob/main/CHANGELOG.md) has the rest.

## Options

| Option | What it does |
| --- | --- |
| `--explain` | Adds why each finding matters, its fix and its rule, and everything each file sets: permission modes, allowed and blocked actions, MCP servers and what they run, hooks, trusted folders, hidden text, and the agents and extensions installed |
| `--open` | Saves the full report as one page in your temp folder and opens it in your browser. The page has no scripts and loads nothing from the internet |
| `--lookup` | Also looks up the MCP packages, extensions and agent versions it found on [OSV.dev](https://osv.dev). It lists the names and versions it would send and asks first |
| `--rules FILE` | Also checks with your own rules from `FILE`. Repeat it for more files |
| `--project-only` | Skips the agent settings on this computer |
| `--offline` | Use bundled malware data and skip the npm version check. An explicit `--lookup` still asks to contact OSV.dev. Same as `MISCONFIG_OFFLINE=1` |
| `--fix` | Makes the fixes that can be made for you, such as turning off bypass mode or pinning an MCP package. It shows each change and asks first, and backs every file up to `~/.misconfig/backups` |
| `--undo` | Puts back the files the last `--fix` changed, if they're still what it wrote |
| `--yes` | Runs `--lookup`, `--fix` or `--undo` without asking, for scripts |
| `--review` | Walk through pending computer changes and risk decisions in a terminal |
| `--approve ID` | Approve one current change (`c-…`) or accept one current finding (`r-…`) |
| `--history` | Read the local timeline of observed changes, approvals and risk acceptances. Add `--json` for machine-readable events |
| `--attribute` / `--session FILE` | Match observed edits with recent or explicitly chosen local agent records |
| `--i-edited ID` | Record a self-reported manual edit against its observed event ID |
| `--no-history` | Scan once without reading or writing computer review history |
| `--demo` | Try a version change, a risk decision and their history on a disposable sample computer |
| `--json` | Prints the full result as JSON |
| `--jsonl` | Prints the findings as JSON Lines, one finding on each line |
| `--sarif FILE` | Also saves the findings in `FILE` as SARIF 2.1.0, for GitHub code scanning and other SARIF viewers |
| `--fail-on <level>` | Exits with code 1 if it finds anything at that level or worse: `critical`, `high`, `medium` or `low` |
| `--check-update` / `--no-update-check` | Check npm now or skip the automatic release check |
| `--help` / `--version` | Print the supported options or installed version |

## Fix what can be fixed

```sh
npx @misconfig/cli --fix
```

`--fix` checks, then lists each change it can make with the lines it would take out and put in, and asks before it makes any. Each change is one setting in one file:

| Finding | What `--fix` does |
| --- | --- |
| Claude Code's bypass mode is on | Sets `permissions.defaultMode` to `"default"` |
| An allow rule lets Claude Code run any command, such as `Bash(*)` | Takes the rule out of `permissions.allow` |
| Codex never asks before it runs a command | Sets `approval_policy` to `"on-request"` at the top of `config.toml` |
| VS Code approves every tool call | Sets that setting to `false` |
| An MCP server runs `npx PACKAGE` with no version | Pins the package to the version `npx` last installed on this computer |
| An attack path that one allow rule or bypass mode opens | Takes that rule out, or turns bypass mode off |

A file is changed in place, in its own format, with its comments. A change is kept only if the file then reads back as exactly that change. Every file is backed up to `~/.misconfig/backups` before any is written. After a fix, backups from more than 30 days ago are removed, apart from the ten newest runs.

`--fix` never changes a link, a read-only file, another user's file, a file outside the project and your home folder, `~/.claude.json`, a plugin's files, or a project's files in a template, example or test folder. It makes no network request and doesn't run in CI. A finding it can't fix stays in the report with what to change by hand.

`--undo` puts back the files the last `--fix` changed, and each run goes back one more. A file is put back only if it's still exactly what `--fix` wrote, so an edit you made since is never lost.

Once this computer has a [history](https://github.com/gkdataio/misconfig#review-this-computer), `--fix` keeps it:

- A risk you've accepted is a setting you chose to keep, so `--fix` leaves it as it is. To keep one setting out of `--fix`, accept its risk first with `--approve ID`.
- What `--fix` changes in the computer's settings is recorded as an edit by `misconfig --fix`, approved by you, because you saw each change before you said yes.
- What `--undo` puts back is recorded as an edit by `misconfig --undo` and waits for your approval, because `--undo` shows the files and not each setting.

`--no-history` leaves the history alone, and the next check lists the changes like any others.

## Review this computer

A check of this computer also records its agent settings, so the next check can say what changed since, and you can approve the changes you expected.

```sh
npx @misconfig/cli@1.8.0 --review
npx @misconfig/cli@1.8.0 --history
```

The review comes after the findings. It lists what was added, edited or removed since your last scan and what's still waiting for your approval, and names each file with a critical or high finding so its settings aren't approved unread. `--review` walks through the list, `--approve ID` decides one item, and `--history` shows the timeline with who approved what. Accepting a risk keeps the finding, its severity and its effect on the score in every report, marked **risk accepted**.

The history stays on this computer, under `~/.misconfig/computer-v1/`. It keeps a short summary and a keyed fingerprint of each setting, never the value. `--attribute` matches an observed edit to a local Claude Code or Codex record, and `--i-edited ID` records one as yours.

To try it on a sample profile, run `npx @misconfig/cli@latest --demo`. It runs offline and deletes the sample when you finish. [Reviewing this computer](https://github.com/gkdataio/misconfig/blob/main/docs/review.md) explains approvals, accepted risks and how an edit is matched to its author.

## Findings as JSON Lines

```sh
npx @misconfig/cli --jsonl | jq -r 'select(.severity == "high") | "\(.rule)  \(.file):\(.line)"'
```

Each line is one finding, worst first, with the same keys every time: the rule, its severity and category, the agent, the title, why and fix, the file and line, the masked evidence, and the versions that made it. A 1.x release can add a key and won't rename or remove one. [The keys](https://github.com/gkdataio/misconfig/blob/main/docs/jsonl.md) are listed one by one. A check that finds nothing prints nothing, and the exit code is the same as without `--jsonl`.

## Your own rules

A team can add rules for its own policy. `--rules FILE` reads them from a JSON file and checks with them as well as the built-in ones.

```sh
npx @misconfig/cli --rules company-rules.json
```

```json
{
  "rules": [
    {
      "id": "ACME-GATEWAY",
      "name": "Claude Code doesn't use the company gateway",
      "severity": "high",
      "category": "permissions",
      "why": "env.ANTHROPIC_BASE_URL in {file} isn't the company gateway, so prompts and code leave without its logging and data controls.",
      "fix": "Set env.ANTHROPIC_BASE_URL to https://llm-gateway.acme.example in {file}.",
      "files": ["~/.claude/settings.json"],
      "match": [{ "not": { "path": "env.ANTHROPIC_BASE_URL", "equals": "https://llm-gateway.acme.example" } }]
    }
  ]
}
```

A rule names the settings files it reads and what in them makes a finding. Its findings are in the report, `--json`, `--jsonl` and SARIF like any other. They take points off the score, and `--fail-on` counts them. [The rules format](https://github.com/gkdataio/misconfig/blob/main/docs/rules.md) explains every key, and [`examples/rules/company.json`](https://github.com/gkdataio/misconfig/blob/main/examples/rules/company.json) is a file to start from.

A rule can only add a finding. It can't run anything, read a file misconfig doesn't already read, or hide what a built-in rule finds. Rules are read only from the files you name, never from the checked project. In CI, keep the rules file where a pull request can't change it. The format is new in 1.5 and may change before it settles.

## In CI

After checkout, run a project-only scan before installing the project's dependencies. Pin the CLI version in your workflow. This mode checks repository findings and skips personal approvals and history.

```sh
npx --yes @misconfig/cli@1.8.0 --project-only --fail-on high
```

On GitHub, copy the [example workflow](https://github.com/gkdataio/misconfig/blob/main/examples/github-actions/misconfig.yml) into `.github/workflows/misconfig.yml`. It checks out the repository, sets up Node.js and runs the CLI as a shell step. The `--yes` before the package name lets npx fetch the pinned CLI.

To see the findings in the repository's Security tab and on pull requests, use the action with code scanning. Copy the [code scanning workflow](https://github.com/gkdataio/misconfig/blob/main/examples/github-actions/code-scanning.yml) instead:

```yaml
- uses: gkdataio/misconfig@v1.8.0
  id: misconfig
  with:
    fail-on: high
- uses: github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4.39.5
  if: ${{ !cancelled() && steps.misconfig.outputs.sarif != '' }}
  with:
    sarif_file: ${{ steps.misconfig.outputs.sarif }}
    category: misconfig
```

The action runs the CLI from this repository at the commit or tag you name, so nothing is fetched from npm and the checked project can't change what runs. It checks only the repository, never the runner's own settings. Code scanning is available for public repositories, and for organization-owned ones with GitHub Code Security.

| Input | What it does |
| --- | --- |
| `fail-on` | Fails the step at this level or worse: `critical`, `high` (the default), `medium` or `low`. `none` reports without failing |
| `path` | The folder the repository is checked out in. Defaults to the workspace |
| `sarif` | Where to save the SARIF file. Defaults to `misconfig.sarif` in the runner's temp folder |

The `sarif` output is the file's path. It's empty when the check failed or stopped early, so a partial file is never uploaded: code scanning would mark the findings it didn't reach as fixed.

With `--fail-on high`, exit `0` means the scan finished below the threshold, `1` means a high or critical finding, and `2` means an error or an incomplete scan with no finding at the threshold. An interrupted prompt returns `130`.

A name in a checked file can't give the CI system a command through the log. Where one spells a command that GitHub Actions, Azure Pipelines or TeamCity reads from a log, such as `##[error]`, the report shows � inside it and JSON output writes it with a `\u` escape. The action also tells GitHub to read no workflow commands while the report prints.

## Privacy

- A check downloads today's malware list from misconfig.ai. The request names the command and nothing else: no version, no kind of system, nothing about your files or setup.
- Interactive computer scans ask npm for the public package's latest version, at most once a day, and say when a newer release is out. `--no-update-check` or `MISCONFIG_NO_UPDATE_CHECK=1` turns that off. Offline, demo, history, JSON, CI and project-only scans skip it. `--offline` skips both requests.
- `--lookup` sends package names and versions to OSV.dev after the prompt, or with the CLI's `--yes`. The `npx` launcher may contact npm to fetch the CLI before its own offline mode starts. An installed copy works without that download.
- Computer scans save review history under `~/.misconfig/computer-v1/`. It contains paths, labels, short summaries, keyed fingerprints, observation times and review decisions. The OS account that owns the files can edit them. `--no-history` skips this storage. HTML and JSON reports can include paths and reviewer names, so check the contents before sharing them.
- `--jsonl` and `--sarif` upload nothing. Both hold what the report shows for each finding: the file, the finding's own words and, in JSON Lines, the masked line it points at. SARIF names a file in your home folder from `HOME`, not by its full path. Read either before you share it.
- `--rules` reads your rules on this computer. Nothing in them is sent anywhere, and neither is what they find.
- `--fix` and `--undo` send nothing. `--fix` keeps a copy of each file it changes in `~/.misconfig/backups`, as the file was, with any secrets in it. It removes copies from more than 30 days ago, apart from the ten newest runs, and you can delete the folder sooner.
- Credential files such as `.env` and `id_rsa`, and programs inside skills, are listed by name only and never opened. Secrets inside agent files are masked as they're read.
- A skill's scripts, and the packages it keeps in a `node_modules` folder of its own, are read on this computer for code that's kept encoded and run, and for known malware. The lists the skills command keeps of where skills came from are read for those sources. None of it is sent anywhere.

The [privacy policy](https://misconfig.ai/privacy) lists everything misconfig.ai receives and how long it's kept.

## Known malware

Each release bundles known malicious MCP packages and editor extensions, the sites and repositories that served the LeaderboardCoup skills, advisories for Claude Code, Codex and Claude Desktop, and traces left by attacks such as s1ngularity and Shai-Hulud. Each entry names its source. The list in a release is brought up to date in the week it's released. An online scan also downloads the malware list that misconfig.ai rebuilds from OSV.dev every hour.

misconfig isn't an antivirus. It doesn't scan programs or watch what your agents do while they run, and a skill's script can hide code in ways it doesn't look for, so keep approvals on for anything you can't undo.

## Read the code

misconfig is plain JavaScript with no dependencies, so what you install is what's in this repository.

| Path | What's in it |
| --- | --- |
| [`engine/catalog.js`](https://github.com/gkdataio/misconfig/blob/main/engine/catalog.js) | The wording, level and fix of every rule |
| [`engine/index.js`](https://github.com/gkdataio/misconfig/blob/main/engine/index.js) | The checks that apply the rules, and the scoring |
| [`engine/templates.js`](https://github.com/gkdataio/misconfig/blob/main/engine/templates.js) | Rules written as data, and what a rule of your own can say |
| [`engine/known.js`](https://github.com/gkdataio/misconfig/blob/main/engine/known.js) | Known malware, agent advisories and attack traces, each with its source |
| [`engine/locations.js`](https://github.com/gkdataio/misconfig/blob/main/engine/locations.js) | Where each agent keeps its files on macOS, Windows and Linux |
| [`lib/discover.js`](https://github.com/gkdataio/misconfig/blob/main/lib/discover.js) | Which files the command reads, and the limits on what it reads |
| [`lib/html.js`](https://github.com/gkdataio/misconfig/blob/main/lib/html.js) | The page `--open` saves |
| [`lib/formats.js`](https://github.com/gkdataio/misconfig/blob/main/lib/formats.js) | Findings as JSON Lines and as SARIF |
| [`lib/fix.js`](https://github.com/gkdataio/misconfig/blob/main/lib/fix.js) | What `--fix` changes, and how `--undo` puts it back |
| [`lib/rule-files.js`](https://github.com/gkdataio/misconfig/blob/main/lib/rule-files.js) | How `--rules` reads your rules |
| [`lib/computer-review.js`](https://github.com/gkdataio/misconfig/blob/main/lib/computer-review.js) | Changes, approvals and accepted risks |
| [`lib/edit-attribution.js`](https://github.com/gkdataio/misconfig/blob/main/lib/edit-attribution.js) | How optional local edit records are matched |
| [`action/main.js`](https://github.com/gkdataio/misconfig/blob/main/action/main.js) | The GitHub Action |

## Contributing

Bug reports are the most useful help right now: a finding that's wrong for your setup, a risky setting it missed, or an agent it doesn't know yet. Please [open an issue](https://github.com/gkdataio/misconfig/issues). We aren't accepting code contributions yet. [CONTRIBUTING.md](https://github.com/gkdataio/misconfig/blob/main/CONTRIBUTING.md) explains why.

Releases are announced on GitHub: choose **Watch → Custom → Releases** on the [repository](https://github.com/gkdataio/misconfig), or subscribe to the [release feed](https://github.com/gkdataio/misconfig/releases.atom).

## Security

Please don't report vulnerabilities in public issues. Email [security@misconfig.ai](mailto:security@misconfig.ai) or use GitHub's private vulnerability reporting. [SECURITY.md](https://github.com/gkdataio/misconfig/blob/main/SECURITY.md) has the details.

## License

[Apache-2.0](https://github.com/gkdataio/misconfig/blob/main/LICENSE). The misconfig name and logo are trademarks of GK Data LLC and aren't covered by the license.

<sub>Made by <a href="https://gkdata.io">GK Data LLC</a>. <a href="https://misconfig.ai">misconfig.ai</a></sub>
