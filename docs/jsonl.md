# Findings as JSON Lines

```sh
npx @misconfig/cli --jsonl | jq -r 'select(.severity == "high") | "\(.rule)  \(.file):\(.line)"'
```

Each line is one finding:

| Key | What it holds |
| --- | --- |
| `type` | `finding`. A later release may print other kinds of lines, so select on it |
| `rule` | The rule's ID, such as `MCP-UNPINNED` |
| `severity` | `critical`, `high`, `medium`, `low` or `info` |
| `category` | `permissions`, `mcp`, `instructions`, `hooks`, `workspace` or `installs` |
| `agent` | The agent it affects, such as `Claude Code`, or `null` |
| `title`, `why`, `fix` | The finding, in the report's words |
| `file`, `line` | Where it is. A file in the checked folder is named from that folder, one in your home folder starts with `~/`, and any other has its full path. `null` when a finding isn't about one file or one line |
| `evidence` | The line the finding points at, with secrets masked, or `null` |
| `ruleUrl` | The rule at [misconfig.ai/rules](https://misconfig.ai/rules). For one of your own rules, its `reference`, or `null` without one |
| `checkedAt` | When the check ran, in UTC |
| `ruleset`, `cli` | The versions of the rules and of the CLI that made the line |

A 1.x release can add a key and won't rename or remove one. Every key is always there. Marks that reorder text, and characters that some programs treat as line breaks, are written as `\u` escapes, so a checked file can't add a line or change how one reads on screen. A check that finds nothing prints nothing, and the exit code is the same as without `--jsonl`.
