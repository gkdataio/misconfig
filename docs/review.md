# Reviewing this computer

A check of this computer also records its agent settings, so the next check can say what changed.

```sh
npx @misconfig/cli --review
npx @misconfig/cli --history
```

Your first scan lists the settings available for review. **Since your last scan** shows later additions, edits and removals. **Awaiting your approval** also includes changes you skipped. The review comes after the findings, and names each file with a critical or high finding so its settings aren't approved unread. The same local history follows you across project folders.

In `--review`, press **Y** to approve the displayed item, **Enter** to skip it, or **Q** to finish. Each decision is saved immediately. To decide one item by ID, run `--approve ID`. The command checks the current value again before saving your decision.

Approving a setting records the value you expect. Accepting a risk separately marks that finding **risk accepted**, and `--explain` adds the date and the approving account. Its severity and effect on the score stay in text, JSON and HTML. **Earlier risk decisions** lists accepted findings that have disappeared or whose file could not be verified. A skipped change stays pending until you approve it or the setting returns to its approved value.

misconfig compares the computer and administrator settings it discovers, including MCP servers, hooks, permissions, instructions, shell settings, installed agent versions and AI editor extensions. The history keeps a short summary of each setting and a keyed fingerprint, never the value, so for a full value open the named file. The report names any source it could only partly read and preserves its earlier decision.

`--history` reads the saved timeline without rescanning. It shows the observation time, any evidence about the editor, and the OS account that approved the change. People sharing a login share that reviewer name.

To try it on a sample profile, run `npx @misconfig/cli@latest --demo`. The demo changes a sample calendar server from 1.2.3 to 1.2.4 and lets you approve the update and accept a risk as the fictional account **Demo reviewer**. It runs offline and deletes the sample profile when you finish. On Windows, `demo.cmd` in the package does the same.

## Who changed a setting?

Edits that `--fix` and `--undo` make are recorded as theirs when they're made. Run `npx @misconfig/cli --offline --attribute` to match other observed edits against local Claude Code or Codex records. This works after approval, too. To read particular sessions, pass `--session "path/to/session.jsonl"` for each one.

An agent attribution requires a completed file tool, the same file, the exact change to the setting, and a tool timestamp between the two scans. Supported records include Claude Code’s Edit and Write results and Codex’s completed file changes with numbered diffs. Reconstructed patches must also match the saved file fingerprints. A shell command, file owner, or nearby agent session alone leaves the author unknown. A matching record identifies a recorded edit. Other unlogged writes can produce the same setting, and local records are editable.

If you made an edit yourself, use its `e-` ID from `--history`. For example, `npx @misconfig/cli --i-edited e-4` records your OS account as **self-reported**. Conflicting sources appear as uncertain. An edit with no matching evidence stays **Edit author unknown**.

Session records can contain private conversations and tool inputs. Only `--attribute` or `--session` reads them on your computer. Automatic discovery searches the last seven days in Claude’s projects and Codex’s sessions and archived sessions, honoring their config directory overrides. The search reads up to 48 local files, 4 MiB from the end of each, up to 32 MiB total. It reports partial coverage when a limit or read error is encountered. Only matching source labels and timestamps enter the history.
