// Brings the list of known malware in engine/known.js up to date before a
// release. Someone who checks offline, or whose download of today's list
// fails, has only the list in the release.
//
// It reads the list misconfig.ai publishes, which is rebuilt from OSV.dev,
// keeps the entries a check would accept from it, and writes the ones the
// release doesn't have yet into known.js with the day the list was made.
// Run it on the release branch and review the change like any other:
//
//   node .github/scripts/update-known.mjs              from misconfig.ai
//   node .github/scripts/update-known.mjs list.json    from a saved copy

import { readFile, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { addKnownMalware } from "../../engine/known.js";

const FEED = "https://misconfig.ai/api/known";
const file = fileURLToPath(new URL("../../engine/known.js", import.meta.url));

async function download() {
	const res = await fetch(FEED, { headers: { "user-agent": "misconfig-cli" }, signal: AbortSignal.timeout(20_000) });
	if (!res.ok) throw new Error(`${FEED} answered ${res.status}.`);
	const text = await res.text();
	if (text.length > 4 * 1024 * 1024) throw new Error(`${FEED} sent more than 4 MB.`);
	return text;
}

const feed = JSON.parse(process.argv[2] ? await readFile(process.argv[2], "utf8") : await download());
// The same check a download gets: every value in the shape the lists use,
// and nothing the release already lists.
const added = addKnownMalware(feed);
if (!added) throw new Error("That isn't a list of known malware.");

const row = (values) => `\t[${values.map((v) => JSON.stringify(v)).join(", ")}],\n`;
const packages = added.packages.map((key) => {
	const [, ref, versions] = feed.packages.find((p) => Array.isArray(p) && p[0] === key);
	return row([key.slice(0, key.indexOf(":")), key.slice(key.indexOf(":") + 1), ref, versions]);
});
// An extension listed on both marketplaces comes once for each.
const extensions = feed.extensions.filter((x) => Array.isArray(x) && added.extensions.includes(x[0])).map(row);

// Each change must find its one place in the file.
function put(text, anchor, insert) {
	const at = text.indexOf(anchor);
	if (at < 0 || text.indexOf(anchor, at + 1) >= 0) throw new Error(`known.js doesn't have ${JSON.stringify(anchor.trim())} exactly once.`);
	return text.slice(0, at + anchor.length) + insert + text.slice(at + anchor.length);
}
let text = await readFile(file, "utf8");
text = put(text, "const OSV_SINCE = [\n", packages.join(""));
text = put(text, "const OSV_EXTENSIONS = [\n", extensions.join(""));
const day = /export const KNOWN_AS_OF = "\d{4}-\d{2}-\d{2}";/;
if (!day.test(text)) throw new Error("known.js doesn't set KNOWN_AS_OF.");
text = text.replace(day, `export const KNOWN_AS_OF = "${feed.updated.slice(0, 10)}";`);
await writeFile(file, text);
console.log(`known.js: ${packages.length} packages and ${extensions.length} extension listings added. The list is as of ${feed.updated.slice(0, 10)}.`);
