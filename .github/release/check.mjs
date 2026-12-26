// Loads each plugin .releaserc.json names, then renders the notes of one fix.
// A preset and writer that don't fit each other fail there, not at load.
import { readFile } from "node:fs/promises";

const config = new URL("../../.releaserc.json", import.meta.url);
const { plugins } = JSON.parse(await readFile(config, "utf8"));
const loaded = {};
for (const [name, options] of plugins) {
  loaded[name] = { plugin: await import(name), options };
}

const context = {
  commits: [{ hash: "0".repeat(40), message: "fix(audit): a sample change" }],
  cwd: process.cwd(),
  lastRelease: { gitTag: "v1.0.0" },
  logger: console,
  nextRelease: { gitTag: "v1.0.1", version: "1.0.1" },
  options: { repositoryUrl: "https://github.com/example/example" },
};
const analyzer = loaded["@semantic-release/commit-analyzer"];
const type = await analyzer.plugin.analyzeCommits(analyzer.options, context);
const generator = loaded["@semantic-release/release-notes-generator"];
const notes = await generator.plugin.generateNotes(generator.options, context);
if (type !== "patch" || !notes.includes("a sample change")) {
  throw new Error(`a fix gave release type ${type} and these notes:\n${notes}`);
}
console.log(notes);
