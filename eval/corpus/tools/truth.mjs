// Ground truth for a bundle: the npm packages (name@version) whose files
// esbuild's metafile lists as inputs. Usage: node truth.mjs <metafile>
// Run it from the directory esbuild ran in: metafile paths are relative to it.
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
const [meta] = process.argv.slice(2);
const inputs = Object.keys(JSON.parse(readFileSync(meta, "utf8")).inputs);
const seen = new Map();
for (const p of inputs) {
  // Last node_modules segment wins: nested copies are their own packages.
  const i = p.lastIndexOf("node_modules/");
  if (i < 0) continue;
  const rest = p.slice(i + "node_modules/".length).split("/");
  const name = rest[0].startsWith("@") ? rest[0] + "/" + rest[1] : rest[0];
  const dir = resolve(p.slice(0, i), "node_modules", name);
  const pkg = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
  seen.set(`${name}@${pkg.version}`, { name, version: pkg.version, ecosystem: "npm" });
}
console.log(JSON.stringify([...seen.values()].sort((a, b) => a.name.localeCompare(b.name)), null, 2));
