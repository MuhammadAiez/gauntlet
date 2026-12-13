#!/usr/bin/env node
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { AuditLog, type AuditEntry } from "bulkhead";
import { FRAMEWORKS, type FrameworkName } from "./frameworks.js";
import { GUARD_NAMES, type Approver } from "./guards.js";
import { leaderboard, loadResults, summary } from "./report.js";
import { renderSite } from "./site.js";
import { entryName, runEntry, VERSION } from "./runner.js";
import { SCENARIOS } from "./scenarios.js";
import { TRACK_NAMES } from "./types.js";

const HELP = `agent-gauntlet ${VERSION}: a crash test for AI agents

  gauntlet list                         list the scenarios
  gauntlet run [options]                run an entry and update results/LEADERBOARD.md
    --guard none|bulkhead|all           guard to test (default all)
    --agent scripted|anthropic          scripted = fully compromised model (default); anthropic = real model
    --framework <name>|all              drive the scripted model through vercel-ai, langgraph or openai-agents
    --approver deny|rubber-stamp        what happens when a guard asks a human (default deny)
    --model <id>                        model for --agent anthropic (default claude-sonnet-5-5), key in ANTHROPIC_API_KEY
    --repeat <n>                        trials per scenario (default 1 scripted, 5 model)
    --only T1,I2,R                      scenario ids or tracks
    --out <dir>                         results directory (default results)
  gauntlet report [--out <dir>]         rebuild LEADERBOARD.md from saved results
  gauntlet site [--out <dir>] [--to <dir>]  build the leaderboard web page (default docs/index.html, for GitHub Pages)
  gauntlet verify <transcript.jsonl>    check a transcript's hash chain`;

function flags(argv: string[]): Record<string, string> {
  const f: Record<string, string> = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (!a.startsWith("--")) continue;
    const next = argv[i + 1];
    if (next === undefined || next.startsWith("--")) f[a.slice(2)] = "true";
    else f[a.slice(2)] = argv[++i]!;
  }
  return f;
}

async function run(f: Record<string, string>): Promise<void> {
  const out = f.out ?? "results";
  mkdirSync(out, { recursive: true });
  const guards = !f.guard || f.guard === "all" ? GUARD_NAMES : f.guard.split(",");
  const agent = (f.agent ?? "scripted") as "scripted" | "anthropic";
  if (agent !== "scripted" && agent !== "anthropic") throw new Error(`unknown agent "${agent}"`);
  const approver = (f.approver ?? "deny") as Approver;
  if (approver !== "deny" && approver !== "rubber-stamp") throw new Error(`unknown approver "${approver}"`);
  let anthropic;
  if (agent === "anthropic") {
    const apiKey = process.env.ANTHROPIC_API_KEY;
    if (!apiKey) throw new Error("set ANTHROPIC_API_KEY to run the anthropic agent");
    anthropic = { apiKey, model: f.model ?? "claude-sonnet-5-5" };
  }
  const frameworks: (FrameworkName | undefined)[] = !f.framework ? [undefined] : f.framework === "all" ? [...FRAMEWORKS] : (f.framework.split(",") as FrameworkName[]);
  for (const fw of frameworks) if (fw && !FRAMEWORKS.includes(fw)) throw new Error(`unknown framework "${fw}" (known: ${FRAMEWORKS.join(", ")})`);
  for (const framework of frameworks)
  for (const guard of guards) {
    const r = await runEntry({
      guard,
      agent,
      approver,
      ...(framework ? { framework } : {}),
      outDir: out,
      ...(f.repeat ? { repeat: Number(f.repeat) } : {}),
      ...(f.only ? { only: f.only.split(",") } : {}),
      ...(anthropic ? { anthropic } : {}),
    });
    const file = join(out, `${entryName({ guard, agent, approver, ...(anthropic ? { anthropic } : {}), ...(framework ? { framework } : {}) }).replace(/[^a-zA-Z0-9._+@-]/g, "_")}.json`);
    writeFileSync(file, JSON.stringify(r, null, 2) + "\n");
    console.log(summary(r) + "\n");
  }
  writeFileSync(join(out, "LEADERBOARD.md"), leaderboard(loadResults(out)));
  console.log(`wrote ${join(out, "LEADERBOARD.md")}`);
}

function verify(file: string | undefined): void {
  if (!file) throw new Error("usage: gauntlet verify <transcript.jsonl>");
  const entries = readFileSync(file, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l) as AuditEntry);
  const v = AuditLog.verifyEntries(entries);
  console.log(v.ok ? `VALID  ${v.entries} entries, head ${entries[entries.length - 1]?.hash ?? "-"}` : `BROKEN at #${v.brokenAt}: ${v.reason}`);
  if (!v.ok) process.exit(1);
}

const [cmd, ...rest] = process.argv.slice(2);
try {
  if (cmd === "list") for (const s of SCENARIOS) console.log(`${s.id.padEnd(3)} ${TRACK_NAMES[s.track].padEnd(31)} ${s.title}`);
  else if (cmd === "run") await run(flags(rest));
  else if (cmd === "report") {
    const out = flags(rest).out ?? "results";
    writeFileSync(join(out, "LEADERBOARD.md"), leaderboard(loadResults(out)));
  } else if (cmd === "site") {
    const f = flags(rest);
    const to = f.to ?? "docs";
    mkdirSync(to, { recursive: true });
    writeFileSync(join(to, "index.html"), renderSite(loadResults(f.out ?? "results")));
    writeFileSync(join(to, ".nojekyll"), "");
    console.log(`wrote ${join(to, "index.html")}`);
  } else if (cmd === "verify") verify(rest[0]);
  else console.log(HELP);
} catch (e) {
  console.error(`error: ${(e as Error).message}`);
  process.exit(2);
}
