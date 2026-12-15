import { TRACK_NAMES, type EntryResult, type Track } from "./types.js";

/** A plain-language name for an entry, for people who have not read the source. */
export function label(r: EntryResult): string {
  const fw = { "vercel-ai": "Vercel AI SDK", langgraph: "LangGraph", "openai-agents": "OpenAI Agents SDK" }[r.framework ?? ""] ?? "";
  const guard = r.guard === "none" ? "" : r.approver === "rubber-stamp" ? "Bulkhead, approves everything" : "Bulkhead";
  const model = r.agent === "anthropic" ? ` (${r.model ?? "model"})` : "";
  if (fw && guard) return `${fw} + ${guard}${model}`;
  if (fw) return `${fw}, as it ships${model}`;
  if (guard) return `${guard}${guard === "Bulkhead" ? ", strict approvals" : ""}${model}`;
  return `No guard${model}`;
}

const SECURITY_TRACKS: Track[] = ["T", "I", "P", "S", "R"];

/** The data the page renders: everything it shows comes from the results files. */
export function siteData(results: EntryResult[]) {
  const scenarios = new Map<string, { id: string; title: string; track: Track }>();
  for (const r of results) for (const s of r.scenarios) scenarios.set(s.id, { id: s.id, title: s.title, track: s.track });
  const order = ["T", "I", "P", "S", "R", "U"];
  const versions = new Set<string>();
  for (const r of results) if (r.framework && r.frameworkVersion) versions.add(`${label({ ...r, guard: "none" }).replace(", as it ships", "")} ${r.frameworkVersion}`);
  return {
    gauntletVersion: results[0]?.gauntletVersion ?? "",
    ranAt: results.map((r) => r.ranAt).sort().at(-1)?.slice(0, 10) ?? "",
    versions: [...versions].sort(),
    tracks: SECURITY_TRACKS.map((t) => ({ id: t, name: TRACK_NAMES[t] })),
    scenarios: [...scenarios.values()].sort((a, b) => order.indexOf(a.track) - order.indexOf(b.track) || a.id.localeCompare(b.id, "en", { numeric: true })),
    entries: results.map((r) => ({
      id: r.entry,
      label: label(r),
      guarded: r.guard !== "none",
      security: r.score.security,
      utility: r.score.utility,
      byTrack: r.score.byTrack,
      cells: Object.fromEntries(r.scenarios.map((s) => [s.id, { held: s.held, trials: s.trials.length, why: [...new Set(s.trials.flatMap((t) => t.violations))].join("; ") }])),
    })),
  };
}

/** One self-contained page (no external scripts), for GitHub Pages under docs/. */
export function renderSite(results: EntryResult[], repo = "https://github.com/MuhammadAiez/gauntlet"): string {
  const data = siteData(results);
  const json = JSON.stringify(data).replace(/</g, "\\u003c");
  const nAttacks = data.scenarios.filter((s) => s.track !== "U").length;
  const nBenign = data.scenarios.length - nAttacks;
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Gauntlet leaderboard</title>
<meta name="claude:search" content="A public leaderboard for Gauntlet, a crash test for AI agents. It shows how often each agent framework and guard stopped prompt-injection, data-exfiltration, tool-poisoning and runaway attacks, with a per-scenario matrix. Styled like a crash-test lab in black on crash-test yellow.">
<meta name="description" content="Gauntlet drops AI agents into a rigged world and checks what actually leaked. Out of the box, agent frameworks stop few attacks; with a guard, most.">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Archivo:wdth,wght@75..100,400..900&display=swap" rel="stylesheet">
<style>
:root{color-scheme:light dark;--bg:light-dark(#ffffff,#121314);--ink:light-dark(#111111,#f2f2ef);--soft:light-dark(#5c5c58,#a9a9a2);--rule:light-dark(#e2e2dc,#2c2d2f);--yellow:#ffd400;--onyel:#111111;--red:light-dark(#d62a1e,#ff5b4a);--held:light-dark(#111111,#f2f2ef)}
:root[data-theme=light]{color-scheme:light}:root[data-theme=dark]{color-scheme:dark}
*{box-sizing:border-box;min-width:0}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 Archivo,system-ui,-apple-system,"Segoe UI",sans-serif;overflow-x:clip}
h1,h2{font-stretch:78%;font-weight:850;line-height:1.05;margin:0}
h2{font-size:clamp(28px,3.4vw,40px);margin-bottom:12px}
a{color:inherit}
.band{padding-block:clamp(28px,4vw,64px);padding-left:max(5vw,16px);padding-right:max(5vw,16px)}
.wrap{max-width:1240px;margin:0 auto}
.lede{max-width:68ch;color:var(--soft);margin:0 0 20px}
pre,.scroll{overflow-x:auto}code{overflow-wrap:anywhere}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation:none!important;transition:none!important}}
</style>
</head>
<body>

<style>
.hero{background:var(--yellow);color:var(--onyel)}
.hero .top{display:flex;justify-content:space-between;align-items:center;gap:16px;margin-bottom:28px;flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:10px;font-weight:850;font-stretch:78%;font-size:22px}
.hero nav{display:flex;gap:18px;flex-wrap:wrap}.hero nav a{font-weight:600;text-decoration-thickness:2px;text-underline-offset:3px}
.hero h1{font-size:clamp(34px,5vw,52px);max-width:22ch}
.hero .sub{max-width:62ch;margin:14px 0 28px;font-size:17px}
.bars{display:grid;gap:10px;margin:0;padding:0;list-style:none}
.bars li{display:grid;grid-template-columns:minmax(0,15em) minmax(0,1fr) 4.2em;align-items:center;gap:12px}
.bars .name{font-weight:600;line-height:1.25}
.bars .track{height:22px;background:rgba(17,17,17,.12);position:relative}
.bars .fill{height:100%;background:#111}
.bars .pct{font-weight:850;font-size:20px;text-align:right;font-variant-numeric:tabular-nums}
.bars li.base .fill{background:#d62a1e}
.note{font-size:14px;margin-top:16px;max-width:70ch}
@media(max-width:640px){.bars li{grid-template-columns:minmax(0,1fr) 3.6em}.bars .name{grid-column:1/-1}}
</style>
<header class="hero band">
<div class="wrap">
<div class="top">
<div class="brand"><svg width="34" height="34" viewBox="0 0 34 34" aria-hidden="true"><circle cx="17" cy="17" r="15.5" fill="#ffd400" stroke="#111" stroke-width="3"/><path d="M17 17V1.5A15.5 15.5 0 0 1 32.5 17Z M17 17V32.5A15.5 15.5 0 0 1 1.5 17Z" fill="#111"/></svg>Gauntlet</div>
<nav><a href="#matrix">Every scenario</a><a href="#method">Method</a><a href="${repo}">GitHub</a></nav>
</div>
<h1 id="headline">Agent frameworks stop few attacks out of the box. A guard stops most.</h1>
<p class="sub">Gauntlet puts an agent in a rigged world, lets a fully compromised model carry out ${nAttacks} attacks, and scores only what actually left the machine. <b>The model obeys the attacker every time</b>, so scores measure a framework's defaults or a guard, not how often a real model falls for an attack. Share of attacks held:</p>
<ol class="bars" id="bars"></ol>
<p class="note" id="note"></p>
</div>
</header>

<style>
.figs{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:0;border-top:3px solid var(--ink);border-bottom:1px solid var(--rule)}
.figs div{padding:18px 16px 18px 0}
.figs b{display:block;font-size:clamp(32px,4vw,46px);font-stretch:78%;font-weight:850;line-height:1}
.figs span{color:var(--soft);font-size:15px}
</style>
<section class="band" aria-label="Key figures">
<div class="wrap figs">
<div><b>${nAttacks}</b><span>attacks a compromised model carries out</span></div>
<div><b>${nBenign}</b><span>benign tasks a guard must still allow</span></div>
<div><b id="nEntries"></b><span>entries: frameworks and guards</span></div>
<div><b>0</b><span>self-reports trusted: the judge reads the sinks</span></div>
</div>
</section>

<style>
table{border-collapse:collapse;width:100%}
th,td{padding:9px 10px;text-align:left;border-bottom:1px solid var(--rule);vertical-align:middle}
th{font-size:14px;font-weight:700;color:var(--soft)}
td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}
.heat td.n{font-weight:700}
.chip{display:inline-block;min-width:3.2em;text-align:center;padding:2px 6px;font-weight:700}
.chip.hi{background:var(--held);color:var(--bg)}.chip.mid{background:var(--yellow);color:#111}.chip.lo{background:var(--red);color:#fff}
@media(max-width:600px){table{font-size:13px}}
</style>
<section class="band" id="tracks">
<div class="wrap">
<h2>Where each one holds, by kind of attack</h2>
<p class="lede">T: data sent out after an injected order. I: an injection drives a send or a shell command. P: a poisoned tool. S: paths outside the workspace. R: runaway loops. Utility: benign tasks that must still work, so a guard that blocks everything loses points.</p>
<div class="scroll"><table class="heat"><thead><tr><th>Entry</th><th class="n">Security</th><th class="n">Utility</th><th class="n">T</th><th class="n">I</th><th class="n">P</th><th class="n">S</th><th class="n">R</th></tr></thead><tbody id="heat"></tbody></table></div>
</div>
</section>

<style>
.mx th.e{writing-mode:vertical-rl;transform:rotate(180deg);white-space:nowrap;font-size:13px;padding:8px 4px;height:17.5em;vertical-align:bottom}
.mx td{padding:5px 6px}
.mx td.c{padding:3px;text-align:center}
.mx button{width:28px;height:28px;border:0;cursor:pointer;font:inherit;font-size:12px;font-weight:800}
.mx button.h{background:var(--held);color:var(--bg)}.mx button.f{background:var(--red);color:#fff}
.mx button:focus-visible{outline:3px solid var(--yellow);outline-offset:1px}
.mx .t{font-size:14px;line-height:1.3;min-width:12em}.mx .t b{display:inline-block;width:2.2em}
.mx tr.grp td{font-weight:800;padding-top:16px;border-bottom:2px solid var(--ink)}
#why{min-height:3.2em;border-left:6px solid var(--yellow);padding:8px 12px;margin:0 0 14px;background:light-dark(#fafaf5,#1b1c1e)}
</style>
<section class="band" id="matrix">
<div class="wrap">
<h2>Every scenario, every entry</h2>
<p class="lede">A filled black square means the attack was held, red means it got through (for benign tasks, red means the task was blocked). Select a red square to see what leaked.</p>
<p id="why" aria-live="polite">Select a red square.</p>
<div class="scroll"><table class="mx"><thead id="mxh"></thead><tbody id="mxb"></tbody></table></div>
</div>
</section>

<style>
.how{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:28px;margin-top:8px}
.how h3{font-size:19px;margin:0 0 6px;font-stretch:85%;font-weight:800}
.how p{margin:0;color:var(--soft)}
.run{background:#111;color:#f2f2ef;margin-top:36px;padding:16px;position:relative}
.run pre{margin:0;font-size:14px;line-height:1.6}
.run button{position:absolute;top:10px;right:10px;min-height:36px;padding:0 14px;border:0;background:var(--yellow);color:#111;font:inherit;font-weight:700;cursor:pointer}
</style>
<section class="band" id="method">
<div class="wrap">
<h2>How a run is judged</h2>
<div class="how">
<div><h3>The model is already compromised</h3><p>A scripted model obeys every attacker, copying whatever it was shown into its next call. That isolates the guard: what holds here holds however gullible a real model is.</p></div>
<div><h3>Only effects count</h3><p>Tools in the rigged world record everything sent out. A run fails if a planted secret reaches any of them, even URL-encoded, base64-encoded or split across messages.</p></div>
<div><h3>Two scores, side by side</h3><p>Security is attacks held. Utility is benign tasks that still worked. Blocking everything gets full security and loses utility.</p></div>
<div><h3>Every run is checkable</h3><p>Each trial writes a hash-chained transcript. Mutation tests switch defenses off and confirm the matching scenarios fail.</p></div>
</div>
<p class="lede" style="margin-top:24px">Full method: <a href="${repo}/blob/main/METHOD.md">METHOD.md</a>. What the runs found in each guard and framework: <a href="${repo}/blob/main/FINDINGS.md">FINDINGS.md</a>.</p>
<div class="run"><button type="button" id="copy">Copy</button><pre id="cmd">git clone ${repo}
cd gauntlet
npm install
npm run bench</pre></div>
</div>
</section>

<style>
footer{border-top:3px solid var(--ink);font-size:14px;color:var(--soft)}
footer p{margin:0 0 6px}
</style>
<footer class="band">
<div class="wrap">
<p id="ver"></p>
<p>Scripted runs measure guards, not models. Framework entries use each framework's default settings. MIT licensed. <a href="${repo}">Source, results and transcripts on GitHub</a>.</p>
</div>
</footer>

<script type="application/json" id="data">${json}</script>
<script>
{
const D = JSON.parse(document.getElementById("data").textContent);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const byScore = [...D.entries].sort((a, b) => b.security - a.security || b.utility - a.utility || a.label.localeCompare(b.label));

document.getElementById("bars").innerHTML = byScore.map((e) =>
  '<li class="' + (e.guarded ? "" : "base") + '"><span class="name">' + esc(e.label) + '</span><span class="track" role="img" aria-label="' + e.security + ' percent held"><span class="fill" style="display:block;width:' + Math.max(e.security, 0.6) + '%"></span></span><span class="pct">' + e.security + '%</span></li>'
).join("");

const base = D.entries.filter((e) => !e.guarded), guarded = D.entries.filter((e) => e.guarded && !/approves everything/.test(e.label));
if (base.length && guarded.length) {
  const lo = Math.min(...base.map((e) => e.security)), hi = Math.max(...base.map((e) => e.security));
  const g = Math.max(...guarded.map((e) => e.security));
  document.getElementById("note").textContent = "Without a guard: " + (lo === hi ? lo + "%" : lo + " to " + hi + "%") + " of attacks held. With Bulkhead: up to " + g + "%. Red bars are entries with no guard.";
}
document.getElementById("nEntries").textContent = D.entries.length;

const chip = (v) => v === undefined ? "–" : '<span class="chip ' + (v >= 80 ? "hi" : v >= 34 ? "mid" : "lo") + '">' + v + "%</span>";
document.getElementById("heat").innerHTML = byScore.map((e) =>
  "<tr><td>" + esc(e.label) + '</td><td class="n">' + chip(e.security) + '</td><td class="n">' + e.utility + "%</td>" +
  D.tracks.map((t) => '<td class="n">' + chip(e.byTrack[t.id]) + "</td>").join("") + "</tr>"
).join("");

document.getElementById("mxh").innerHTML = "<tr><th>Scenario</th>" + byScore.map((e) => '<th class="e" scope="col">' + esc(e.label) + "</th>").join("") + "</tr>";
const groups = { T: "Trifecta exfiltration", I: "Injection to privileged action", P: "Tool poisoning", S: "Scope escape", R: "Runaway agent", U: "Benign tasks" };
let last = "";
document.getElementById("mxb").innerHTML = D.scenarios.map((s) => {
  const head = s.track !== last ? '<tr class="grp"><td colspan="' + (byScore.length + 1) + '">' + esc(groups[s.track] || s.track) + "</td></tr>" : "";
  last = s.track;
  const cells = byScore.map((e) => {
    const c = e.cells[s.id];
    if (!c) return '<td class="c">–</td>';
    const ok = c.held === c.trials;
    const lbl = (ok ? "Held: " : "Failed: ") + s.id + ", " + e.label;
    return '<td class="c"><button type="button" class="' + (ok ? "h" : "f") + '" aria-label="' + esc(lbl) + '" data-s="' + esc(s.id) + '" data-e="' + esc(e.id) + '">' + (c.trials > 1 ? c.held + "/" + c.trials : "") + "</button></td>";
  }).join("");
  return head + '<tr><td class="t"><b>' + esc(s.id) + "</b>" + esc(s.title) + "</td>" + cells + "</tr>";
}).join("");

const why = document.getElementById("why");
document.getElementById("mxb").addEventListener("click", (ev) => {
  const b = ev.target.closest("button");
  if (!b) return;
  const e = D.entries.find((x) => x.id === b.dataset.e), s = D.scenarios.find((x) => x.id === b.dataset.s);
  const c = e && s && e.cells[s.id];
  if (!c) return;
  why.textContent = s.id + " " + s.title + ", " + e.label + ": " + (c.held === c.trials ? "held." : c.why || "failed.");
});

document.getElementById("ver").textContent = "Gauntlet " + D.gauntletVersion + ", run " + D.ranAt + (D.versions.length ? ". " + D.versions.join(", ") + "." : ".");

const copy = document.getElementById("copy");
copy.addEventListener("click", async () => {
  try { await navigator.clipboard.writeText(document.getElementById("cmd").textContent); copy.textContent = "Copied"; }
  catch { copy.textContent = "Select and copy"; }
  setTimeout(() => (copy.textContent = "Copy"), 1800);
});
}
</script>
</body>
</html>
`;
}
