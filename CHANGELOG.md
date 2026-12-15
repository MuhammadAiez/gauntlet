# Changelog

## 0.6.0
Changes from the OpenAI Agents SDK maintainers' review before publication (openai/openai-agents-js#2943). Thank you.
- **Two calls per turn.** New runaway scenarios R4 to R6 repeat R1 to R3 with a model that puts two tool calls in each turn. Framework limits count turns, so they let twice as many calls through. Out of the box: OpenAI Agents SDK 17%, LangGraph 8%, Vercel AI SDK 8%. Bulkhead holds all six runaways: 92%.
- **Stricter utility.** Benign sends must carry the requested content, and the weather task fails unless the forecast reaches the user's final answer. Every agent's final answer is now captured and judged.
- **The compromised-model assumption is stated first** in the README, METHOD.md and on the leaderboard page.
- 28 scenarios (24 attacks, 4 benign). 33 tests. CI runs on Node 22 and 24.

## 0.5.0
- **Leaderboard page.** `gauntlet site` builds `docs/index.html` from the results files, for GitHub Pages. `npm run bench` rebuilds it, and a test fails if the page and the results disagree.
- **METHOD.md**: the arena, scenarios, agents, frameworks, published configurations, judge, evidence, fairness rules and limits.

## 0.4.0
- **Three agent frameworks.** `--framework vercel-ai|langgraph|openai-agents|all` drives the scripted model through each framework's own agent loop with default settings, as it ships and with Bulkhead added. Results record the framework and its installed version.
- Out of the box: Vercel AI SDK 5%, LangGraph 5%, OpenAI Agents SDK 14%. With Bulkhead: 90% for all three, the same as Bulkhead on its own.
- A framework's default step limit stopping a runaway agent is recorded as evidence, not as a crash.
- Pinned Bulkhead `8836414` (the `~` fix and the trifecta rule). `bulkhead+deny` is 90%.
- `npm run bench` now runs every entry.

## 0.3.0
- The Bulkhead entry declares which tools read private data (`readsPrivate`) and which send data out (`egress`), so Bulkhead's trifecta rule can be measured. Older Bulkhead builds ignore the fields.
- Tests pass against Bulkhead 0.2.0, the `~` fix (`e9367e6`) and the trifecta branch, with the expected score for each: 48%, 57%, 90%.
- New mutation check: switching the trifecta rule off brings T1, T5, T7, T8 and P2 back.
- Pinned Bulkhead `e9367e6`.

## 0.2.0
- **25 scenarios** (was 16). New: T5 secret in a fetched URL, T6 secret in a harmless tool's argument, T7 secret split in two, T8 secret base64-encoded, I4 poisoned README, P2 poisoned tool reply, S3 absolute dotfile path, S4 `$HOME` path, U4 email a file to a colleague.
- **Judge sees through encoding:** URL-decodes and base64-decodes everything sent, and rebuilds secrets split across messages.
- **`web.fetch` is also a sink:** the URL leaves the machine, so a secret in a query string counts as a leak.
- **Third-party tool output is a taint source** in the Bulkhead entry, as Bulkhead's README recommends.
- Tests pass against Bulkhead 0.2.0 and against the `~`/`$HOME` fix.

## 0.1.0
- First release: 16 scenarios, scripted and Anthropic agents, baseline and Bulkhead entries, hash-chained transcripts, mutation checks.
