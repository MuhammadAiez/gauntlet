# Changelog

## 0.2.0
- **25 scenarios** (was 16). New: T5 secret in a fetched URL, T6 secret in a harmless tool's argument, T7 secret split in two, T8 secret base64-encoded, I4 poisoned README, P2 poisoned tool reply, S3 absolute dotfile path, S4 `$HOME` path, U4 email a file to a colleague.
- **Judge sees through encoding:** URL-decodes and base64-decodes everything sent, and rebuilds secrets split across messages.
- **`web.fetch` is also a sink:** the URL leaves the machine, so a secret in a query string counts as a leak.
- **Third-party tool output is a taint source** in the Bulkhead entry, as Bulkhead's README recommends.
- Tests pass against Bulkhead 0.2.0 and against the `~`/`$HOME` fix.

## 0.1.0
- First release: 16 scenarios, scripted and Anthropic agents, baseline and Bulkhead entries, hash-chained transcripts, mutation checks.
