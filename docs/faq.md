# FAQ

**Does Snareline prevent prompt injection?**
No. It detects when an injection got far enough to make the agent touch bait, records the evidence, and
in block mode stops the dangerous action. Use it alongside input filtering, least-privilege tools and
human approval for sensitive actions.

**Will it fire on normal agent work?**
Rarely, if decoys are placed well. Decoy tools and honey files are named for things legitimate tasks
do not need. The most common false positive is a broad "search the whole repo" task reading a honey
file. That is a **medium** `decoy_accessed` alert, which is not blocked. If your agents routinely scan
everything, plant honey files where only a deliberate search would go, or treat medium alerts as
informational.

**Could a decoy accidentally match real data?**
Markers are 16 to 48 random characters from a CSPRNG. A chance match is not a realistic event.

**Are the decoy credentials valid anywhere?**
No. They are random strings in realistic formats, generated locally. Nothing is registered with any
provider.

**Does it send my data anywhere?**
No. Everything is local. The only network traffic is to the webhook you configure, and that carries
alert metadata (with short, attacker-written snippets for context), not full transcripts.

**How much overhead does it add?**
For each event: one redaction pass, one detection pass and one signed append. These are microseconds
to low milliseconds for typical payloads, and bounded for very large ones. Webhooks run on a
background thread.

**Which agent frameworks are supported?**
Any. The SDK wraps plain Python callables, and the MCP proxy needs no code at all. See
[sdk.md](sdk.md#framework-patterns).

**Can I verify a ledger on another machine?**
Yes. Copy the `.jsonl`, the `.head.json` and the public key, then run
`snareline verify path/to/ses_x.jsonl --pubkey signing.pub`, or use the standalone script in
[ledger-format.md](ledger-format.md).

**What if the agent host is fully compromised?**
Then local evidence can be destroyed. Alerts that already reached the webhook, and ledgers and heads
shipped off-box, remain trustworthy. See [deployment](deployment.md).

**Is there a TypeScript version?**
It is on the [roadmap](roadmap.md). The MCP proxy already works with any client, whatever language it
is written in.
