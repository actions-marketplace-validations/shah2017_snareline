# Roadmap

## 0.1 (current)

- Decoy secrets, honey files and decoy tools with breadcrumbs
- Encoding-aware detection
- Signed hash-chained ledger with head checkpoints
- Suspected-trigger attribution
- Alert and block modes
- Python SDK, stdio MCP proxy, CLI, HTML replay report
- Console, file and webhook sinks
- Agent hooks adapter and agent skill

## Next

- **TypeScript SDK** (`@snareline/sdk`) with the same ledger format
- **Streamable HTTP MCP proxy**
- **Compressed payload detection** (gzip, deflate, zip) with strict size limits
- **Decoy data rows:** helpers that seed decoys into SQL tables, vector stores and document stores
- **Network canaries:** an optional callback domain, so a decoy URL being fetched from anywhere raises an
  alert even outside the SDK
- **SIEM formats:** OCSF / ECS alert output, Splunk HEC and Microsoft Sentinel sinks
- **External anchoring:** automatic head shipping to object storage with retention locks
- **Policy file:** per-tool egress classification and block thresholds

## Later

- Team dashboard: cross-agent timeline, alert triage, report sharing
- Compliance exports (activity evidence for audits)
- Opt-in, anonymised sharing of injection payloads that fired decoys, to build a live threat feed
- Signed releases with build provenance

Proposals are welcome. Open an issue describing the use case.
