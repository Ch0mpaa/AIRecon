# Known limitations

Honest, current limitations of AIRecon 0.1.0. Everything listed here is
either fail-closed by design or an accepted defect with a documented
workaround.

## Network containment (fail closed, by design)

Containment is Linux-only (root, iproute2, nftables). On every other
platform — Windows, macOS, non-root Linux — external tool execution is
**disabled** with honest skip records; native pure-Python recon is never
gated. On supported hosts, the following limits are inherent to the
design:

- No DNS inside containment: only literal IP destinations work.
- No IPv6 egress: v6 connections fail rather than bypass the relay.
- No UDP relay: UDP and raw packets are dropped at the host veth.
- nmap runs in connect mode (`-Pn -n -sT`); raw SYN scans and host
  discovery cannot traverse the relay.
- The host firewall must permit the relay port on the veth host address.

Full support matrix and cleanup guarantees:
[docs/network-containment.md](docs/network-containment.md).

## Tool integrations

- Every adapter (Schemathesis, ModelScan, MCP Inspector, garak,
  Promptfoo, PyRIT) is gated on its external binary. Nothing is
  installed for you and nothing runs unless the operator explicitly
  installs the tool. Missing tools produce skipped execution rows.
- The LLM red-team adapters (garak, Promptfoo, PyRIT) have **not**
  been independently verified to the same standard as the core and the
  Schemathesis/ModelScan/MCP-Inspector trio. They remain opt-in and
  binary-gated; treat their output accordingly. There is no pip extra
  for them by design — see
  [docs/redteam-adapters.md](redteam-adapters.md) for the per-backend
  operator setup (including the CPU-only garak install).

## Known defects

- **`nmap_refine.build_version_argv` never includes the target host in
  the generated argv** (nmap aborts with "TARGET REQUIRED"). The
  engine detects the failure and falls back to its built-in service
  classifiers, so scans complete, but nmap version refinement
  (`-sV`) never actually contributes. Fixing this is scheduled for the
  next release; until then, run nmap manually if you need version
  detection.
