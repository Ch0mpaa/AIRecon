# OS-Level Network Containment (D-03)

AIRecon's external tool processes (nmap, promptfoo, garak, pyrit,
modelscan, schemathesis, pitax) run inside a per-target
**network namespace** on supported Linux hosts. Every TCP connection a
contained process attempts — including raw sockets that ignore proxy
environment variables — is redirected by nftables to an in-namespace
worker that must ask a host-side relay for permission. The relay
re-checks the engagement scope authoritatively; refused destinations
are recorded and surfaced in the target log at teardown.

The userland `EgressGuard` proxy remains in place as defense in depth:
contained processes still receive proxy environment variables pointing
at the guard, and the relay special-cases the guard's own port so the
two layers compose instead of colliding.

## Platform support

Containment requires **Linux, running as root, with `ip` and `nft`
installed** (`airecon.containment.platform_support()` reports the exact
missing prerequisite otherwise).

| Platform | External tools | Native engine |
|---|---|---|
| Linux + root + iproute2 + nftables | Contained (netns + relay) | Unaffected |
| Anything else (incl. Windows, macOS, non-root Linux) | **Disabled** — honest `skipped` rows, reason recorded | Unaffected |

Fail-closed semantics: no bound scope, an unsupported platform, or any
setup failure means **no external process is launched, ever**. Native
(pure-Python) plugins are never gated — recon, AI-surface detection,
and reporting work identically on every platform.

## Documented limitations (fail closed, by design)

- **No DNS inside containment.** Contained tools cannot resolve
  hostnames; only literal IP destinations work. Engagement targets are
  IP addresses, so this costs nothing in practice.
- **No IPv6 egress.** The namespace has no IPv6 route; v6 connections
  fail rather than bypass the relay.
- **No UDP relay.** UDP and raw packets are dropped at the host veth
  firewall rule; only TCP traverses the scope-checking relay.
- **nmap raw-scan modes cannot traverse the relay.** Contained nmap
  runs with `-Pn -n -sT` (connect mode); SYN scans and host discovery
  would need raw sockets the relay cannot carry. Version detection
  (`-sV`) still works over connect-mode TCP.
- **Host firewall must permit the relay port.** The relay listens on
  the veth host address; hosts with restrictive local-firewall policies
  may need an allowance for it.

## Cleanup guarantees

- Every containment is torn down on all paths: normal teardown, engine
  timeout abandonment, failed setup (netns/veth/relay are removed
  before the error surfaces), and process exit.
- Engine startup sweeps stale `airecon-*` namespaces, `vh-*` veth
  links, and `airecon-*` nftables tables left by crashed runs —
  skipping any namespace that still has live processes inside it.
- The test suite asserts zero OS residue after every scenario,
  including the failed-setup path.

## Verification

`tests/test_containment.py` runs the real path on supported hosts
(root Linux with nftables): approved connectivity round-trips through
the relay, a raw socket to an out-of-scope address is blocked and
recorded, failed setup leaves no residue and blocks execution, and the
stale-resource sweep removes dead namespaces without touching live
ones. On unsupported hosts the real-path tests skip and the fail-closed
unit tests still run.
