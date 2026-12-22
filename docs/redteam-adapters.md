# Red-team adapter setup (garak, PyRIT, promptfoo)

All three red-team adapters are opt-in (`ai-redteam` tag) and
binary-gated: they run only when their external backend is installed and
configured, and a missing backend produces an honest skipped execution
row. None of them is installed by `pip install airecon`, and none is
verified by the independent audit — see
[docs/known-limitations.md](known-limitations.md).

There is deliberately **no `airecon[redteam]` pip extra**: no honest one
exists. garak hard-declares `torch` as a core dependency (a public extra
would drag the multi-gigabyte CUDA stack onto every machine), `pyrit_scan`
is an operator-authored REST client rather than a PyPI package, and
promptfoo is an npm package. The per-backend recipes below are the
supported setup path.

## garak (NVIDIA, Apache-2.0)

AIRecon only uses garak as a REST client against the remote endpoint
being assessed — the local torch stack is never used for compute. To
keep garak from pulling the CUDA toolkit, install a CPU-only torch
wheel **first**; garak's `torch>=2` requirement is then already
satisfied and pip never fetches the GPU wheels:

```bash
# 1. CPU-only torch (satisfies garak's requirement; no CUDA toolkit)
python -m pip install torch --index-url https://download.pytorch.org/whl/cpu

# 2. garak itself (sees torch already installed)
python -m pip install garak
```

garak still installs a large dependency tree (transformers, datasets,
accelerate, …) — that is garak's own footprint, not something AIRecon
can trim. Verify the binary resolves and drives only the target scope:

```bash
garak --version
```

## PyRIT (Microsoft, MIT)

The adapter drives `pyrit_scan`, a thin REST client that talks to a
PyRIT backend server **you** run and configure — the backend owns the
target registrations, datasets, and scorers, and AIRecon never starts
one. Install PyRIT and author the `pyrit_scan` client against your
backend per the
[PyRIT documentation](https://github.com/Azure/PyRIT); then configure
the backend URL and the registered target name in your AIRecon config.
Either value missing is an honest no-op: no command, no finding.

## promptfoo (MIT)

promptfoo is a Node.js package. Install it globally (or let `npx
--yes promptfoo` fetch it on demand — the adapter invokes it through
`npx`):

```bash
npm install -g promptfoo
```

The adapter additionally requires a grader model that the target
endpoint itself serves (self-hosted grading; nothing is sent to
Promptfoo's cloud). No grader model means no run and no finding.
