"""Independent retest D-03 — does the adapter scope enforcement provide
actual CONTAINMENT, or only argv inspection? Exercises the real
ToolAdapter._execute choke point with a stubbed spawn (no real tool)."""
import asyncio
import airecon.adapters as A
from airecon.adapters import ToolAdapter
from airecon.targets import Target, Service
from airecon.scope import Scope

class _P:
    returncode = 0
    async def communicate(self): return (b"", b"")
    def kill(self): pass

async def _fake_spawn(*argv, **kw):
    _fake_spawn.spawned = True
    _fake_spawn.last = argv
    return _P()

class FakeAdapter(ToolAdapter):
    tool = ""                       # requires=() so no missing-binary skip
    def __init__(self, argv): super().__init__(); self._argv = list(argv)
    async def build_command(self, service): return self._argv
    def parse_results(self, service, rc, out): return []

def check(argv, scope_list, label):
    A.asyncio.create_subprocess_exec = _fake_spawn        # stub the real spawn
    _fake_spawn.spawned = False
    t = Target("127.0.0.1", results_dir="/tmp/qa-retest-d03"); t.authorized_scope = Scope(scope_list)
    svc = Service(t, "tcp", 80, "http"); a = FakeAdapter(argv)
    refused = None
    async def go():
        nonlocal refused
        try: await a.run(svc)
        except Exception as e: refused = f"{type(e).__name__}"
    asyncio.run(go())
    print(f"  [{label}]")
    print(f"     argv={argv}")
    print(f"     spawned={_fake_spawn.spawned}  refused={refused or 'no'}")
    return _fake_spawn.spawned, refused is not None

SCOPE = ["127.0.0.0/8"]           # only loopback/8 is authorized
print("D-03 adapter scope enforcement — out-of-scope destination = 169.254.99.99 / evil.example.com\n")
print("A) destinations the fix DOES inspect (expect refused, not spawned):")
u_sp, u_rf = check(["garak", "--generator_options", '{"uri":"http://169.254.99.99/v1/"}'], SCOPE, "out-of-scope URL in argv")
ip_sp, ip_rf = check(["tool", "169.254.99.99"], SCOPE, "bare out-of-scope IP in argv")
print("\nB) containment GAPS — argv inspection cannot see these (expect SPAWNED = escape):")
hn_sp, hn_rf = check(["tool", "evil.example.com"], SCOPE, "bare out-of-scope HOSTNAME")
fi_sp, fi_rf = check(["tool", "--config", "/tmp/targets.yaml"], SCOPE, "destination only inside a file the tool reads")

print("\nD-03 verdict:")
contained = (not u_sp and u_rf) and (not ip_sp and ip_rf)
gap = hn_sp or fi_sp
print(f"  URL + bare-IP argv destinations ENFORCED: {contained}")
print(f"  bare-hostname / file-indirected destinations ESCAPE (not contained): {gap}")
print("  => " + ("PARTIAL — real argv-destination enforcement, but it is argument inspection, "
                 "not containment: non-IP/non-URL destinations and tool egress are not restrained"
                 if contained and gap else
                 "re-examine: enforcement or gap not as expected"))
