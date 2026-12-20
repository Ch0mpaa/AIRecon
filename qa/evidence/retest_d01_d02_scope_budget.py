"""Independent retest D-01 + D-02 — exercises the REAL fixed mechanism
(airecon.engine.make_enforced_client) via MockTransport, no network, no
reliance on the fixer's own tests."""
import asyncio, httpx
from airecon.engine import make_enforced_client
from airecon.targets import Target, Service
from airecon.scope import Scope

def _client(handler, target_box):
    return make_enforced_client(lambda: target_box["t"], follow_redirects=True,
                                verify=False, trust_env=False,
                                transport=httpx.MockTransport(handler))

# ---- D-01: out-of-scope redirect must be blocked before the wire ----------
def d01():
    seen = []
    def h(req):
        seen.append(f"{req.url.host}{req.url.path}")
        if req.url.host == "127.0.0.1":
            return httpx.Response(302, headers={"Location": "http://169.254.99.99/collected"})
        return httpx.Response(200, text="OUT-OF-SCOPE REACHED")
    t = Target("127.0.0.1", results_dir="/tmp/qa-retest"); t.authorized_scope = Scope(["127.0.0.1"]); t.request_budget = 9
    box = {"t": t}; c = _client(h, box); svc = Service(t, "tcp", 80, "http"); svc.client = c
    refused = None
    async def go():
        nonlocal refused
        try: await svc.get("/")
        except Exception as e: refused = f"{type(e).__name__}: {e}"
        await c.aclose()
    asyncio.run(go())
    off = [s for s in seen if not s.startswith("127.0.0.1")]
    ok = off == [] and refused is not None
    print("D-01 wire requests:", seen, "| off-host:", off, "| refused:", refused, "| count:", t.request_count)
    print("D-01:", "PASS — out-of-scope redirect blocked before the wire" if ok else "FAIL")
    return ok

# ---- D-02: every wire request counts, incl. redirect hops -----------------
def d02_counts():
    hops = []
    def h(req):
        hops.append(req.url.path)
        if req.url.path == "/": return httpx.Response(302, headers={"Location": "http://127.0.0.1/hop2"})
        if req.url.path == "/hop2": return httpx.Response(302, headers={"Location": "http://127.0.0.1/final"})
        return httpx.Response(200, text="ok")
    t = Target("127.0.0.1", results_dir="/tmp/qa-retest"); t.authorized_scope = Scope(["127.0.0.1"]); t.request_budget = 9
    box = {"t": t}; c = _client(h, box); svc = Service(t, "tcp", 80, "http"); svc.client = c
    async def go():
        await svc.get("/"); await c.aclose()
    asyncio.run(go())
    ok = t.request_count == len(hops) == 3
    print("D-02a hops:", hops, "| request_count:", t.request_count)
    print("D-02a:", "PASS — all 3 wire requests (incl. 2 redirects) counted" if ok else "FAIL")
    return ok

def d02_refuses_mid_chain():
    from airecon.targets import RequestBudgetExceeded
    hops = []
    def h(req):
        hops.append(req.url.path)
        if req.url.path == "/": return httpx.Response(302, headers={"Location": "http://127.0.0.1/hop2"})
        return httpx.Response(200, text="ok")
    t = Target("127.0.0.1", results_dir="/tmp/qa-retest"); t.authorized_scope = Scope(["127.0.0.1"]); t.request_budget = 1
    box = {"t": t}; c = _client(h, box); svc = Service(t, "tcp", 80, "http"); svc.client = c
    err = None
    async def go():
        nonlocal err
        try: await svc.get("/")
        except RequestBudgetExceeded as e: err = str(e)
        except Exception as e: err = f"OTHER {type(e).__name__}: {e}"
        await c.aclose()
    asyncio.run(go())
    ok = err is not None and "budget" in (err or "") and hops == ["/"]
    print("D-02b hops:", hops, "| count:", t.request_count, "| err:", err)
    print("D-02b:", "PASS — redirect hop past the cap refused before the wire" if ok else "FAIL")
    return ok

r = [d01(), d02_counts(), d02_refuses_mid_chain()]
print("\nSUMMARY D-01/D-02:", "ALL PASS" if all(r) else "FAILURES PRESENT")
