"""Independent QA proof (no app code modified): a 3xx redirect from an
in-scope target causes AIRecon's core HTTP client to issue a request to an
OUT-OF-SCOPE host, which is (a) never scope-checked and (b) counted as a
single request against the per-target budget. Mirrors the engine's exact
client configuration (engine.py:314-320) and uses the real Target/Service
budget path (targets.py:53-61)."""
import asyncio
import httpx
from airecon.targets import Target, Service
from airecon.scope import Scope

SEEN = []  # every host:path the client actually requests on the wire

def handler(request: httpx.Request) -> httpx.Response:
    SEEN.append(f"{request.url.host}:{request.url.port}{request.url.path}")
    if request.url.host == "127.0.0.1":          # the in-scope target
        return httpx.Response(302, headers={"Location":
                              "http://169.254.99.99:80/collected"})
    return httpx.Response(200, text="out-of-scope host was contacted")

async def main():
    # Engine's exact client flags (engine.py:314-320), but with a MockTransport
    # so no real packets leave the host during this proof.
    client = httpx.AsyncClient(verify=False, follow_redirects=True,
                               trust_env=False,
                               transport=httpx.MockTransport(handler))
    t = Target("127.0.0.1", results_dir="/tmp/qa-proof")
    t.authorized_scope = Scope(["127.0.0.1"])     # ONLY the target is authorized
    t.request_budget = 5
    svc = Service(t, "tcp", 80, "http")
    svc.client = client
    resp = await svc.get("/")                      # one Service.get call
    await client.aclose()

    offhost = [s for s in SEEN if not s.startswith("127.0.0.1")]
    print("wire requests issued:", SEEN)
    print("request_count charged to budget:", t.request_count)
    print("out-of-scope host in authorized scope? ",
          t.authorized_scope.covers("169.254.99.99"))
    print("final response body:", repr(resp.text))
    print()
    print("RESULT:")
    print(f"  scope-escape: client contacted out-of-scope host(s) {offhost}"
          if offhost else "  no off-host egress")
    print(f"  budget-undercount: {len(SEEN)} wire requests but "
          f"request_count={t.request_count}")

asyncio.run(main())
