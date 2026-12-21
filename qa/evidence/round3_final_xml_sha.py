#!/usr/bin/env python3
"""Independent XXE-hardening + SHA-1 (usedforsecurity) proof.

Feeds the REAL airecon.nmap_refine.parse_version_xml a benign external-
entity and an entity-expansion ("billion laughs") probe and shows the
external entity is NOT resolved (parser refuses, returns {}). Also shows
a benign well-formed nmap XML still parses. Then round-trips the stable
ID helpers to confirm usedforsecurity=False did not change their output.
"""
import hashlib
import os
import tempfile

from airecon import nmap_refine, evidence, observations, workflow

SECRET = "XXE-LEAK-" + os.urandom(4).hex()
leak = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
leak.write(SECRET)
leak.close()

# 1) External-entity (classic XXE) probe pointing at a local file.
XXE = f"""<?xml version="1.0"?>
<!DOCTYPE nmaprun [ <!ENTITY xxe SYSTEM "file://{leak.name}"> ]>
<nmaprun><host><ports><port protocol="tcp" portid="80">
<state state="open"/><service name="&xxe;"/></port></ports></host></nmaprun>"""

# 2) Entity-expansion / billion-laughs probe.
BOMB = """<?xml version="1.0"?>
<!DOCTYPE lolz [
 <!ENTITY a "aaaaaaaaaa">
 <!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">
 <!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">
]>
<nmaprun><host><ports><port protocol="tcp" portid="80">
<state state="open"/><service name="&c;"/></port></ports></host></nmaprun>"""

# 3) Benign well-formed nmap XML — must still parse normally.
BENIGN = """<?xml version="1.0"?>
<nmaprun><host><ports>
<port protocol="tcp" portid="443"><state state="open"/>
<service name="https" product="nginx"/></port>
<port protocol="tcp" portid="22"><state state="open"/>
<service name="ssh"/></port>
</ports></host></nmaprun>"""

print("=== XXE / entity-expansion hardening (parse_version_xml) ===")
xxe_res = nmap_refine.parse_version_xml(XXE)
print(f"  XXE external-entity result : {xxe_res}")
print(f"  secret leaked into result? : "
      f"{any(SECRET in str(v) for v in xxe_res.values())}")
print(f"  XXE neutralized (empty)    : {xxe_res == {}}")
bomb_res = nmap_refine.parse_version_xml(BOMB)
print(f"  billion-laughs result      : {bomb_res}  -> neutralized: {bomb_res == {}}")
benign_res = nmap_refine.parse_version_xml(BENIGN)
print(f"  benign XML still parses    : {benign_res}")
print(f"  parser module uses defusedxml: "
      f"{'safe_fromstring' in __import__('inspect').getsource(nmap_refine.parse_version_xml)}")

print("\n=== SHA-1 ID helpers: usedforsecurity=False + round-trip ===")
fk1 = evidence.finding_key("127.0.0.1", "P", "T", "svc")
fk2 = evidence.finding_key("127.0.0.1", "P", "T", "svc")
print(f"  finding_key round-trip stable: {fk1 == fk2}  ({fk1})")
oid1 = observations.observation_id("s", "e", [], "n")
oid2 = observations.observation_id("s", "e", [], "n")
print(f"  observation_id round-trip    : {oid1 == oid2}  ({oid1})")
wid1 = workflow._stable_id("host", "127.0.0.1")
wid2 = workflow._stable_id("host", "127.0.0.1")
print(f"  _stable_id round-trip        : {wid1 == wid2}  ({wid1})")
# usedforsecurity=False must not change the digest value vs a plain sha1.
ref = hashlib.sha1(b"127.0.0.1|P|T|svc").hexdigest()[:12]
print(f"  finding_key == plain sha1[:12]: {fk1 == ref}  (value preserved)")
os.unlink(leak.name)
