"""Soft-404 (SPA catch-all) detection shared by the path-sweep plugins.

A single-page-application frontend answers every request for a non-asset
path with ``200`` plus the same ``index.html`` shell, so reachability
probes that treat any 2xx as "live" misread the catch-all as dozens of
real endpoints (audit defect D-09: ~25 false positives against Open
WebUI). ``Soft404Probe`` calibrates against one guaranteed-nonexistent
path: when the server serves that bogus path a successful response, its
signature (status, content type, path-normalised body digest) marks the
catch-all. Probe responses matching the signature are re-renderings of
the same shell, not evidence of a real endpoint.

Anything that differs from the signature — genuine JSON APIs, 401/403
auth gates, 404s — is left to the caller's normal handling. Only
successful (200) catch-alls are treated as soft-404: a 401/403 answer
to the bogus path still carries endpoint-existence signal (the
401-vs-404 technique) and must not be filtered.
"""

from __future__ import annotations

import hashlib
import secrets

_CATCH_ALL_STATUS = 200

# Bound the body used for digesting, mirroring the plugins' capture caps.
_MAX_BODY_CHARS = 65536


def _normalised_digest(body: str, path: str) -> str:
    """Digest of a body with every occurrence of the requested path
    removed, so shells that template the requested path into an
    otherwise identical page still match."""
    stripped = body.replace(path, "")
    return hashlib.sha256(
        stripped.encode("utf-8", "replace")).hexdigest()


class Soft404Probe:
    """Catch-all/soft-404 signature for one HTTP service."""

    def __init__(self, service, timeout: float):
        self._service = service
        self._timeout = timeout
        self._content_type: str | None = None
        self._digest: str | None = None

    @property
    def calibrated(self) -> bool:
        """True when the bogus path was served a successful response."""
        return self._digest is not None

    async def calibrate(self) -> None:
        """Probe a guaranteed-nonexistent path and record its signature
        when the server answers 200 with a body."""
        bogus = f"/airecon-nonexistent-{secrets.token_hex(8)}"
        try:
            resp = await self._service.get(bogus, timeout=self._timeout)
        except Exception:
            return
        status = getattr(resp, "status_code", 0) or 0
        if status != _CATCH_ALL_STATUS:
            return
        ctype = ""
        try:
            ctype = (resp.headers.get("content-type") or "").lower()
        except Exception:
            ctype = ""
        body = ""
        try:
            body = (resp.text or "")[:_MAX_BODY_CHARS]
        except Exception:
            body = ""
        if not body:
            return
        self._content_type = ctype
        self._digest = _normalised_digest(body, bogus)

    def is_catch_all(self, status, content_type, body, path) -> bool:
        """True when a probe response is a re-rendering of the calibrated
        catch-all shell (D-09 soft-404), not a real endpoint."""
        if self._digest is None or self._content_type is None:
            return False
        if (status or 0) != _CATCH_ALL_STATUS:
            return False
        if (content_type or "").lower() != self._content_type:
            return False
        probe_body = (body or "")[:_MAX_BODY_CHARS]
        if not probe_body:
            return False
        return _normalised_digest(probe_body, path) == self._digest
