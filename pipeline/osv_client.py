"""OSV exact version matching and bounded live API client."""

import json
import re
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from .models import CollectionStatus


def _parse_version_tuple(v: str) -> Tuple[int, ...]:
    """Parse a version string into a comparable integer tuple (stripping leading 'v')."""
    v_clean = v.lstrip("vV").split("-")[0].split("+")[0]
    parts = []
    for p in v_clean.split("."):
        m = re.match(r"^(\d+)", p)
        parts.append(int(m.group(1)) if m else 0)
    return tuple(parts)


def is_version_affected(version: str, vuln: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
    """Return (affected_match, fixed_version) for an exact package version against an OSV entry."""
    target = _parse_version_tuple(version)
    for affected in vuln.get("affected", []) or []:
        if version in (affected.get("versions") or []):
            fixed = None
            for r in affected.get("ranges", []) or []:
                for ev in r.get("events", []) or []:
                    if "fixed" in ev:
                        fixed = ev["fixed"]
                        break
            return True, fixed

        for r in affected.get("ranges", []) or []:
            events = r.get("events", []) or []
            introduced = None
            fixed = None
            for ev in events:
                if "introduced" in ev:
                    introduced = ev["introduced"]
                if "fixed" in ev:
                    fixed = ev["fixed"]
            if introduced is not None:
                intro_t = (0,) if introduced == "0" else _parse_version_tuple(introduced)
                if target >= intro_t:
                    if fixed is None or target < _parse_version_tuple(fixed):
                        return True, fixed
    return False, None


class OsvClient:
    """Queries OSV API with per-run caching and bounded retries."""

    def __init__(self, api_base: str = "https://api.osv.dev/v1", fixtures: Optional[Dict[str, Any]] = None):
        self.api_base = api_base.rstrip("/")
        self.fixtures = fixtures
        self._cache: Dict[str, Tuple[List[Dict[str, Any]], str]] = {}

    def query_purl(self, purl: str, version: str) -> Tuple[List[Dict[str, Any]], str]:
        if purl in self._cache:
            return self._cache[purl]

        now = datetime.now(timezone.utc).isoformat()
        if self.fixtures is not None:
            entry = self.fixtures.get(purl)
            if entry is None:
                res = ([], CollectionStatus.NO_PUBLIC_RECORD.value)
                self._cache[purl] = res
                return res
            status = entry.get("status", CollectionStatus.OBSERVED.value)
            vulns = entry.get("vulns", [])
            matched = []
            for v in vulns:
                is_aff, fixed = is_version_affected(version, v)
                if is_aff:
                    matched.append({
                        "id": v["id"],
                        "url": f"https://osv.dev/vulnerability/{v['id']}",
                        "affected_match": True,
                        "fixed_version": fixed,
                        "query_time": now,
                        "source": "osv_fixture",
                    })
            res = (matched, status)
            self._cache[purl] = res
            return res

        # Live OSV API query
        payload = json.dumps({"package": {"purl": purl}}).encode("utf-8")
        req = urllib.request.Request(
            f"{self.api_base}/query",
            data=payload,
            headers={"Content-Type": "application/json", "User-Agent": "bear-poc/0.1"},
            method="POST",
        )
        for attempt in range(3):
            try:
                with urllib.request.urlopen(req, timeout=15) as resp:
                    body = json.loads(resp.read().decode("utf-8"))
                    vulns = body.get("vulns", []) or []
                    matched = []
                    for v in vulns:
                        is_aff, fixed = is_version_affected(version, v)
                        if is_aff:
                            matched.append({
                                "id": v["id"],
                                "url": f"https://osv.dev/vulnerability/{v['id']}",
                                "affected_match": True,
                                "fixed_version": fixed,
                                "query_time": now,
                                "source": "osv_api",
                            })
                    status = (
                        CollectionStatus.OBSERVED.value
                        if vulns
                        else CollectionStatus.NO_PUBLIC_RECORD.value
                    )
                    res = (matched, status)
                    self._cache[purl] = res
                    return res
            except urllib.error.HTTPError as e:
                if e.code == 429:
                    if attempt < 2:
                        time.sleep(1.5 * (attempt + 1))
                        continue
                    res = ([], CollectionStatus.RATE_LIMITED.value)
                    self._cache[purl] = res
                    return res
                res = ([], CollectionStatus.QUERY_FAILED.value)
                self._cache[purl] = res
                return res
            except Exception:
                if attempt < 2:
                    time.sleep(1.0)
                    continue
                res = ([], CollectionStatus.QUERY_FAILED.value)
                self._cache[purl] = res
                return res

        return [], CollectionStatus.QUERY_FAILED.value
