"""Package-to-source-repository mapping client (deps.dev API + offline fixtures)."""

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional, Tuple

from .models import CollectionStatus

ECO_MAP = {"npm": "NPM", "pypi": "PYPI", "golang": "GO"}


class SourceMapper:
    """Maps a package PURL to a GitHub source repository URL."""

    def __init__(
        self,
        api_base: str = "https://api.deps.dev/v3",
        fixtures: Optional[Dict[str, Any]] = None,
    ):
        self.api_base = api_base.rstrip("/")
        self.fixtures = fixtures
        self._cache: Dict[str, Tuple[Optional[str], Optional[str], str]] = {}

    def map_purl(self, purl: str, name: str, version: str) -> Tuple[Optional[str], Optional[str], str]:
        """Return (source_repo_url, mapping_method, mapping_status)."""
        if purl in self._cache:
            return self._cache[purl]

        if self.fixtures is not None:
            entry = self.fixtures.get(purl)
            if entry is None:
                res = (None, "fixture_lookup", CollectionStatus.SOURCE_UNMAPPED.value)
                self._cache[purl] = res
                return res
            res = (
                entry.get("source_repo_url"),
                entry.get("mapping_method", "fixture_lookup"),
                entry.get("status", CollectionStatus.OBSERVED.value),
            )
            self._cache[purl] = res
            return res

        # Live deps.dev v3 lookup
        eco = purl.split(":", 1)[1].split("/", 1)[0].lower()
        system = ECO_MAP.get(eco)
        if not system:
            res = (None, "deps_dev_v3", CollectionStatus.UNSUPPORTED_IDENTIFIER.value)
            self._cache[purl] = res
            return res

        # For Go, package name is the module path
        pkg_name = purl.split("/", 1)[1].split("@", 1)[0]
        encoded_name = urllib.parse.quote(pkg_name, safe="")
        encoded_ver = urllib.parse.quote(version, safe="")
        url = f"{self.api_base}/systems/{system}/packages/{encoded_name}/versions/{encoded_ver}"
        req = urllib.request.Request(url, headers={"User-Agent": "bear-poc/0.1"})

        for attempt in range(3):
            try:
                with urllib.request.urlopen(req, timeout=15) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                    links = data.get("links", []) or []
                    repos = [
                        l.get("url")
                        for l in links
                        if l.get("label") in ("SOURCE_REPO", "HOMEPAGE")
                        and "github.com/" in (l.get("url") or "")
                    ]
                    if len(set(repos)) > 1:
                        res = (repos[0], "deps_dev_v3", CollectionStatus.AMBIGUOUS_MAPPING.value)
                    elif len(repos) == 1:
                        res = (repos[0], "deps_dev_v3", CollectionStatus.OBSERVED.value)
                    else:
                        res = (None, "deps_dev_v3", CollectionStatus.SOURCE_UNMAPPED.value)
                    self._cache[purl] = res
                    return res
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    res = (None, "deps_dev_v3", CollectionStatus.SOURCE_UNMAPPED.value)
                    self._cache[purl] = res
                    return res
                if e.code == 429 and attempt < 2:
                    time.sleep(1.5 * (attempt + 1))
                    continue
                status = (
                    CollectionStatus.RATE_LIMITED.value
                    if e.code == 429
                    else CollectionStatus.QUERY_FAILED.value
                )
                res = (None, "deps_dev_v3", status)
                self._cache[purl] = res
                return res
            except Exception:
                if attempt < 2:
                    time.sleep(1.0)
                    continue
                res = (None, "deps_dev_v3", CollectionStatus.QUERY_FAILED.value)
                self._cache[purl] = res
                return res

        return None, "deps_dev_v3", CollectionStatus.QUERY_FAILED.value
