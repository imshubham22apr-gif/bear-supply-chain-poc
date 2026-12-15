"""OpenSSF Scorecard client (token-free public API default + offline fixtures)."""

import json
import time
import urllib.error
import urllib.request
from typing import Any, Dict, Optional

from .models import CollectionStatus, ScorecardObservation


def _extract_github_slug(repo_url: str) -> Optional[str]:
    if not repo_url:
        return None
    cleaned = repo_url.rstrip("/").removesuffix(".git")
    if "github.com/" in cleaned:
        slug = cleaned.split("github.com/", 1)[1]
        parts = slug.split("/")
        if len(parts) >= 2:
            return f"github.com/{parts[0]}/{parts[1]}"
    return None


class ScorecardClient:
    """Retrieves Scorecard observations from fixtures or public Scorecard API."""

    def __init__(
        self,
        api_base: str = "https://api.securityscorecards.dev",
        fixtures: Optional[Dict[str, Any]] = None,
    ):
        self.api_base = api_base.rstrip("/")
        self.fixtures = fixtures
        self._cache: Dict[str, ScorecardObservation] = {}

    def get_scorecard(self, repo_url: Optional[str]) -> ScorecardObservation:
        if not repo_url:
            return ScorecardObservation(
                repo_url="",
                commit_or_tag=None,
                aggregate=None,
                status=CollectionStatus.SOURCE_UNMAPPED.value,
            )

        if repo_url in self._cache:
            return self._cache[repo_url]

        if self.fixtures is not None:
            entry = self.fixtures.get(repo_url)
            if entry is None:
                obs = ScorecardObservation(
                    repo_url=repo_url,
                    commit_or_tag=None,
                    aggregate=None,
                    status=CollectionStatus.NO_PUBLIC_RECORD.value,
                )
                self._cache[repo_url] = obs
                return obs

            checks = {
                c["name"]: (None if c.get("score", -1) == -1 else float(c["score"]))
                for c in entry.get("checks", [])
            }
            obs = ScorecardObservation(
                repo_url=repo_url,
                commit_or_tag=entry.get("repo", {}).get("commit"),
                aggregate=entry.get("score"),
                checks=checks,
                scan_date=entry.get("date"),
                scanner_version=entry.get("scorecard", {}).get("version"),
                result_source="scorecard_fixture",
                status=entry.get("status", CollectionStatus.OBSERVED.value),
            )
            self._cache[repo_url] = obs
            return obs

        slug = _extract_github_slug(repo_url)
        if not slug:
            obs = ScorecardObservation(
                repo_url=repo_url,
                commit_or_tag=None,
                aggregate=None,
                status=CollectionStatus.UNSUPPORTED_IDENTIFIER.value,
            )
            self._cache[repo_url] = obs
            return obs

        url = f"{self.api_base}/projects/{slug}"
        req = urllib.request.Request(url, headers={"User-Agent": "bear-poc/0.1"})
        for attempt in range(3):
            try:
                with urllib.request.urlopen(req, timeout=15) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                    checks = {
                        c["name"]: (None if c.get("score", -1) == -1 else float(c["score"]))
                        for c in data.get("checks", [])
                    }
                    obs = ScorecardObservation(
                        repo_url=repo_url,
                        commit_or_tag=data.get("repo", {}).get("commit"),
                        aggregate=data.get("score"),
                        checks=checks,
                        scan_date=data.get("date"),
                        scanner_version=data.get("scorecard", {}).get("version"),
                        result_source="scorecard_public_api",
                        status=CollectionStatus.OBSERVED.value,
                    )
                    self._cache[repo_url] = obs
                    return obs
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    obs = ScorecardObservation(
                        repo_url=repo_url,
                        commit_or_tag=None,
                        aggregate=None,
                        status=CollectionStatus.NO_PUBLIC_RECORD.value,
                    )
                    self._cache[repo_url] = obs
                    return obs
                if e.code == 429 and attempt < 2:
                    time.sleep(1.5 * (attempt + 1))
                    continue
                status = (
                    CollectionStatus.RATE_LIMITED.value
                    if e.code == 429
                    else CollectionStatus.QUERY_FAILED.value
                )
                obs = ScorecardObservation(
                    repo_url=repo_url, commit_or_tag=None, aggregate=None, status=status
                )
                self._cache[repo_url] = obs
                return obs
            except Exception:
                if attempt < 2:
                    time.sleep(1.0)
                    continue
                obs = ScorecardObservation(
                    repo_url=repo_url,
                    commit_or_tag=None,
                    aggregate=None,
                    status=CollectionStatus.QUERY_FAILED.value,
                )
                self._cache[repo_url] = obs
                return obs

        return ScorecardObservation(
            repo_url=repo_url,
            commit_or_tag=None,
            aggregate=None,
            status=CollectionStatus.QUERY_FAILED.value,
        )
