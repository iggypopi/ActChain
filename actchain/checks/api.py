# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""
GitHub REST access for the graph checks.

Checks never touch PyGithub objects directly: they ask this helper for JSON
by API path. That keeps every request counted against one per-scan budget
(scanned content decides which repositories get queried, so the number of
requests must be bounded), caches repeated lookups across checks, and lets
tests substitute canned responses.
"""

import logging
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlsplit

from ..constants import GRAPH_CHECKS_MAX_API_CALLS
from ..utils.security_utils import SecurityUtils

logger = logging.getLogger('actchain.checks.api')

_PER_PAGE = 100
# One entry of a Link header: <target> followed by its parameters, which run
# to the next "<". Splitting on commas would cut URLs that contain one.
_LINK_ENTRY_RE = re.compile(r'<([^<>]*)>([^<]*)')
_LINK_REL_RE = re.compile(r';\s*rel\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s;,"\']+))', re.IGNORECASE)
_LINK_NEXT_HINT_RE = re.compile(r'rel\s*=\s*["\']?[^"\';,<>]*\bnext\b', re.IGNORECASE)
# More query parameters than any GitHub pagination link carries.
_MAX_LINK_PARAMS = 100


class ApiError(Exception):
    """A GitHub API request made by a graph check failed."""

    def __init__(self, message: str, status: Optional[int] = None):
        super().__init__(message)
        self.status = status


class ApiBudgetExceeded(ApiError):
    """The per-scan request budget of the graph checks is used up."""


class GraphApi:
    """Budgeted, caching JSON access to the GitHub REST API."""

    def __init__(self, github: Any, max_calls: int = GRAPH_CHECKS_MAX_API_CALLS):
        """
        Args:
            github: An authenticated PyGithub ``Github`` instance.
            max_calls: Hard cap on requests for the lifetime of this object.
        """
        self._requester = github.requester
        self._max_calls = max_calls
        self._cache: Dict[Tuple[str, Tuple[Tuple[str, str], ...]], Any] = {}
        self.calls = 0

    def get_json(self, path: str, params: Optional[Dict[str, Any]] = None,
                 allow_404: bool = False) -> Any:
        """
        GET one API path and return the decoded JSON.

        Args:
            path: API path starting with "/", e.g. "/repos/o/r/tags".
            params: Query parameters.
            allow_404: Return None instead of raising when the API answers 404.

        Raises:
            ApiBudgetExceeded: If the request budget is exhausted.
            ApiError: If the request fails (the message is constructed here
                and never includes the response body).
        """
        return self._request(path, params, allow_404)[1]

    def _request(self, path: str, params: Optional[Dict[str, Any]],
                 allow_404: bool = False) -> Tuple[Dict[str, Any], Any]:
        """One cached, budgeted GET returning (response headers, decoded JSON)."""
        key = (path, tuple(sorted((str(k), str(v)) for k, v in (params or {}).items())))
        if key in self._cache:
            return self._cache[key]

        if self.calls >= self._max_calls:
            raise ApiBudgetExceeded(
                f"graph checks reached their limit of {self._max_calls} GitHub API requests "
                f"(raise it with --graph-checks-budget)")
        self.calls += 1

        shown_path = SecurityUtils.strip_control_chars(path, keep_newlines=False)[:200]
        try:
            headers, data = self._requester.requestJsonAndCheck(
                "GET", path, parameters=params or None)
        except Exception as e:  # noqa: BLE001 - PyGithub raises several exception types
            status = getattr(e, 'status', None)
            if status == 404 and allow_404:
                self._cache[key] = ({}, None)
                return self._cache[key]
            shown_status = status if isinstance(status, int) else 'no response'
            raise ApiError(f"GitHub API request failed ({shown_status}) for {shown_path}",
                           status if isinstance(status, int) else None) from e

        self._cache[key] = (headers if isinstance(headers, dict) else {}, data)
        return self._cache[key]

    def get_paginated(self, path: str, params: Optional[Dict[str, Any]] = None,
                      max_pages: int = 5) -> Tuple[List[Any], bool]:
        """
        GET a list endpoint page by page.

        Args:
            path: API path of an endpoint that returns a JSON array.
            params: Query parameters (``per_page``/``page`` are managed here).
            max_pages: Maximum number of pages (of 100 items) to fetch.

        Returns:
            (items, complete): ``complete`` is False when ``max_pages`` was
            reached while the endpoint still had more items, so callers can
            tell "not found" from "not found in what was fetched".

        GitHub paginates some endpoints by page number and others by cursor
        (``/advisories`` ignores ``page`` and uses ``after``). The ``Link``
        response header says which and whether there is a next page at all,
        so the parameters of its ``next`` relation are followed.

        A list is reported complete only when that is known:

        * a ``Link`` header without a ``next`` relation ends the list, unless
          it still names a ``last`` page beyond the current one;
        * a short page ends the list;
        * a full page with response headers but no ``Link`` header at all is
          ambiguous (one exactly full page, or a header that was dropped on
          the way), so the first half of that page is requested once more:
          a next page certainly follows it, and only when the endpoint
          announces that one is the missing header believed. Otherwise the
          list is reported incomplete.

        Raises:
            ApiError: As for :meth:`get_json`, or if a page is not a list,
                or if the ``Link`` header announces a further page in a form
                that cannot be followed.
        """
        items: List[Any] = []
        page_params = dict(params or {})
        page_params.update({'per_page': _PER_PAGE, 'page': 1})
        shown_path = SecurityUtils.strip_control_chars(path, keep_newlines=False)[:200]

        for page in range(1, max_pages + 1):
            headers, data = self._request(path, page_params)
            if not isinstance(data, list):
                raise ApiError(f"unexpected response shape from {shown_path}")
            items.extend(data)

            link = self._link_header(headers, shown_path)
            if link is not None:
                next_params = self._next_page_params(link, page_params, shown_path)
                if next_params is None:
                    return items, True
                page_params = next_params
            elif len(data) < _PER_PAGE:
                return items, True
            elif headers:
                return items, self._link_headers_work(path, page_params)
            else:
                # No response headers at all (a test double): assume page
                # numbers.
                page_params = dict(page_params, page=page + 1)
        return items, False

    def _link_headers_work(self, path: str, page_params: Dict[str, Any]) -> bool:
        """
        Decide whether a full page that came without a ``Link`` header can
        be believed to be the last one.

        The first half of that same page is requested: the second half
        certainly follows it, so an endpoint whose pagination headers reach
        us announces a next page there. When it does, the page without a
        header really was the last one. Works for page-number and cursor
        pagination alike, and costs one request (cached like any other).
        """
        half = _PER_PAGE // 2
        probe = dict(page_params, per_page=half)
        try:
            number = int(str(page_params.get('page', 1)))
        except ValueError:
            return False
        if number < 1:
            return False
        probe['page'] = 2 * number - 1
        headers, data = self._request(path, probe)
        if not isinstance(data, list) or len(data) != half:
            return False
        shown_path = SecurityUtils.strip_control_chars(path, keep_newlines=False)[:200]
        try:
            link = self._link_header(headers, shown_path)
            return link is not None and self._next_page_params(link, probe, shown_path) is not None
        except ApiError:
            return False

    @staticmethod
    def _link_header(headers: Dict[str, Any], shown_path: str = '') -> Optional[str]:
        """The ``Link`` header value(s) as one string, or None without one."""
        values: List[str] = []
        for name, value in headers.items():
            if str(name).lower() != 'link':
                continue
            parts = value if isinstance(value, (list, tuple)) else [value]
            for part in parts:
                if not isinstance(part, str):
                    raise ApiError(f"unreadable Link header in the response from {shown_path}")
                values.append(part)
        return ', '.join(values) if values else None

    @staticmethod
    def _next_page_params(link: str, current: Optional[Dict[str, Any]] = None,
                          shown_path: str = '') -> Optional[Dict[str, str]]:
        """
        Query parameters of the ``next`` relation of a Link header, or None
        when the header announces no further page.

        Only the parameters are used - the request always goes to the same
        API path - so a hostile header cannot redirect the client. The
        header is read tolerantly (RFC 8288: relation names in any case,
        quoted or not, several per entry; commas inside the URL), and a
        further page that is announced but cannot be followed is an error,
        never the end of the list.

        Raises:
            ApiError: If the header names a next page, or a last page beyond
                the current one, that cannot be turned into parameters.
        """
        relations: Dict[str, str] = {}
        for match in _LINK_ENTRY_RE.finditer(link):
            for rel in _LINK_REL_RE.finditer(match.group(2)):
                for name in (rel.group(1) or rel.group(2) or rel.group(3) or '').lower().split():
                    relations.setdefault(name, match.group(1))

        if 'next' in relations:
            pairs = parse_qsl(urlsplit(relations['next'].strip()).query, keep_blank_values=True)
            if not pairs or len(pairs) > _MAX_LINK_PARAMS:
                raise ApiError(f"the response from {shown_path} announces a next page in a form "
                               "that cannot be followed")
            return dict(pairs)

        # A next relation written in a way the entries above did not yield.
        if _LINK_NEXT_HINT_RE.search(link):
            raise ApiError(f"the response from {shown_path} announces a next page in a form "
                           "that cannot be followed")

        # GitHub names a last page only while there are further pages.
        if 'last' in relations:
            last = dict(parse_qsl(urlsplit(relations['last'].strip()).query)).get('page', '')
            here = str((current or {}).get('page', ''))
            if not (last.isdigit() and here.isdigit() and int(last) <= int(here)):
                raise ApiError(f"the response from {shown_path} names a last page beyond the "
                               "current one but no next page")
        return None
