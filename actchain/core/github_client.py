# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""
GitHub API client for ActChain.
"""

import base64
import logging
import re
from typing import Dict, List, Optional, Any
import yaml
from github import Github, GithubException

from ..constants import WORKFLOW_FILE_EXTENSIONS
from .refs import (
    is_full_sha,
    is_plain_ref_name,
    normalize_full_sha,
    normalize_local_path,
    parse_action_ref,
)
from ..utils.security_utils import SecurityUtils

logger = logging.getLogger('actchain.core.github_client')

_TAG_REF_PREFIX = 'refs/tags/'
_BRANCH_REF_PREFIX = 'refs/heads/'
_MAX_REASON_CHARS = 200
_ABBREVIATED_SHA_RE = re.compile(r'^[0-9a-fA-F]{4,39}\Z')


class GitHubClientError(Exception):
    """Custom exception for GitHub client errors."""
    pass


class ActionFileError(GitHubClientError):
    """An action definition file exists but cannot be used as the definition."""
    pass


class GitHubClient:
    """GitHub API client for ActChain."""

    def __init__(self, token: str, repo_name: str):
        """
        Initialize the GitHub client.

        Args:
            token: GitHub personal access token
            repo_name: Repository name in the format "owner/repo"

        Raises:
            GitHubClientError: If client initialization fails
        """
        if not token:
            raise GitHubClientError("GitHub token is required")

        if not repo_name or '/' not in repo_name:
            raise GitHubClientError("Repository name must be in 'owner/repo' format")

        self.github = Github(token)
        self.repo_name = repo_name
        self.repo = None

        self._connect_to_repository()

    def _connect_to_repository(self) -> None:
        """
        Connect to the specified repository.

        Raises:
            GitHubClientError: If connection fails
        """
        try:
            logger.info(f"Connecting to repository {self.repo_name}")
            self.repo = self.github.get_repo(self.repo_name)

            # Test access by getting basic repo info
            _ = self.repo.name

            logger.info(f"Successfully connected to repository {self.repo_name}")
        except GithubException as e:
            error_msg = f"Could not access repository {self.repo_name}: {e.data.get('message', str(e))}"
            logger.error(error_msg)
            raise GitHubClientError(error_msg) from e

    def get_workflows(self) -> List[Dict[str, str]]:
        """
        Get all workflows in the repository.

        Returns:
            List of workflow dictionaries with name and path

        Raises:
            GitHubClientError: If unable to fetch workflows
        """
        workflows = []

        try:
            logger.info("Fetching workflow files from .github/workflows")
            contents = self.repo.get_contents(".github/workflows")

            for content in contents:
                if (content.type == "file" and
                        any(content.name.endswith(ext) for ext in WORKFLOW_FILE_EXTENSIONS)):
                    workflows.append({
                        "name": content.name,
                        "path": content.path
                    })

            logger.info(f"Found {len(workflows)} workflow files")
            return workflows

        except GithubException as e:
            if e.status == 404:
                logger.info("No .github/workflows directory found")
                return []
            else:
                error_msg = f"Error fetching workflows: {e.data.get('message', str(e))}"
                logger.error(error_msg)
                raise GitHubClientError(error_msg) from e

    def get_file_content(self, path: str) -> str:
        """
        Get the content of a file from the repository.

        Args:
            path: Path to the file in the repository

        Returns:
            Content of the file

        Raises:
            GitHubClientError: If unable to fetch file content
        """
        try:
            logger.info(f"Fetching file content: {path}")
            content = self.repo.get_contents(path)

            if isinstance(content, list):
                raise GitHubClientError(f"Path {path} points to a directory, not a file")

            decoded_content = self._decode_file_content(content, self.repo)
            logger.debug(f"Successfully fetched file: {path} ({len(decoded_content)} bytes)")
            return decoded_content

        except GithubException as e:
            error_msg = f"Could not get file content for {path}: {e.data.get('message', str(e))}"
            logger.error(SecurityUtils.sanitize_for_log(error_msg))
            raise GitHubClientError(error_msg) from e

    @staticmethod
    def _decode_file_content(content_file, repo) -> str:
        """
        Decode a PyGithub ContentFile to text.

        The contents API omits inline content for files larger than 1MB
        (encoding == "none"); fall back to the git blob API in that case.

        Raises:
            GitHubClientError: If the content cannot be decoded as UTF-8
        """
        raw = content_file.content
        if not raw or content_file.encoding == 'none':
            blob = repo.get_git_blob(content_file.sha)
            raw = blob.content

        try:
            return base64.b64decode(raw).decode('utf-8')
        except (ValueError, UnicodeDecodeError) as e:
            raise GitHubClientError(
                f"Could not decode content of {content_file.path} as UTF-8 text: {e}"
            ) from e

    def get_file_content_optional(
            self,
            repo_name: str,
            path: str,
            ref: str = "main"
    ) -> Optional[str]:
        """
        Get the content of a file from any repository without raising exceptions.

        Args:
            repo_name: Repository name in the format "owner/repo"
            path: Path to the file in the repository
            ref: Git reference (branch, tag, commit)

        Returns:
            Content of the file, or None if not found
        """
        try:
            logger.debug(f"Attempting to fetch optional file: {repo_name}/{path}@{ref}")
            repo = self.github.get_repo(repo_name)
            content = repo.get_contents(path, ref=ref)

            if isinstance(content, list):
                logger.debug(f"Path {path} in {repo_name} points to a directory, not a file")
                return None

            decoded_content = self._decode_file_content(content, repo)
            logger.debug(f"Successfully fetched optional file: {repo_name}/{path} ({len(decoded_content)} bytes)")
            return decoded_content

        except GithubException as e:
            logger.debug(f"Could not get optional file {repo_name}/{path}: {e.data.get('message', str(e))}")
            return None
        except Exception as e:
            logger.debug(f"Error fetching optional file {repo_name}/{path}: {e}")
            return None

    def get_action_content(self, action_ref: str) -> Optional[Dict[str, Any]]:
        """
        Get the content of a GitHub Action.

        The reference is first resolved to an exact commit SHA through the
        named repository's own tags and branches, and the action file is
        fetched AT that commit. The SHA is recorded in the returned data so
        later steps (reports, pinning) refer to exactly the content that was
        scanned — a mutable tag moving between scan and pin can therefore
        never be endorsed unseen.

        A reference that cannot be resolved that way is not fetched at all:
        content read at a mutable or foreign reference is not the content of
        a known commit, so it must not be scanned as if it were.

        Args:
            action_ref: Action reference ("owner/repo[@ref]" or
                "owner/repo/subpath[@ref]")

        Returns:
            Action data including content and metadata, or None if not found
            (``failure_reason`` then says why)
        """
        if not action_ref:
            logger.warning("Empty action reference provided")
            return None

        parsed = parse_action_ref(action_ref)
        if not parsed:
            logger.warning(f"Invalid action reference format: {SecurityUtils.sanitize_for_log(action_ref)}")
            return self._fail(action_ref, "not a valid 'owner/repo[/path]@ref' action reference")

        ref = parsed.ref or "main"

        try:
            logger.info(f"Fetching action repository: {parsed.repo_full_name}@{ref}")
            action_repo = self.github.get_repo(parsed.repo_full_name)

            commit_sha = self._resolve_commit_sha(action_repo, ref)
            if not commit_sha:
                return self._fail(action_ref, self._unresolvable_reason(parsed.repo_full_name, ref))

            try:
                action_content = self._fetch_action_file(action_repo, commit_sha, parsed.subpath)
            except ActionFileError as e:
                logger.warning(f"Unusable action file in {parsed.repo_full_name}: {e}")
                return self._fail(
                    action_ref,
                    f"{e} (in {parsed.repo_full_name} at commit {commit_sha[:12]}); "
                    f"no other definition file is used in its place")
            if action_content is None:
                logger.warning(f"Could not find action file in {parsed.base}")
                return self._fail(
                    action_ref,
                    f"no action.yml or action.yaml in {parsed.base} at commit {commit_sha[:12]}")
            if not action_content.strip():
                return self._fail(action_ref, "its action file is empty")

            # Parse the action content
            try:
                action_data = yaml.safe_load(action_content)
            except yaml.YAMLError as e:
                logger.error(f"Invalid YAML in action {action_ref}: {e}")
                return self._fail(action_ref, "its action file is not valid YAML")

            # Determine action type
            action_type = self._determine_action_type(action_data)

            logger.info(f"Successfully retrieved {action_type} action: {action_ref}")

            return {
                "ref": action_ref,
                "type": action_type,
                "content": action_data,
                # Original file text, kept so scanners can analyze the real
                # action.yml (preserving line numbers) instead of a
                # re-serialized copy.
                "raw_content": action_content,
                # Exact commit the content above was fetched from.
                "commit_sha": commit_sha,
                "repo_full_name": parsed.repo_full_name,
                "subpath": parsed.subpath,
                # Repository facts for the graph checks (no extra request:
                # the repository object was already fetched above).
                "repo_meta": self._repo_meta(action_repo),
            }

        except GithubException as e:
            logger.error(
                f"Error accessing repository {parsed.repo_full_name}: "
                f"{e.data.get('message', str(e))}"
            )
            return self._fail(
                action_ref,
                f"repository {parsed.repo_full_name} could not be read "
                f"(HTTP {getattr(e, 'status', '?')})")

    def get_local_action_content(self, action_ref: str) -> Optional[Dict[str, Any]]:
        """
        Get the content of a local action (``uses: ./path``) of the scanned repository.

        The runner resolves a local reference against the checkout of the
        repository whose workflow is running - also when the reference is
        written inside a third-party composite action - so the definition is
        read from the scanned repository, at the revision its workflow files
        are read from.

        Args:
            action_ref: The reference as written ("./path/to/action")

        Returns:
            Action data in the shape of :meth:`get_action_content` (with
            ``local`` set and no ``commit_sha``: a local action is not pinned
            by reference), or None if it cannot be read (``failure_reason``
            then says why)
        """
        path = normalize_local_path(action_ref)
        if path is None:
            return self._fail(
                action_ref,
                "not a usable local action path (a plain relative path that stays inside "
                "the repository is required)")

        self.__dict__.setdefault('_missing_local_paths', set()).discard(action_ref)
        try:
            action_content = self._fetch_action_file(self.repo, None, path)
        except ActionFileError as e:
            return self._fail(
                action_ref,
                f"{e} (in {self.repo_name}); no other definition file is used in its place")
        except GithubException as e:
            return self._fail(
                action_ref,
                f"repository {self.repo_name} could not be read (HTTP {getattr(e, 'status', '?')})")
        if action_content is None:
            if self._local_path_is_absent(path):
                self.__dict__['_missing_local_paths'].add(action_ref)
            return self._fail(
                action_ref,
                f"no action.yml or action.yaml at '{path or '.'}' in {self.repo_name}")
        if not action_content.strip():
            return self._fail(action_ref, "its action file is empty")

        try:
            action_data = yaml.safe_load(action_content)
        except yaml.YAMLError as e:
            logger.error(f"Invalid YAML in local action {SecurityUtils.sanitize_for_log(action_ref)}: {e}")
            return self._fail(action_ref, "its action file is not valid YAML")

        return {
            "ref": action_ref,
            "type": self._determine_action_type(action_data),
            "content": action_data,
            "raw_content": action_content,
            "commit_sha": None,
            "repo_full_name": self.repo_name,
            "subpath": path,
            "local": True,
        }

    def failure_reason(self, action_ref: str) -> str:
        """
        Why the last attempt to read ``action_ref`` returned nothing.

        Args:
            action_ref: The reference passed to :meth:`get_action_content` or
                :meth:`get_local_action_content`

        Returns:
            A short, sanitised explanation ('' when none was recorded)
        """
        return self.__dict__.get('_failure_reasons', {}).get(action_ref, '')

    def local_path_missing(self, action_ref: str) -> bool:
        """
        Whether the last read of a local action found that its path does not exist.

        Args:
            action_ref: The reference passed to :meth:`get_local_action_content`

        Returns:
            True only when GitHub answered "not found" for both definition
            files and for the path itself; False in every other case,
            including when that could not be established
        """
        return action_ref in self.__dict__.get('_missing_local_paths', ())

    def _local_path_is_absent(self, path: str) -> bool:
        """True when the scanned repository answers a clean 404 for ``path`` itself."""
        if not path:
            return False  # the repository root always exists
        try:
            self.repo.get_contents(path)
        except GithubException as e:
            return getattr(e, 'status', None) == 404
        except Exception:  # noqa: BLE001 - not established, so not "absent"
            return False
        return False

    def _fail(self, action_ref: str, reason: str) -> None:
        """Record why ``action_ref`` could not be read; always returns None."""
        text = SecurityUtils.strip_control_chars(str(reason), keep_newlines=False)[:_MAX_REASON_CHARS]
        self.__dict__.setdefault('_failure_reasons', {})[action_ref] = text
        return None

    @staticmethod
    def _unresolvable_reason(repo_full_name: str, ref: str) -> str:
        """Explain why ``ref`` was not resolved to a commit of ``repo_full_name``."""
        shown = ref[:60]
        if ref.startswith('refs/') and not ref.startswith((_TAG_REF_PREFIX, _BRANCH_REF_PREFIX)):
            return (f"'{shown}' is neither a tag nor a branch: references such as refs/pull/N/head "
                    f"can point at commits that exist only in a fork, so they are not resolved")
        if not is_plain_ref_name(ref):
            return f"'{shown}' is not a usable tag or branch name"
        if _ABBREVIATED_SHA_RE.match(ref):
            return (f"'{shown}' is not a tag or branch of {repo_full_name}, and abbreviated commit "
                    f"SHAs are not resolved: they can match commits that exist only in a fork")
        return f"'{shown}' is not a tag or branch of {repo_full_name}"

    @staticmethod
    def _repo_meta(repo) -> Dict[str, Any]:
        """
        Collect repository facts from an already-fetched repository object.

        ``full_name`` is the canonical name GitHub reports after following
        redirects, so it differs from the requested name when the repository
        was renamed or transferred. Missing or odd values are tolerated:
        this must never make action resolution fail.
        """
        def iso(value) -> Optional[str]:
            try:
                return value.isoformat() if value is not None else None
            except Exception:  # noqa: BLE001
                return None

        meta: Dict[str, Any] = {}
        for key, getter in (
            ('full_name', lambda: repo.full_name),
            ('archived', lambda: bool(repo.archived)),
            ('disabled', lambda: bool((repo.raw_data or {}).get('disabled'))),
            ('fork', lambda: bool(repo.fork)),
            ('default_branch', lambda: repo.default_branch),
            ('created_at', lambda: iso(repo.created_at)),
            ('pushed_at', lambda: iso(repo.pushed_at)),
            ('stargazers_count', lambda: int(repo.stargazers_count)),
        ):
            try:
                value = getter()
            except Exception:  # noqa: BLE001 - metadata is best effort
                continue
            if isinstance(value, (str, bool, int)) or value is None:
                meta[key] = value
        return meta

    @staticmethod
    def _resolve_commit_sha(repo, ref: str) -> Optional[str]:
        """
        Resolve a reference to a full commit SHA through the repository's own refs.

        Accepted forms: a full 40-hex SHA in any letter case (returned in
        lower case); ``refs/tags/X``; ``refs/heads/X``; and a bare name,
        which is tried as a tag and then as a branch - the Actions runner's
        precedence (a repository can have both a tag and a branch named
        ``v1``). Annotated tags are peeled to the commit by the commits API.

        The name is always sent fully qualified (``refs/tags/...`` or
        ``refs/heads/...``) and never as a bare string: GitHub's commits
        endpoint resolves a bare abbreviated SHA or ``refs/pull/N/head`` to a
        commit that exists only in a fork of the repository. Those forms,
        and every other ``refs/*`` namespace, are unresolvable here.

        Returns:
            The commit SHA, or None when the reference cannot be resolved.
        """
        if not isinstance(ref, str):
            return None
        full_sha = normalize_full_sha(ref)
        if full_sha:
            return full_sha

        if ref.startswith(_TAG_REF_PREFIX):
            candidates = [(_TAG_REF_PREFIX, ref[len(_TAG_REF_PREFIX):])]
        elif ref.startswith(_BRANCH_REF_PREFIX):
            candidates = [(_BRANCH_REF_PREFIX, ref[len(_BRANCH_REF_PREFIX):])]
        elif ref.startswith('refs/'):
            candidates = []
        else:
            candidates = [(_TAG_REF_PREFIX, ref), (_BRANCH_REF_PREFIX, ref)]

        for prefix, name in candidates:
            if not is_plain_ref_name(name):
                continue
            try:
                sha = repo.get_commit(f"{prefix}{name}").sha
            except (GithubException, ValueError):
                continue
            if isinstance(sha, str) and is_full_sha(sha):
                return sha

        logger.debug(f"Could not resolve ref '{SecurityUtils.sanitize_for_log(ref)}' to a commit SHA")
        return None

    def _parse_action_reference(self, action_ref: str) -> Optional[tuple]:
        """
        Parse an action reference into repo name and ref.

        Args:
            action_ref: Action reference string

        Returns:
            Tuple of (repo_name, ref) or None if invalid
        """
        if '@' in action_ref:
            parts = action_ref.split('@', 1)
            if len(parts) == 2 and '/' in parts[0]:
                return parts[0], parts[1]
        elif '/' in action_ref:
            return action_ref, "main"

        return None

    def _fetch_action_file(self, action_repo, ref: Optional[str], subpath: str = "") -> Optional[str]:
        """
        Fetch action.yml or action.yaml file from repository.

        Args:
            action_repo: GitHub repository object
            ref: Exact commit SHA to read at, or None to read at the
                revision the repository's files are read at by default (the
                scanned repository's own files)
            subpath: Optional path inside the repository for subdirectory
                actions ("owner/repo/subpath@ref")

        Like the Actions runner, the first of action.yml and action.yaml
        that exists IS the definition. The next name is tried only when
        GitHub answers a clean "not found" (HTTP 404) for the previous one.
        A file that exists but cannot be read here (not UTF-8 text, any other
        HTTP error, a directory, a symlink or a submodule under that name)
        is never skipped in favour of the other name: the runner would not
        skip it, so the other file is not what runs.

        Returns:
            Action file content, or None when neither name exists

        Raises:
            ActionFileError: If a definition file is there (or may be there)
                but cannot be used
        """
        prefix = f"{subpath}/" if subpath else ""
        action_files = [f"{prefix}action.yml", f"{prefix}action.yaml"]

        for filename in action_files:
            logger.debug(f"Trying to fetch {filename} from {action_repo.full_name}")
            try:
                if ref is None:
                    action_file = action_repo.get_contents(filename)
                else:
                    action_file = action_repo.get_contents(filename, ref=ref)
            except GithubException as e:
                status = getattr(e, 'status', None)
                if status == 404:
                    continue
                raise ActionFileError(f"{filename} could not be read (HTTP {status})") from e

            if isinstance(action_file, list):
                raise ActionFileError(f"{filename} is a directory, not a file")
            kind = getattr(action_file, 'type', None)
            if kind != 'file':
                shown = kind if kind in ('symlink', 'submodule', 'dir') else 'unknown'
                raise ActionFileError(f"{filename} is not a regular file (object type: {shown})")

            try:
                decoded_content = self._decode_file_content(action_file, action_repo)
            except GithubException as e:
                raise ActionFileError(
                    f"the content of {filename} could not be read "
                    f"(HTTP {getattr(e, 'status', '?')})") from e
            except GitHubClientError as e:
                raise ActionFileError(f"{filename} is not valid UTF-8 text") from e
            logger.debug(f"Found {filename} in {action_repo.full_name}")
            return decoded_content

        return None

    def _determine_action_type(self, action_data: Dict[str, Any]) -> str:
        """
        Determine the type of action based on its content.

        Args:
            action_data: Parsed action data

        Returns:
            Action type string
        """
        if not isinstance(action_data, dict):
            return "unknown"

        runs_config = action_data.get('runs', {})
        if not isinstance(runs_config, dict):
            return "unknown"

        # The runner compares runs.using without regard to letter case, so
        # 'Composite' is a composite action. Surrounding whitespace is
        # dropped too: over-reading a type is the safe direction.
        using = runs_config.get('using', 'unknown')
        if not isinstance(using, str):
            return "unknown"
        using = using.strip().lower() or 'unknown'

        # Map the 'using' field to action types
        type_mapping = {
            'composite': 'composite',
            'docker': 'docker',
            'node12': 'javascript',
            'node16': 'javascript',
            'node20': 'javascript',
            'node24': 'javascript',
        }

        return type_mapping.get(using, using)
