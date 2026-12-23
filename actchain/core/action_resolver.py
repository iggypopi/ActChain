# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""
Resolver for GitHub Actions, handling references and composite actions.
"""

import logging
import re
from typing import Any, Dict, Optional, Set, Tuple, TYPE_CHECKING

from ..constants import (
    ACTION_REF_PATTERN,
    KNOWN_ACTION_DEPENDENCIES,
    MAX_DOC_DEPENDENCIES,
    MAX_TRAVERSAL_DEPTH,
    MAX_TRAVERSAL_NODES,
    USES_PATTERN,
)

from .refs import LOCAL_PREFIX, REPO_RELATIVE_NOTE, REPO_RELATIVE_PREFIX, normalize_local_path

if TYPE_CHECKING:
    from .github_client import GitHubClient
    from .workflow_parser import WorkflowParser

logger = logging.getLogger('actchain.core.action_resolver')


class ActionResolver:
    """Resolves GitHub Actions and analyzes their dependencies."""

    def __init__(self, github_client: 'GitHubClient', deep_scan: bool = False):
        """
        Initialize the action resolver.

        Args:
            github_client: GitHub client instance
            deep_scan: Also include heuristic dependencies (commonly co-used
                actions and references scraped from action READMEs). These
                are guesses derived from untrusted content, so they are
                opt-in and capped.
        """
        self.github_client = github_client
        self.deep_scan = deep_scan
        self.action_cache: Dict[str, Any] = {}
        self._failure_reasons: Dict[str, str] = {}
        self._dependency_problems: Dict[str, str] = {}

    def resolve_action(self, action_ref: str) -> Optional[Dict[str, Any]]:
        """
        Resolve a GitHub Action reference to its content.

        Args:
            action_ref: Action reference in the format "owner/repo@ref" or "owner/repo"

        Returns:
            Action data including content and metadata, or None if resolution fails
        """
        if not action_ref:
            logger.warning("Empty action reference provided")
            return None

        # Check cache first
        if action_ref in self.action_cache:
            logger.debug(f"Cache hit for {action_ref}")
            return self.action_cache[action_ref]

        logger.info(f"Resolving action: {action_ref}")

        # Handle Docker actions
        if action_ref.startswith('docker://'):
            action_data = self._create_docker_action_data(action_ref)
            self.action_cache[action_ref] = action_data
            return action_data

        if action_ref.startswith(LOCAL_PREFIX):
            action_data = self._resolve_local_action(action_ref)
            self.action_cache[action_ref] = action_data
            return action_data

        if action_ref.startswith(REPO_RELATIVE_PREFIX):
            # Not guessed at: neither read as a local path nor tried as a
            # remote reference. It stays unresolved under its own name.
            self._failure_reasons[action_ref] = REPO_RELATIVE_NOTE
            self.action_cache[action_ref] = None
            return None

        # Ensure action reference has a version
        normalized_ref = self._normalize_action_reference(action_ref)

        # Resolve using GitHub client
        logger.info(f"Fetching action content for {normalized_ref}")
        action_data = self.github_client.get_action_content(normalized_ref)

        if action_data:
            logger.info(f"Successfully resolved {normalized_ref}")
        else:
            logger.warning(f"Failed to resolve {normalized_ref}")

        # Cache the result (including None results to avoid repeated failures)
        self.action_cache[action_ref] = action_data
        return action_data

    def get_action_dependencies(
            self,
            action_data: Dict[str, Any],
            workflow_parser: 'WorkflowParser'
    ) -> Set[str]:
        """
        Get the dependencies of an action.

        Composite-step and nested `uses:` references are always included.
        Heuristic sources (known co-used actions, README mentions) are only
        included when the resolver was created with deep_scan=True.

        Args:
            action_data: Action data
            workflow_parser: Workflow parser instance

        Returns:
            Set of action references
        """
        if not action_data or 'content' not in action_data:
            logger.debug("No content available to extract dependencies")
            return set()

        dependencies = set()
        action_ref = action_data.get('ref', 'unknown')
        action_type = action_data.get('type', '')
        content = action_data.get('content', {})

        # Real dependencies declared in the action definition itself.
        dependencies.update(self._extract_composite_dependencies(action_type, content))
        walked, problem = self._walk_uses(content)
        dependencies.update(walked)
        # An incomplete walk is recorded, never only logged: references in
        # the part that was not visited were not followed or scanned.
        if isinstance(action_ref, str):
            if problem:
                self._dependency_problems[action_ref] = problem
            else:
                self._dependency_problems.pop(action_ref, None)

        # Heuristic, opt-in sources. These are not declared dependencies and
        # come (partly) from attacker-controllable prose, so they are gated
        # and capped.
        if self.deep_scan:
            dependencies.update(self._get_known_dependencies(action_ref))
            dependencies.update(self._extract_documentation_dependencies(action_ref))

        # Remove self-references
        dependencies.discard(action_ref)

        if dependencies:
            logger.info(f"Found {len(dependencies)} dependencies for {action_ref}")
            logger.debug(f"Dependencies for {action_ref}: {dependencies}")
        else:
            logger.debug(f"No dependencies found in action {action_ref}")

        return dependencies

    def analyze_action(self, action_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Analyze an action for metadata and potential security issues.

        Args:
            action_data: Action data

        Returns:
            Action analysis
        """
        if not action_data or 'content' not in action_data:
            return {
                "ref": action_data.get("ref", "unknown") if action_data else "unknown",
                "type": "unknown",
                "error": "No content available for analysis"
            }

        content = action_data['content']
        action_ref = action_data.get("ref", "unknown")

        # Basic metadata
        analysis = {
            "ref": action_ref,
            "type": action_data.get("type", "unknown"),
            "name": content.get("name", "Unnamed action"),
            "description": content.get("description", ""),
            "author": content.get("author", "")
        }

        # Execution metadata
        runs_config = content.get("runs", {})
        analysis["execution_type"] = runs_config.get("using", "unknown")

        # Permissions analysis
        analysis["permissions"] = content.get("permissions", {})

        # Security warnings
        analysis["warnings"] = self._analyze_security_issues(content, action_ref)

        return analysis

    def _create_docker_action_data(self, action_ref: str) -> Dict[str, Any]:
        """Create action data for Docker actions."""
        logger.debug(f"{action_ref} is a Docker action")
        return {
            "ref": action_ref,
            "type": "docker",
            "content": {
                "runs": {
                    "using": "docker",
                    "image": action_ref.replace('docker://', '')
                }
            }
        }

    def _resolve_local_action(self, action_ref: str) -> Optional[Dict[str, Any]]:
        """
        Read a local action (``./path``) from the scanned repository.

        Returns:
            Its action data, or None when the path is not usable or the
            definition cannot be read. There is no stand-in: a local action
            that was not read was not scanned.
        """
        if normalize_local_path(action_ref) is None:
            self._failure_reasons[action_ref] = (
                "not a usable local action path (a plain relative path that stays inside "
                "the repository is required)")
            return None

        fetch = getattr(self.github_client, 'get_local_action_content', None)
        if fetch is None:
            self._failure_reasons[action_ref] = "local actions cannot be read with this client"
            return None

        action_data = fetch(action_ref)
        if action_data:
            logger.info("Successfully resolved a local action")
        else:
            logger.warning("Failed to resolve a local action")
        return action_data

    def failure_reason(self, action_ref: str) -> str:
        """
        Why :meth:`resolve_action` returned nothing for ``action_ref``.

        Args:
            action_ref: The reference as passed to :meth:`resolve_action`

        Returns:
            A short explanation, or '' when none is known
        """
        own = self._failure_reasons.get(action_ref)
        if own:
            return own
        client_reason = getattr(self.github_client, 'failure_reason', None)
        if client_reason is None:
            return ''
        for key in (action_ref, self._normalize_action_reference(action_ref)):
            reason = client_reason(key)
            if reason:
                return str(reason)
        return ''

    def dependency_problem(self, action_data: Any) -> str:
        """
        Why the last :meth:`get_action_dependencies` call for an action may be incomplete.

        Args:
            action_data: The action data that was passed to
                :meth:`get_action_dependencies`

        Returns:
            A short explanation when the definition could not be walked in
            full (references in it may have been missed), '' otherwise
        """
        action_ref = action_data.get('ref') if isinstance(action_data, dict) else None
        if not isinstance(action_ref, str):
            return ''
        return self._dependency_problems.get(action_ref, '')

    def local_path_missing(self, action_ref: str) -> bool:
        """
        Whether a local action was not resolved because its path does not exist.

        Args:
            action_ref: The local reference as passed to :meth:`resolve_action`

        Returns:
            True only when the client established that the path is absent
            from the scanned repository; False otherwise
        """
        check = getattr(self.github_client, 'local_path_missing', None)
        if check is None:
            return False
        try:
            return check(action_ref) is True
        except Exception:  # noqa: BLE001 - only refines the wording of a note
            return False

    def _normalize_action_reference(self, action_ref: str) -> str:
        """Normalize action reference by adding default version if missing."""
        if '@' not in action_ref:
            logger.debug(f"{action_ref} does not specify a version, using main")
            return f"{action_ref}@main"
        return action_ref

    def _extract_composite_dependencies(self, action_type: str, content: Dict[str, Any]) -> Set[str]:
        """
        Extract the ``uses:`` of every step under ``runs.steps``.

        The declared type is deliberately not consulted: the runner reads
        ``runs.using`` without regard to letter case, and a definition whose
        type this code does not recognise can still have steps. Whenever
        ``runs.steps`` is a list, its steps' references are dependencies.
        """
        dependencies: Set[str] = set()

        runs_config = content.get('runs') if isinstance(content, dict) else None
        if not isinstance(runs_config, dict):
            return dependencies
        steps = runs_config.get('steps')
        if not isinstance(steps, list):
            return dependencies

        for step in steps:
            if isinstance(step, dict) and 'uses' in step:
                action_uses = step['uses']
                # Local references are followed too: inside any
                # action they name a path in the calling repository.
                if isinstance(action_uses, str) and action_uses.strip():
                    dependencies.add(action_uses)

        return dependencies

    def _extract_uses_dependencies(self, content: Dict[str, Any]) -> Set[str]:
        """Extract 'uses' fields from parsed action content (see :meth:`_walk_uses`)."""
        return self._walk_uses(content)[0]

    def _walk_uses(self, content: Any) -> Tuple[Set[str], str]:
        """
        Collect every nested 'uses' value of parsed action content.

        The content is untrusted YAML. yaml.safe_load preserves anchors and
        aliases as shared (even self-referential) Python objects, so a naive
        recursive walk can be driven into exponential time or RecursionError
        by a small crafted file. This walker is iterative, visits each
        container once, and is bounded in depth and total node count.

        Returns:
            (references found, problem). ``problem`` is '' when the whole
            structure was visited, otherwise a short explanation: the result
            is then incomplete and the caller must record that.
        """
        uses_refs: Set[str] = set()

        if not isinstance(content, dict):
            return uses_refs, ''

        visited: Set[int] = set()
        stack = [(content, 0)]
        nodes_seen = 0
        truncated = False

        while stack:
            node, depth = stack.pop()

            if id(node) in visited:
                continue
            visited.add(id(node))

            # Skip (don't abort on) individual over-deep branches so real
            # dependencies elsewhere in the file are still found.
            if depth > MAX_TRAVERSAL_DEPTH:
                truncated = True
                continue

            nodes_seen += 1
            if nodes_seen > MAX_TRAVERSAL_NODES:
                truncated = True
                break

            if isinstance(node, dict):
                for key, value in node.items():
                    if key == 'uses' and isinstance(value, str) and '/' in value:
                        uses_refs.add(value)
                    elif isinstance(value, (dict, list)):
                        stack.append((value, depth + 1))
            elif isinstance(node, list):
                for item in node:
                    if isinstance(item, (dict, list)):
                        stack.append((item, depth + 1))

        if truncated:
            logger.warning(
                "Action content traversal aborted: structure exceeds safety "
                f"limits (depth {MAX_TRAVERSAL_DEPTH} / {MAX_TRAVERSAL_NODES} nodes). "
                "The file may be deliberately oversized; dependency extraction is incomplete."
            )
            return uses_refs, (
                "its definition is larger or more deeply nested than the dependency search "
                f"covers ({MAX_TRAVERSAL_NODES} nodes, depth {MAX_TRAVERSAL_DEPTH}); "
                "references in the part that was not searched were not followed or scanned")

        return uses_refs, ''

    def _get_known_dependencies(self, action_ref: str) -> Set[str]:
        """Get commonly co-used actions for popular actions (heuristic)."""
        dependencies = set()
        base_ref = self._get_base_ref(action_ref)

        if base_ref in KNOWN_ACTION_DEPENDENCIES:
            known_deps = KNOWN_ACTION_DEPENDENCIES[base_ref]
            for dep in known_deps:
                if '@' not in dep and '@' in action_ref:
                    # Use the same version as the parent action
                    version = action_ref.split('@')[1]
                    dep = f"{dep}@{version}"
                elif '@' not in dep:
                    dep = f"{dep}@main"

                logger.debug(f"Adding known co-used action for {action_ref}: {dep}")
                dependencies.add(dep)

        return dependencies

    def _extract_documentation_dependencies(self, action_ref: str) -> Set[str]:
        """
        Extract action references mentioned in the action's README (heuristic).

        README prose is fully attacker-controlled: a malicious action could
        list thousands of refs to make the scanner fetch arbitrary repos and
        burn the user's API quota. This is therefore opt-in (--deep-scan),
        validated against a strict pattern, and capped at MAX_DOC_DEPENDENCIES.
        """
        dependencies: Set[str] = set()

        if '@' not in action_ref:
            return dependencies

        try:
            ref_parts = action_ref.split('@')
            repo_name = ref_parts[0]
            ref = ref_parts[1]

            readme_content = self.github_client.get_file_content_optional(
                repo_name, "README.md", ref
            )

            if readme_content:
                candidates = []
                for match in re.findall(ACTION_REF_PATTERN, readme_content):
                    candidates.append(f"{match[0]}@{match[1]}")
                for match in re.findall(USES_PATTERN, readme_content):
                    candidates.append(f"{match[0]}@{match[1]}")

                for dep in candidates:
                    if dep == action_ref:
                        continue
                    if len(dependencies) >= MAX_DOC_DEPENDENCIES:
                        logger.warning(
                            f"README of {action_ref} mentions more than "
                            f"{MAX_DOC_DEPENDENCIES} action refs; ignoring the rest."
                        )
                        break
                    logger.debug(f"Found potential dependency in README: {dep}")
                    dependencies.add(dep)

        except Exception as e:
            logger.debug(f"Error extracting dependencies from README: {e}")

        return dependencies

    def _get_base_ref(self, action_ref: str) -> str:
        """Get the base reference (owner/repo) without version."""
        if '@' in action_ref:
            return action_ref.split('@')[0]
        return action_ref

    def _analyze_security_issues(self, content: Dict[str, Any], action_ref: str) -> list:
        """Analyze action content for potential security issues."""
        warnings = []

        # Check for token inputs
        inputs = content.get("inputs", {})
        if isinstance(inputs, dict):
            for input_name, input_data in inputs.items():
                if not isinstance(input_data, dict):
                    continue

                # Check for token-related input names
                if input_name.lower() in ["token", "github_token", "pat", "access_token"]:
                    warnings.append(f"Action requests a token input named '{input_name}'")

                # Check for suspicious default values
                default = input_data.get("default", "")
                if isinstance(default, str) and any(s in default for s in ["${{", "$(", "`"]):
                    warnings.append(f"Input '{input_name}' has a default value with substitution")

        # Check Docker image security
        runs_config = content.get("runs", {})
        using = runs_config.get("using") if isinstance(runs_config, dict) else None
        if isinstance(using, str) and using.strip().lower() == "docker":
            image = runs_config.get("image", "")
            if isinstance(image, str):
                if ":" not in image or image.rsplit(":", 1)[1] in ["latest", "master", "main"]:
                    warnings.append("Docker image uses floating tag (latest/master/main)")

        return warnings
