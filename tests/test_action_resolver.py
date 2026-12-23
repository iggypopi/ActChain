# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

from actchain.constants import MAX_DOC_DEPENDENCIES
from actchain.core.action_resolver import ActionResolver
from actchain.core.workflow_parser import WorkflowParser


class StubGitHubClient:
    """Offline stand-in for GitHubClient."""

    def __init__(self, readme=None):
        self.readme = readme

    def get_file_content_optional(self, repo_name, path, ref="main"):
        return self.readme


class TestUsesTraversal:
    def test_finds_nested_uses(self):
        resolver = ActionResolver(StubGitHubClient())
        content = {"runs": {"steps": [{"uses": "actions/cache@v4"}]}, "x": {"uses": "a/b@v1"}}
        assert resolver._extract_uses_dependencies(content) == {"actions/cache@v4", "a/b@v1"}

    def test_survives_self_referential_structures(self):
        # yaml.safe_load can produce self-referential objects via anchors
        # (&a [*a]); the walker must terminate.
        resolver = ActionResolver(StubGitHubClient())
        content = {"uses": "a/b@v1"}
        content["self"] = content
        assert resolver._extract_uses_dependencies(content) == {"a/b@v1"}

    def test_shared_subtrees_are_walked_once(self):
        # A ~1KB YAML file with chained anchors creates 2^n paths through
        # shared nodes; without a visited-set this takes hours.
        resolver = ActionResolver(StubGitHubClient())
        level = {"uses": "shared/action@v1"}
        for _ in range(40):
            level = {"a": level, "b": level}
        assert resolver._extract_uses_dependencies({"runs": level}) == {"shared/action@v1"}

    def test_depth_is_bounded(self):
        resolver = ActionResolver(StubGitHubClient())
        deep = {"uses": "deep/action@v1"}
        for _ in range(200):
            deep = {"nest": deep}
        # The ref sits far below MAX_TRAVERSAL_DEPTH; the walk must stop
        # (and not raise RecursionError) rather than follow it down.
        assert resolver._extract_uses_dependencies(deep) == set()

    def test_over_deep_branch_does_not_hide_other_dependencies(self):
        # One hostile over-deep branch must be skipped, not abort the whole
        # traversal: real dependencies elsewhere must still be found.
        resolver = ActionResolver(StubGitHubClient())
        deep = {"x": 1}
        for _ in range(200):
            deep = {"nest": deep}
        content = {"deep_branch": deep, "runs": {"steps": [{"uses": "real/action@v1"}]}}
        assert resolver._extract_uses_dependencies(content) == {"real/action@v1"}


class TestHeuristicDependencies:
    ACTION = {
        "ref": "docker/build-push-action@v5",
        "type": "unknown",
        "content": {"name": "x"},
    }

    def test_heuristics_disabled_by_default(self):
        resolver = ActionResolver(StubGitHubClient(readme="use foo/bar@v1 and baz/qux@v2"))
        deps = resolver.get_action_dependencies(self.ACTION, WorkflowParser())
        assert deps == set()

    def test_deep_scan_enables_known_co_used_actions(self):
        resolver = ActionResolver(StubGitHubClient(), deep_scan=True)
        deps = resolver.get_action_dependencies(self.ACTION, WorkflowParser())
        assert "docker/setup-buildx-action@v5" in deps
        assert "docker/login-action@v5" in deps

    def test_readme_refs_are_capped(self):
        # A malicious README listing hundreds of refs must not drive
        # unbounded fetching.
        readme = "\n".join(f"evil{i}/repo{i}@v1" for i in range(200))
        resolver = ActionResolver(StubGitHubClient(readme=readme), deep_scan=True)
        deps = resolver._extract_documentation_dependencies("some/action@v1")
        assert len(deps) == MAX_DOC_DEPENDENCIES


class TestSyntheticActions:
    def test_docker_action_data(self):
        resolver = ActionResolver(StubGitHubClient())
        data = resolver.resolve_action("docker://alpine:3.20")
        assert data["type"] == "docker"
        assert data["content"]["runs"]["image"] == "alpine:3.20"

    def test_local_action_without_a_way_to_read_it_is_unresolved(self):
        # No stand-in content: a local action that was not read was not scanned.
        resolver = ActionResolver(StubGitHubClient())
        assert resolver.resolve_action("./local/action") is None
        assert resolver.failure_reason("./local/action")

    def test_base_ref(self):
        resolver = ActionResolver(StubGitHubClient())
        assert resolver._get_base_ref("a/b@v1") == "a/b"
        assert resolver._get_base_ref("a/b") == "a/b"


class TestSecurityAnalysis:
    def test_flags_token_inputs_and_floating_docker_tags(self):
        resolver = ActionResolver(StubGitHubClient())
        content = {
            "inputs": {"github_token": {"description": "t"}},
            "runs": {"using": "docker", "image": "docker://alpine:latest"},
        }
        warnings = resolver._analyze_security_issues(content, "a/b@v1")
        assert any("token" in w for w in warnings)
        assert any("floating tag" in w for w in warnings)


class LocalActionClient(StubGitHubClient):
    """Client double that serves local action definitions and records requests."""

    def __init__(self, local=None):
        super().__init__()
        self.local = local or {}
        self.local_requests = []
        self.remote_requests = []
        self.reasons = {}

    def get_local_action_content(self, action_ref):
        self.local_requests.append(action_ref)
        if action_ref not in self.local:
            self.reasons[action_ref] = "no readable action.yml"
            return None
        content = self.local[action_ref]
        return {"ref": action_ref, "type": content["runs"]["using"], "content": content,
                "raw_content": "raw text", "commit_sha": None, "local": True}

    def get_action_content(self, action_ref):
        self.remote_requests.append(action_ref)
        self.reasons[action_ref] = "is not a tag or branch"
        return None

    def failure_reason(self, action_ref):
        return self.reasons.get(action_ref, "")


class TestLocalActions:
    COMPOSITE = {"runs": {"using": "composite", "steps": [
        {"uses": "third/party@v1"}, {"uses": "./.github/actions/inner"}, {"run": "echo"}]}}

    def test_local_action_is_read_through_the_client(self):
        client = LocalActionClient({"./.github/actions/setup": self.COMPOSITE})
        resolver = ActionResolver(client)
        data = resolver.resolve_action("./.github/actions/setup")
        assert data["content"] is self.COMPOSITE and data["type"] == "composite"
        assert client.local_requests == ["./.github/actions/setup"] and client.remote_requests == []

    def test_result_is_cached_including_a_failure(self):
        client = LocalActionClient()
        resolver = ActionResolver(client)
        assert resolver.resolve_action("./missing") is None
        assert resolver.resolve_action("./missing") is None
        assert client.local_requests == ["./missing"]
        assert resolver.failure_reason("./missing") == "no readable action.yml"

    def test_path_leaving_the_repository_is_refused_before_any_request(self):
        client = LocalActionClient()
        resolver = ActionResolver(client)
        for ref in ("./../other-repo/action", "./a/../../b", "./a\\..\\b"):
            assert resolver.resolve_action(ref) is None
            assert "local action path" in resolver.failure_reason(ref)
        assert client.local_requests == []

    def test_dependencies_of_a_local_action_include_remote_and_local_references(self):
        client = LocalActionClient({"./.github/actions/setup": self.COMPOSITE})
        resolver = ActionResolver(client)
        data = resolver.resolve_action("./.github/actions/setup")
        assert resolver.get_action_dependencies(data, WorkflowParser()) == {
            "third/party@v1", "./.github/actions/inner"}

    def test_local_reference_inside_a_remote_composite_action_is_a_dependency(self):
        resolver = ActionResolver(LocalActionClient())
        remote = {"ref": "octo/composite@v1", "type": "composite", "content": self.COMPOSITE}
        assert "./.github/actions/inner" in resolver.get_action_dependencies(remote, WorkflowParser())

    def test_self_reference_is_not_a_dependency(self):
        loop = {"runs": {"using": "composite", "steps": [{"uses": "./loop"}]}}
        resolver = ActionResolver(LocalActionClient({"./loop": loop}))
        data = resolver.resolve_action("./loop")
        assert resolver.get_action_dependencies(data, WorkflowParser()) == set()

    def test_remote_failure_reason_comes_from_the_client(self):
        resolver = ActionResolver(LocalActionClient())
        assert resolver.resolve_action("acme/tool@209eeaa") is None
        assert resolver.failure_reason("acme/tool@209eeaa") == "is not a tag or branch"
        # The client is asked with the default ref filled in.
        assert resolver.resolve_action("acme/tool") is None
        assert resolver.failure_reason("acme/tool") == "is not a tag or branch"
        assert resolver.failure_reason("never/asked@v1") == ""

    def test_composite_step_reference_without_a_slash_is_still_a_dependency(self):
        content = {"runs": {"using": "composite", "steps": [{"uses": "no-slash"}, {"uses": "  "}, {"uses": 7}]}}
        resolver = ActionResolver(LocalActionClient())
        deps = resolver.get_action_dependencies({"ref": "o/r@v1", "type": "composite", "content": content},
                                                WorkflowParser())
        assert deps == {"no-slash"}
