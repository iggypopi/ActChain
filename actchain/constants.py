# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""
Constants and configuration for ActChain.
"""

# Scanning configuration
DEFAULT_MAX_DEPTH = 5
DEFAULT_MIN_SEVERITY = 'low'
DEFAULT_OUTPUT_DIR = './actchain_reports'

# Severity levels (higher number = more severe)
SEVERITY_LEVELS = {
    'critical': 4,
    'high': 3,
    'medium': 2,
    'low': 1,
    'unknown': 0
}

# Heuristic companion actions for popular actions. These are NOT declared
# dependencies: they are actions commonly used together with the key action.
# They are only consulted when --deep-scan is enabled, and findings derived
# from them should be read as "commonly co-used", not as supply-chain edges.
KNOWN_ACTION_DEPENDENCIES = {
    "docker/build-push-action": [
        "docker/setup-buildx-action",
        "docker/login-action",
        "docker/metadata-action"
    ],
    "actions/cache": [
        "actions/cache/save",
        "actions/cache/restore"
    ],
    "github/super-linter": [
        "actions/checkout"
    ],
    "cycjimmy/semantic-release-action": [
        "actions/checkout",
        "actions/setup-node"
    ],
    "actions/dependency-review-action": [
        "actions/checkout"
    ],
}

# File patterns
WORKFLOW_FILE_EXTENSIONS = ['.yml', '.yaml']
TEMP_FILE_PREFIX = 'actchain_'

# Regular expressions
ACTION_REF_PATTERN = r'([a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+)@([a-zA-Z0-9_.-]+)'
USES_PATTERN = r'uses:\s+([a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+)@([a-zA-Z0-9_.-]+)'
UNPINNED_ACTION_PATTERN = r'uses:\s+([a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+)@v\d+'

# Scanner configuration
SCANNER_TYPES = ['zizmor', 'opengrep', 'builtin', 'all']
SCANNER_TIMEOUT = 300  # 5 minutes

# Names shown in reports ("Scanners used") for ActChain's own analysis.
ZIZMOR_SCANNER_NAME = 'Zizmor Scanner'
BUILTIN_SCANNER_NAME = 'ActChain Rules'
GRAPH_CHECKS_SCANNER_NAME = 'ActChain Graph Checks'
# Every rule ActChain itself defines (built-in rule pack and graph checks)
# carries this prefix; the same id reported by two engines is one finding.
ACTCHAIN_RULE_PREFIX = 'actchain-'

# ---------------------------------------------------------------------------
# Graph checks (run over the resolved action dependency graph)
# ---------------------------------------------------------------------------
# Hard cap on GitHub API requests the graph checks may make in one scan, so
# untrusted repository content cannot drain the user's rate limit.
GRAPH_CHECKS_MAX_API_CALLS = 400            # default; --graph-checks-budget overrides
GRAPH_CHECKS_BUDGET_RANGE = (50, 5000)      # accepted range for the override
RULE_KNOWN_VULNERABLE_ACTION = 'actchain-known-vulnerable-action'
RULE_COMPROMISED_ACTION = 'actchain-compromised-action'
RULE_ADVISORY_VERSION_UNKNOWN = 'actchain-advisory-version-unknown'
# The only link between the commit in use and an advisory is a partial
# (floating) tag on that commit, and the commit also carries a full release
# tag outside the advisory's range: ActChain cannot tell whether this commit
# is the one the advisory describes. For a malware advisory (CWE-506) that is
# RULE_COMPROMISED_UNVERIFIED, which blocks the pinning gate; for any other
# advisory it is the informational RULE_ADVISORY_FLOATING_TAG.
RULE_COMPROMISED_UNVERIFIED = 'actchain-compromised-action-unverified'
RULE_ADVISORY_FLOATING_TAG = 'actchain-advisory-floating-tag'
RULE_IMPOSTOR_COMMIT = 'actchain-impostor-commit'
RULE_COMMIT_UNVERIFIED = 'actchain-commit-unverified'
RULE_REPO_RENAMED = 'actchain-repo-renamed'
RULE_REPO_ARCHIVED = 'actchain-repo-archived'
RULE_REPO_DISABLED = 'actchain-repo-disabled'
RULE_TRANSITIVE_MUTABLE_REF = 'actchain-transitive-mutable-ref'

# Safety limits when traversing untrusted content
MAX_TOTAL_ACTIONS = 250        # cap on distinct actions resolved per scan
MAX_DOC_DEPENDENCIES = 10      # cap on README-derived refs per action (--deep-scan)
MAX_TRAVERSAL_DEPTH = 50       # cap on nesting depth when walking parsed YAML
MAX_TRAVERSAL_NODES = 10000    # cap on nodes visited when walking parsed YAML

# Report configuration
REPORT_VERSION = '1.2'
MAX_LOG_SIZE = 10 * 1024 * 1024  # 10MB

# ---------------------------------------------------------------------------
# AI analysis (optional, --ai)
# ---------------------------------------------------------------------------
AI_DEFAULT_MODEL = 'claude-opus-5-5'
AI_MODEL_PATTERN = r'^claude-[a-z0-9.-]+$'
AI_MAX_ACTIONS_AUDITED = 30        # per-scan cap on actions sent to the audit agent
AI_MAX_FILES_PER_AUDIT_CALL = 8    # per-request caps keep cost and context bounded
AI_MAX_BYTES_PER_AUDIT_CALL = 64 * 1024
AI_MAX_FINDINGS_PER_TRIAGE_CALL = 80
AI_MAX_BYTES_PER_TRIAGE_CALL = 48 * 1024
AI_MAX_CALLS_PER_SCAN = 12         # hard cap on API requests per scan
AI_FILE_HEAD_BYTES = 8 * 1024      # head+tail truncation of large action files
AI_FILE_TAIL_BYTES = 4 * 1024
# Actions under these namespaces are heavily reviewed; the audit budget is
# spent on less-known actions first. They are audited last, with whatever is
# left of the per-scan cap (and are always scanned by the tools).
AI_LOW_PRIORITY_NAMESPACES = ('actions/', 'github/')

# ---------------------------------------------------------------------------
# Pinning PR policy gate
# ---------------------------------------------------------------------------
PR_GATE_SEVERITY_DEFAULT = 'high'
# Findings these rules produce are remediated BY pinning - but only where the
# pinning PR actually rewrites the reference, i.e. in the scanned
# repository's own workflow files. The same finding inside a third-party
# action.yml is a mutable reference the PR cannot fix ("residual"): it is
# reported, and blocks the PR only under --strict-transitive.
PIN_REMEDIATED_RULE_IDS = frozenset({
    'unpinned-uses',
    'unpinned-github-action',
})
# Findings that say "this could not be verified" rather than "this is bad".
# For the pinning gate they are missing coverage, whatever their severity:
# the gate must not pass over a commit it could not place in its repository.
GATE_COVERAGE_GAP_RULE_IDS = frozenset({
    RULE_COMMIT_UNVERIFIED,
    # The action's repository has published advisories, but which release is
    # in use could not be determined: it may be one of the affected ones.
    RULE_ADVISORY_VERSION_UNKNOWN,
    # A floating tag listed by a malware advisory points at the commit in
    # use, which also carries a release outside the range: it may be the
    # compromised commit with one more tag pushed onto it.
    RULE_COMPROMISED_UNVERIFIED,
})
# Findings that describe mutable references left in the chain after pinning.
TRANSITIVE_RESIDUAL_RULE_IDS = frozenset({
    RULE_TRANSITIVE_MUTABLE_REF,
})
# Rule ids of external scanners that indicate active compromise rather than
# misconfiguration. Empty today: the built-in rule pack, the advisory check
# and the AI audit each set ``malicious`` on the finding itself, so none of
# their rules needs to be listed here.
MALICIOUS_RULE_IDS = frozenset()

# Exit codes (documented in README)
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_MALICIOUS = 2
