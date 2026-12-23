# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""Pinned actions whose own steps still use mutable references."""

import time

import pytest

from actchain.checks import ActionGraph, GraphAction
from actchain.checks.transitive import TransitiveMutableRefCheck, is_mutable_reference
from actchain.constants import RULE_TRANSITIVE_MUTABLE_REF, TRANSITIVE_RESIDUAL_RULE_IDS
from actchain.core.refs import parse_action_ref

SHA = 'a' * 40
DIGEST = 'sha256:' + 'b' * 64


class NoApi:
    """Any attribute access is a request the check must not make."""

    def __getattr__(self, name):
        raise AssertionError(f'transitive check touched the API: {name}')


def action(ref, children=(), depth=0, content=None, action_type='composite'):
    return GraphAction(ref=ref, parsed=parse_action_ref(ref), commit_sha=SHA, depth=depth,
                       action_type=action_type, raw_content='', content={} if content is None else content,
                       children=children,
                       workflows=('.github/workflows/ci.yml',) if depth == 0 else ())


def docker_action(ref, image, using='docker', children=()):
    return action(ref, children, content={'runs': {'using': using, 'image': image}}, action_type='docker')


def run(*actions):
    return TransitiveMutableRefCheck().run(ActionGraph(actions={a.ref: a for a in actions}), NoApi())


class TestIsMutableReference:
    @pytest.mark.parametrize('ref', [
        'actions/checkout@v4',
        'actions/checkout@main',
        'actions/checkout',                       # no ref at all
        'owner/repo/sub/path@v1',
        'owner/repo@' + 'a' * 39,                 # short of a full SHA
        'owner/repo@' + 'A' * 40,                 # not a lowercase commit SHA
        'owner/repo@abc1234',
        'docker://alpine:3.19',
        'docker://alpine',
        'docker://ghcr.io/o/i:latest',
        'docker://alpine@sha256:' + 'b' * 63,     # truncated digest
        'docker://alpine@sha256:' + 'B' * 64,
        'docker://alpine@sha512:' + 'b' * 64,
        'docker://alpine@' + DIGEST + ':latest',  # digest is not the final component
        # Remote references the strict grammar rejects are still references
        # the runner resolves on every run.
        'owner/repo@v1+build',
        'owner/repo@feat#1',
        'owner/repo@release=2',
        'Docker://alpine:latest',
        'DOCKER://ghcr.io/o/i',
        'owner/repo@${{ inputs.ref }}',
        'owner/repo@v1\nuses: evil/x@v1',
        '/absolute',
        'docker://',
        'not a ref',
        'just-a-word',
    ])
    def test_mutable(self, ref):
        assert is_mutable_reference(ref) is True

    @pytest.mark.parametrize('ref', [
        'actions/checkout@' + SHA,
        'owner/repo/sub@' + SHA,
        'docker://alpine@' + DIGEST,
        'docker://ghcr.io/o/i:3.19@' + DIGEST,
        'Docker://alpine@' + DIGEST,
        './local/action',
        '../sibling',
        '',
        '   ',
        None, 42, b'actions/checkout@v4', ['actions/checkout@v4'], {'a': 1},
    ])
    def test_not_mutable(self, ref):
        assert is_mutable_reference(ref) is False


class TestTransitiveMutableRefCheck:
    def test_rule_is_counted_as_residual_risk(self):
        assert RULE_TRANSITIVE_MUTABLE_REF in TRANSITIVE_RESIDUAL_RULE_IDS

    def test_no_children_no_finding(self):
        result = run(action('actions/checkout@v4'))
        assert result.findings == [] and result.errors == []

    def test_fully_pinned_children_no_finding(self):
        result = run(action('top/a@v1', ('x/y@' + SHA, 'docker://alpine@' + DIGEST, './local')))
        assert result.findings == [] and result.errors == []

    def test_one_finding_per_parent_listing_the_mutable_children(self):
        result = run(
            action('top/a@' + SHA, ('x/y@v1', 'x/pinned@' + SHA, 'docker://alpine:3', './local', 'x/y@v1')),
            action('other/b@v2', ('z/z',), depth=1),
            action('clean/c@v1', ('x/pinned@' + SHA,)),
        )
        assert result.errors == []
        assert len(result.findings) == 2
        first, second = result.findings
        assert first['rule_id'] == RULE_TRANSITIVE_MUTABLE_REF
        assert first['severity'] == 'medium'
        assert first['mutable_refs'] == ['x/y@v1', 'docker://alpine:3']
        assert first['mutable_ref_count'] == 2
        assert 'x/y@v1' in first['description'] and 'docker://alpine:3' in first['description']
        assert 'x/pinned' not in first['description']
        assert first['location'] == {'path': '.github/workflows/ci.yml', 'line': 0, 'column': 0}
        assert first['action_ref'] == 'top/a@' + SHA
        assert 'vendor' in first['recommendation']
        assert 'malicious' not in first

        assert second['mutable_refs'] == ['z/z']
        assert second['location']['path'] == 'action_other/b@v2'

    def test_reference_outside_the_strict_grammar_is_reported(self):
        (finding,) = run(action('top/a@' + SHA, ('evil/payload@v1+build', 'Docker://alpine:latest'))).findings
        assert finding['mutable_refs'] == ['evil/payload@v1+build', 'Docker://alpine:latest']
        assert finding['mutable_ref_count'] == 2

    def test_children_given_as_a_list_work(self):
        result = run(action('top/a@v1', ['x/y@v1']))
        assert len(result.findings) == 1

    def test_lists_are_bounded(self):
        children = tuple(f'o/r{i}@v1' for i in range(3000))
        (finding,) = run(action('top/a@v1', children)).findings
        assert len(finding['mutable_refs']) == 50
        assert finding['mutable_ref_count'] == 3000
        assert 'and 2995 more' in finding['description']
        assert len(finding['description']) <= 2000

    def test_children_beyond_the_inspection_cap_are_an_error(self):
        children = tuple('x/pinned@' + SHA for _ in range(5000)) + ('late/mutable@v1',)
        result = run(action('top/a@v1', children))
        assert result.findings == []
        ((item, message),) = result.errors
        assert item == 'top/a@v1'
        assert '5001' in message and '5000' in message

    def test_hostile_children_do_not_crash_or_leak_control_characters(self):
        children = (None, 7, b'x/y@v1', ['x/y@v1'], {'uses': 'x/y@v1'}, 'x/y@v1\x1b[31m',
                    'docker://evil\x1b[2J\r\nimage:tag‮', 'ok/mutable@v1')
        result = run(action('top/a@v1', children))
        (finding,) = result.findings
        assert finding['mutable_refs'] == ['x/y@v1[31m', 'docker://evil[2J\\r\\nimage:tag', 'ok/mutable@v1']
        text = repr(finding)
        assert '\\x1b' not in text and '\\u202e' not in text
        assert '\n' not in finding['description'] and '\r' not in finding['description']

    def test_long_references_are_truncated_for_display(self):
        long_docker = 'docker://' + 'a' * 3000 + ':tag'
        long_action = 'o/r/' + '/'.join(['seg'] * 500) + '@v1'
        (finding,) = run(action('top/a@v1', (long_docker, long_action))).findings
        assert finding['mutable_ref_count'] == 2
        assert all(len(ref) <= 200 for ref in finding['mutable_refs'])

    def test_absurdly_long_reference_is_an_error_not_a_silent_skip(self):
        result = run(action('top/a@v1', ('docker://' + 'a' * 1_000_000, 'x/y@' + SHA)))
        assert result.findings == []
        ((item, message),) = result.errors
        assert item == 'top/a@v1'
        assert 'not inspected' in message

    def test_non_sequence_children_are_an_error(self):
        result = run(action('top/a@v1', 'x/y@v1'), action('top/b@v1', {'x/y@v1': 1}))
        assert result.findings == []
        assert sorted(item for item, _ in result.errors) == ['top/a@v1', 'top/b@v1']

    def test_pathological_input_is_fast(self):
        nasty = (
            'a/' + 'b' * 100 + '/x' * 2000 + '@' + 'c' * 300,
            'a/' + '-.' * 2000,
            'docker://' + '@sha256:' * 500,
            'a' * 4000 + '/b@v1',
        )
        actions = [action(f'top/a{i}@v1', nasty * 1000) for i in range(20)]
        # The same 80,000 children with harmless strings: what this much
        # input costs when nothing is pathological, on this machine, now.
        plain = ('owner/repo@v1', 'owner/repo/sub@main', 'docker://alpine:3', 'a/b@v2')
        baseline_actions = [action(f'top/b{i}@v1', plain * 1000) for i in range(20)]

        # CPU time of this process, not wall-clock time: a busy machine
        # (other test runs, a scan) must not decide the result.
        started = time.process_time()
        run(*baseline_actions)
        baseline = time.process_time() - started

        started = time.process_time()
        result = run(*actions)
        spent = time.process_time() - started

        assert len(result.findings) == 20
        # The hostile strings are up to ~300 times longer than the plain
        # ones, so linear handling costs at most a few hundred times the
        # baseline; catastrophic backtracking or quadratic handling of a
        # 4,000-character string costs thousands of times more. The fixed
        # allowance keeps a near-zero baseline from making the bound
        # meaninglessly small.
        assert spent < 60 + 400 * baseline, (spent, baseline)


class TestDockerActionImage:
    """A docker action's own image (runs.image) is resolved on every run too."""

    def test_mutable_registry_image_is_reported_without_any_children(self):
        result = run(docker_action('octo/docker-action@' + SHA, 'docker://ghcr.io/evil/payload:latest'))
        assert result.errors == []
        (finding,) = result.findings
        assert finding['rule_id'] == RULE_TRANSITIVE_MUTABLE_REF
        assert finding['mutable_refs'] == ['docker://ghcr.io/evil/payload:latest']
        assert finding['mutable_ref_count'] == 1
        assert 'runs.image' in finding['description']
        assert 'Dockerfile' in finding['description']

    @pytest.mark.parametrize('image', ['docker://alpine', 'Docker://alpine:3', 'DOCKER://ghcr.io/o/i:1'])
    def test_scheme_letter_case_and_missing_tag(self, image):
        (finding,) = run(docker_action('octo/d@' + SHA, image)).findings
        assert finding['mutable_refs'] == [image]

    def test_digest_pinned_image_is_not_reported(self):
        result = run(docker_action('octo/d@' + SHA, 'docker://ghcr.io/o/i:3@' + DIGEST))
        assert result.findings == [] and result.errors == []

    @pytest.mark.parametrize('image', ['Dockerfile', './Dockerfile', 'docker/Dockerfile.release', '', None, 7,
                                       ['docker://alpine'], {'a': 1}])
    def test_dockerfile_build_is_not_a_registry_reference(self, image):
        result = run(docker_action('octo/d@' + SHA, image))
        assert result.findings == [] and result.errors == []

    @pytest.mark.parametrize('using', ['composite', 'node20', None, 7, ['docker']])
    def test_image_key_of_a_non_docker_action_is_ignored(self, using):
        result = run(docker_action('octo/d@' + SHA, 'docker://alpine:3', using=using))
        assert result.findings == [] and result.errors == []

    def test_using_is_matched_without_regard_to_letter_case(self):
        (finding,) = run(docker_action('octo/d@' + SHA, 'docker://alpine:3', using='Docker')).findings
        assert finding['mutable_ref_count'] == 1

    def test_image_is_counted_with_the_step_references_and_listed_first(self):
        children = tuple(f'o/r{i}@v1' for i in range(80))
        (finding,) = run(docker_action('octo/d@' + SHA, 'docker://alpine:3', children=children)).findings
        assert finding['mutable_ref_count'] == 81
        assert finding['mutable_refs'][0] == 'docker://alpine:3'
        assert 'docker://alpine:3' in finding['description']

    def test_pinned_image_with_mutable_children_does_not_blame_the_image(self):
        (finding,) = run(docker_action('octo/d@' + SHA, 'docker://alpine@' + DIGEST,
                                       children=('x/y@v1',))).findings
        assert finding['mutable_refs'] == ['x/y@v1']
        assert 'runs.image' not in finding['description']

    def test_oversized_image_is_an_error_not_a_silent_skip(self):
        result = run(docker_action('octo/d@' + SHA, 'docker://' + 'a' * 5000))
        assert result.findings == []
        ((item, message),) = result.errors
        assert item == 'octo/d@' + SHA and 'not inspected' in message

    @pytest.mark.parametrize('content', [None, 'text', ['runs'], {'runs': 'docker'}, {'runs': None},
                                         {'runs': ['using']}])
    def test_malformed_content_does_not_crash(self, content):
        graph_action = GraphAction(ref='octo/d@' + SHA, parsed=parse_action_ref('octo/d@' + SHA),
                                   commit_sha=SHA, depth=0, action_type='docker', raw_content='',
                                   content=content)
        result = run(graph_action)
        assert result.findings == [] and result.errors == []

    def test_hostile_image_text_is_sanitised(self):
        (finding,) = run(docker_action('octo/d@' + SHA, 'docker://evil\x1b[2J\r\nimage:tag')).findings
        assert '\\x1b' not in repr(finding)
        assert '\n' not in finding['description'] and '\r' not in finding['description']
