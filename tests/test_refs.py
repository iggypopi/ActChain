# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

import pytest

from actchain.core.refs import (
    ActionRef,
    is_full_sha,
    is_plain_ref_name,
    normalize_full_sha,
    normalize_local_path,
    parse_action_ref,
)


class TestParseActionRef:
    def test_plain_ref(self):
        ref = parse_action_ref("actions/checkout@v4")
        assert ref == ActionRef(owner="actions", repo="checkout", subpath="",
                                ref="v4", raw="actions/checkout@v4")
        assert ref.repo_full_name == "actions/checkout"
        assert ref.base == "actions/checkout"

    def test_no_ref(self):
        ref = parse_action_ref("actions/checkout")
        assert ref.ref == ""

    def test_subpath_action(self):
        ref = parse_action_ref("owner/repo/path/to/action@v1")
        assert ref.repo_full_name == "owner/repo"
        assert ref.subpath == "path/to/action"
        assert ref.base == "owner/repo/path/to/action"

    def test_reusable_workflow(self):
        ref = parse_action_ref("owner/repo/.github/workflows/ci.yml@main")
        assert ref.is_reusable_workflow

    def test_slash_containing_ref(self):
        ref = parse_action_ref("owner/repo@releases/v1")
        assert ref.ref == "releases/v1"

    def test_sha_pinned(self):
        sha = "a" * 40
        ref = parse_action_ref(f"actions/checkout@{sha}")
        assert ref.is_sha_pinned
        assert not ref.is_short_sha

    def test_short_sha(self):
        ref = parse_action_ref("actions/checkout@abc1234")
        assert ref.is_short_sha
        assert not ref.is_sha_pinned

    def test_rejected_forms(self):
        for raw in (
            "docker://alpine:3",
            "./local/action",
            "/absolute@v1",
            "no-slash",
            "owner/repo@${{ matrix.ref }}",
            "owner/repo@ref with space",
            "owner/repo@",
            "",
            None,
            "-startshyphen/repo@v1",
            "owner/repo@v1@v2",
        ):
            assert parse_action_ref(raw) is None, raw

    def test_hostile_strings_rejected(self):
        for raw in (
            'evil/x@v1"];injection',
            "owner/repo@v1#comment",
            "owner/repo@v1`cmd`",
            "@victim/repo@v1",
        ):
            assert parse_action_ref(raw) is None, raw


class TestIsFullSha:
    def test_full_sha(self):
        assert is_full_sha("0" * 40)

    def test_rejects_other(self):
        assert not is_full_sha("0" * 39)
        assert not is_full_sha("g" * 40)
        assert not is_full_sha("")
        assert not is_full_sha(None)

    def test_trailing_newline_is_not_part_of_a_sha_or_a_reference(self):
        assert not is_full_sha("0" * 40 + "\n")
        assert parse_action_ref("owner/repo@v1\n") is None


class TestNormalizeFullSha:
    def test_any_letter_case_is_one_commit(self):
        sha = 'abcdef0123' * 4
        assert normalize_full_sha(sha) == sha
        assert normalize_full_sha(sha.upper()) == sha
        assert normalize_full_sha(sha.title()) == sha

    @pytest.mark.parametrize('value', [
        'a' * 39, 'a' * 41, 'g' * 40, 'abc1234', '', 'v1', ' ' + 'a' * 40, 'a' * 40 + '\n', None, 7, b'a' * 40,
    ])
    def test_everything_else_is_not_a_full_sha(self, value):
        assert normalize_full_sha(value) is None


class TestPlainRefName:
    @pytest.mark.parametrize('name', ['v1', 'main', 'releases/v1', 'v1.2.3', 'feature/a-b_c', 'abc1234'])
    def test_accepts_tag_and_branch_names(self, name):
        assert is_plain_ref_name(name)

    @pytest.mark.parametrize('name', [
        '', '..', '../pull/5/head', 'a/../b', 'a/./b', './a', '/a', 'a/', 'a//b', 'v1..v2', 'v1+build',
        'a b', 'a?b', 'a#b', 'a%2f', 'a\x1b', 'a' * 256, None, 7,
    ])
    def test_rejects_names_that_could_change_a_request_path(self, name):
        assert not is_plain_ref_name(name)


class TestNormalizeLocalPath:
    @pytest.mark.parametrize('raw, expected', [
        ('./.github/actions/setup', '.github/actions/setup'),
        ('./', ''),
        ('./a/', 'a'),
        ('./a//b', 'a/b'),
        ('./a/./b', 'a/b'),
        ('./a/../b', 'b'),
        ('./a/b/..', 'a'),
        ('./dir with space/x', 'dir with space/x'),
    ])
    def test_normalises_inside_the_repository(self, raw, expected):
        assert normalize_local_path(raw) == expected

    @pytest.mark.parametrize('raw', [
        './..', './../x', './a/../../b', './a/../../../etc/passwd',
        '../x', '/etc/passwd', 'a/b', '.\\a', 'owner/repo@v1', 'docker://alpine', '',
        './a\\..\\..\\b', './a?ref=evil', './a#frag', './a%2e%2e/b', './a\x00b', './a\nb', './a\x1b[31m',
        './${{ inputs.path }}', './' + 'a' * 300, None, 7, ['./a'],
    ])
    def test_rejects_escapes_and_unsafe_paths(self, raw):
        assert normalize_local_path(raw) is None
