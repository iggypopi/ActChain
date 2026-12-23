# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""Version parsing and advisory range matching."""

import time

import pytest

from actchain.checks.versions import Coverage, RangeError, compare, coverage, matches, parse_range, parse_version


def v(text):
    version = parse_version(text)
    assert version is not None, text
    return version


class TestParseVersion:
    @pytest.mark.parametrize('text, components', [
        ('v4.1.2', (4, 1, 2)),
        ('4.1.2', (4, 1, 2)),
        ('V4.1.2', (4, 1, 2)),
        ('v4', (4,)),
        ('1', (1,)),
        ('v4.1', (4, 1)),
        ('0.35.0', (0, 35, 0)),
        ('v2024.01.15', (2024, 1, 15)),
        ('1.2.3.4', (1, 2, 3, 4)),
    ])
    def test_numeric_versions(self, text, components):
        version = v(text)
        assert version.components == components
        assert version.raw == text

    @pytest.mark.parametrize('text', [
        '', 'main', 'master', 'v', 'vv1.2.3', 'v1.2.3-rc1', 'v3.1.0-node20', 'v3-node20',
        '1.2.3-beta', '1.2.3+build', 'release-1.2.3', 'slim/v1.2.3', 'pkg@1.2.3', 'v1..2',
        '1.2.', '.1.2', 'v1.2.x', ' 1.2.3', '1.2.3 ', '1.2.3\n', 'v1.2.3\x1b[31m',
        '١.٢.٣', '1.2.3.4.5.6.7', '1' * 10, '9' * 40, 'a' * 40,
    ])
    def test_everything_else_is_not_a_version(self, text):
        assert parse_version(text) is None

    @pytest.mark.parametrize('value', [None, 4, 4.1, b'1.2.3', ['1.2.3'], {'v': 1}])
    def test_non_strings_are_not_versions(self, value):
        assert parse_version(value) is None

    def test_full_means_three_or_more_components(self):
        assert v('v4.1.2').is_full
        assert v('1.2.3.4').is_full
        assert not v('v4.1').is_full
        assert not v('v4').is_full

    def test_hostile_length_is_rejected_quickly(self):
        started = time.monotonic()
        assert parse_version('1.' * 200000 + 'x') is None
        assert parse_version('v' + '9' * 1000000) is None
        assert time.monotonic() - started < 1.0


class TestCompare:
    @pytest.mark.parametrize('left, right, expected', [
        ('1.2.3', '1.2.3', 0),
        ('v1.2.3', '1.2.3', 0),
        ('1.2.3', '1.2.4', -1),
        ('1.10.0', '1.9.0', 1),
        ('45.0.7', '46', -1),
        ('41.0.0', '41', 0),
        ('41.0.1', '41', 1),
        ('1.2.3.1', '1.2.3', 1),
        ('01.02.03', '1.2.3', 0),
    ])
    def test_numeric_with_zero_padding(self, left, right, expected):
        assert compare(v(left), v(right)) == expected
        assert compare(v(right), v(left)) == -expected


class TestParseRange:
    @pytest.mark.parametrize('text, clauses', [
        ('< 41', [('<', (41,))]),
        ('<= 45.0.7', [('<=', (45, 0, 7))]),
        ('>= 4.0.0, < 4.1.3', [('>=', (4, 0, 0)), ('<', (4, 1, 3))]),
        ('= 1', [('=', (1,))]),
        ('= 0.32.0', [('=', (0, 32, 0))]),
        ('>= 5, < 6.4.0', [('>=', (5,)), ('<', (6, 4, 0))]),
        ('>=4.0.0,<4.1.3', [('>=', (4, 0, 0)), ('<', (4, 1, 3))]),
        ('  > v1.2.3  ', [('>', (1, 2, 3))]),
    ])
    def test_ranges_seen_in_the_advisory_database(self, text, clauses):
        parsed = parse_range(text)
        assert [(c.operator, c.version.components) for c in parsed.clauses] == clauses
        assert parsed.raw == text

    @pytest.mark.parametrize('text', [
        '', ' ', ',', '1.2.3', '< ', '<', '== 1.2.3', '!= 1.2.3', '~> 1.2', '^1.2.3', '=< 1.2.3',
        '< 1.2.3,', '< 1.2.3 || > 2.0.0', '< 1.2.3 > 1.0.0', '>= 1.0.0 < 2.0.0',
        '= 0.40.0-preview.2', '< 1.2.3-rc1', '< latest', '*', '< 1.2.3\x00', '< 1.2.x',
        '< ' + '1' * 300,
        ', '.join(['< 1.2.3'] * 9),
    ])
    def test_anything_else_is_an_error_not_an_empty_range(self, text):
        with pytest.raises(RangeError):
            parse_range(text)

    @pytest.mark.parametrize('value', [None, 1, 1.5, ['< 1'], {'range': '< 1'}])
    def test_non_strings_are_errors(self, value):
        with pytest.raises(RangeError):
            parse_range(value)

    def test_hostile_range_is_rejected_quickly(self):
        started = time.monotonic()
        for text in ('<' * 100000, '< 1,' * 100000, '<' + ' ' * 190 + 'x y', '<= ' + '1.' * 90):
            with pytest.raises(RangeError):
                parse_range(text)
        assert time.monotonic() - started < 1.0


class TestMatchesFullVersions:
    @pytest.mark.parametrize('version, range_text, expected', [
        ('v45.0.7', '<= 45.0.7', True),
        ('v45.0.8', '<= 45.0.7', False),
        ('v46.0.1', '<= 45.0.7', False),
        ('v35.7.1', '<= 45.0.7', True),
        ('v40.9.9', '< 41', True),
        ('v41.0.0', '< 41', False),
        ('v4.0.0', '>= 4.0.0, < 4.1.3', True),
        ('v4.1.2', '>= 4.0.0, < 4.1.3', True),
        ('v4.1.3', '>= 4.0.0, < 4.1.3', False),
        ('v3.9.9', '>= 4.0.0, < 4.1.3', False),
        ('v5.38.1', '>= 5, < 6.4.0', True),
        ('v6.4.0', '>= 5, < 6.4.0', False),
        ('v4.9.9', '>= 5, < 6.4.0', False),
        ('0.32.0', '= 0.32.0', True),
        ('0.32.1', '= 0.32.0', False),
        # '= 1' names the floating tag v1, not release 1.0.0.
        ('v1.0.0', '= 1', False),
        ('v1.5.0', '= 1', False),
        ('v2.0.1', '> 2.0.0', True),
        ('v2.0.0', '> 2.0.0', False),
        ('v2.0.0', '>= 2.0.0', True),
    ])
    def test_every_operator_applies(self, version, range_text, expected):
        assert matches(v(version), parse_range(range_text)) is expected


class TestMatchesPartialVersions:
    @pytest.mark.parametrize('version, range_text', [
        ('v1', '= 1'),
        ('1', '= 1'),
        ('V1', '= v1'),
        ('v4.1', '= 4.1'),
    ])
    def test_matches_an_equality_on_the_same_components(self, version, range_text):
        assert matches(v(version), parse_range(range_text)) is True

    @pytest.mark.parametrize('version, range_text', [
        # Every release the name can denote is inside the range.
        ('v28', '<= 45.0.7'),
        ('v4', '<= 45.0.7'),
        ('v40', '< 41'),
        ('v5', '< 6'),
        ('88', '>= 87, < 90'),
        ('v5', '>= 5, < 6.4.0'),
        ('v6.3', '>= 5, < 6.4.0'),
        ('v4', '>= 4.0.0'),
        ('v4', '>= 4'),
        ('v4', '> 3.9.9'),
        ('v4', '> 3'),
        ('v13.1', '< 17'),
        ('v0.4', '< 0.5'),
        ('v4.1', '>= 4.1.0, < 4.2.0'),
    ])
    def test_inside_when_every_release_it_denotes_is(self, version, range_text):
        assert coverage(v(version), parse_range(range_text)) is Coverage.INSIDE
        assert matches(v(version), parse_range(range_text)) is True

    @pytest.mark.parametrize('version, range_text', [
        # No release the name can denote is inside the range.
        ('v47', '<= 45.0.7'),
        ('v46', '<= 45.0.7'),
        ('v41', '< 41'),
        ('v6', '< 6'),
        ('90', '>= 87, < 90'),
        ('86', '>= 87, < 90'),
        ('v4', '>= 5, < 6.4.0'),
        ('v6.4', '>= 5, < 6.4.0'),
        ('v3', '>= 4.0.0'),
        ('v3', '> 4'),
        ('v4', '> 5'),
        ('v2', '= 1'),
        ('v1.5', '= 1'),
        ('v2', '= 1.9.9'),
        ('v1', '= 2.0.0'),
        ('v0.33', '= 0.32.0'),
        ('v3', '>= 4.0.0, < 4.1.3'),
        ('v4.2', '>= 4.0.0, < 4.1.3'),
    ])
    def test_outside_when_no_release_it_denotes_is(self, version, range_text):
        assert coverage(v(version), parse_range(range_text)) is Coverage.OUTSIDE
        assert matches(v(version), parse_range(range_text)) is False

    @pytest.mark.parametrize('version, range_text', [
        # The range boundary falls among the releases the name can denote.
        ('v4', '>= 4.0.0, < 4.1.3'),
        ('v4', '< 4.1.3'),
        ('v4.1', '>= 4.0.0, < 4.1.3'),
        ('v45', '<= 45.0.7'),
        ('v45.0', '<= 45.0.7'),
        ('v6', '>= 5, < 6.4.0'),
        ('v4', '<= 4'),
        ('v4', '> 4'),
        ('v4', '> 4.0.0'),
        ('v4', '>= 4.0.1'),
        ('v0.4', '<= 0.4.9999'),
        # Equality with one release under the name, or with a differently
        # written name, is not the name itself.
        ('v1', '= 1.0.0'),
        ('v1', '= 1.5.0'),
        ('v1.0', '= 1'),
        ('v1', '= 1.0'),
        ('v0.32', '= 0.32.0'),
        ('v1', '= 1, = 1'),
        ('v1', '= 1, < 2'),
    ])
    def test_undetermined_when_the_range_splits_its_releases(self, version, range_text):
        assert coverage(v(version), parse_range(range_text)) is Coverage.UNDETERMINED
        assert matches(v(version), parse_range(range_text)) is False

    def test_agrees_with_the_releases_it_denotes(self):
        ranges = [parse_range(text) for text in (
            '< 2', '<= 2', '> 2', '>= 2', '= 2', '< 2.1', '<= 2.1', '> 2.1', '>= 2.1', '= 2.1',
            '< 2.1.1', '<= 2.1.1', '> 2.1.1', '>= 2.1.1', '= 2.1.1', '< 3', '>= 3', '>= 1, < 3',
            '>= 2.0.0, < 2.1.0', '> 1.9.9, <= 2.1', '>= 2.2, < 2.3', '< 1.9', '> 3.0.0', '<= 1.9.9',
        )]
        for partial in ('v1', 'v2', 'v3', 'v2.0', 'v2.1', 'v2.2', 'v1.9'):
            prefix = v(partial).components
            # Releases under the name, dense around every bound used above.
            releases = [v('.'.join(str(part) for part in prefix + tail)) for tail in (
                [(a, b) for a in (0, 1, 2, 9, 10) for b in (0, 1, 2, 9)] if len(prefix) == 1
                else [(a,) for a in (0, 1, 2, 9, 10)] + [(a, 1) for a in (0, 1, 2)])]
            assert all(release.is_full for release in releases)
            for version_range in ranges:
                if version_range.raw == '= ' + partial[1:]:
                    continue  # names the partial version itself, not its releases
                inside = {matches(release, version_range) for release in releases}
                result = coverage(v(partial), version_range)
                if result is Coverage.INSIDE:
                    assert inside == {True}, (partial, version_range.raw)
                elif result is Coverage.OUTSIDE:
                    assert inside == {False}, (partial, version_range.raw)


class TestCoverageFullVersions:
    @pytest.mark.parametrize('version, range_text, expected', [
        ('v45.0.7', '<= 45.0.7', Coverage.INSIDE),
        ('v45.0.8', '<= 45.0.7', Coverage.OUTSIDE),
        ('v1.0.0', '= 1', Coverage.OUTSIDE),
        ('v1.5.0', '= 1', Coverage.OUTSIDE),
        ('1.2.3.4', '< 1.2.4', Coverage.INSIDE),
        ('1.2.3.4', '<= 1.2.3', Coverage.OUTSIDE),
    ])
    def test_a_full_version_is_never_undetermined(self, version, range_text, expected):
        assert coverage(v(version), parse_range(range_text)) is expected
