# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""
Security utilities for ActChain.
"""

import contextlib
import logging
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Iterator, Union

logger = logging.getLogger('actchain.utils.security')

#: Reason given when a scanner is handed something that is not a file's text.
NO_CONTENT = "No content available"
#: Reason given when a file holds nothing a scanner could look at.
EMPTY_CONTENT = "No content available (the file is empty)"
#: Reason given when text cannot be written as UTF-8 (a lone surrogate).
NOT_UNICODE_TEXT = ("The file is not valid Unicode text (it contains a lone surrogate code point and cannot "
                    "be written as UTF-8). It was NOT analysed.")

_BOM = chr(0xFEFF)
_LONE_SURROGATE = re.compile('[' + chr(0xD800) + '-' + chr(0xDFFF) + ']')
# Anything a reader would see: not white space, not a control character and
# not an invisible format character (soft hyphen, Arabic letter mark,
# Mongolian vowel separator, zero-width characters and directional marks,
# line and paragraph separators, bidirectional controls, word joiner and
# invisible operators, byte order mark). Built from code points so that
# this file holds no invisible characters itself.
_INVISIBLE_CHARS = ''.join(map(chr, [
    0x00AD, 0x061C, 0x180E, *range(0x200B, 0x2010), *range(0x2028, 0x202F), *range(0x2060, 0x2070), 0xFEFF]))
_VISIBLE_CHAR = re.compile(r'[^\s\x00-\x1f\x7f-\x9f' + _INVISIBLE_CHARS + ']')


class UnusableContent(ValueError):
    """What was handed to a scanner cannot be analysed; the message says why."""


# Patterns for secrets that must never reach logs. Each entry is
# (compiled pattern, replacement).
_SECRET_PATTERNS = [
    # Classic GitHub tokens: ghp_ (PAT), gho_ (OAuth), ghu_ (user-to-server),
    # ghs_ (server-to-server), ghr_ (refresh). Lengths vary by generation.
    (re.compile(r'gh[pousr]_[A-Za-z0-9]{16,255}'), '[REDACTED]'),
    # Fine-grained personal access tokens.
    (re.compile(r'github_pat_[A-Za-z0-9_]{22,255}'), '[REDACTED]'),
    # Anthropic API keys (used by the optional AI analysis).
    (re.compile(r'sk-ant-[A-Za-z0-9_-]{20,}'), '[REDACTED]'),
    # HTTP Authorization headers (Basic/Bearer/token).
    (re.compile(r'(?i)\b(authorization\s*[:=]\s*)(?:basic|bearer|token)\s+\S+'),
     r'\1[REDACTED]'),
    # Long base64-like blobs (potential encoded secrets).
    (re.compile(r'[A-Za-z0-9+/]{64,}={0,2}'), '[REDACTED]'),
]

# Characters that can manipulate or spoof terminal/log display:
# - C0 controls (except tab/CR/LF, which callers handle separately)
# - Unicode bidirectional controls (Trojan Source-style reordering)
# - zero-width and BOM characters (invisible content)
_CONTROL_CHARS = re.compile(
    r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f'
    r'​-‏  ‪-‮⁠-⁩﻿]'
)


class SecurityUtils:
    """Security-related utilities."""

    @staticmethod
    @contextlib.contextmanager
    def secure_temp_file(suffix: str = '', prefix: str = 'actchain_') -> Iterator[str]:
        """
        Create a secure temporary file with proper cleanup.

        Args:
            suffix: File suffix
            prefix: File prefix

        Yields:
            Temporary file path
        """
        temp_file = None
        try:
            temp_file = tempfile.NamedTemporaryFile(
                mode='w',
                suffix=suffix,
                prefix=prefix,
                delete=False
            )
            temp_file.close()
            yield temp_file.name
        finally:
            if temp_file:
                try:
                    os.unlink(temp_file.name)
                except OSError as e:
                    logger.warning(f"Failed to delete temporary file: {e}")

    @staticmethod
    def text_to_scan(content: Any) -> str:
        """
        Turn what a scanner was handed into the text it should analyse.

        Every scanner uses this, so that all of them accept and refuse the
        same input for the same reason.

        Args:
            content: The file's text; ``bytes`` are decoded as UTF-8 (bytes
                that are not valid UTF-8 become U+FFFD).

        Returns:
            The text without a leading byte order mark (the runner's YAML
            loader skips one; scanners reject or misread it).

        Raises:
            UnusableContent: If ``content`` is neither text nor bytes, holds
                a lone surrogate (it cannot be written to a file as UTF-8),
                or has no visible character at all (empty, white space, NUL
                bytes, zero-width characters, only a byte order mark).
        """
        if isinstance(content, (bytes, bytearray)):
            content = bytes(content).decode('utf-8', errors='replace')
        if not isinstance(content, str):
            raise UnusableContent(NO_CONTENT)
        if _LONE_SURROGATE.search(content):
            raise UnusableContent(NOT_UNICODE_TEXT)
        if content.startswith(_BOM):
            content = content[1:]
        if not _VISIBLE_CHAR.search(content):
            raise UnusableContent(EMPTY_CONTENT)
        return content

    @staticmethod
    @contextlib.contextmanager
    def secure_temp_dir_file(filename: str, content: Union[str, bytes],
                             prefix: str = 'actchain_') -> Iterator[str]:
        """
        Write ``content`` to ``filename`` inside a fresh private temporary
        directory and yield the file path.

        Some external scanners decide how to analyze a file based on its
        name (for example, zizmor only treats files literally named
        ``action.yml``/``action.yaml`` as actions), so a randomly named
        temporary file is not always usable.

        Args:
            filename: Exact file name to create inside the temp directory
            content: Text to write as UTF-8, or the bytes to write as they are
            prefix: Temp directory prefix

        Yields:
            Absolute path of the created file

        Raises:
            UnusableContent: If ``content`` is neither text nor bytes, or is
                text that cannot be encoded as UTF-8. Nothing is created.
        """
        if isinstance(content, (bytes, bytearray)):
            data = bytes(content)
        elif isinstance(content, str):
            try:
                data = content.encode('utf-8')
            except UnicodeEncodeError as e:
                raise UnusableContent(NOT_UNICODE_TEXT) from e
        else:
            raise UnusableContent(NO_CONTENT)
        with tempfile.TemporaryDirectory(prefix=prefix) as temp_dir:
            file_path = Path(temp_dir) / filename
            file_path.parent.mkdir(parents=True, exist_ok=True)
            # Written as bytes: text mode would turn LF into CRLF on Windows,
            # so the scanner would analyze a file that differs from the one
            # that was fetched (and from what the built-in engine reads).
            file_path.write_bytes(data)
            yield str(file_path)

    @staticmethod
    def strip_control_chars(text: str, keep_newlines: bool = True) -> str:
        """
        Remove ASCII control characters (including ANSI escape introducers)
        from text destined for terminals or log files.

        Args:
            text: Original text
            keep_newlines: When False, CR and LF are replaced with visible
                escapes so one message cannot forge extra log records.

        Returns:
            Cleaned text
        """
        cleaned = _CONTROL_CHARS.sub('', text)
        if not keep_newlines:
            cleaned = cleaned.replace('\r', '\\r').replace('\n', '\\n')
        return cleaned

    @staticmethod
    def sanitize_for_log(message: str, max_length: int = 1000) -> str:
        """
        Sanitize a message for logging to prevent secret disclosure.

        Args:
            message: Original message
            max_length: Maximum length of sanitized message

        Returns:
            Sanitized message
        """
        sanitized = message
        for pattern, replacement in _SECRET_PATTERNS:
            sanitized = pattern.sub(replacement, sanitized)

        if len(sanitized) > max_length:
            sanitized = sanitized[:max_length] + '...[TRUNCATED]'

        return sanitized
