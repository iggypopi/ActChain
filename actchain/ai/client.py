# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""
Anthropic API client wrapper for ActChain's optional AI analysis.

The ``anthropic`` SDK is an optional dependency (the ``ai`` extra) and is
imported lazily so the rest of ActChain works without it. Every SDK error is
mapped to :class:`AIAnalysisError` with a constructed message: raw exception
text can quote request/response bodies and must never reach the normal
console output or the reports. The one deliberate exception is the API's
error message for a rejected request, which is written to the debug log
(--debug only; stripped, truncated and redacted) so a request-shape problem
can be diagnosed at all.
"""

import json
import logging
import re
from typing import Any, List, Optional, Tuple

from ..constants import AI_MAX_CALLS_PER_SCAN, AI_MODEL_PATTERN
from ..utils.security_utils import SecurityUtils

logger = logging.getLogger('actchain.ai.client')

# The lazily imported ``anthropic`` module. Kept at module level so tests can
# patch ``actchain.ai.client.anthropic`` with a stand-in module.
anthropic = None


class AIAnalysisError(Exception):
    """AI analysis could not run or an API request failed."""


class AIBatchRefused(AIAnalysisError):
    """The safety classifier refused one request (that batch is skipped)."""


class AIUnrecoverableError(AIAnalysisError):
    """
    A failure that every further request in this scan would repeat (bad
    credentials, unknown model, no credit, exhausted budget). The analysis
    loops stop on it instead of sending the remaining requests.
    """


class AIBudgetExhausted(AIUnrecoverableError):
    """The per-scan API call budget is exhausted (no further calls can run)."""


class AIAuthenticationFailed(AIUnrecoverableError):
    """Authentication with the Anthropic API failed (cannot recover mid-scan)."""


class AIRequestRejected(AIUnrecoverableError):
    """The API rejects this account or model outright (unknown model, no
    credit, no permission); retrying with other content cannot help."""


# Error types the Anthropic API documents. Only these are echoed back to the
# user; anything else in an error body is treated as untrusted text.
_KNOWN_API_ERROR_TYPES = frozenset({
    'invalid_request_error', 'authentication_error', 'permission_error',
    'not_found_error', 'request_too_large', 'rate_limit_error', 'api_error',
    'overloaded_error', 'billing_error', 'timeout_error',
})


def _extract_api_error(error: Any) -> Tuple[Optional[str], str]:
    """
    Pull the documented error type and the message out of an SDK status error.

    Returns:
        (error_type, message). ``error_type`` is None unless it is one of the
        documented types; ``message`` is control-character-stripped and may be
        empty. The message can quote request content, so callers must not show
        it outside debug logging.
    """
    body = getattr(error, 'body', None)
    detail = body.get('error') if isinstance(body, dict) else None
    if not isinstance(detail, dict):
        return None, ''
    error_type = detail.get('type')
    # isinstance first: a malformed body may carry an unhashable value here.
    if not isinstance(error_type, str) or error_type not in _KNOWN_API_ERROR_TYPES:
        error_type = None
    message = detail.get('message')
    if not isinstance(message, str):
        message = ''
    return error_type, SecurityUtils.strip_control_chars(message, keep_newlines=False)


_MAX_FAILURE_REASONS = 5


def record_failure_reason(reasons: List[str], error: Exception) -> None:
    """
    Append a distinct failure reason to ``reasons`` (bounded, sanitized).

    Reasons come from :class:`AIAnalysisError` messages, which this module
    constructs itself, so they are safe to show; they are still stripped and
    truncated defensively.
    """
    text = SecurityUtils.strip_control_chars(str(error), keep_newlines=False)[:200]
    text = text or 'unknown error'
    if text not in reasons and len(reasons) < _MAX_FAILURE_REASONS:
        reasons.append(text)


def _import_anthropic() -> Any:
    """
    Import the ``anthropic`` SDK on first use.

    Returns:
        The imported ``anthropic`` module.

    Raises:
        AIAnalysisError: If the optional dependency is not installed.
    """
    global anthropic
    if anthropic is None:
        try:
            import anthropic as anthropic_module
        except ImportError as e:
            raise AIAnalysisError(
                'AI analysis requires the "ai" extra: pip install "actchain[ai]"'
            ) from e
        anthropic = anthropic_module
    return anthropic


class AIClient:
    """Budgeted wrapper around the Anthropic Messages API."""

    def __init__(self, model: str):
        """
        Initialize the client.

        Args:
            model: Anthropic model name, validated against AI_MODEL_PATTERN.

        Raises:
            AIAnalysisError: If the model name is invalid or the ``anthropic``
                package is not installed.
        """
        if not isinstance(model, str) or not re.match(AI_MODEL_PATTERN, model):
            shown = SecurityUtils.strip_control_chars(str(model), keep_newlines=False)[:80]
            raise AIAnalysisError(
                f"Invalid AI model name '{shown}' (expected to match {AI_MODEL_PATTERN})"
            )
        self._model = model
        self._calls_made = 0
        self._client = self._create_client()

    def _create_client(self) -> Any:
        """
        Construct the underlying SDK client.

        The API key is deliberately not passed or pre-checked here: the SDK
        resolves ANTHROPIC_API_KEY itself, keeping key handling in one place.

        Returns:
            An ``anthropic.Anthropic`` instance.

        Raises:
            AIAnalysisError: If the ``anthropic`` package is not installed.
        """
        sdk = _import_anthropic()
        return sdk.Anthropic()

    @property
    def calls_made(self) -> int:
        """Number of API requests attempted by this client (budget counter)."""
        return self._calls_made

    def _describe_status_error(self, error: Any) -> Tuple[str, bool]:
        """
        Build a user-facing reason for a failed API request.

        The reason is always constructed here from the HTTP status and the
        documented error type. The API's own message text can quote request
        content (which includes untrusted scanned files), so it is never part
        of the reason; it is written only to the debug log, which the user
        opts into with --debug and which is control-character-stripped,
        truncated and passed through the redacting log filter.

        Returns:
            (reason, unrecoverable): ``unrecoverable`` is True when every
            further request in this scan would fail the same way.
        """
        status = getattr(error, 'status_code', None)
        error_type, api_message = _extract_api_error(error)
        if api_message:
            logger.debug(f'Anthropic API error detail: {api_message[:500]}')
        lowered = api_message.lower()

        # Only the API's own not_found_error means "unknown model"; a bare
        # 404 (for example from a misconfigured proxy or base URL) does not.
        if error_type == 'not_found_error':
            return (f"model '{self._model}' was not found or is not available to this "
                    f"API key - choose another model with --ai-model"), True
        if error_type == 'billing_error' or 'credit balance' in lowered:
            return ('Anthropic API rejected the request: insufficient credit balance '
                    'for this API key'), True
        if status == 403 or error_type == 'permission_error':
            return 'the Anthropic API key lacks permission for this request (HTTP 403)', True
        if status == 413 or error_type == 'request_too_large':
            return 'the request was too large for the Anthropic API (HTTP 413)', False
        if isinstance(status, int) and status >= 500:
            return f'the Anthropic API is unavailable (HTTP {status}) - try again later', False
        shown_status = status if isinstance(status, int) else 'unknown'
        suffix = f', {error_type}' if error_type else ''
        return (f'Anthropic API error (HTTP {shown_status}{suffix}) - '
                f're-run with --debug for details'), False

    def structured_request(self, system: str, user_content: str, schema: dict, effort: str) -> dict:
        """
        Make one structured-output request and return the parsed JSON object.

        Args:
            system: System prompt.
            user_content: User message content.
            schema: JSON schema the response must conform to.
            effort: Output effort level (for example "medium" or "high").

        Returns:
            The response parsed as a JSON object.

        Raises:
            AIBatchRefused: If the safety classifier refused this request.
            AIBudgetExhausted: If the per-scan call budget is exhausted.
            AIAuthenticationFailed: If API authentication failed.
            AIAnalysisError: If the request failed in any other way or
                produced an unusable response.
        """
        if self._calls_made >= AI_MAX_CALLS_PER_SCAN:
            raise AIBudgetExhausted('AI call budget exhausted')

        sdk = _import_anthropic()
        # The budget counts attempts, so increment before the request.
        self._calls_made += 1
        try:
            response = self._client.messages.create(
                model=self._model,
                max_tokens=16000,
                system=system,
                messages=[{"role": "user", "content": user_content}],
                output_config={
                    "format": {"type": "json_schema", "schema": schema},
                    "effort": effort,
                },
            )
        except sdk.AuthenticationError as e:
            raise AIAuthenticationFailed('Anthropic API authentication failed - set ANTHROPIC_API_KEY') from e
        except sdk.RateLimitError as e:
            raise AIAnalysisError('Anthropic API rate limited - try again later') from e
        except sdk.APIStatusError as e:
            reason, unrecoverable = self._describe_status_error(e)
            if unrecoverable:
                raise AIRequestRejected(reason) from e
            raise AIAnalysisError(reason) from e
        except sdk.APIConnectionError as e:
            raise AIAnalysisError('Could not reach the Anthropic API') from e
        except TypeError as e:
            # anthropic 2.x constructs a client without credentials and only
            # raises (a plain TypeError) on the first request when it cannot
            # resolve any authentication method.
            if 'authentication' in str(e).lower():
                raise AIAuthenticationFailed('Anthropic API authentication failed - set ANTHROPIC_API_KEY') from e
            raise

        if response.stop_reason == 'refusal':
            message = 'AI request refused by the safety classifier'
            stop_details = getattr(response, 'stop_details', None)
            if stop_details is not None:
                category = getattr(stop_details, 'category', None)
                if category:
                    cleaned = SecurityUtils.strip_control_chars(str(category), keep_newlines=False)
                    message = f'{message} (category: {cleaned[:100]})'
            raise AIBatchRefused(message)
        if response.stop_reason == 'max_tokens':
            raise AIAnalysisError('response truncated')

        text = None
        for block in response.content:
            if getattr(block, 'type', None) == 'text':
                text = block.text
                break
        if text is None:
            raise AIAnalysisError('AI response contained no text content')

        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as e:
            # Should not happen with structured outputs, but guard anyway.
            raise AIAnalysisError('AI response was not valid JSON') from e
        if not isinstance(parsed, dict):
            raise AIAnalysisError('AI response was not a JSON object')
        return parsed
