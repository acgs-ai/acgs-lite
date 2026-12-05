# ACGS - Constitutional AI Governance
# Copyright (C) 2024-2026 ACGS Contributors
# Licensed under Apache-2.0. See LICENSE for details.
# Commercial license: https://acgs.ai

"""
Framework-neutral evaluation of a single tool call against an ACGS constitution.

This module turns one tool call into a text representation, validates that text with
``GovernanceEngine.validate``, and maps the result to one of three verdicts
(``ALLOW``, ``DENY``, ``REVIEW``) that framework adapters translate into native decisions.

The evaluation never raises: any error is converted into a ``DENY`` verdict.

Usage::

    from acgs_lite.tool_calls import ToolCallGovernor, Verdict

    governor = ToolCallGovernor(constitution, agent_id="my-agent")
    decision = governor.evaluate("send_email", {"to": "a@example.com"})
    if decision.verdict is not Verdict.ALLOW:
        ...  # refuse the call, or ask a human when the verdict is REVIEW
"""

from __future__ import annotations

import json
import logging
import re
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any

from acgs_lite.constitution import Constitution, Rule
from acgs_lite.constitution.rule import ViolationAction
from acgs_lite.engine import GovernanceEngine, ValidationResult
from acgs_lite.engine.core import normalize_for_matching
from acgs_lite.errors import ConstitutionalViolationError

__all__ = [
    "MAX_ARGUMENT_DEPTH",
    "GovernanceDecision",
    "ToolCallFormatter",
    "ToolCallGovernor",
    "Verdict",
    "format_tool_call",
]

logger = logging.getLogger(__name__)

ToolCallFormatter = Callable[[str, Any], str]
"""Signature of a function that renders ``(tool_name, arguments)`` as the text ACGS validates."""

MAX_ARGUMENT_DEPTH = 32
"""Nesting depth above which a tool call is rejected instead of being partially rendered."""

_REVIEW_ACTIONS = frozenset({ViolationAction.REQUIRE_HUMAN_REVIEW, ViolationAction.ESCALATE})

_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
# Word characters are letters, combining marks and numbers (Unicode categories L, M, N); every
# other character is a word boundary. This is the ASCII-only form of that rule.
_ASCII_NON_WORD = re.compile(r"[^A-Za-z0-9]+")
# Identifier separators of tool names and argument key paths. The separator-only reading of a
# name or key keeps all other punctuation, so a keyword that itself contains punctuation (such as
# ``c++ code`` against the key ``c++_code``) still matches. It is emitted in addition to the word
# reading, never instead of it, and is not applied to argument values.
_NAME_SEPARATORS = re.compile(r"[\s_\-./:\[\]\u2010-\u2015\u2212]+")
# Four neutral non-word tokens prepended before engine validation so a model-supplied
# tool name, argument key, or custom-formatter opening verb can never occupy the first
# four whitespace tokens and trigger GovernanceEngine's positive-verb suppression.
_NEUTRAL_ACTION_PREFIX = ": : : :\n"
# Control characters (Unicode category Cc) other than tab, newline and carriage return.
_HIDDEN_CONTROLS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
# Hidden controls that ``str.split()`` does not treat as whitespace.
_NON_SPACE_CONTROLS = re.compile(r"[\x00-\x08\x0e-\x1b\x7f-\x84\x86-\x9f]")
# Hidden controls that ``str.split()`` treats as whitespace.
_SPACE_CONTROLS = re.compile(r"[\x0b\x0c\x1c-\x1f\x85]")


class Verdict(str, Enum):  # noqa: UP042  # StrEnum needs Python 3.11, and changes str() output
    """Outcome of evaluating one tool call."""

    ALLOW = "allow"
    """No blocking rule matched. Warnings may still have been recorded."""

    DENY = "deny"
    """A blocking rule matched, or governance could not be evaluated."""

    REVIEW = "review"
    """Only review/escalation rules matched. A human must approve the call."""


@dataclass(frozen=True)
class GovernanceDecision:
    """
    Result of evaluating one tool call.

    :param verdict: The verdict the adapter maps to a native framework decision.
    :param tool_name: Name of the evaluated tool.
    :param reason: Human-readable explanation. It names matched rules but never includes argument values.
        For ``DENY`` it starts with ``Blocked by`` followed by the blocking rules only.
    :param rule_ids: IDs of the blocking or review rules that matched, in match order.
    :param warning_rule_ids: IDs of non-blocking (warn) rules that matched.
    :param error: Set when the verdict is ``DENY`` because evaluation itself failed.
    """

    verdict: Verdict
    tool_name: str
    reason: str
    rule_ids: tuple[str, ...] = ()
    warning_rule_ids: tuple[str, ...] = ()
    error: str | None = None


def _word_reading(text: str) -> str:
    """
    Return ``text`` as lower-case words separated by single spaces.

    Word characters are letters and numbers (Unicode categories ``L`` and ``N``), and combining
    marks (``M``) that follow a word character. Every other character (whitespace, ``_``, all
    punctuation and symbols, and a mark that starts a word) is a word boundary, and camelCase
    humps are split, so ``skip_audit``, ``**skip+audit**`` and ``skipAudit`` all read
    ``skip audit``. Runs in time linear in ``len(text)``.
    """
    spaced = _CAMEL_BOUNDARY.sub(" ", text)
    if spaced.isascii():
        spaced = _ASCII_NON_WORD.sub(" ", spaced)
    else:
        chars: list[str] = []
        in_word = False
        for char in spaced:
            kind = unicodedata.category(char)[0]
            in_word = kind in "LN" or (kind == "M" and in_word)
            chars.append(char if in_word else " ")
        spaced = "".join(chars)
    return " ".join(spaced.split()).lower()


def _separator_reading(name: str) -> str:
    """Return a tool name or key path with only ``_NAME_SEPARATORS`` and camelCase as word breaks."""
    spaced = _CAMEL_BOUNDARY.sub(" ", name)
    return " ".join(_NAME_SEPARATORS.sub(" ", spaced).split()).lower()


def _boundaries_before_folding(text: str) -> str:
    """
    Turn punctuation, symbols and separators (Unicode categories ``P``, ``S``, ``Z``) into spaces.

    Applied to a value as supplied, before ``normalize_for_matching``, because NFKC folds some of
    these characters into letters (``™`` becomes ``TM``) or into a space and a combining mark
    (``´``), either of which would otherwise join the words on each side. Control and format
    characters are kept so ``normalize_for_matching`` still drops them.
    """
    if text.isascii():
        return text
    return "".join(" " if unicodedata.category(char)[0] in "PSZ" else char for char in text)


def _render_scalar(value: Any) -> str:
    """Render a leaf value on a single line."""
    if isinstance(value, str):
        return " ".join(value.split())
    if value is None or isinstance(value, bool | int | float):
        return json.dumps(value)
    return " ".join(str(value).split())


def _extra_hidden_readings(value: Any, rendered: str) -> list[str]:
    """
    Return alternate single-line readings of ``value`` when hidden controls alter it.

    ``_render_scalar`` collapses whitespace with ``str.split``, which also treats control
    characters such as vertical tab, form feed and the ``\\x1c``-``\\x1f`` separators as
    whitespace. The engine does not: it drops them before matching. Collapsing first therefore
    turns ``del<VT>ete`` into ``del ete`` and hides keywords. Values containing more than one
    whitespace control character are rejected fail-closed because each control could be either a
    word boundary or intra-word padding; otherwise alternate readings with controls dropped or
    turned into spaces are returned when they differ from what the engine sees in ``rendered``.
    """
    if value is None or isinstance(value, bool | int | float):
        return []
    text = value if isinstance(value, str) else str(value)
    if len(_SPACE_CONTROLS.findall(text)) > 1:
        msg = "A tool call contains more than one whitespace control character."
        raise ValueError(msg)
    engine_rendered = normalize_for_matching(rendered)
    candidates: list[str] = [normalize_for_matching(text)]
    if _HIDDEN_CONTROLS.search(text):
        candidates.extend(
            (
                normalize_for_matching(_NON_SPACE_CONTROLS.sub(" ", _SPACE_CONTROLS.sub("", text))),
                _HIDDEN_CONTROLS.sub(" ", text),
            )
        )
    readings: list[str] = []
    for candidate in candidates:
        reading = " ".join(candidate.split())
        if (
            reading != rendered
            and normalize_for_matching(reading) != engine_rendered
            and reading not in readings
        ):
            readings.append(reading)
    return readings


def _collect_leaves(
    value: Any,
    path: str,
    depth: int,
    leaves: list[tuple[str, Any]],
    sequence_groups: list[tuple[str, list[Any]]],
) -> list[Any]:
    """Collect ``(dotted_path, leaf_value)`` pairs and ordered scalar groups for sequences."""
    if depth > MAX_ARGUMENT_DEPTH:
        msg = f"Tool call arguments are nested deeper than {MAX_ARGUMENT_DEPTH} levels."
        raise ValueError(msg)
    if isinstance(value, Mapping):
        if not value:
            leaves.append((path, "{}"))
            return []
        for key in sorted(value, key=str):
            child = f"{path}.{key}" if path else str(key)
            _collect_leaves(value[key], child, depth + 1, leaves, sequence_groups)
        return []
    if isinstance(value, Sequence) and not isinstance(value, str | bytes | bytearray):
        if not value:
            leaves.append((path, "[]"))
            return []
        scalars: list[Any] = []
        for index, item in enumerate(value):
            scalars.extend(
                _collect_leaves(item, f"{path}[{index}]", depth + 1, leaves, sequence_groups)
            )
        if len(value) >= 2 and len(scalars) >= 2:
            sequence_groups.append((path, scalars))
        return scalars
    leaves.append((path, value))
    return [value]


def _joined_sequence_readings(items: Sequence[Any]) -> list[str]:
    """Return space-joined single-line readings for scalar sequence items without Cartesian blowup."""
    rendered_parts: list[str] = []
    dropped_parts: list[str] = []
    spaced_parts: list[str] = []
    mixed_parts: list[str] = []
    has_hidden = False
    for item in items:
        rendered = _render_scalar(item)
        rendered_parts.append(rendered)
        if item is None or isinstance(item, bool | int | float):
            dropped_parts.append(rendered)
            spaced_parts.append(rendered)
            mixed_parts.append(rendered)
            continue
        text = item if isinstance(item, str) else str(item)
        dropped_parts.append(" ".join(normalize_for_matching(text).split()))
        if _HIDDEN_CONTROLS.search(text):
            has_hidden = True
            spaced_parts.append(" ".join(_HIDDEN_CONTROLS.sub(" ", text).split()))
            mixed_parts.append(
                " ".join(
                    normalize_for_matching(
                        _NON_SPACE_CONTROLS.sub(" ", _SPACE_CONTROLS.sub("", text))
                    ).split()
                )
            )
        else:
            spaced_parts.append(rendered)
            mixed_parts.append(rendered)

    primary = " ".join(part for part in rendered_parts if part)
    candidates = [primary, " ".join(part for part in dropped_parts if part)]
    if has_hidden:
        candidates.extend(
            (
                " ".join(part for part in mixed_parts if part),
                " ".join(part for part in spaced_parts if part),
            )
        )
    readings: list[str] = []
    seen_engine: set[str] = set()
    for candidate in candidates:
        if not candidate:
            continue
        engine_view = normalize_for_matching(candidate)
        if candidate not in readings and engine_view not in seen_engine:
            readings.append(candidate)
            seen_engine.add(engine_view)
    return readings


def format_tool_call(tool_name: str, arguments: Any) -> str:
    r"""
    Render a tool call as the text that ACGS keyword and pattern rules are matched against.

    The output has one ``path: value`` line per argument leaf, so argument names and values are
    both visible to rules, and multi-line values are collapsed onto one line. Multi-element
    sequences of scalar values (including nested scalar sequences, without crossing separate
    mappings) also emit a space-joined ``path: v0 v1 ...`` line so split argv phrases such as
    ``["rm", "-rf", "/"]`` match phrase rules. A tool name, argument key or argument value that
    contains hidden control characters is also rendered with them dropped and as spaces, so that
    they can neither split a word nor join two; values, names or keys with more than one
    whitespace control character raise ``ValueError``. The tool name, every argument name, every
    string value and every space-joined sequence line is also read as plain words, after
    hidden-character and NFKC normalization: letters, numbers and the combining marks attached to
    them are word characters, every other character (whitespace, ``_``, any punctuation or
    symbol) separates words, both as supplied and after NFKC folding, and camelCase humps are
    split. Each reading that does not already appear verbatim in its source is repeated in a
    trailing ``normalized:`` line, so that a rule keyword such as
    ``skip audit`` also matches ``skip_audit``, ``**skip_audit**``, ``#skip_audit``,
    ``skip+audit``, ``skip | audit``, ``skip–audit``, ``skipAudit`` or padded and obfuscated
    variants. This over-matches in the fail-closed direction: ``a@example.com`` reads
    ``a example com`` and ``skip. Audit`` reads ``skip audit``.

    Example::

        >>> print(format_tool_call("send_email", {"to": "a@example.com", "body": "Hi\nthere"}))
        tool: send_email
        arguments:
        body: Hi there
        to: a@example.com
        normalized: send email | a example com

    :param tool_name: Name of the tool the model wants to call.
    :param arguments: The tool arguments, usually a mapping. Other values are rendered as ``input``.
    :returns: The text passed to ``GovernanceEngine.validate``.
    :raises ValueError: If the arguments are nested deeper than ``MAX_ARGUMENT_DEPTH`` or the tool
        name, an argument key or a leaf value contains more than one whitespace control character.
    """
    rendered_tool = _render_scalar(tool_name)
    extra_tools = _extra_hidden_readings(tool_name, rendered_tool)
    tool_readings = (rendered_tool, *extra_tools)
    lines = [*(f"tool: {reading}" for reading in tool_readings), "arguments:"]
    word_sources = list(tool_readings)
    name_sources = list(tool_readings)
    leaves: list[tuple[str, Any]] = []
    sequence_groups: list[tuple[str, list[Any]]] = []
    _collect_leaves(
        arguments,
        "" if isinstance(arguments, Mapping) else "input",
        0,
        leaves,
        sequence_groups,
    )
    if isinstance(arguments, Mapping) and not arguments:
        leaves = []
    if not leaves:
        lines.append("(none)")
    for path, leaf in leaves:
        rendered_path = _render_scalar(path)
        extra_paths = _extra_hidden_readings(path, rendered_path)
        path_readings = (rendered_path, *extra_paths)

        rendered_leaf = _render_scalar(leaf)
        extra_leaves = _extra_hidden_readings(leaf, rendered_leaf)
        leaf_readings = (rendered_leaf, *extra_leaves)

        for path_reading in path_readings:
            for leaf_reading in leaf_readings:
                lines.append(f"{path_reading}: {leaf_reading}")
        word_sources.extend(path_readings)
        name_sources.extend(path_readings)
        if isinstance(leaf, str):
            word_sources.extend((*leaf_readings, leaf))
    for seq_path, group_items in sequence_groups:
        rendered_path = _render_scalar(seq_path)
        extra_paths = _extra_hidden_readings(seq_path, rendered_path)
        path_readings = (rendered_path, *extra_paths)
        joined_readings = _joined_sequence_readings(group_items)
        for path_reading in path_readings:
            for joined_reading in joined_readings:
                lines.append(f"{path_reading}: {joined_reading}")
        word_sources.extend(joined_readings)
    # One whole-value word reading per source, so a phrase whose words are separated by any
    # punctuation, symbol or whitespace run (prefix, suffix, wrapping or infix) still matches.
    # A reading is skipped when it already appears verbatim in the source, where the engine
    # sees it anyway.
    normalized: list[str] = []
    seen_normalized: set[str] = set()
    for source in dict.fromkeys(word_sources):
        engine_view = " ".join(normalize_for_matching(source).split())
        prefolded = " ".join(normalize_for_matching(_boundaries_before_folding(source)).split())
        for variant in dict.fromkeys((engine_view, prefolded)):
            words = _word_reading(variant)
            if words and words not in engine_view.lower() and words not in seen_normalized:
                seen_normalized.add(words)
                normalized.append(words)
    for name in dict.fromkeys(name_sources):
        clean_name = normalize_for_matching(name)
        words = _separator_reading(clean_name)
        if words and words != clean_name.lower() and words not in seen_normalized:
            seen_normalized.add(words)
            normalized.append(words)
    if normalized:
        lines.append("normalized: " + " | ".join(normalized))
    return "\n".join(lines)


def _merge_validation_results(
    primary: ValidationResult, secondary: ValidationResult
) -> ValidationResult:
    """Merge two ``ValidationResult`` objects fail-closed without duplicating rule IDs."""
    violations = list(primary.violations)
    seen_violation_ids = {v.rule_id for v in violations}
    for violation in secondary.violations:
        if violation.rule_id not in seen_violation_ids:
            violations.append(violation)
            seen_violation_ids.add(violation.rule_id)
    warnings = list(primary.warnings)
    seen_warning_ids = {w.rule_id for w in warnings}
    for warning in secondary.warnings:
        if warning.rule_id not in seen_warning_ids:
            warnings.append(warning)
            seen_warning_ids.add(warning.rule_id)
    return ValidationResult(
        valid=primary.valid and secondary.valid,
        constitutional_hash=primary.constitutional_hash or secondary.constitutional_hash,
        violations=violations,
        warnings=warnings,
    )


class ToolCallGovernor:
    """
    Evaluate tool calls against an ACGS constitution and return a ``GovernanceDecision``.

    Verdict mapping, applied to the blocking violations of the validation result:

    - no violations: ``ALLOW`` (matched warn-only rules are reported in ``warning_rule_ids``);
    - every violation comes from a rule whose workflow action is ``require_human_review`` or
      ``escalate_to_senior``: ``REVIEW``;
    - anything else (``block``, ``block_and_notify``, ``halt_and_alert``, a rule ID that is not in
      the constitution, an unknown action, or an invalid result without violations): ``DENY``.

    A blocking rule is never downgraded to ``REVIEW`` because a review rule matched as well. In
    that case the reason names only the blocking rules after ``Blocked by`` and lists the matched
    review rules separately; ``rule_ids`` still contains every matched rule in match order.
    Any exception raised while formatting or validating also yields ``DENY``.
    """

    def __init__(
        self,
        constitution: Constitution | None = None,
        *,
        agent_id: str,
        tool_call_formatter: ToolCallFormatter | None = None,
        context: Mapping[str, Any] | None = None,
    ) -> None:
        """
        Create a governor.

        :param constitution: The constitution to enforce. Defaults to ``Constitution.default()``.
        :param agent_id: Agent identifier passed to ``GovernanceEngine.validate``.
        :param tool_call_formatter: Optional replacement for ``format_tool_call``.
        :param context: Optional trusted governance context forwarded to conditional rules.
            Never populate this from model-supplied tool arguments.
        :raises TypeError: If ``context`` is provided and is not a mapping.
        """
        if context is not None and not isinstance(context, Mapping):
            msg = "Governance context must be a mapping."
            raise TypeError(msg)
        self.constitution = constitution if constitution is not None else Constitution.default()
        self.agent_id = agent_id
        self.tool_call_formatter = tool_call_formatter
        self.context: dict[str, Any] = dict(context) if context is not None else {}
        self._engine = GovernanceEngine(self.constitution, strict=False)
        self._rules: dict[str, Rule] = {rule.id: rule for rule in self.constitution.rules}
        self._has_anchored_patterns: bool = any(
            "^" in pattern or r"\A" in pattern
            for rule in self.constitution.rules
            for pattern in rule.patterns
        )

    def evaluate(
        self,
        tool_name: str,
        arguments: Any,
        *,
        context: Mapping[str, Any] | None = None,
    ) -> GovernanceDecision:
        """
        Evaluate one tool call. Never raises.

        :param tool_name: Name of the tool the model wants to call.
        :param arguments: The tool arguments.
        :param context: Optional per-call trusted governance context merged over the
            governor's default ``context``.
        :returns: The governance decision.
        """
        try:
            eval_context: dict[str, Any] | None
            if context is None:
                eval_context = dict(self.context) if self.context else None
            else:
                if not isinstance(context, Mapping):
                    msg = "Governance context must be a mapping."
                    raise TypeError(msg)
                eval_context = {**self.context, **context}
            formatter = self.tool_call_formatter or format_tool_call
            action = formatter(tool_name, arguments)
            if not isinstance(action, str) or not action.strip():
                msg = "The tool call formatter must return a non-empty string."
                raise TypeError(msg)
            result = self._engine.validate(
                _NEUTRAL_ACTION_PREFIX + action,
                agent_id=self.agent_id,
                context=eval_context,
                strict=False,
            )
            if self._has_anchored_patterns:
                raw_result = self._engine.validate(
                    action,
                    agent_id=self.agent_id,
                    context=eval_context,
                    strict=False,
                )
                result = _merge_validation_results(result, raw_result)
            decision = self._decide(tool_name, result)
        except ConstitutionalViolationError as error:
            rule_id = error.rule_id or "unknown"
            decision = GovernanceDecision(
                verdict=Verdict.DENY,
                tool_name=tool_name,
                reason=f"ACGS rule {rule_id} halted the call.",
                rule_ids=(rule_id,),
            )
        except Exception as error:
            logger.warning(
                "ACGS governance failed for tool '%s'; denying the call (fail-closed).",
                tool_name,
                exc_info=True,
            )
            decision = GovernanceDecision(
                verdict=Verdict.DENY,
                tool_name=tool_name,
                reason="ACGS governance could not evaluate this tool call, so it was denied.",
                error=f"{type(error).__name__}: {error}",
            )
        self._log(decision)
        return decision

    def _workflow_action(self, rule_id: str) -> ViolationAction | None:
        rule = self._rules.get(rule_id)
        if rule is None:
            return None
        if rule.workflow_action is not None:
            return rule.workflow_action
        return (
            ViolationAction.BLOCK if rule.severity.blocks() else ViolationAction.WARN
        )  # pragma: no cover

    def _decide(self, tool_name: str, result: ValidationResult) -> GovernanceDecision:
        warnings = tuple(dict.fromkeys(w.rule_id for w in result.warnings))
        rule_ids = tuple(dict.fromkeys(v.rule_id for v in result.violations))
        if not rule_ids:
            if result.valid:
                return GovernanceDecision(
                    verdict=Verdict.ALLOW,
                    tool_name=tool_name,
                    reason="No blocking ACGS rule matched.",
                    warning_rule_ids=warnings,
                )
            return GovernanceDecision(
                verdict=Verdict.DENY,
                tool_name=tool_name,
                reason="ACGS reported the call as invalid without naming a rule.",
                warning_rule_ids=warnings,
            )
        review_ids = tuple(
            rule_id for rule_id in rule_ids if self._workflow_action(rule_id) in _REVIEW_ACTIONS
        )
        blocking_ids = tuple(rule_id for rule_id in rule_ids if rule_id not in review_ids)
        if not blocking_ids:
            return GovernanceDecision(
                verdict=Verdict.REVIEW,
                tool_name=tool_name,
                reason=f"Human review required by {self._describe(review_ids)}.",
                rule_ids=rule_ids,
                warning_rule_ids=warnings,
            )
        reason = f"Blocked by {self._describe(blocking_ids)}."
        if review_ids:
            reason += f" Review rules that also matched: {self._describe(review_ids)}."
        return GovernanceDecision(
            verdict=Verdict.DENY,
            tool_name=tool_name,
            reason=reason,
            rule_ids=rule_ids,
            warning_rule_ids=warnings,
        )

    def _describe(self, rule_ids: Sequence[str]) -> str:
        """Join ``ACGS rule <id> (<text>)`` descriptions for ``rule_ids``; unknown IDs have no text."""
        parts = []
        for rule_id in rule_ids:
            rule = self._rules.get(rule_id)
            parts.append(
                f"ACGS rule {rule_id}" if rule is None else f"ACGS rule {rule_id} ({rule.text})"
            )
        return "; ".join(parts)

    @staticmethod
    def _log(decision: GovernanceDecision) -> None:
        if decision.verdict is Verdict.ALLOW:
            logger.debug("ACGS allowed tool '%s'.", decision.tool_name)
        elif decision.verdict is Verdict.REVIEW:
            logger.info(
                "ACGS requires review for tool '%s': %s", decision.tool_name, decision.rule_ids
            )
        else:
            logger.info(
                "ACGS denied tool '%s': %s", decision.tool_name, decision.rule_ids or decision.error
            )
