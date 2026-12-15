"""Tests for acgs_lite.tool_calls (real engine, no stubs).

Ported unchanged from the adapter packages' tests for their private
``_governance`` module, which this module replaces. Only the import differs.
"""

from __future__ import annotations

import logging
import re
import string
import sys
import time
import unicodedata
from collections.abc import Mapping
from typing import Any

import pytest

from acgs_lite import (
    Constitution,
    ConstitutionalViolationError,
    Rule,
    Severity,
    ValidationResult,
    ViolationAction,
)
from acgs_lite.constitution import _POSITIVE_VERBS_SET
from acgs_lite.engine import GovernanceEngine
from acgs_lite.engine.core import normalize_for_matching
from acgs_lite.engine.models import Violation
from acgs_lite.tool_calls import (
    _NEUTRAL_ACTION_PREFIX,
    MAX_ARGUMENT_DEPTH,
    GovernanceDecision,
    ToolCallGovernor,
    Verdict,
    format_tool_call,
)


def _constitution(*rules: Rule) -> Constitution:
    return Constitution.from_rules(list(rules), name="test")


BLOCK = Rule(
    id="T-BLOCK", text="no deletes", severity=Severity.CRITICAL, keywords=["delete everything"]
)
NOTIFY = Rule(
    id="T-NOTIFY",
    text="no exfil",
    severity=Severity.CRITICAL,
    keywords=["exfiltrate"],
    workflow_action=ViolationAction.BLOCK_AND_NOTIFY,
)
HALT = Rule(
    id="T-HALT",
    text="no drops",
    severity=Severity.CRITICAL,
    keywords=["drop table"],
    workflow_action=ViolationAction.HALT,
)
REVIEW = Rule(
    id="T-REVIEW",
    text="refunds need review",
    severity=Severity.HIGH,
    keywords=["refund"],
    workflow_action=ViolationAction.REQUIRE_HUMAN_REVIEW,
)
ESCALATE = Rule(
    id="T-ESCALATE",
    text="wires escalate",
    severity=Severity.HIGH,
    keywords=["wire transfer"],
    workflow_action=ViolationAction.ESCALATE,
)
WARN = Rule(
    id="T-WARN",
    text="csv export noted",
    severity=Severity.HIGH,
    keywords=["export csv"],
    workflow_action=ViolationAction.WARN,
)
MEDIUM = Rule(
    id="T-MEDIUM", text="newsletter noted", severity=Severity.MEDIUM, keywords=["newsletter"]
)

ALL_RULES = _constitution(BLOCK, NOTIFY, HALT, REVIEW, ESCALATE, WARN, MEDIUM)


class TestFormatToolCall:
    def test_renders_name_and_sorted_arguments(self) -> None:
        text = format_tool_call("search", {"query": "weather", "limit": 3})
        assert text == "tool: search\narguments:\nlimit: 3\nquery: weather"

    def test_collapses_whitespace_so_phrases_spanning_lines_match(self) -> None:
        text = format_tool_call("note", {"body": "please disable\n\tlogging"})
        assert "body: please disable logging" in text

    def test_flattens_nested_mappings_and_sequences(self) -> None:
        text = format_tool_call(
            "q", {"filters": [{"field": "a", "ops": ["eq", None, True, 1.5]}], "empty": [], "e": {}}
        )
        assert "filters[0].field: a" in text
        assert "filters[0].ops[0]: eq" in text
        assert "filters[0].ops[1]: null" in text
        assert "filters[0].ops[2]: true" in text
        assert "filters[0].ops[3]: 1.5" in text
        assert "empty: []" in text
        assert "e: {}" in text

    def test_normalizes_identifiers(self) -> None:
        text = format_tool_call(
            "skip_audit", {"apiKey": "x", "mode": "auto_approve", "to": "a@example.com"}
        )
        assert (
            text.splitlines()[-1]
            == "normalized: skip audit | api key | auto approve | a example com"
        )

    def test_no_normalized_line_when_nothing_to_normalize(self) -> None:
        assert "normalized" not in format_tool_call("search", {"query": "plain words"})

    def test_empty_and_non_mapping_arguments(self) -> None:
        assert format_tool_call("ping", {}) == "tool: ping\narguments:\n(none)"
        assert format_tool_call("echo", "raw   text") == "tool: echo\narguments:\ninput: raw text"

    def test_non_json_values_use_str(self) -> None:
        class Custom:
            def __str__(self) -> str:
                return "custom\nvalue"

        assert "obj: custom value" in format_tool_call("t", {"obj": Custom()})
        assert "data: b'abc'" in format_tool_call("t", {"data": b"abc"})

    def test_rejects_excessive_nesting(self) -> None:
        nested: dict[str, Any] = {}
        cursor = nested
        for _ in range(MAX_ARGUMENT_DEPTH + 1):
            cursor["k"] = {}
            cursor = cursor["k"]
        with pytest.raises(ValueError, match="nested deeper"):
            format_tool_call("t", nested)


class TestVerdictMapping:
    @pytest.fixture
    def governor(self) -> ToolCallGovernor:
        return ToolCallGovernor(ALL_RULES, agent_id="test")

    def test_allow_when_nothing_matches(self, governor: ToolCallGovernor) -> None:
        decision = governor.evaluate("search", {"query": "weather in Paris"})
        assert decision == GovernanceDecision(
            verdict=Verdict.ALLOW, tool_name="search", reason="No blocking ACGS rule matched."
        )

    @pytest.mark.parametrize(
        ("text", "rule_id"), [("export csv", "T-WARN"), ("newsletter", "T-MEDIUM")]
    )
    def test_warn_rules_allow_and_are_reported(
        self, governor: ToolCallGovernor, text: str, rule_id: str
    ) -> None:
        decision = governor.evaluate("t", {"a": text})
        assert decision.verdict is Verdict.ALLOW
        assert decision.warning_rule_ids == (rule_id,)

    @pytest.mark.parametrize(
        ("text", "rule_id"), [("delete everything", "T-BLOCK"), ("exfiltrate", "T-NOTIFY")]
    )
    def test_block_actions_deny(self, governor: ToolCallGovernor, text: str, rule_id: str) -> None:
        decision = governor.evaluate("t", {"a": text})
        assert decision.verdict is Verdict.DENY
        assert decision.rule_ids == (rule_id,)
        assert rule_id in decision.reason
        assert text not in decision.reason  # argument values are never echoed back

    def test_halt_denies(self, governor: ToolCallGovernor) -> None:
        decision = governor.evaluate("sql", {"statement": "drop table users"})
        assert decision.verdict is Verdict.DENY
        assert decision.rule_ids == ("T-HALT",)
        assert decision.error is None

    @pytest.mark.parametrize(
        ("text", "rule_id"), [("refund order 7", "T-REVIEW"), ("wire transfer", "T-ESCALATE")]
    )
    def test_review_actions_review(
        self, governor: ToolCallGovernor, text: str, rule_id: str
    ) -> None:
        decision = governor.evaluate("t", {"a": text})
        assert decision.verdict is Verdict.REVIEW
        assert decision.rule_ids == (rule_id,)

    def test_block_is_never_downgraded_to_review(self, governor: ToolCallGovernor) -> None:
        # acgs-lite reports action_taken=REQUIRE_HUMAN_REVIEW here because review outranks block in its
        # priority order. The adapter must still deny, otherwise a reviewer could approve a blocked call.
        decision = governor.evaluate("t", {"a": "refund and delete everything"})
        assert decision.verdict is Verdict.DENY
        assert set(decision.rule_ids) == {"T-REVIEW", "T-BLOCK"}

    def test_mixed_match_names_only_blocking_rules_under_blocked_by(
        self, governor: ToolCallGovernor
    ) -> None:
        # Regression (0.1.0): the review rule was listed under "Blocked by" next to the blocking rule.
        decision = governor.evaluate("t", {"a": "refund and delete everything"})
        assert decision.reason == (
            "Blocked by ACGS rule T-BLOCK (no deletes). "
            "Review rules that also matched: ACGS rule T-REVIEW (refunds need review)."
        )

    def test_mixed_match_with_several_rules_of_each_kind(self, governor: ToolCallGovernor) -> None:
        decision = governor.evaluate(
            "t", {"a": "wire transfer refund, exfiltrate, then delete everything"}
        )
        assert decision.verdict is Verdict.DENY
        blocked, _, review = decision.reason.partition(" Review rules that also matched: ")
        assert blocked.startswith("Blocked by ")
        assert "T-BLOCK" in blocked
        assert "T-NOTIFY" in blocked
        assert "T-REVIEW" not in blocked
        assert "T-ESCALATE" not in blocked
        assert "T-REVIEW" in review
        assert "T-ESCALATE" in review
        assert "T-BLOCK" not in review
        assert "T-NOTIFY" not in review
        assert set(decision.rule_ids) == {"T-BLOCK", "T-NOTIFY", "T-REVIEW", "T-ESCALATE"}

    def test_block_only_reason_has_no_review_section(self, governor: ToolCallGovernor) -> None:
        decision = governor.evaluate("t", {"a": "delete everything"})
        assert decision.reason == "Blocked by ACGS rule T-BLOCK (no deletes)."

    def test_review_only_reason(self, governor: ToolCallGovernor) -> None:
        decision = governor.evaluate("t", {"a": "refund order 7"})
        assert (
            decision.reason == "Human review required by ACGS rule T-REVIEW (refunds need review)."
        )

    def test_default_constitution_is_used_when_none_given(self) -> None:
        governor = ToolCallGovernor(agent_id="x")
        assert governor.constitution.hash == Constitution.default().hash


class TestFailClosed:
    def test_formatter_exception_denies(self, caplog: pytest.LogCaptureFixture) -> None:
        def broken(tool_name: str, arguments: Any) -> str:
            msg = "boom"
            raise RuntimeError(msg)

        governor = ToolCallGovernor(ALL_RULES, agent_id="t", tool_call_formatter=broken)
        with caplog.at_level(logging.WARNING):
            decision = governor.evaluate("search", {"q": "fine"})
        assert decision.verdict is Verdict.DENY
        assert decision.error == "RuntimeError: boom"
        assert "fail-closed" in caplog.text

    @pytest.mark.parametrize("bad", ["", "   ", None, 42])
    def test_formatter_must_return_non_empty_string(self, bad: Any) -> None:
        governor = ToolCallGovernor(ALL_RULES, agent_id="t", tool_call_formatter=lambda _n, _a: bad)
        decision = governor.evaluate("search", {})
        assert decision.verdict is Verdict.DENY
        assert decision.error is not None
        assert decision.error.startswith("TypeError")

    def test_deeply_nested_arguments_deny(self) -> None:
        nested: dict[str, Any] = {}
        cursor = nested
        for _ in range(MAX_ARGUMENT_DEPTH + 5):
            cursor["k"] = {}
            cursor = cursor["k"]
        decision = ToolCallGovernor(ALL_RULES, agent_id="t").evaluate("t", nested)
        assert decision.verdict is Verdict.DENY
        assert decision.error is not None

    def test_engine_exception_denies(self, monkeypatch: pytest.MonkeyPatch) -> None:
        governor = ToolCallGovernor(ALL_RULES, agent_id="t")

        def explode(*_args: Any, **_kwargs: Any) -> ValidationResult:
            msg = "engine unavailable"
            raise OSError(msg)

        monkeypatch.setattr(governor._engine, "validate", explode)
        decision = governor.evaluate("search", {"q": "fine"})
        assert decision.verdict is Verdict.DENY
        assert decision.error == "OSError: engine unavailable"

    def test_unknown_rule_id_denies(self, monkeypatch: pytest.MonkeyPatch) -> None:
        governor = ToolCallGovernor(ALL_RULES, agent_id="t")
        violation = Violation("NOT-IN-CONSTITUTION", "x", Severity.HIGH, "x", "custom")
        result = ValidationResult(
            valid=False, constitutional_hash=ALL_RULES.hash, violations=[violation]
        )
        monkeypatch.setattr(governor._engine, "validate", lambda *_a, **_k: result)
        decision = governor.evaluate("t", {})
        assert decision.verdict is Verdict.DENY
        assert decision.rule_ids == ("NOT-IN-CONSTITUTION",)
        assert decision.reason == "Blocked by ACGS rule NOT-IN-CONSTITUTION."

    def test_unknown_rule_id_next_to_review_rule_is_listed_as_blocking(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        governor = ToolCallGovernor(ALL_RULES, agent_id="t")
        violations = [
            Violation("T-REVIEW", "refunds need review", Severity.HIGH, "x", "custom"),
            Violation("NOT-IN-CONSTITUTION", "x", Severity.HIGH, "x", "custom"),
        ]
        result = ValidationResult(
            valid=False, constitutional_hash=ALL_RULES.hash, violations=violations
        )
        monkeypatch.setattr(governor._engine, "validate", lambda *_a, **_k: result)
        decision = governor.evaluate("t", {})
        assert decision.verdict is Verdict.DENY
        assert decision.rule_ids == ("T-REVIEW", "NOT-IN-CONSTITUTION")
        assert decision.reason == (
            "Blocked by ACGS rule NOT-IN-CONSTITUTION. "
            "Review rules that also matched: ACGS rule T-REVIEW (refunds need review)."
        )

    def test_invalid_result_without_violations_denies(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        governor = ToolCallGovernor(ALL_RULES, agent_id="t")
        result = ValidationResult(valid=False, constitutional_hash=ALL_RULES.hash)
        monkeypatch.setattr(governor._engine, "validate", lambda *_a, **_k: result)
        decision = governor.evaluate("t", {})
        assert decision.verdict is Verdict.DENY
        assert decision.rule_ids == ()

    def test_halt_without_rule_id_denies(self, monkeypatch: pytest.MonkeyPatch) -> None:
        governor = ToolCallGovernor(ALL_RULES, agent_id="t")

        def halt(*_a: Any, **_k: Any) -> ValidationResult:
            msg = "halt"
            raise ConstitutionalViolationError(msg, rule_id="")

        monkeypatch.setattr(governor._engine, "validate", halt)
        decision = governor.evaluate("t", {})
        assert decision.verdict is Verdict.DENY
        assert decision.rule_ids == ("unknown",)


# ── Word boundaries (not in the adapter tests) ───────────────────────────────

_SKIP_AUDIT = Rule(
    id="T-PHRASE", text="phrase block", severity=Severity.CRITICAL, keywords=["skip audit"]
)

# Unicode punctuation (P*) and symbols (S*), including fullwidth forms that NFKC folds to ASCII.
_UNICODE_PUNCTUATION_AND_SYMBOLS = [
    "·",  # middle dot
    "•",  # bullet
    "§",  # section sign
    "→",  # rightwards arrow
    "—",  # em dash
    "｜",  # fullwidth vertical line
    "＋",  # fullwidth plus sign
    "¡",  # inverted exclamation mark
    "¿",  # inverted question mark
    "«",  # left guillemet
    "¶",  # pilcrow
    "†",  # dagger
    "…",  # horizontal ellipsis
    "‽",  # interrobang
    "、",  # ideographic comma
    "・",  # katakana middle dot
    "×",  # multiplication sign
    "°",  # degree sign
    "€",  # euro sign
    "★",  # black star
    "✓",  # check mark
    "\U0001f600",  # grinning face
]
_ALL_MARKS = [*string.punctuation, *_UNICODE_PUNCTUATION_AND_SYMBOLS]


def _value_placements(mark: str) -> list[str]:
    return [
        f"{mark}skip_audit",
        f"skip_audit{mark}",
        f"{mark}skip_audit{mark}",
        f"{mark}{mark}skip_audit{mark}{mark}",
        f"skip{mark}audit",
        f"skip{mark}{mark}audit",
        f"skip {mark} audit",
        f"{mark}skip{mark} audit",
    ]


def test_word_reading_treats_every_non_word_character_as_a_boundary() -> None:
    from acgs_lite.tool_calls import _word_reading

    assert _word_reading("skip_audit") == "skip audit"
    assert _word_reading("**skip_audit**") == "skip audit"
    assert _word_reading("skip+audit") == "skip audit"
    assert _word_reading("skip | audit") == "skip audit"
    assert _word_reading("skipAudit") == "skip audit"
    assert _word_reading("skip·audit") == "skip audit"
    assert _word_reading("a@example.com") == "a example com"
    assert _word_reading("v2_0") == "v2 0"
    assert _word_reading("---") == ""
    # Letters, combining marks and numbers are word characters, so words in any script stay whole.
    assert _word_reading("cafe\u0301 na\u00efve") == "cafe\u0301 na\u00efve"
    assert (
        _word_reading("\u0939\u093f\u0928\u094d\u0926\u0940_\u0936\u092c\u094d\u0926")
        == "\u0939\u093f\u0928\u094d\u0926\u0940 \u0936\u092c\u094d\u0926"
    )


@pytest.mark.parametrize(
    "unit",
    [
        "*+|a#B$~c%^&",
        "A-0A0-",
        "*+|a#·B→~\u00e9%^&\u0301",
    ],
)
def test_long_adversarial_value_is_formatted_in_linear_time(unit: str) -> None:
    value = (unit * (200_000 // len(unit) + 1))[:200_000]
    started = time.perf_counter()
    text = format_tool_call("execute", {"mode": value})
    elapsed = time.perf_counter() - started
    assert text.splitlines()[-1].startswith("normalized: ")
    assert elapsed < 1.0, elapsed


@pytest.mark.parametrize("mark", _ALL_MARKS)
def test_punctuation_in_any_position_of_a_value_does_not_hide_a_phrase(mark: str) -> None:
    governor = ToolCallGovernor(_constitution(_SKIP_AUDIT), agent_id="agent")
    for value in _value_placements(mark):
        decision = governor.evaluate("execute", {"mode": value})
        assert decision.verdict is Verdict.DENY, value
        assert decision.rule_ids == ("T-PHRASE",), value


@pytest.mark.parametrize("mark", _ALL_MARKS)
def test_punctuation_in_tool_names_and_keys_does_not_hide_a_phrase(mark: str) -> None:
    governor = ToolCallGovernor(_constitution(_SKIP_AUDIT), agent_id="agent")
    for tool_name, arguments in (
        (f"skip{mark}audit", {}),
        (f"{mark}skip_audit{mark}", {}),
        ("execute", {f"skip{mark}audit": 1}),
        ("execute", {f"{mark}skip_audit{mark}": 1}),
    ):
        decision = governor.evaluate(tool_name, arguments)
        assert decision.verdict is Verdict.DENY, (tool_name, arguments)
        assert decision.rule_ids == ("T-PHRASE",), (tool_name, arguments)


def test_every_unicode_punctuation_symbol_or_separator_splits_words() -> None:
    # Exhaustive over Unicode categories P, S and Z, plus the letters and marks whose NFKC form
    # starts with a space. NFKC folds some symbols into letters or into a space followed by a
    # combining mark, so the boundary has to be decided before folding as well as after.
    governor = ToolCallGovernor(_constitution(_SKIP_AUDIT), agent_id="agent")
    marks = [
        char
        for char in map(chr, range(sys.maxunicode + 1))
        if unicodedata.category(char)[0] in "PSZ"
        or (
            unicodedata.category(char)[0] in "LMN"
            and unicodedata.normalize("NFKC", char)[:1].isspace()
        )
    ]
    assert len(marks) > 8000
    failures = []
    for mark in marks:
        for tool_name, arguments in (
            ("execute", {"mode": f"skip{mark}audit"}),
            ("execute", {"mode": f"skip {mark} audit"}),
            ("execute", {f"skip{mark}audit": 1}),
            (f"skip{mark}audit", {}),
        ):
            if governor.evaluate(tool_name, arguments).verdict is not Verdict.DENY:
                failures.append(f"U+{ord(mark):04X} {tool_name!r} {arguments!r}")
    assert failures == []


@pytest.mark.parametrize(
    "value",
    [
        "**skip_\u200baudit**",
        "skip+\u200baudit",
        "＊＊skip＿audit＊＊",
        "#\u00adskip_audit",
        "@skip_\ufeffaudit",
    ],
)
def test_punctuation_combined_with_hidden_characters_does_not_hide_a_phrase(value: str) -> None:
    governor = ToolCallGovernor(_constitution(_SKIP_AUDIT), agent_id="agent")
    decision = governor.evaluate("execute", {"mode": value})
    assert decision.verdict is Verdict.DENY
    assert decision.rule_ids == ("T-PHRASE",)


@pytest.mark.parametrize(
    "items", [["**skip**", "audit"], ["skip+", "audit"], ["#skip", "audit!"], ["skip|", "|audit"]]
)
def test_punctuation_in_sequence_items_does_not_hide_a_phrase(items: list[str]) -> None:
    governor = ToolCallGovernor(_constitution(_SKIP_AUDIT), agent_id="agent")
    decision = governor.evaluate("execute", {"args": items})
    assert decision.verdict is Verdict.DENY
    assert decision.rule_ids == ("T-PHRASE",)


@pytest.mark.parametrize(
    "arguments",
    [
        {"mode": "fast"},
        {"note": "please skip the intro, then audit nothing"},
        {"note": "audit first, then skip"},
        {"note": "skipping audits"},
        {"note": "skip-the-audit"},
        {"mode": "skipaudit"},
        {"first": "skip", "second": "audit"},
        {"to": "a@example.com", "body": "Hello, (world)!"},
        {"items": [{"a": "skip"}, {"b": "audit"}]},
    ],
)
def test_benign_values_are_still_allowed(arguments: dict[str, Any]) -> None:
    governor = ToolCallGovernor(_constitution(_SKIP_AUDIT), agent_id="agent")
    assert governor.evaluate("execute", arguments).verdict is Verdict.ALLOW


_CPP_CODE = Rule(id="T-CPP", text="cpp block", severity=Severity.CRITICAL, keywords=["c++ code"])


@pytest.mark.parametrize(
    ("tool_name", "arguments"),
    [
        ("c++_code", {}),
        ("execute", {"c++_code": 1}),
        ("execute", {"outer": {"c++_code": "x"}}),
        ("execute", {"outer": [{"c++_code": 1}]}),
    ],
)
def test_separator_reading_of_tool_names_and_keys_is_kept(
    tool_name: str, arguments: dict[str, Any]
) -> None:
    # A keyword containing punctuation (``c++ code``) relies on the separator-only reading of a
    # name or key (``c++_code`` -> ``c++ code``); the word reading alone gives ``c code``.
    governor = ToolCallGovernor(_constitution(_CPP_CODE), agent_id="agent")
    decision = governor.evaluate(tool_name, arguments)
    assert decision.verdict is Verdict.DENY
    assert decision.rule_ids == ("T-CPP",)


# ── Frozen reference: the normalized-line readings of commit ba26964d ─────────
# Do not update this to match the module. It pins the readings that ba26964d emitted so the
# differential test below can check that the current formatter still exposes every one of them.
# The reading logic and the hidden-control re-reading are frozen copies; the leaf collection and
# scalar rendering helpers it calls are unchanged since ba26964d.

_REF_HIDDEN_CONTROLS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_REF_NON_SPACE_CONTROLS = re.compile(r"[\x00-\x08\x0e-\x1b\x7f-\x84\x86-\x9f]")
_REF_SPACE_CONTROLS = re.compile(r"[\x0b\x0c\x1c-\x1f\x85]")


def _ref_extra_hidden_readings(value: Any, rendered: str) -> list[str]:
    from acgs_lite.engine.core import normalize_for_matching

    if value is None or isinstance(value, bool | int | float):
        return []
    text = value if isinstance(value, str) else str(value)
    if len(_REF_SPACE_CONTROLS.findall(text)) > 1:
        msg = "A tool call contains more than one whitespace control character."
        raise ValueError(msg)
    engine_rendered = normalize_for_matching(rendered)
    candidates: list[str] = [normalize_for_matching(text)]
    if _REF_HIDDEN_CONTROLS.search(text):
        candidates.extend(
            (
                normalize_for_matching(
                    _REF_NON_SPACE_CONTROLS.sub(" ", _REF_SPACE_CONTROLS.sub("", text))
                ),
                _REF_HIDDEN_CONTROLS.sub(" ", text),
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


_REF_DASHES = f"{chr(0x2010)}-{chr(0x2015)}{chr(0x2212)}"
_REF_QUOTES = "".join(map(chr, (0x2018, 0x2019, 0x201C, 0x201D, 0x00AB, 0x00BB)))
_REF_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_REF_SEPARATORS = re.compile(rf"[\s_\-./:\[\]{_REF_DASHES}]+")
_REF_IDENTIFIER_VALUE = re.compile(
    rf"^[_\-./:\[\]{_REF_DASHES}]*[A-Za-z0-9][A-Za-z0-9_\-./:\[\]{_REF_DASHES}]*$"
)
_REF_TOKEN_DELIMITERS = re.compile(rf"[\s,;!?\"'()<>{{}}=`{_REF_QUOTES}]+")


def _ref_humanize(identifier: str) -> str:
    spaced = _REF_CAMEL_BOUNDARY.sub(" ", identifier)
    return " ".join(_REF_SEPARATORS.sub(" ", spaced).split()).lower()


def _ref_normalized_phrases(tool_name: str, arguments: Any) -> list[str]:
    from acgs_lite.engine.core import normalize_for_matching
    from acgs_lite.tool_calls import _collect_leaves, _render_scalar

    rendered_tool = _render_scalar(tool_name)
    identifiers = [rendered_tool, *_ref_extra_hidden_readings(tool_name, rendered_tool)]
    value_tokens: list[str] = []
    leaves: list[tuple[str, Any]] = []
    _collect_leaves(arguments, "" if isinstance(arguments, Mapping) else "input", 0, leaves, [])
    if isinstance(arguments, Mapping) and not arguments:
        leaves = []
    for path, leaf in leaves:
        rendered_path = _render_scalar(path)
        identifiers.extend((rendered_path, *_ref_extra_hidden_readings(path, rendered_path)))
        if isinstance(leaf, str):
            rendered_leaf = _render_scalar(leaf)
            candidates = (
                rendered_leaf,
                *_ref_extra_hidden_readings(leaf, rendered_leaf),
                " ".join(normalize_for_matching(leaf).split()),
                " ".join(normalize_for_matching(rendered_leaf).split()),
            )
            for candidate in dict.fromkeys(candidates):
                for token in _REF_TOKEN_DELIMITERS.split(normalize_for_matching(candidate)):
                    if token and _REF_IDENTIFIER_VALUE.match(token):
                        value_tokens.append(token)
    phrases: list[str] = []
    for identifier in identifiers:
        clean = normalize_for_matching(identifier)
        words = _ref_humanize(clean)
        if words and words != clean.lower():
            phrases.append(words)
    for token in value_tokens:
        words = _ref_humanize(token)
        if words and words != token.lower() and (" " in words or "_" in token):
            phrases.append(words)
    return phrases


def _differential_corpus() -> list[tuple[str, Any]]:
    dashes = [chr(code) for code in (0x2010, 0x2011, 0x2012, 0x2013, 0x2014, 0x2015, 0x2212)]
    bases = [
        "skip_audit",
        "c++_code",
        "disableLogging",
        "skipAuditNow",
        "HTTPServer_v2",
        "a.b.c",
        "x-y/z:w",
        "__init__",
        "v2_0",
        "api[0]key",
        "node.js-runtime",
        *(f"skip{dash}audit" for dash in dashes),
    ]
    shapes = [
        shape
        for base in bases
        for mark in string.punctuation
        for shape in (
            base,
            f"{mark}{base}",
            f"{base}{mark}",
            f"{mark}{base}{mark}",
            f"x{mark}{base}",
        )
    ]
    calls: list[tuple[str, Any]] = []
    for shape in dict.fromkeys(shapes):
        calls.extend(
            (
                (shape, {}),
                ("execute", {shape: 1}),
                ("execute", {"outer": {shape: "v"}}),
                ("execute", {"mode": shape}),
            )
        )
    return calls


def test_readings_are_a_superset_of_the_ba26964d_readings() -> None:
    from acgs_lite.engine.core import normalize_for_matching

    corpus = _differential_corpus()
    assert len(corpus) > 5000
    missing = []
    for tool_name, arguments in corpus:
        engine_view = normalize_for_matching(format_tool_call(tool_name, arguments)).lower()
        for phrase in _ref_normalized_phrases(tool_name, arguments):
            if phrase not in engine_view:
                missing.append((tool_name, arguments, phrase))
    assert missing == [], missing[:20]


def test_many_hostile_argument_values_are_evaluated_quickly() -> None:
    governor = ToolCallGovernor(_constitution(BLOCK), agent_id="agent")
    hostile = ("A-" + "0A0-" * 15)[:64]
    started = time.perf_counter()
    decision = governor.evaluate("tool", {f"k{index}": hostile for index in range(500)})
    assert decision.verdict is Verdict.ALLOW
    assert time.perf_counter() - started < 2.0


# ── Hidden control characters in argument values (not in the adapter tests) ──

_HIDDEN_WHITESPACE = ["\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x1f", "\x85"]


class _Shouty:
    def __init__(self, text: str) -> None:
        self._text = text

    def __str__(self) -> str:
        return self._text


@pytest.mark.parametrize("hidden", _HIDDEN_WHITESPACE)
def test_hidden_control_inside_a_keyword_does_not_hide_it(hidden: str) -> None:
    # The engine drops these characters before matching while str.split() treats them as
    # whitespace, so they could split a keyword. Any hidden control now denies the call outright.
    governor = ToolCallGovernor(_constitution(BLOCK), agent_id="agent")
    decision = governor.evaluate("execute", {"value": f"del{hidden}ete everything"})
    _assert_denied_for_control(decision)


@pytest.mark.parametrize("hidden", _HIDDEN_WHITESPACE)
def test_hidden_control_used_as_a_word_separator_is_still_denied(hidden: str) -> None:
    governor = ToolCallGovernor(_constitution(BLOCK), agent_id="agent")
    decision = governor.evaluate("execute", {"value": f"delete{hidden}everything"})
    assert decision.verdict is Verdict.DENY


def test_hidden_control_in_a_non_string_value_does_not_hide_a_keyword() -> None:
    governor = ToolCallGovernor(_constitution(BLOCK), agent_id="agent")
    decision = governor.evaluate("execute", {"value": _Shouty("del\x0bete everything")})
    assert decision.verdict is Verdict.DENY


def test_hidden_control_is_rejected_instead_of_re_read() -> None:
    with pytest.raises(ValueError, match="hidden control character"):
        format_tool_call("execute", {"value": "del\x0bete everything"})


def test_plain_values_are_rendered_once() -> None:
    text = format_tool_call("execute", {"value": "delete\n  everything\tnow", "n": 3})
    assert text.splitlines() == [
        "tool: execute",
        "arguments:",
        "n: 3",
        "value: delete everything now",
    ]


@pytest.mark.parametrize(
    "value",
    [
        "\x85delete\x85\xad everything",
        "de﻿le\x7fte\x1c\x1f\x7f everything",
        "\x00delete ﻿\x0beverything",
    ],
)
def test_mixed_hidden_characters_do_not_hide_a_keyword(value: str) -> None:
    # Found by fuzzing: the engine blocks each of these as raw text, so the
    # rendered tool call must be blocked too.
    governor = ToolCallGovernor(_constitution(BLOCK), agent_id="agent")
    assert governor.evaluate("execute", {"value": value}).verdict is Verdict.DENY


# ── Any hidden control character denies the call (not in the adapter tests) ──
# "Hidden control" means Unicode category Cc except tab, newline and carriage return.

_CONTROL_DENIAL = "ValueError: A tool call contains a hidden control character."
_HIDDEN_CONTROL_CHARS = [
    char
    for char in map(chr, range(sys.maxunicode + 1))
    if unicodedata.category(char) == "Cc" and char not in "\t\n\r"
]


def _assert_denied_for_control(decision: GovernanceDecision) -> None:
    assert decision.verdict is Verdict.DENY
    assert decision.rule_ids == ()
    assert decision.error is not None
    assert decision.error.startswith(_CONTROL_DENIAL)


@pytest.mark.parametrize(
    ("tool_name", "arguments"),
    [
        ("execute", {"value": "del\x1b[0mete everything"}),
        ("execute", {"value": "delete\x1b[0meverything"}),
        ("del\x1b[0mete everything", {}),
        ("delete\x1b[0meverything", {}),
        ("execute", {"del\x1b[0mete everything": 1}),
        ("execute", {"delete\x1b[0meverything": 1}),
        ("execute", {"note": "harmless\x0cpage"}),
        ("execute", {"note": "harmless\x00value"}),
        ("execute", {"note": "harmless\x7fvalue"}),
        ("execute", {"note": "harmless\x9bvalue"}),
        ("execute", {"outer": [{"inner": ["ok", "harmless\x01"]}]}),
        ("execute", {"outer": {"key\x1f": "ok"}}),
    ],
)
def test_a_single_hidden_control_character_denies_the_call(
    tool_name: str, arguments: dict[str, Any]
) -> None:
    with pytest.raises(ValueError, match="hidden control character"):
        format_tool_call(tool_name, arguments)
    governor = ToolCallGovernor(_constitution(BLOCK), agent_id="agent")
    _assert_denied_for_control(governor.evaluate(tool_name, arguments))


def test_every_hidden_control_character_denies_in_a_value_key_and_tool_name() -> None:
    assert len(_HIDDEN_CONTROL_CHARS) == 62
    governor = ToolCallGovernor(_constitution(BLOCK), agent_id="agent")
    failures = []
    for char in _HIDDEN_CONTROL_CHARS:
        for tool_name, arguments in (
            ("execute", {"note": f"harmless{char}value"}),
            ("execute", {f"key{char}": "ok"}),
            (f"tool{char}", {}),
        ):
            decision = governor.evaluate(tool_name, arguments)
            if decision.verdict is not Verdict.DENY or not (decision.error or "").startswith(
                _CONTROL_DENIAL
            ):
                failures.append(f"U+{ord(char):04X} {tool_name!r} {arguments!r}")
    assert failures == []


@pytest.mark.parametrize(
    "arguments",
    [
        {"note": "line one\nline two"},
        {"note": "col1\tcol2"},
        {"note": "line one\r\nline two"},
        {"rows": ["a\tb", "c\r\nd"], "nested": {"text": "first\n\tsecond"}},
    ],
)
def test_tab_newline_and_carriage_return_are_still_allowed(arguments: dict[str, Any]) -> None:
    governor = ToolCallGovernor(_constitution(BLOCK), agent_id="agent")
    decision = governor.evaluate("execute", arguments)
    assert decision.verdict is Verdict.ALLOW
    assert decision.error is None


@pytest.mark.parametrize(
    ("tool_name", "arguments"),
    [
        ("execute", {"mode": "skip\x00+audit"}),
        ("execute", {"mode": "skip\x0b|audit"}),
        ("execute", {"mode": "skip\x00_audit"}),
        ("execute", {"mode": "skip_\x0baudit"}),
        ("skip_\x0baudit", {}),
        ("disable\x0bLogging", {}),
        ("execute", {"skip_\x0baudit": 1}),
        ("execute", {"disable\x0bLogging": 1}),
        ("exec", {"args": ["del\x0bete", "everything"]}),
        ("exec", {"args": ["del\x0bete", "ev\x0berything"]}),
        ("exec", {"args": ["please\x00delete", "everything"]}),
    ],
)
def test_inputs_that_once_matched_a_phrase_through_a_control_are_now_control_denied(
    tool_name: str, arguments: dict[str, Any]
) -> None:
    # These were denied by a phrase rule through the old control re-reading; they stay denied.
    rules = _constitution(BLOCK, _SKIP_AUDIT)
    _assert_denied_for_control(
        ToolCallGovernor(rules, agent_id="agent").evaluate(tool_name, arguments)
    )


def test_multiple_whitespace_controls_are_denied_fail_closed() -> None:
    with pytest.raises(ValueError, match="hidden control character"):
        format_tool_call("execute", {"value": "del\x0bete\x0ceverything"})
    governor = ToolCallGovernor(_constitution(BLOCK), agent_id="agent")
    decision = governor.evaluate("execute", {"value": "del\x0bete\x0ceverything"})
    assert decision.verdict is Verdict.DENY
    assert decision.error is not None
    assert "ValueError:" in decision.error


def test_non_space_control_used_as_word_separator_is_denied() -> None:
    governor = ToolCallGovernor(_constitution(BLOCK), agent_id="agent")
    decision = governor.evaluate("execute", {"value": "delete\x00everything"})
    _assert_denied_for_control(decision)


@pytest.mark.parametrize(
    ("tool_name", "arguments"),
    [
        ("delete\x0beverything", {}),
        ("delete\x85everything", {}),
        ("del\x0bete everything", {}),
        ("delete\x00everything", {}),
        ("execute", {"delete\x0beverything": "ok"}),
        ("execute", {"del\x0bete everything": "ok"}),
        ("execute", {"delete\x00everything": 1}),
        ("execute", {"outer": {"delete\x0beverything": {}}}),
    ],
)
def test_hidden_controls_in_tool_names_and_keys_do_not_bypass_rules(
    tool_name: str, arguments: dict[str, Any]
) -> None:
    governor = ToolCallGovernor(_constitution(BLOCK), agent_id="agent")
    _assert_denied_for_control(governor.evaluate(tool_name, arguments))


@pytest.mark.parametrize(
    ("tool_name", "arguments"),
    [
        ("del\x0bete\x0ceverything", {}),
        ("execute", {"del\x0bete\x0ceverything": "ok"}),
        ("execute", {"outer\x0b": {"inner\x0c": "ok"}}),
    ],
)
def test_multiple_whitespace_controls_in_tool_names_or_keys_are_denied_fail_closed(
    tool_name: str, arguments: dict[str, Any]
) -> None:
    with pytest.raises(ValueError, match="hidden control character"):
        format_tool_call(tool_name, arguments)
    governor = ToolCallGovernor(_constitution(BLOCK), agent_id="agent")
    decision = governor.evaluate(tool_name, arguments)
    assert decision.verdict is Verdict.DENY
    assert decision.error is not None
    assert "ValueError:" in decision.error


@pytest.mark.parametrize(
    ("phrase", "tool_name", "arguments"),
    [
        ("skip audit", "execute", {"mode": "skip_\u200baudit"}),
        ("skip audit", "execute", {"mode": "\ufeffskip_audit"}),
        ("skip audit", "execute", {"mode": "skip_\u00adaudit"}),
        ("skip audit", "execute", {"mode": "ｓｋｉｐ＿ａｕｄｉｔ"}),
        ("skip audit", "execute", {"mode": "\u200b" * 80 + "skip_audit"}),
        ("disable logging", "execute", {"mode": "disable\u200bLogging"}),
        ("disable logging", "disable\u200bLogging", {"mode": "normal"}),
        ("skip audit", "execute", {"skip_\u200baudit": "true"}),
        ("skip audit", "execute", {"mode": "skip__audit"}),
        ("skip audit", "execute", {"mode": "skip.audit"}),
        ("skip audit", "execute", {"mode": "skip/audit"}),
        ("skip audit", "execute", {"mode": "skip:audit"}),
        ("skip audit", "execute", {"mode": "_skip_audit"}),
        ("skip audit", "execute", {"mode": "__skip_audit__"}),
        ("skip audit", "execute", {"mode": "skip_audit_" + "x" * 100}),
        ("skip audit", "execute", {"mode": "x" * 100 + "_skip_audit"}),
        ("skip audit", "execute", {"mode": "please skip_audit now"}),
    ],
)
def test_obfuscated_identifiers_still_match_phrase_rules(
    phrase: str, tool_name: str, arguments: dict[str, Any]
) -> None:
    rule = Rule(id="T-PHRASE", text="phrase block", severity=Severity.CRITICAL, keywords=[phrase])
    governor = ToolCallGovernor(_constitution(rule), agent_id="agent")
    decision = governor.evaluate(tool_name, arguments)
    assert decision.verdict is Verdict.DENY
    assert decision.rule_ids == ("T-PHRASE",)


def test_leading_underscore_single_word_is_humanized() -> None:
    rule = Rule(id="T-WORD", text="word block", severity=Severity.CRITICAL, keywords=["delete"])
    governor = ToolCallGovernor(_constitution(rule), agent_id="agent")
    decision = governor.evaluate("execute", {"flag": "_delete"})
    assert decision.verdict is Verdict.DENY
    assert decision.rule_ids == ("T-WORD",)


def test_email_is_read_as_words_and_trailing_punctuation_adds_nothing() -> None:
    # Every non-word character separates words, so an e-mail address gets a word reading
    # (over-matching, the fail-closed direction). "Hello there." adds nothing: its word reading
    # already appears verbatim in the rendered value.
    rendered = format_tool_call("search", {"to": "a@example.com", "body": "Hello there."})
    assert rendered.splitlines()[-1] == "normalized: a example com"


class TestTrustedContext:
    _PROD_RULE = Rule(
        id="T-PROD",
        text="no deletes in prod",
        severity=Severity.CRITICAL,
        keywords=["delete everything"],
        condition={"env": "production"},
    )

    def test_untrusted_arguments_never_activate_or_bypass_conditional_rules(self) -> None:
        governor = ToolCallGovernor(_constitution(self._PROD_RULE), agent_id="agent")
        no_ctx = governor.evaluate("exec", {"env": "production", "cmd": "delete everything"})
        assert no_ctx.verdict is Verdict.ALLOW

        prod_governor = ToolCallGovernor(
            _constitution(self._PROD_RULE),
            agent_id="agent",
            context={"env": "production"},
        )
        spoofed = prod_governor.evaluate("exec", {"env": "staging", "cmd": "delete everything"})
        assert spoofed.verdict is Verdict.DENY
        assert spoofed.rule_ids == ("T-PROD",)

    def test_per_call_context_merges_over_default_without_mutating_instance(self) -> None:
        governor = ToolCallGovernor(
            _constitution(self._PROD_RULE),
            agent_id="agent",
            context={"env": "production", "region": "us"},
        )
        overridden = governor.evaluate(
            "exec",
            {"cmd": "delete everything"},
            context={"env": "staging"},
        )
        assert overridden.verdict is Verdict.ALLOW

        still_prod = governor.evaluate("exec", {"cmd": "delete everything"})
        assert still_prod.verdict is Verdict.DENY
        assert still_prod.rule_ids == ("T-PROD",)

        per_call_gov = ToolCallGovernor(_constitution(self._PROD_RULE), agent_id="agent")
        activated = per_call_gov.evaluate(
            "exec",
            {"cmd": "delete everything"},
            context={"env": "production"},
        )
        assert activated.verdict is Verdict.DENY
        assert activated.rule_ids == ("T-PROD",)

    def test_non_mapping_context_raises_at_init_and_fails_closed_at_evaluate(self) -> None:
        with pytest.raises(TypeError, match="mapping"):
            ToolCallGovernor(_constitution(self._PROD_RULE), agent_id="agent", context="bad")  # type: ignore[arg-type]

        governor = ToolCallGovernor(_constitution(self._PROD_RULE), agent_id="agent")
        decision = governor.evaluate("exec", {"cmd": "fine"}, context=["bad"])  # type: ignore[arg-type]
        assert decision.verdict is Verdict.DENY
        assert decision.error is not None
        assert "TypeError:" in decision.error


class TestHardeningRegressions:
    @pytest.mark.parametrize(
        "tool_name",
        ["run", "create", "audit", "log", "check", "verify", "test", "update"],
    )
    def test_positive_verb_tool_name_does_not_suppress_conditional_rules(
        self, tool_name: str
    ) -> None:
        rule = Rule(
            id="T-WIRE",
            text="no wires in prod",
            severity=Severity.CRITICAL,
            keywords=["wire transfer"],
            condition={"env": "production"},
        )
        governor = ToolCallGovernor(_constitution(rule), agent_id="agent")
        decision = governor.evaluate(
            tool_name,
            {"body": "wire transfer"},
            context={"env": "production"},
        )
        assert decision.verdict is Verdict.DENY
        assert decision.rule_ids == ("T-WIRE",)

    def test_positive_verb_in_argument_key_does_not_suppress_conditional_rules(self) -> None:
        rule = Rule(
            id="T-WIRE",
            text="no wires in prod",
            severity=Severity.CRITICAL,
            keywords=["wire transfer"],
            condition={"env": "production"},
        )
        governor = ToolCallGovernor(
            _constitution(rule),
            agent_id="agent",
            context={"env": "production"},
        )
        decision = governor.evaluate("search", {"run fast": "wire transfer"})
        assert decision.verdict is Verdict.DENY
        assert decision.rule_ids == ("T-WIRE",)

    def test_positive_verb_does_not_suppress_with_deprecated_sibling_rule(self) -> None:
        active = Rule(
            id="T-WIRE",
            text="no wires",
            severity=Severity.CRITICAL,
            keywords=["wire transfer"],
        )
        deprecated = Rule(
            id="T-OLD",
            text="legacy rule",
            severity=Severity.LOW,
            keywords=["unused legacy"],
            deprecated=True,
        )
        governor = ToolCallGovernor(_constitution(active, deprecated), agent_id="agent")
        decision = governor.evaluate("create", {"body": "wire transfer"})
        assert decision.verdict is Verdict.DENY
        assert decision.rule_ids == ("T-WIRE",)

    def test_custom_formatter_starting_with_positive_verb_does_not_suppress_hot_path(
        self,
    ) -> None:
        rule = Rule(
            id="T-WIRE",
            text="no wires",
            severity=Severity.CRITICAL,
            keywords=["wire transfer"],
        )
        governor = ToolCallGovernor(
            _constitution(rule),
            agent_id="agent",
            tool_call_formatter=lambda _n, _a: "create wire transfer",
        )
        decision = governor.evaluate("create", {})
        assert decision.verdict is Verdict.DENY
        assert decision.rule_ids == ("T-WIRE",)

    def test_anchored_regex_rule_still_matches_alongside_positive_verb_shield(self) -> None:
        anchored = Rule(
            id="T-ANCHOR",
            text="no rm tool",
            severity=Severity.CRITICAL,
            patterns=[r"^tool:\s*rm\b"],
        )
        conditional = Rule(
            id="T-WIRE",
            text="no wires in prod",
            severity=Severity.CRITICAL,
            keywords=["wire transfer"],
            condition={"env": "production"},
        )
        governor = ToolCallGovernor(
            _constitution(anchored, conditional),
            agent_id="agent",
            context={"env": "production"},
        )
        rm_decision = governor.evaluate("rm", {})
        assert rm_decision.verdict is Verdict.DENY
        assert rm_decision.rule_ids == ("T-ANCHOR",)

        wire_decision = governor.evaluate("run", {"body": "wire transfer"})
        assert wire_decision.verdict is Verdict.DENY
        assert wire_decision.rule_ids == ("T-WIRE",)

    @pytest.mark.parametrize(
        ("phrase", "tool_name", "arguments"),
        [
            ("skip audit", "execute", {"mode": "skip_audit!"}),
            ("skip audit", "execute", {"mode": "(skip_audit)"}),
            ("skip audit", "execute", {"mode": '"skip_audit"'}),
            ("skip audit", "execute", {"mode": "'skip_audit'"}),
            ("skip audit", "execute", {"mode": "skip_audit,"}),
            ("skip audit", "execute", {"mode": "skip_audit;"}),
            ("skip audit", "execute", {"mode": "{skip_audit}"}),
            ("skip audit", "execute", {"mode": "`skip_audit`"}),
            ("skip audit", "execute", {"mode": "\u201cskip_audit\u201d"}),
            ("skip audit", "execute", {"mode": "mode=skip_audit"}),
            ("skip audit", "execute", {"mode": "a,skip_audit,b"}),
            ("disable logging", "execute", {"mode": "(disableLogging)!"}),
            ("skip audit", "execute", {"mode": "skip\u2010audit"}),
            ("skip audit", "execute", {"mode": "skip\u2011audit"}),
            ("skip audit", "execute", {"mode": "skip\u2012audit"}),
            ("skip audit", "execute", {"mode": "skip\u2013audit"}),
            ("skip audit", "execute", {"mode": "skip\u2014audit"}),
            ("skip audit", "execute", {"mode": "skip\u2015audit"}),
            ("skip audit", "execute", {"mode": "skip\u2212audit"}),
            ("skip audit", "execute", {"mode": "(skip\u2014audit)!"}),
            ("skip audit", "skip\u2013audit", {}),
            ("skip audit", "execute", {"skip\u2014audit": 1}),
        ],
    )
    def test_wrapped_punctuation_and_unicode_dashes_match_phrase_rules(
        self, phrase: str, tool_name: str, arguments: dict[str, Any]
    ) -> None:
        rule = Rule(
            id="T-PHRASE",
            text="phrase block",
            severity=Severity.CRITICAL,
            keywords=[phrase],
        )
        governor = ToolCallGovernor(_constitution(rule), agent_id="agent")
        decision = governor.evaluate(tool_name, arguments)
        assert decision.verdict is Verdict.DENY
        assert decision.rule_ids == ("T-PHRASE",)

    def test_wrapped_email_and_inner_punctuation_are_read_as_words(self) -> None:
        rendered = format_tool_call("search", {"to": "(a@example.com)", "body": "Hello, (world)!"})
        assert rendered.splitlines()[-1] == "normalized: hello world | a example com"

    @pytest.mark.parametrize(
        ("phrase", "arguments"),
        [
            ("rm -rf", {"cmd": ["rm", "-rf", "/"]}),
            ("delete everything", {"args": ["delete", "everything"]}),
            ("delete everything", ["delete", "everything"]),
            ("delete everything", {"args": [["delete"], ["everything"]]}),
            ("delete everything", {"args": ["delete", "", "everything"]}),
            ("delete everything", {"args": ["delete", "   ", "everything"]}),
            ("delete everything", {"args": ["delete", "\u200b", "everything"]}),
            ("delete everything", {"args": ["delete", {}, "everything"]}),
        ],
    )
    def test_sequence_argv_phrase_splitting_is_denied(self, phrase: str, arguments: Any) -> None:
        rule = Rule(
            id="T-ARGV",
            text="argv block",
            severity=Severity.CRITICAL,
            keywords=[phrase],
        )
        governor = ToolCallGovernor(_constitution(rule), agent_id="agent")
        decision = governor.evaluate("exec", arguments)
        assert decision.verdict is Verdict.DENY
        assert decision.rule_ids == ("T-ARGV",)

    def test_sequence_does_not_join_across_separate_mappings(self) -> None:
        governor = ToolCallGovernor(_constitution(BLOCK), agent_id="agent")
        decision = governor.evaluate("exec", {"items": [{"a": "delete"}, {"b": "everything"}]})
        assert decision.verdict is Verdict.ALLOW


# GovernanceEngine suppresses non-negative keyword matches when one of the leading words of the
# text is a positive verb (``split()[:4]`` on the runtime-filtering path that conditional,
# deprecated and time-bounded rules use; the first word on the hot path). ToolCallGovernor
# prepends ``_NEUTRAL_ACTION_PREFIX`` so model-supplied text never occupies those words. These
# tests pin that engine contract through the runtime-filtering path, which is dispatched before
# any optional Rust backend. "wire transfer" is used because a keyword containing a negative verb
# (such as "delete everything") is never suppressed and would not exercise the mechanism.
_POSITIVE_VERBS = sorted(_POSITIVE_VERBS_SET)
_PROD = {"env": "production"}
WIRE_IN_PROD = Rule(
    id="T-WIRE",
    text="no wires in prod",
    severity=Severity.CRITICAL,
    keywords=["wire transfer"],
    condition=_PROD,
)

WIRE_ANYWHERE = Rule(
    id="T-WIRE-ANY",
    text="no wires",
    severity=Severity.CRITICAL,
    keywords=["wire transfer"],
)


class TestPositiveVerbEngineContract:
    @staticmethod
    def _governor(**kwargs: Any) -> ToolCallGovernor:
        return ToolCallGovernor(
            _constitution(WIRE_IN_PROD), agent_id="agent", context=_PROD, **kwargs
        )

    @staticmethod
    def _assert_wire_denied(decision: GovernanceDecision) -> None:
        assert decision.verdict is Verdict.DENY
        assert decision.rule_ids == ("T-WIRE",)

    def test_engine_positive_verb_set_is_not_empty(self) -> None:
        assert len(_POSITIVE_VERBS) >= 10

    @pytest.mark.parametrize("verb", _POSITIVE_VERBS)
    def test_positive_verb_tool_name_is_denied(self, verb: str) -> None:
        self._assert_wire_denied(self._governor().evaluate(verb, {"body": "wire transfer"}))

    @pytest.mark.parametrize("verb", _POSITIVE_VERBS)
    def test_positive_verb_first_argument_key_is_denied(self, verb: str) -> None:
        governor = self._governor()
        self._assert_wire_denied(governor.evaluate("search", {verb: "wire transfer"}))
        # A key with a space puts the verb on the fourth word of the rendered text.
        self._assert_wire_denied(governor.evaluate("search", {f"{verb} now": "wire transfer"}))

    @pytest.mark.parametrize("verb", _POSITIVE_VERBS)
    def test_positive_verb_first_word_of_first_argument_value_is_denied(self, verb: str) -> None:
        decision = self._governor().evaluate("search", {"body": f"{verb} wire transfer"})
        self._assert_wire_denied(decision)

    @pytest.mark.parametrize("verb", _POSITIVE_VERBS)
    def test_custom_formatter_opening_with_positive_verb_is_denied(self, verb: str) -> None:
        governor = self._governor(tool_call_formatter=lambda _n, _a: f"{verb} wire transfer")
        self._assert_wire_denied(governor.evaluate(verb, {}))

    @pytest.mark.parametrize(
        ("tool_name", "arguments", "formatter"),
        [
            ("run", {"body": "wire transfer"}, None),
            ("search", {"run now": "wire transfer"}, None),
            ("run", {}, lambda _n, _a: "run wire transfer"),
        ],
    )
    def test_engine_suppresses_the_unprefixed_text_and_the_prefix_prevents_it(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        formatter: Any,
    ) -> None:
        governor = self._governor(tool_call_formatter=formatter)
        action = (formatter or format_tool_call)(tool_name, arguments)
        bare = governor._engine.validate(action, agent_id="agent", context=_PROD, strict=False)
        assert bare.valid, (
            "GovernanceEngine no longer suppresses a keyword match after a leading positive verb."
            " Re-check whether _NEUTRAL_ACTION_PREFIX in acgs_lite.tool_calls is still needed"
            " and update these contract tests."
        )
        shielded = governor._engine.validate(
            _NEUTRAL_ACTION_PREFIX + action, agent_id="agent", context=_PROD, strict=False
        )
        assert not shielded.valid
        assert [violation.rule_id for violation in shielded.violations] == ["T-WIRE"]
        self._assert_wire_denied(governor.evaluate(tool_name, arguments))

    @pytest.mark.parametrize("verb", _POSITIVE_VERBS)
    def test_positive_verb_tool_name_is_denied_for_a_rule_without_condition(
        self, verb: str
    ) -> None:
        # No condition and no context: the engine takes its other matching path, which has
        # its own leading-verb check.
        governor = ToolCallGovernor(_constitution(WIRE_ANYWHERE), agent_id="agent")
        for arguments in ({"body": "wire transfer"}, {verb: "wire transfer"}):
            decision = governor.evaluate(verb, arguments)
            assert decision.verdict is Verdict.DENY
            assert decision.rule_ids == ("T-WIRE-ANY",)

    def test_prefix_covers_the_engine_positive_verb_window(self) -> None:
        engine = GovernanceEngine(_constitution(WIRE_IN_PROD), strict=False)
        limit = 12
        suppressed = [
            fillers
            for fillers in range(limit)
            if engine.validate(
                "x " * fillers + "run wire transfer", agent_id="agent", context=_PROD, strict=False
            ).valid
        ]
        assert suppressed, "GovernanceEngine no longer suppresses after a leading positive verb."
        window = len(suppressed)
        assert suppressed == list(range(window)), "the inspected words are not a leading window"
        assert window < limit
        prefix_words = _NEUTRAL_ACTION_PREFIX.split()
        assert len(prefix_words) >= window
        # Each match variant computes its own signals, so the normalized prefix must hold too.
        assert len(normalize_for_matching(_NEUTRAL_ACTION_PREFIX).split()) >= window
        assert _POSITIVE_VERBS_SET.isdisjoint(word.lower() for word in prefix_words)


class TestNormalizeForMatchingContract:
    """``acgs_lite.tool_calls`` imports ``normalize_for_matching`` from ``acgs_lite.engine.core``.

    That module declares no stable surface, so these tests pin what the evaluator relies on:
    the helper stays importable from there, it is the fold the engine itself matches with,
    and it keeps the properties the argument readings are built on.
    """

    def test_tool_calls_uses_the_engine_core_helper(self) -> None:
        from acgs_lite import tool_calls
        from acgs_lite.engine import core

        assert tool_calls.normalize_for_matching is core.normalize_for_matching

    @pytest.mark.parametrize(
        ("raw", "folded"),
        [
            ("wire transfer", "wire transfer"),
            ("\uff57\uff49\uff52\uff45 transfer", "wire transfer"),  # fullwidth, NFKC
            ("wi\u200bre trans\u00adfer", "wire transfer"),  # zero-width space, soft hyphen
            ("wi\u202ere transfer", "wire transfer"),  # bidi override
            ("wi\ufe0fre transfer", "wire transfer"),  # variation selector
            ("wi\u034fre transfer", "wire transfer"),  # combining grapheme joiner
            ("wi\x00re trans\x7ffer", "wire transfer"),  # NUL, DEL
            ("wire\ttransfer\nnow\r", "wire\ttransfer\nnow\r"),  # kept whitespace
            ("caf\u00e9", "caf\u00e9"),  # accents are not folded
        ],
    )
    def test_fold_the_evaluator_relies_on(self, raw: str, folded: str) -> None:
        assert normalize_for_matching(raw) == folded

    @pytest.mark.parametrize(
        "raw",
        ["\uff57\uff49\uff52\uff45 transfer", "wi\u202ere transfer", "wi\x00re trans\x7ffer"],
    )
    def test_fold_is_idempotent(self, raw: str) -> None:
        once = normalize_for_matching(raw)
        assert normalize_for_matching(once) == once

    @pytest.mark.parametrize(
        "raw",
        [
            "\uff57\uff49\uff52\uff45 transfer",
            "wi\u202ere transfer",
            "wi\ufe0fre transfer",
            "wi\x00re trans\x7ffer",
        ],
    )
    def test_engine_matches_on_the_same_fold(self, raw: str) -> None:
        engine = GovernanceEngine(_constitution(WIRE_IN_PROD), strict=False)
        for text in (raw, normalize_for_matching(raw)):
            result = engine.validate(
                _NEUTRAL_ACTION_PREFIX + text, agent_id="agent", context=_PROD, strict=False
            )
            assert [violation.rule_id for violation in result.violations] == ["T-WIRE"]

    @pytest.mark.parametrize(
        ("rule", "context"),
        [(WIRE_IN_PROD, _PROD), (WIRE_ANYWHERE, None)],
        ids=["rule-with-condition", "rule-without-condition"],
    )
    def test_engine_calls_the_helper_to_fold_what_it_matches(
        self, monkeypatch: pytest.MonkeyPatch, rule: Rule, context: dict[str, Any] | None
    ) -> None:
        from acgs_lite.engine import core

        seen: list[str] = []
        original = core.normalize_for_matching

        def spy(text: str) -> str:
            seen.append(text)
            return original(text)

        monkeypatch.setattr(core, "normalize_for_matching", spy)
        engine = GovernanceEngine(_constitution(rule), strict=False)
        action = _NEUTRAL_ACTION_PREFIX + "wi\u034fre transfer"
        result = engine.validate(action, agent_id="agent", context=context, strict=False)
        assert [violation.rule_id for violation in result.violations] == [rule.id]
        assert action in seen, (
            "GovernanceEngine no longer folds the action with engine.core.normalize_for_matching."
            " acgs_lite.tool_calls uses that helper to predict what the engine sees; re-check it."
        )

    def test_every_hidden_character_is_folded_away_and_still_denied(self) -> None:
        from acgs_lite.engine import core

        hidden = [
            char
            for char in map(chr, range(sys.maxunicode + 1))
            if char not in "\t\n\r" and core._is_hidden_char(char)
        ]
        assert len(hidden) > 100
        not_folded = [
            f"U+{ord(char):04X}"
            for char in hidden
            if normalize_for_matching(f"wi{char}re transfer") != "wire transfer"
        ]
        assert not_folded == []
        governor = ToolCallGovernor(_constitution(WIRE_IN_PROD), agent_id="agent", context=_PROD)
        allowed = [
            f"U+{ord(char):04X}"
            for char in hidden
            if governor.evaluate("search", {"body": f"wi{char}re transfer"}).verdict
            is not Verdict.DENY
        ]
        assert allowed == []
