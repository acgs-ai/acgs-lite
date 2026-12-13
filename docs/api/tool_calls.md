# Tool-Call Governance

`acgs_lite.tool_calls` evaluates one tool call against a constitution and returns
one of three verdicts. It is the shared core for framework adapters: the adapter
maps the verdict to its framework's own way of refusing or pausing a tool call.

The module is imported from its own path. It is not re-exported from the
top-level `acgs_lite` package.

```python
from acgs_lite import Constitution
from acgs_lite.tool_calls import ToolCallGovernor, Verdict

governor = ToolCallGovernor(Constitution.default(), agent_id="support-agent")
decision = governor.evaluate("send_email", {"to": "a@example.com", "body": "Hi"})

if decision.verdict is Verdict.DENY:
    raise PermissionError(decision.reason)
if decision.verdict is Verdict.REVIEW:
    ...  # ask a human before running the tool
```

## Verdicts

| Verdict | When |
|---------|------|
| `ALLOW` | No blocking rule matched. Matched warn-only rules are listed in `warning_rule_ids`. |
| `REVIEW` | Every matched rule has the workflow action `require_human_review` or `escalate_to_senior`. |
| `DENY` | Any other matched rule, or governance could not be evaluated. |

A blocking rule is never downgraded to `REVIEW` because a review rule matched too.

## Failure behaviour

`ToolCallGovernor.evaluate` is fail-closed. If formatting or validation raises
an `Exception`, the verdict is `DENY` and `GovernanceDecision.error` holds the
exception type and message. Arguments nested deeper than `MAX_ARGUMENT_DEPTH`
levels are denied, not partially rendered.

Three cases still propagate out of `evaluate`. In each the caller gets an
exception, not an `ALLOW`:

- cancellation signals such as `KeyboardInterrupt` and `asyncio.CancelledError`;
- an exception whose own `__str__` raises while the `DENY` decision is built;
- a logging filter or handler on the `acgs_lite.tool_calls` logger that raises.

Treat an exception from `evaluate` as a denial.

A rule's workflow action decides the verdict, not its severity alone: a
`CRITICAL` rule with the workflow action `warn` gives `ALLOW` with the rule in
`warning_rule_ids`, because the engine reports it as a warning.

`GovernanceDecision.reason` names the matched rules. It never contains argument
values.

## What the rules see

`format_tool_call` renders the tool name and every argument leaf as one
`path: value` line, emits a space-joined line (`path: v0 v1 ...`) for sequences
containing at least two scalar elements (including nested scalar sequences,
without joining across separate mapping objects) so split argv phrases such as
`["rm", "-rf", "/"]` match phrase rules, and repeats the tool name, argument
keys, and string values as plain words so a keyword rule for `skip audit` also
matches `skip_audit`, `**skip+audit**`, or `skipAudit`. Pass
`tool_call_formatter=` to `ToolCallGovernor` to replace it.

Whitespace in tool names, argument keys, and values is collapsed to single
spaces. Tab, newline, and carriage return are ordinary whitespace, so multi-line
values keep working. Any other control character (Unicode category Cc, such as
NUL, ESC, vertical tab, form feed, the `\x1c`-`\x1f` separators, DEL, NEL, and
the other C1 controls) in the tool name, an argument key, or a leaf value at any
depth denies the call fail-closed, whether or not a rule matches;
`GovernanceDecision.error` holds the `ValueError`. Such characters could
otherwise split or join keywords, because `str.split` treats some of them as
whitespace while the engine drops them. A caller that must pass such values
supplies its own `tool_call_formatter=`.

The plain-word reading runs after hidden-character and NFKC normalization, in
time linear in the input and without a length cap. Letters and numbers (Unicode
categories L and N), and combining marks (M) attached to them, are the only word
characters; every other character (whitespace, `_`, and any ASCII or Unicode
punctuation, symbol, or separator) separates words, and camelCase humps are
split. Boundaries are decided both on the characters as supplied and after NFKC
folding, because NFKC turns some symbols into letters (`™` becomes `TM`) or into
a space and a combining mark (`´`). The whole tool name,
argument key, string value, or joined sequence line is read this way, and each
reading that does not already appear verbatim in its source is added to a
trailing `normalized:` line. Punctuation before, after, around, or between the
words of a phrase (`**skip_audit**`, `#skip_audit`, `@skip_audit`,
`skip+audit`, `skip | audit`, `skip–audit`, `skip·audit`), zero-width
characters, NUL bytes, compatibility lookalikes, and long padded values
therefore cannot hide a phrase rule such as `skip audit`.

This over-matches in the fail-closed direction: an e-mail address such as
`a@example.com` also reads `a example com`, and prose such as `skip. Audit the
logs` reads `skip audit the logs`, so a `skip audit` rule matches it. Characters
that Unicode classifies as letters still join words, so a letter that only looks
like punctuation is not a boundary.

`ToolCallGovernor.evaluate` shields the rendered action with a neutral
four-token non-word prefix before invoking `GovernanceEngine.validate` so
model-supplied tool names, argument keys, or custom-formatter opening words such
as `run`, `create`, `audit`, or `check` cannot trigger positive-verb
suppression, while still evaluating start-anchored regex patterns (`^`, `\A`)
against the unprefixed action.

## Conditional rules and trusted context

Pass trusted governance attributes via `ToolCallGovernor(..., context={...})`
or per call via `governor.evaluate(..., context={...})` (per-call keys override
constructor defaults). Untrusted model-supplied `arguments` are never forwarded
into the engine context, so callers must source environment or authorization
flags from trusted runtime state.

## Reference

::: acgs_lite.tool_calls.ToolCallGovernor

::: acgs_lite.tool_calls.GovernanceDecision

::: acgs_lite.tool_calls.Verdict

::: acgs_lite.tool_calls.format_tool_call
