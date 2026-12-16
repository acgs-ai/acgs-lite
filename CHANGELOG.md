# Changelog

All notable changes to acgs-lite will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `acgs_lite.tool_calls`: a public module that evaluates one tool call against a
  constitution. `ToolCallGovernor.evaluate(tool_name, arguments, *, context=None)`
  returns a `GovernanceDecision` with the verdict `ALLOW`, `DENY` or `REVIEW`, and
  is fail-closed: an `Exception` while formatting or validating gives `DENY`.
  `format_tool_call` renders a tool call as the text the rules are matched
  against. The code is the `_governance.py` module that the framework adapter
  packages each carried as a private copy, moved here together with its tests,
  so adapters can import it instead. Hardened relative to those copies: a tool
  name, argument key, or argument value at any depth that contains a control
  character other than tab, newline and carriage return (Unicode category Cc,
  such as NUL, ESC, form feed or DEL) denies the call fail-closed whether or not
  a rule matches (callers that must pass such values supply their own
  `tool_call_formatter`); the tool
  name, argument keys, string values and joined sequence lines are each also
  read as plain words, in linear time and after hidden-character and NFKC
  normalization, with letters, numbers and their attached combining marks as
  the only word characters and every other character (whitespace, `_`, any
  ASCII or Unicode punctuation, symbol or separator, judged both as supplied
  and after NFKC folding) as a word boundary, so prefixed, suffixed, wrapped or
  infix punctuation (`**skip_audit**`, `#skip_audit`, `@skip_audit`,
  `skip+audit`, `skip | audit`, `skip–audit`), camelCase, padded values, and
  zero-width or compatibility obfuscation cannot evade phrase rules (this
  over-matches in the fail-closed direction: `a@example.com` also reads
  `a example com`); multi-element scalar
  sequences (such as `["rm", "-rf", "/"]`) also emit space-joined readings so
  split argv phrases cannot evade phrase rules; `ToolCallGovernor.evaluate`
  shields the rendered action with a neutral prefix so positive-verb tool
  names or argument keys (`run`, `create`, `audit`, etc.) cannot trigger
  positive-verb suppression; and `ToolCallGovernor` forwards optional trusted `context` (never model
  `arguments`) to `GovernanceEngine.validate` so conditional rules apply. The module is not
  re-exported from the top-level `acgs_lite` package. See
  [Tool-Call Governance](https://github.com/acgs-ai/acgs-lite/blob/main/docs/api/tool_calls.md).
- New tests pin the two `GovernanceEngine` behaviours that `acgs_lite.tool_calls`
  relies on: the positive-verb suppression that the `ToolCallGovernor` neutral
  prefix guards against, and the `normalize_for_matching` fold it imports from
  `acgs_lite.engine.core`, including that the engine itself folds with that helper.
  The tests are meant to fail when an engine change breaks either. No behaviour change.

### Fixed

- **BREAKING:** the federation router (`/v1/federation/*`) now answers `503`
  on every route when `ACGS_FEDERATION_TOKEN` is unset, empty or
  whitespace-only. Before, a missing token disabled authentication and the
  routes were served to anyone. Deployments that set
  `ACGS_FEDERATION_ENABLED` must also set `ACGS_FEDERATION_TOKEN`.

- `GovernanceWSGIMiddleware` and `GovernanceASGIMiddleware` no longer send
  `X-Governance-Valid: true` on every response. The header now reports what
  request validation found:
  - `true`: the validated part of the request body matched no blocking rule.
  - `false`: the request body was validated and a blocking rule matched. In
    non-strict mode the request is still passed to the application, as before.
  - `unchecked`: nothing was validated. This covers requests without a body
    (including every `GET`), empty bodies, and validation that raised an error.

  Before, both middlewares discarded the validation result, so a request that
  violated the constitution, or one that was never validated, was labelled
  `true`. Code that reads the header must treat any value other than `true` as
  not validated.

  Both middlewares now own `X-Governance-Valid` and `X-Governance-Hash`. Any
  copy already on the response (set by the wrapped app or an upstream it
  proxies, under any letter case) is removed. Where the middleware sets the
  headers, the response carries exactly one of each, the middleware's own.
  Before, the middleware appended its values after the app's, so an app-set
  `true` was the value a first-value reader saw on a violating request. The
  WSGI middleware also no longer modifies the header list the app passes to
  `start_response`; it used to append to it, so an app that reused one list
  across requests accumulated headers.

  No governance header is sent at all, and any app-supplied copy is stripped,
  in these cases:
  - requests to a path in `skip_paths` (both middlewares);
  - the ASGI middleware with `validate_responses=False`;
  - ASGI scopes other than `http` (stripped from `websocket.accept` and
    `websocket.http.response.start`; other messages pass through unchanged).

  HTTP response trailers (`http.response.trailers`) are passed through
  unchanged on every path.

  When the ASGI middleware blocks a request in strict mode it raises
  `ConstitutionalViolationError` before the app runs, so no response headers
  are produced by the app or the middleware.

  `true` covers only the text that was validated, which is unchanged by this
  fix and is not always the whole body. The WSGI middleware validates the first
  2000 characters. The ASGI middleware, for a JSON object that has any of the
  keys `content`, `text`, `message`, `query`, `input` or `prompt`, validates
  those values only. The header describes the request, not the response body.
- Errors raised while validating a request body are now logged at `WARNING`
  instead of `DEBUG` in both middlewares.

### Removed

- `create_governance_app(include_openshell_experimental=...)`. The OpenShell
  governance router left its experimental opt-in when it became the stable
  `/governance` router, mounted by default, and the old flag only remained as an
  alias. Use `include_openshell_governance` instead.

## [4.2.0] - 2026-11-28

### Added

- Deterministic regulatory receipt bundles (`acgs_lite.compliance.receipt_bundle`
  for `ca-admt-2027` and `eu-ai-act-art12-26`) and the `acgs bundle` auditor
  CLI subcommand (`export`, `verify`, and `demo`).
- Fail-closed SDK client for commercial `acgs-control-plane` bridge APIs
  (`acgs_lite.control_plane.cloud_bridge.ControlPlaneBridgeClient` for signed
  receipt ingest, Ed25519/ETag active policy bundle sync, and MACI-checked
  escalation decisions).
- Additional `FENCEABLE` reference provider conformance suites under
  `examples/webhook_fenceable_provider/` (HMAC-SHA256 signed webhook) and
  `examples/github_fenceable_provider/` (GitHub PR/issue comment fencing proxy).
- RFC 9052 SCITT `COSE_Sign1` EdDSA (`alg = -8`) exporter and offline verifier
  for signed receipts and compliance bundles (`acgs_lite.compliance.scitt`).
- Experimental OpenTelemetry GenAI semantic convention spans
  (`GenAIGovernanceTracer`, `build_genai_governance_attributes` in
  `acgs_lite.integrations.otel`).
- Auditor CLI `acgs bundle scitt-export` and `acgs bundle scitt-verify`
  subcommands for wrapping and offline-verifying receipts, outcomes, and
  compliance bundles as RFC 9052 `COSE_Sign1` EdDSA statements.
- Five-stage offline end-to-end commercial pipeline example
  (`examples/commercial_evidence_pipeline.py`).

## [4.1.0] - 2026-11-27

### Added

- Zero-config `acgs demo [--json]` CLI command running 5 offline governance
  and effect scenarios (ALLOW + signed receipts with offline public-key
  verification, at-most-once retry & `UNKNOWN` reconciliation, DENY before
  side-effect dispatch, missing/denied receipt refusal, and MACI
  `proposer != validator != executor` separation).
- Stripe-compatible `FENCEABLE` reference provider and conformance suite under
  `examples/stripe_fenceable_provider/` (`StripePaymentIntentProvider`,
  `InMemoryStripeSandbox`, fail-closed `LiveStripeTestTransport`, and
  `run_conformance_suite`).

### Security

- `create_governance_app` now applies the `X-API-Key` check to the OpenShell
  governance router. With `api_key` / `ACGS_API_KEY` set, every `/governance/*`
  route returns 401 without the key; before, those routes were served without
  it. Clients that call `/governance/*` must send the same `X-API-Key` header as
  for `/validate`. Apps started with `require_auth=False` and no key are
  unchanged.

## [4.0.0] - 2026-11-10

Upgrading from 3.0.x: follow the
[4.0 upgrade guide](https://github.com/acgs-ai/acgs-lite/blob/main/docs/upgrade-v4.0.md).
This release also ships the changes listed under 3.0.2 below, which was never
published on its own.

This is a semver-major change (4.0.0): the production profile of the stable
`GovernedCallable` now requires Ed25519 execution signatures.

> **Upgrading `GovernedAgent`: conditional deny rules can stop firing without an
> error.** `run()`/`arun()` keyword arguments no longer reach the engine context.
> A caller that still passes `env="production"` (or `domain=`, `human_approval=`,
> a timestamp, or any key a rule condition reads) per call gets no error, but a
> rule conditioned on that key no longer matches, so the action it used to deny
> is allowed. Move those values into `GovernedAgent(..., governance_context={...})`
> before upgrading, or give the condition `"missing": "match"`. See the
> `GovernedAgent` migration note below.

### BREAKING

- `GovernedCallable(authorization_profile=PRODUCTION)` now requires
  `receipt_signer=`, a non-ephemeral Ed25519 `ReceiptSigner`, and
  `trusted_execution_keys=` (`key_id -> public key hex`) that pins the signer's
  key with execution scope. A missing, ephemeral (`Ed25519ReceiptSigner.generate()`),
  unpinned or non-Ed25519 signer raises `LegitimacyInvariantError` at
  construction. The production profile therefore needs the `crypto` extra.
  Ephemeral detection covers only `generate()`: a key built with the constructor,
  `from_seed()` or `from_private_bytes()` is accepted however its bytes were made,
  so provisioning the key and its pin out of band is the operator's job.
- Every production grant is signed with execution scope over a v2 receipt and an
  envelope that commits the method, argument, policy and trusted-context digests,
  scope, subjects, grant id and expiry (`ExecutionGrant.signed_receipt`). Grants
  now expire after `grant_ttl_seconds` (default 300) on both the wall clock and a
  monotonic deadline; the receipt boundary and grant carry that `expires_at`.
- Both production carriers, `execution_grant=` and `signed_receipt=`, are verified
  by `_verify_signed_production` before the ledger consume. Production execution
  is denied for a receipt-scope signature, an unpinned key, a v1 receipt, a
  decision other than `ALLOW`/`ALLOW_WITH_CONTROLS`, an expired, tampered or
  mismatched envelope, a grant id that differs from the receipt, a signature not
  issued by this instance for this callable, and a second use. Each issued grant
  id is bound to the exact receipt hash and the signing key id and public key: a
  receipt signed by another pinned key, or a different receipt reusing a live grant
  id, is refused before the ledger consume and cannot lock out the real grant.
- Expiry blocks new executions only. A retry with the grant and the
  `execution_attempt_id` the ledger already recorded is still answered from the
  ledger after `grant_ttl_seconds` (completed result, or the recorded status),
  with no new side effect; signature, key pin and bindings are still verified.
  The issuing instance keeps a consumed grant recoverable while its attempt runs and
  for one further `grant_ttl_seconds` after the later of expiry and the attempt's
  settlement, so a slow attempt is still recoverable after it finishes, then drops
  it so the registry stays bounded; a later retry is refused, never re-executed.
  `ExecutionAuthority.verify`, `validate_receipt_for_execution` and `call_matches`
  gain a keyword-only `enforce_expiry=True` for this.
- `signed_receipt=` is now executable in production when it is this instance's
  execution signature. It shares the grant's single-use ledger entry, so a grant
  and its signed receipt together execute once.
- `trusted_issuer_keys` no longer authorizes execution; only
  `trusted_execution_keys` does.
- `receipt_signer`, `trusted_execution_keys` and `grant_ttl_seconds` are refused
  outside the production profile. The compatibility profile is unchanged.
- Governed payloads are JSON-only. The governance projector
  (`governance_payloads_for_enforcement`), the invocation binder / argument digest
  (`canonical_argument_digest`, `bind_invocation`) and the output digest
  (`digest_output`) admit exactly the same values, matched with `type(v) is T`, never
  `isinstance`: `dict` whose keys are all exact `str`, `list`, `tuple` (evaluated as a
  list; the argument digest still distinguishes it from a list), `str`, `int`, `bool`,
  finite `float`, `None`, and `bytes`/`bytearray` that decode as strict UTF-8 with no
  NUL (evaluated as text). Nesting deeper than 32 levels, reference cycles and the
  10,000-character budget still deny. Earlier 4.0 work projected rich objects, and
  every round of that left a value whose runtime behaviour differed from its projected
  state (an `Enum` with `str` mixin data or extra member attributes, a dataclass or
  model overriding `__getattribute__`, a `@computed_field` that mutates or flips state,
  a property shadowing a pydantic extra key); those are now denied outright.
  **Denied** with `GOVERNANCE-PAYLOAD-UNEVALUABLE`, at any depth, on input and output
  in every profile: `Enum`/`IntEnum`/`StrEnum` members, dataclasses, pydantic models
  (v1 and v2, including `RootModel`), `datetime`/`date`/`time`, `UUID`, paths,
  `Decimal`, `set`/`frozenset`, `NamedTuple`, every non-`dict` `Mapping` and
  non-`list`/`tuple` sequence (`OrderedDict`, `defaultdict`, `Counter`, `ChainMap`,
  `MappingProxyType`, `deque`, `array`, `memoryview`, generators), subclasses of any
  accepted type (including `str`/`int`/`float`/`bytes` subclasses, and subclasses
  whose metaclass makes them compare and hash equal to the base type), dict keys that
  are not exact `str` (`int`, `bool`, `None`, `Enum`, `tuple` keys), NaN and
  infinities, plain objects, exceptions and handles. The binder raises
  `ArgumentNotDigestible` for the same values (and now also for undecodable or
  NUL-bearing bytes, nesting deeper than 32 levels and integers beyond Python's
  int-to-str limit), and computes the argument digest before it reads `scope` or
  `subjects`, so it never calls `str()` on a caller-supplied object. Output that
  is not JSON-native denies after the call ran: the attempt is recorded `PARTIAL`
  and the caller does not receive the result; a recovery replay of that attempt is
  refused. `governance_payloads_for_enforcement` has no `skip_opaque` keyword.
  Argument digests of JSON-native values are unchanged.
  Tests whose expectation changed (25 functions, 44 cases): in
  `test_governance_projection_allowlist.py`, the five rich rows of
  `test_allowlisted_hidden_content_is_evaluated_on_input_and_output` moved to
  `test_unlisted_type_is_denied_on_input_and_output` (the control rows remain as
  `test_plain_keyword_content_is_denied_by_rule_on_input_and_output`),
  `test_benign_allowlisted_payload_projects_every_field` and
  `test_benign_allowlisted_output_is_returned` (JSON-native fixture),
  `test_enum_with_none_value_is_skipped_like_none` (now `..._is_denied_not_skipped`);
  in `test_governed_nested_payloads.py`,
  `test_keyword_object_fields_are_evaluated_at_issue_and_execute` (now
  `test_keyword_objects_are_denied_at_issue_and_execute`),
  `test_container_elements_are_evaluated` (now `test_rich_container_elements_are_denied`),
  `test_keyword_and_positional_object_yield_the_same_evaluated_content` (now
  `..._deny_alike`), `test_disguised_and_repr_false_fields_reach_the_engine` (now
  `test_disguised_and_repr_false_objects_deny_instead_of_using_repr`),
  `test_benign_nested_payload_still_mints_a_grant`, `test_nested_output_content_is_evaluated`
  (plus the new `test_nested_rich_output_is_denied`), `test_well_known_value_types_are_projected`
  (now `test_well_known_value_types_are_denied` and
  `test_well_known_values_converted_by_the_caller_are_projected`),
  `test_well_known_nested_values_are_evaluated_not_denied` (now
  `..._deny_and_conversions_are_evaluated`), `test_benign_well_known_nested_values_mint`
  (now `test_benign_well_known_values_mint_only_after_conversion`),
  `test_enum_keys_project_while_legacy_dict_cycles_and_opaque_keys_deny` (now
  `test_enum_keys_legacy_dict_cycles_and_opaque_keys_deny`),
  `test_redacted_model_output_content_is_evaluated` and `..._input_...` (now
  `test_redacted_model_output_is_denied` / `..._input_is_denied`),
  `test_model_field_values_are_projected_recursively` (now
  `test_models_are_denied_with_or_without_opaque_fields`); in
  `test_governed_payload_enforcement.py`,
  `test_decimal_and_enum_positional_arguments_are_evaluated` (now
  `..._deny_and_conversions_are_evaluated`), `test_enforcement_payload_helper_counts_every_value`
  (an `int` key denies), `test_undecodable_bytes_denied` (the binder denies first on
  execute); in `test_invocation_binding.py`,
  `test_int_and_str_mapping_keys_have_distinct_digests` (now
  `test_only_str_mapping_keys_are_digestible`),
  `test_enum_digest_includes_fully_qualified_type_identity` and
  `test_enum_mixin_values_do_not_alias_their_primitives` (now
  `test_enum_members_are_not_digestible` / `test_enum_mixin_members_are_not_digestible`);
  in `test_execution_hardening.py`,
  `test_custom_result_with_constant_repr_is_not_recovered_as_verified` (output
  governance denies the dataclass before the digest) and
  `test_distinct_enum_types_cannot_substitute_for_granted_argument` (now
  `test_enum_arguments_cannot_be_granted_or_substituted`). Regression matrix:
  `tests/test_governance_json_only.py`.
- `GovernedAgent.run()` and `.arun()` enforce the same fail-closed payload contract
  as `GovernedCallable`. The input string, the caller's keyword arguments and the
  agent's output are projected with `governance_payloads_for_enforcement` instead of
  the truncating preview serializer, so content past 10,000 characters and content
  inside opaque values is no longer skipped: an oversize value denies with
  `GOVERNANCE-PAYLOAD-OVERSIZE` and a non-JSON value with
  `GOVERNANCE-PAYLOAD-UNEVALUABLE` (`GovernancePayloadError`). This includes an input
  string over 10,000 characters, framework objects (callbacks, clients) passed as
  `run()` keyword arguments, and an agent that returns a framework message or
  response object. Every engine result must be `valid is True`: `strict=False` no
  longer lets a blocking input or kwargs violation run the agent, or a blocking
  output violation return the output. Non-blocking (warning) violations still pass
  in both modes. A caller-supplied `response_format` is now governed like any other
  kwarg; the structured-output request `GovernedAgent` injects from the constitution
  is not evaluated as caller content. Output rule violations still drive the
  `max_retries` remediation loop and deny once it is exhausted; an oversize or
  non-JSON output denies at once without re-invoking the agent.
  `validate_output=False` remains the explicit opt-out for output enforcement (it also
  disables structured-output injection). Integration adapters keep their existing
  preview-based, observational checks. Tests whose expectation changed: in
  `test_core.py`, `TestIntegration::test_full_governance_pipeline` (the violating
  `strict=False` run now raises `SAFE-001` and the agent is not called); in
  `test_examples_smoke.py`, `test_example_runs_successfully[quickstart.py]` and
  `[quickstart_content_mod.py]` (the examples now catch and print the denial of the
  violating `strict=False` runs). Regression matrix:
  `tests/test_governed_agent_payload_enforcement.py`.
- `GovernedAgent.run()` and `.arun()` no longer pass the caller's keyword arguments
  to the engine as its evaluation context. The engine reads the clock for
  time-bounded rules (`timestamp`, `evaluation_time`, `valid_at`, `at`) and the
  inputs to rule `condition` predicates and custom validators from that context,
  so a caller could pass `timestamp="2000-01-01T00:00:00"` to deactivate a rule
  with a later `valid_from`, or a condition key such as `env=` to switch a
  conditional rule off. The context is now built only from the new constructor
  argument `governance_context=` (a mapping, copied at construction and never
  merged with per-call kwargs) plus the call's resolved `governance_action`. An
  operator can pin the label with `governance_context={"governance_action": ...}`:
  the pinned label is then what MACI checks, what rule conditions see and what
  the CDP record carries, a per-call `governance_action` that differs from it
  raises `GovernanceError` (`rule_id="MACI-ACTION"`) before the agent runs, an
  equal one is allowed, and a pinned label alone satisfies the MACI requirement
  for a label. A pinned value that is not a non-empty string raises `TypeError`
  at construction. If the label is not pinned it is asserted by the caller of
  `run()` and selects the MACI check and the rules conditioned on it, so it must
  never be derived from model output, tool arguments or request data
  (`tests/test_governed_agent_pinned_action.py`). Every
  check of the call uses it: the input, the caller's kwargs, and the agent's
  output, including each remediation retry's output. The output check adds
  `"source": "agent_output"` unless `governance_context` sets `source` itself.
  Caller kwargs are still evaluated in full as payload content.
  `action_detail`/`action_description` passed as `run()` kwargs are no longer
  matched as context values, but their text is still matched as kwargs
  payload. The CDP record's `human_approval` and `domain` obligations
  inputs are likewise read from `governance_context`, not from caller kwargs.
  Regression tests: `tests/test_governed_agent_trusted_context.py`.

### Migration to 4.0

- Load a persistent Ed25519 key (`Ed25519ReceiptSigner.from_private_bytes(...)`,
  or a KMS/HSM-backed `ReceiptSigner`) and pass it as `receipt_signer`. Do not use
  `generate()` in production.
- Distribute the public key out of band and pass it in `trusted_execution_keys`
  from deployment configuration, keyed by the signer's `key_id`. Moving a key from
  `trusted_issuer_keys` does not grant execution scope by itself; add it to
  `trusted_execution_keys` deliberately.
- Execute within `grant_ttl_seconds` of `issue_grant()`, or raise the TTL.
- The ledger is still in-process: a signed receipt executes only on the instance
  that issued it. See `docs/api/legitimacy.md`.
- Install `acgs-lite[crypto]` wherever the production profile runs.
- Convert rich objects to JSON-native values before calling a governed function,
  for arguments and for what it returns: `model.model_dump(mode="json")` for pydantic
  models, `dataclasses.asdict(...)` (then convert its fields), `value.isoformat()` for
  `datetime`/`date`/`time`, `str(uuid)`, `str(path)`, `str(decimal)`, `member.value`
  for an `Enum`, `sorted(...)` for a set, and `str` keys for dicts. The governed
  function receives exactly the value that was evaluated, so do the conversion at the
  call site, not inside the governed function.
- `GovernedAgent`: do not rely on `strict=False` to let a violating run proceed; catch
  `ConstitutionalViolationError` where the old code read the result. Return a
  JSON-native value from the wrapped agent (for example `message.content` or
  `response.model_dump(mode="json")`), or pass `validate_output=False` to skip output
  enforcement deliberately. Pass handles such as callbacks and clients through a
  closure or the agent's constructor rather than as `run()` keyword arguments, and keep
  each input, kwargs mapping and output within 10,000 characters.
- `GovernedAgent`: move any engine context you passed as `run()`/`arun()` keyword
  arguments (`env=`, `environment=`, `domain=`, `human_approval=`, an evaluation
  timestamp, or keys your rule conditions or custom validators read) into
  `GovernedAgent(..., governance_context={...})` from deployment configuration.
  That context governs the agent's output as well as its input, so a rule
  conditioned on it (or bounded by its clock) now also applies to what the agent
  returns. A conditional rule whose key is absent from that mapping is inactive
  unless its condition uses `"missing": "match"`, so review conditional rules
  when migrating. Build a separate `GovernedAgent` per distinct trusted context.

### Security

- **Breaking for direct `GovernedToolDispatcher` users.** A dispatcher without
  identity attestation (`require_credential=True` with an identity-backed
  `CredentialIssuer`) no longer trusts a host-asserted `PrincipalKind.HUMAN`, because
  HUMAN skips the AGENT-only requester, change-ownership, merge, breaker, autonomy and
  budget checks. Invariant: an unattested HUMAN may run only read-only, non-core calls
  below T2. Writes, merge-capable, branch-writing and shell tools, T2+ calls and
  immutable-core paths are denied ("unattested HUMAN principal …") on `dispatch`,
  `adispatch`, `authorize_without_consuming` and the MCP adapter. The reads it may
  run are governed like a non-human's: the directory-like read guard applies (a
  directory holding `.env` is denied), and because breaker, autonomy and budget state
  is keyed by principal id, an agent relabelled HUMAN keeps an open bound trigger or
  suspended pinned cohort, its autonomy demotion/suspension, and its exhausted
  budget run. Residual: an unattested HUMAN needs no `trigger_id`, and one with no
  budget run is not denied for lacking one (requiring either would deny every
  unattested human), so an agent bound only through a system cohort, with no pin
  and no run, that drops its `system_id` while claiming HUMAN still keeps T0/T1
  reads of non-core leaf files. Attest identity to close it. Hosts that
  authenticate principals themselves opt in with the new `trust_host_identity=True`
  (a `bool`; anything else raises `TypeError`); combining it with attested identity
  raises `ValueError`. `build_control_plane` already attests identity and is
  unaffected.
- `ImmutableCoreRegistry` now classifies `sitecustomize`/`usercustomize`, `*.pth` and
  `conftest.py` paths as `CONTROL_PLANE` core even for custom registries without
  trusted `src/` packages (previously every import-shadow check was skipped there);
  `import_shadow_patterns()` returns that layout-independent subset for such
  registries. Only the repo-root-module and `src/<entry>` rules still depend on
  `src/` packages.
- `GovernedCallable` no longer fails open on payloads it could not evaluate. Governed
  input and output longer than 10,000 characters are now denied with
  `GovernancePayloadError` (`rule_id="GOVERNANCE-PAYLOAD-OVERSIZE"`) instead of being
  truncated before evaluation, at issue and at execute. Oversize output is detected after
  the call ran: the attempt is recorded (`PARTIAL`) and the caller does not receive the
  result.
- Top-level scalar arguments and return values (`int`, `float`, `bool`, UTF-8
  `bytes`) are now evaluated instead of being skipped.
- Governed arguments and return values are projected recursively for enforcement, at any
  nesting depth and whether passed positionally or by keyword, under the JSON-only
  contract above. The projector never calls a method the value's own type can override
  (`items()`, `model_dump()`, `dict()`, `__dict__`, `__getattr__`, `__str__`), so a value
  cannot choose what it appears to contain. Previously a nested object reached the
  engine as its `repr()`/`__str__` text, so its content was never evaluated. Nothing is
  stringified with a `default=str` fallback any more.
- Values that cannot be evaluated in full are denied in every profile with
  `rule_id="GOVERNANCE-PAYLOAD-UNEVALUABLE"`, at any depth, in arguments (before the
  call) and return values (after it, attempt `PARTIAL`, result withheld) alike: every
  type outside the JSON-only contract, bytes that are not strict UTF-8 or that decode
  to text containing NUL (UTF-16/UTF-32 smuggling), non-`str` dict keys, NaN and
  infinities, reference cycles and nesting deeper than 32 levels. Pass handles through
  a closure or `functools.partial`, not as governed arguments.
- `GovernedCallable(strict=False)` no longer turns enforcement into log-only: a blocking
  engine verdict (or a result without `valid is True`) denies at issue, execute input and
  execute output, raising with the primary violation's `rule_id`. The production profile
  now rejects `strict=False` at construction.
- `serialize_for_governance` / `iter_governance_payloads` are unchanged and documented as
  preview-only; enforcement uses the new `governance_payloads_for_enforcement`.
- `replay_and_verify(..., expected_policy_digest=...)` fails closed (`ok is False`) when the
  signed execution envelope commits no `PolicyBinding.digest` (`policy_digest_absent`) or a
  different one (`policy_digest_mismatch`), so a same-label constitution with different
  rule patterns no longer replays as valid.
- One decision receipt now mints at most one execution grant: `ExecutionAuthority.issue`
  refuses a second grant for the same `receipt_hash`, and the grant ledger refuses to bind
  one receipt to two grants. Grant ids are random server-side values from `secrets`,
  pre-allocated by `ExecutionAuthority.allocate_grant_id()` and never accepted from callers.
- A `BaseException` that is not an `Exception` (`KeyboardInterrupt`, `SystemExit`, or the
  `GeneratorExit` raised when a governed coroutine is closed mid-await) no longer leaves
  the ledger attempt `STARTED`. The attempt is recorded `PARTIAL` if the callable had
  started, else `FAILED`, with `error_code="interrupted"`, and the exception still
  propagates. A retry with the same `execution_attempt_id` now reports that status
  instead of "already in flight" forever.
- The same holds for an interrupt raised after the callable returned, while the
  completed result is being committed (waiting for the completion lock, writing the
  ledger record, or writing the durable `execution_completed` audit entry). The attempt
  is recorded `PARTIAL` with `error_code="interrupted"` and the exception propagates. A
  `COMPLETED` ledger record whose durable audit entry was not yet written (under
  `require_durable_audit=True`) is replaced with `PARTIAL`. Without durable audit a
  `COMPLETED` record the ledger already wrote is the commit and is kept, so recovery
  returns it. If the attempt cannot be settled, execution is disabled on the instance.
- The same holds before the callable runs. An interrupt (`KeyboardInterrupt`,
  `SystemExit`) raised in the durable `execution_authorized` audit write under
  `require_durable_audit=True`, an interrupt or error raised while releasing the
  grant reservation after the ledger consume, or one raised while entering the
  governed call (including recovery of the ledger outcome) now records the
  attempt `FAILED` (`error_code="interrupted"`, or `"exception"` for an error) and
  propagates; the callable does not run, and a retry reports `attempt already
  failed` instead of `attempt already in flight` forever. A call now settles only
  the attempt it started: a failure while recovering an earlier attempt never
  writes a terminal status over that attempt's record.
- Parameter defaults the call relies on are now evaluated, not only digested. The
  argument digest has always bound defaults, but `GovernedCallable` evaluated only the
  raw call arguments, so a default such as `note: str = "<forbidden keyword>"` was
  committed in the receipt and never checked. Defaults omitted by the caller are
  evaluated as extra payloads after the call arguments, at issue and at execute, in
  every profile; explicitly passed values and `*args`/`**kwargs` are not included, and
  existing payloads are unchanged. A defaulted parameter named `self` or `cls` is
  evaluated like any other, in both profiles: a real receiver is always supplied, so
  only a free function's ordinary parameter can default under that name (production
  digests it, and exempting it let `def f(x, cls="<forbidden keyword>")` run). A
  non-JSON-native `self`/`cls` default, such as a class object, therefore now denies
  in the compatibility profile too. A default that violates a rule, or is
  longer than 10,000 characters, now denies. A non-JSON-native default already denied
  through the binder (`ArgumentNotDigestible`); at issue it is now refused first with
  `GOVERNANCE-PAYLOAD-UNEVALUABLE`. New helper:
  `acgs_lite.legitimacy.invocation.defaulted_argument_values`.
- `GovernedCallable` now detects arguments mutated between authorization and the
  call. The argument digest bound at the gate is recomputed, with the same binding
  options, after the Z3 gate and payload validation and immediately before the
  function runs, in every profile. If a list or dict argument changed in between
  (another thread, or a hook running inside validation), the call is denied with
  `LegitimacyInvariantError("invocation binding mismatch: ...")`, the callable does
  not run, and a production attempt is recorded `FAILED`. Arguments are not copied;
  the callable still receives the caller's objects.
- `GovernanceEngine.validate` now matches rule keywords and patterns against the
  Unicode-normalized action as well as the original. Matching used `action.lower()`
  only, so a fullwidth keyword (`ｄｅｌｅｔｅ`) or one with a zero-width space, zero-width
  joiner or soft hyphen spliced in evaded a rule blocking `delete`. Non-ASCII text is
  now also matched after NFKC folding with format characters (category `Cf`) removed,
  for the action and the `action_detail`/`action_description` context values, in the
  hot path and the runtime-rule-filtering path. Findings from both passes are unioned,
  so normalization can only add a denial. Receipts, audit entries, `ValidationResult.action`
  and `Violation.matched_content` keep the original text. Such input skips the Rust fast
  path and runs on the Python matcher; ASCII input is unchanged and pays one
  `isascii()` check. New helper: `acgs_lite.engine.core.normalize_for_matching`.
- The normalized match text now also drops every Unicode Default_Ignorable_Code_Point
  (Unicode 16.0.0 `DerivedCoreProperties.txt`), not only category `Cf`. Invisible code
  points of other categories survived NFKC and still split a keyword: the combining
  grapheme joiner U+034F, variation selectors U+FE00–FE0F and U+E0100–E01EF, Khmer
  inherent vowels U+17B4–17B5 (all `Mn`), Hangul fillers U+115F–1160, U+3164 and
  U+FFA0 (`Lo`), and the reserved ignorable ranges (`Cn`). Other combining marks are
  kept, so accented text is not folded; text with an emoji presentation selector
  (U+FE0F) and no keyword stays valid. Homoglyphs (confusables) are still not folded.
- `GovernedAgent.arun()` now checks the circuit breaker. Only `run()` did, so a tripped
  Article 14 kill-switch (`GovernanceCircuitBreaker.trip()`, or the cross-process
  signal file) did not stop async runs. Both entry points share one preamble that
  raises `GovernanceHaltError` before the MACI check, kwargs handling, input
  validation or the agent call. `arun()` also emits CDP records as `run()` does: an
  `allow` record when the output passes and a `deny` record when the output is finally
  denied, and a `GovernanceHaltError` from the configured intervention engine reaches
  the caller. Regression tests: `tests/test_governed_agent_arun_parity.py`.
- Tab, newline and carriage-return splices in nested governed values no longer evade
  `\s+`/`\b` rules. The JSON projection escaped them to the two characters `\t`/`\n`,
  so `run(..., q="x\nrm -rf /")` (and any nested list/dict/tuple value, bytes value or
  dict key) never matched `\brm\s+-rf\b`, and a `^rm\s+-rf` rule never matched a
  nested leaf at all, since inside the blob every leaf follows a quote.
  `governance_payloads_for_enforcement` now returns, after each value's JSON payload,
  every distinct non-empty nested text and dict key as raw text, so every entry point
  (`GovernedAgent.run`/`arun`, `GovernedCallable` issue and sync/async execute, input
  and output) validates it as written. Multi-line text is still allowed.
- The engine's pattern prefilter no longer skips regexes that would match. It ran a
  pattern only when a literal "anchor" guessed from the pattern text was present, and
  the guess was often not part of every match: `\bdrop\s+table\b` was gated on
  `"drop table"` (missing `drop\ttable`), `\bdrops?\b` on `"drops"` (missing
  `please drop it`), `(?:please\s+)?delete\s+all` on `"please"`, `(?<!not )allowed` on
  `"not"`, and alternations on a word from one branch. Anchors are now derived from the
  parsed regex: only the longest run (at least 3 characters) of top-level required
  ASCII literals, where any group, branch, lookaround, repeat, class or assertion ends
  the run, and the letters i/k/s (which `re.IGNORECASE` also matches to `ı`, `İ`, `K`
  and `ſ`) end it too. A pattern with no such run, or one that cannot be parsed, is
  always evaluated. Regression tests: `tests/test_governance_whitespace_payloads.py`.
- `GovernanceCircuitBreaker.trip()` no longer hides a failed cross-process halt. It
  still halts this process first, but when the signal file cannot be written (for
  example `EPERM` because another local user pre-created `acgs-halt-<id>` in a sticky
  shared dir such as `/tmp`), the signal dir fails the trust check, or an existing entry
  is not a regular file owned by this user, root or a uid in `ACGS_HALT_TRUSTED_UIDS`
  (the same set the signal dir check trusts), it logs at CRITICAL, never overwrites or
  trusts that entry, and returns
  `False` (it returns `True` once the signal is confirmed on disk). It does not raise,
  so callers relying on the in-process halt are unaffected. `reset()` likewise returns
  `False` and logs at CRITICAL when the signal entry cannot be removed, instead of
  logging at debug; the breaker stays halted. `trip_reason` no longer reports the text
  of a signal file owned by another uid. Ownership checks are skipped where
  `os.getuid` is unavailable (Windows). `acgs halt` uses the `trip()` result.
  Regression tests: `tests/test_circuit_breaker_signal_failures.py`.
- A governed value now denies with `GovernancePayloadError`
  (`rule_id="GOVERNANCE-PAYLOAD-UNEVALUABLE"`) when it has more than 256 distinct
  non-empty text leaves and keys (`_MAX_RAW_LEAVES` in `acgs_lite.serialization`).
  Each distinct leaf is validated, and audited, on its own after the value's JSON
  payload, so a single 900-key dict used to cost 901 engine calls and 901 audit
  entries per governed value. At or below the cap every leaf is still evaluated.
  Applies to `GovernedAgent.run`/`arun` input, kwargs and output and to
  `GovernedCallable` arguments, defaults and return values. Audit stays one entry
  per evaluated payload, so each denial still records the exact payload that
  matched. Regression tests: `tests/test_governed_raw_leaf_cap.py`.
- The halt signal dir itself now trusts the same uid set as its ancestors and the
  signal entries (this user, root and `ACGS_HALT_TRUSTED_UIDS`); it previously
  accepted only this user and root, which contradicted the "one trusted set"
  wording above. An ancestor owner can already rename or replace the signal dir,
  so the stricter dir check added no protection. A uid listed in
  `ACGS_HALT_TRUSTED_UIDS` is trusted to create halts and to lift them (it may own
  a halt file, and as a dir or ancestor owner can delete or replace one); list
  only uids that may operate the kill switch. An invalid value still fails closed
  (the breaker counts as tripped). This supersedes the 3.0.2 note that the opt-in
  "never applies to the signal dir itself". Regression tests:
  `tests/test_halt_signal_dir.py`.
- One projection of governed values (the call arguments, the defaults it relies
  on, or the output) is capped at 1024 payloads in total
  (`_MAX_PAYLOADS_PER_CALL` in `acgs_lite.serialization`). The 256-leaf cap is
  per value, so `f(*parts)` with 100 wide dicts previously made 25,702 engine calls
  and was allowed; it now denies with `GOVERNANCE-PAYLOAD-UNEVALUABLE` before any
  payload reaches the engine and before the wrapped function runs. The per-value
  character limit is unchanged and not summed across values. Regression tests:
  `tests/test_governed_raw_leaf_cap.py`.
- Payload denials raised while projecting governed values (oversize, not
  JSON-native, too many leaves or payloads) are now audited. They happen before the
  engine runs, so the audit log previously showed only the MACI check and earlier
  passing validations for a denied call. `GovernedAgent` input, kwargs and output,
  and `GovernedCallable` arguments, defaults, output and `issue_grant` now record a
  `validation` entry with `valid=False`, the payload rule id in `violations` and the
  stage in `action` (`governance_payload_denied:<stage>`), then re-raise. The entry
  never contains the payload. With `require_durable_audit=True` it is written with
  `record_durable()`. Regression tests: `tests/test_governed_payload_denial_audit.py`.

### Added

- Decision receipt schema v2 (criterion 16). `DecisionReceipt` gains trailing defaulted
  fields `schema_version`, `grant_id`, `policy_digest` (full `PolicyBinding.digest`),
  `method_id`, `argument_digest` and `context_digest`. v2 hashes are domain-separated with
  `RECEIPT_HASH_DOMAIN_V2 = b"acgs-receipt-v2\x00"` over the v1 keys plus
  `schema_version: 2` and the non-None v2 keys. v1 receipts keep their byte-identical hash
  and wire shape; a missing `schema_version` always means v1, v2 fields on a v1 receipt
  (or v2 keys on the wire without `schema_version: 2`) are refused, and no v1 bytes verify
  as v2 or vice versa. `receipt_identity` returns `acgs:receipt:v2:...` for v2 receipts.
  The v2 wire schema is closed: `SignedReceipt.from_dict` refuses unknown v2 receipt and
  `execution_boundary` keys (v1 keeps ignoring extra keys) and reports a non-mapping
  `receipt` as the domain `ValueError`. `ExecutionAuthority` prunes its receipt registry
  of expired v2 grants.

### Changed

- Issue receipts minted by `GovernedCallable.issue_grant` now record the engine's real
  decision (worst verdict across payloads) instead of a fixed `"execution-grant-issued"`
  stamp: `ALLOW` carries `BASELINE_CONSTRAINT_MARKER`; WARN-only results are
  `ALLOW_WITH_CONTROLS` with the warning rule ids and `required_controls=("AUDIT_WARNINGS",)`.
  Review/escalate verdicts are refused at issue with the rule's own `rule_id`; block verdicts
  deny with the primary blocking rule; HALT propagates the engine exception.
- `build_issue_receipt` (untiered) now requires a keyword-only `decision: EngineDecision`.
  `ReplayInputs` gains defaulted `required_controls` and `policy_digest`;
  `ReplayVerification` gains `policy_digest_valid` (included in `ok`).
- `GovernedCallable.issue_grant` now mints v2 receipts that commit the grant id and policy
  digest. `ExecutionAuthority.issue` takes a keyword-only `grant_id` (required for v2
  receipts and checked against the receipt's committed bindings); without it only v1
  receipts mint (legacy path). `build_issue_receipt` takes optional keyword-only
  `grant_id` / `context_digest` and builds a v2 receipt when `grant_id` is given.
- `replay_and_verify` reads the policy digest from a v2 receipt itself (either signature
  scope) and fails closed with `policy_digest_conflict` when an execution envelope names a
  different digest; v1 receipts keep the envelope path.

## [3.0.2] - Unreleased (never published)

3.0.2 was never tagged or published to PyPI. Its changes first ship in 4.0.0.

### Changed

- Packaging: removed the experimental `gove` optional extra from the package
  metadata and its README section. No runtime or API changes.

### Fixed

- `acgs halt` / `resume` / `breaker-status` and `GovernanceCircuitBreaker` now resolve the
  cross-process halt signal directory at construction time: explicit `signal_dir` >
  `ACGS_HALT_SIGNAL_DIR` > `tempfile.gettempdir()`. Previously the directory was fixed to
  the import-time temp dir, so a process with a different `TMPDIR` silently missed a halt.
- The three CLI commands accept `--signal-dir PATH` (overrides the env var) and print the
  resolved signal dir, warning when it is the `TMPDIR` fallback.
- `acgs halt` creates the signal dir if missing and exits non-zero without printing
  `HALTED` when the signal file cannot be written (fail closed).
- `GovernedAgent` now builds its default circuit breaker when `ACGS_HALT_SIGNAL_DIR` is set
  (opt-in), not only when `ACGS_HALT_WEBHOOK_URL` is set; with neither, there is still no
  default breaker.

### Security

- Halt signal inspection fails closed: any entry at the signal path (file, directory,
  dangling symlink, FIFO) counts as tripped, and a signal path that cannot be inspected
  (e.g. `PermissionError`) is reported as tripped with `check()` raising
  `GovernanceHaltError("halt signal unreadable: ...")`, instead of `Path.exists()` returning
  `False` (Python 3.12+) or raising `PermissionError` (3.10). Unreadable signal files get a
  fallback reason; the reason is read without following symlinks.
- `trip()` writes the signal atomically via `tempfile.mkstemp` in the signal dir + fsync +
  `os.replace`, cleaning up on failure. This no longer follows a planted `<signal>.tmp`
  symlink, and dotted ids such as `a.v1` / `a.v2` / `a.tmp` no longer share a temp file.
- `GovernanceCircuitBreaker` rejects a `system_id` that is empty, `.`/`..`, or contains a
  path separator or NUL (`ValueError`).
- `acgs halt` creates the signal dir (and any missing parents) with mode `0o700` and
  refuses (exit 2, "NOT halted") a signal dir that is a symlink, not a directory, owned by
  another non-root user, or group/world-writable without the sticky bit, or whose
  ancestors (as spelled or resolved) fail the same ownership/writability rules. The check
  also runs when the system is already halted. A signal path under a non-directory
  (`ENOTDIR`) counts as tripped. Trusted owners are the current user and root only;
  extra ancestor-owner uids (e.g. the user-namespace overflow uid 65534) must be opted
  in via `ACGS_HALT_TRUSTED_UIDS` (comma-separated; never applies to the signal dir
  itself; superseded in 4.0.0, where the signal dir trusts the same set).
- **Behaviour change:** a breaker whose signal dir is missing or fails these checks
  counts as tripped (`check()` raises `GovernanceHaltError("halted (untrusted signal
  dir: ...)")`, `breaker-status` reports HALTED, `resume` exits 2). This includes the
  `tempdir` fallback. Pre-create a trusted signal directory before starting agents.
- `acgs halt` confirms that an existing or newly published signal is a regular file
  owned by the operator or root before reporting success. A foreign-owned file in a
  sticky shared directory cannot masquerade as a durable operator halt.
- Async `GovernedAgent.arun()` now checks the breaker before execution, like `run()`.
  Both agent modes recheck before output retries so a newly raised halt stops retries.
  Both sync and async `GovernedCallable` wrappers also honor `ACGS_HALT_SIGNAL_DIR`
  or an explicit `circuit_breaker`, before consuming authorization or executing.
- Relative signal dirs (argument or env) are made absolute against the cwd once, at
  construction, without following symlinks.
- `acgs resume` exits 2 and reports the system as still HALTED if the signal file is still
  present after the reset.

- Rust companion (`acgs_lite_rust`): rule patterns are now compiled
  case-insensitively, matching the Python engine. Before, a pattern with an
  uppercase literal (for example `AKIA[0-9A-Z]{16}`) never matched on the Rust
  path, so an action the Python path denies was allowed when the companion was
  installed. Affects the companion built from acgs-lite source checkouts up
  to and including 3.0.1; no `acgs-lite-rust` wheel has been published to PyPI.
- Rust companion: the Python binding now lowercases non-ASCII text fully, so
  keywords such as `contraseña` match `CONTRASEÑA` when the binding is called
  directly. `GovernanceEngine` was not affected.

## [3.0.1] - 2026-09-21

### Fixed

- Metadata-only: sync README / docs install pins and "public package" statements from
  stale **2.12.0** wording to the published **3.0.0** surface so the PyPI long description
  matches the wheel version. No runtime or API changes.

## [3.0.0] - 2026-09-18

- Coordinate terminal ledger and durable audit confirmation before result recovery;
  disable the wrapper if uncertain terminal state cannot be recorded.
- Bind all production scope and subject aliases consistently, rejecting conflicting
  tenants and preventing explicit subjects from hiding another resource argument.

- Preserve legacy audit signature digests through `signature_digest`; bind
  production grants to the actual wrapped callable and every ordinary argument,
  including `self`/`cls` names. Opaque results immediately expose an unknown
  terminal outcome. Unused grants no longer accumulate in an issuer target map.

### Migration from 2.12

- This major release changes formal-verification failure behavior. Install the
  `z3` extra for Z3 policies, annotate governed callable parameters, and repair
  invalid or inapplicable policies before executing. Missing solvers, unknown
  results and invalid policies now refuse execution; do not use a failed check
  as permission to proceed. A documented, attributed exemption can cover only
  an inapplicable policy, as described below.
- Treat Lean output as a proposed proof until the installed Lean kernel accepts
  the controlled theorem. Update callers that assumed an unavailable toolchain
  returned a verified certificate. This is not a sandbox for arbitrary Lean code.
- Handle CLI verification exit codes `0` (verified), `1` (defect), and `2`
  (not verified); supply `--constitution FILE` with actual policies.
- Compatibility receipt calls retain their default profile. For production
  execution, configure the trusted runtime identity and audit prerequisites,
  issue a grant for the actual callable and arguments, and supply stable attempt
  identifiers. Ordinary and signed receipts alone are not production execution
  capabilities. The current ledger is in-process: use explicit reconciliation
  after an unknown outcome and do not assume restart-safe or external exactly-once
  execution. See `docs/api/legitimacy.md` and `docs/api/audit.md` for the supported
  trust domain and durability contract.
- Streaming validation retains its compatibility default: pass
  `blocking_severities={"critical"}` (or additional severities) to halt a stream
  on violations. The earlier warning promising a default change in 3.0 has been
  corrected; this release does not silently change that default.

### Security

- **Z3 policy strings are no longer evaluated as Python.** Policy text carried in
  constitution rules (`z3:` / `smt:` prefixes, `z3_expression` / `smt_constraint`
  metadata) was passed to `eval` with `{"__builtins__": {}}`. That construction
  blocks *name* lookup but not *attribute* lookup, and the eval locals held live
  z3 helpers, so `And.__globals__["__builtins__"]` reached a populated builtins
  mapping and a constitution rule could execute arbitrary code in the governed
  process. Policies are now parsed by an AST allowlist
  (`acgs_lite.formal.policy_ast`); attribute access, subscripting, lambdas,
  comprehensions, f-strings, dunder names, and calls to anything but
  `And`/`Or`/`Not`/`Implies` are rejected by construction. A malformed policy
  raises at decoration time instead of being skipped with a warning.
- **BREAKING: Z3 verification is fail-closed. `PASS` is the only status that
  permits execution.** The gate was `verified and not satisfiable` — block only
  on a *proven* violation — while every failure path set `verified=False`. A
  missing solver, a malformed policy, a timeout, or an exception therefore all
  read as "allow", and a one-character typo in a constitution silently turned a
  BLOCK into an ALLOW. `UNAVAILABLE`, `INVALID_POLICY`, `UNKNOWN`, and `ERROR`
  now block.
- **BREAKING: `INAPPLICABLE` blocks.** A policy naming none of a callable's
  parameters no longer permits the call. Policy variables are built from type
  hints, so a callable with no annotations binds nothing and is indistinguishable
  from one the policy genuinely does not concern — which made deleting an
  annotation a silent way out of a control. To run a callable that verification
  cannot clear, declare an exemption with
  `acgs_lite.verification_exempt(reason=..., approved_by=..., expires_at=...)`.
  Exemptions are per-callable, require attribution, expire within 365 days, are
  written to the audit chain on every use, and clear `INAPPLICABLE` only — never
  a proven violation, a malformed policy, a missing solver, or a solver error.
- **BREAKING: a Lean proof is not reported as proved unless the Lean kernel
  accepted it.** With no toolchain installed, `LeanstralVerifier` returned
  `proved=True` for LLM-generated proof text no kernel had read, and minted a
  `ProofCertificate` into the audit trail. It now returns `proved=False`,
  `certificate=None`, and exposes the candidate as `proposed_theorem` /
  `proposed_proof`.
- Formal verification remains optional, but its absence is now reported as
  `UNAVAILABLE` and blocks rather than silently disabling the layer. Install
  the solver with `pip install "acgs-lite[z3]"` (or `pip install z3-solver`).
  The `z3` extra is a declared optional dependency (`z3-solver>=4.12`) and is
  part of the aggregate `all` extra. CI verification lanes (`test`, `coverage`,
  `governance-regression`) install `.[dev,autonoma,anthropic,mcp,otel,z3]` so
  they exercise the same dependency set the published package offers. The
  `python-fallback` job stays z3-less — it is the lane that proves
  `UNAVAILABLE` blocks.
- **BREAKING: `acgs eval verify-constitution` can now fail, and its exit codes
  changed.** The command reported `satisfiable` / `contradiction` per CRITICAL
  rule, but `satisfiable` asserted a disjunction of fresh unconstrained booleans
  (independent of the rule) and `contradiction` required two rules sharing an `id`
  with different severities, which `Constitution` rejects at construction. Both
  columns were constants and the command always exited 0 — an assurance surface
  structurally incapable of detecting failure. It now verifies the `z3:` / `smt:`
  policies a constitution actually carries: each must parse, each must be
  individually satisfiable, and each variable-sharing cluster must be jointly
  satisfiable. Exit codes are a contract — `0` verified, `1` defect found, `2` not
  verified. **The no-argument invocation now exits 2**, because the built-in
  default constitution carries no policies and therefore verifies nothing; a
  command that verified nothing must not be indistinguishable from one that
  verified everything. New `--constitution FILE` verifies your own constitution; an
  unreadable path exits 2 (nothing was verified) while a file that loads but does
  not validate exits 1.
  Policy variables take the sort their syntax requires — `Bool` in a proposition
  position, `String` against a string literal, `Int` in a `%`, `Real` otherwise —
  matching what the runtime derives from `bool`/`str`/`int`/`float` annotations, so
  a policy the runtime can enforce is one this command can check. A policy that is
  *valid* rather than merely satisfiable (`Or(flag, Not(flag))`, `1 < 2`) exits 1:
  it constrains nothing, which is the defect class this command was an instance of.
  `VerificationResult` replaces `satisfiable`/`contradiction` with `status` from
  the same `VerificationStatus` vocabulary the runtime gate uses, and
  `NullVerificationGate` now reports `UNAVAILABLE` instead of a clean pass.
  (`Z3VerificationGate` is `experimental` in `docs/stability.md`.)

### Changed

- First-run path is now pip-only: README hero is a fail-closed 5-line snippet, and
  `docs/guides/five-minute-membrane.md` plus `examples/membrane_5min.py` show
  ALLOW / TRANSFORM / DENY / missing-receipt refusal. `pip install` does not
  ship `examples/`; the previous `pip install && python examples/...` command
  was unrunnable for a package-only install.
- Honesty pass: dropped the static tests-passing / star-history badges, labeled
  README compliance ratios as SELF-ASSESSED mapping coverage, and refreshed
  `GOAL.md` current-column facts for v2.12.0.

### Added

- Opt-in production execution grants: `GovernedCallable(..., authorization_profile="production")`
  rejects self-minted unsigned `DecisionReceipt` values. The executable tokens are a
  same-instance `ExecutionGrant` from `issue_grant()`. Production rejects
  `SignedReceipt` as execution authority because it cannot provide the same
  consumption contract. Grants bind the actual callable, typed canonical
  arguments, policy content and trusted runtime context.
  The default profile remains compatibility so existing receipt-passing callers
  keep working. In-process HMAC authenticity is process-scoped, not a
  distributed capability. Production `issue_grant()` mints single-use grants
  consumed by an in-process ledger: a second attempt id is rejected, the same
  attempt id recovers a completed result, an in-flight or failed attempt is
  not re-executed, and concurrent races admit exactly one winner. The ledger is
  not durable across processes. `DecisionReceipt` and `ExecutionBoundary` field
  schemas are unchanged. Grant IDs are still not a wire capability.
- Versioned full-SHA-256 audit records, retained-window predecessor anchors,
  strict persistence confirmation and recovery checks. Legacy logs retain their
  original verification strength; self-contained chains do not prove that no
  complete history was deleted or rewritten.
- Qualified-artifact publishing: a fixed source/tag is built once, its installed
  wheel and source are tested, and a separate authorized publish workflow uploads
  those exact digest-checked artifacts without rebuilding.

## [2.12.0] - 2026-08-15

### Added

- AMD GAIA adapter (`acgs_lite.integrations.gaia`): a duck-typed
  `PolicyEngine` plus checkpoint / receipt / policy-binding seams so
  GAIA can swap the in-repo tag stub for a constitution-backed engine.
  GAIA risk tags stay a floor; `GAIA_AUTO_APPROVE_TOOLS` is ignored;
  missing adapter surfaces fail closed. Local and tested; not a claim
  that AMD ships this by default.

### Fixed

- Corrected stale EU AI Act high-risk deadline claims (previously "August 2, 2026") across the
  library (`acgs_lite.eu_ai_act`, `acgs_lite.compliance.eu_ai_act`), the CLI (`acgs_lite.cli`,
  `acgs_lite.compliance.__main__`, `acgs_lite.commands.eu_ai_act`), generated Markdown/PDF
  reports (`acgs_lite.report`), project-scaffold templates (`acgs_lite.commands.init`), and docs
  (`docs/compliance-2026.md`). Per the 2026 Digital Omnibus deferral (Council final approval
  2026-06-29): Annex III stand-alone high-risk systems now must comply by 2027-12-02; Annex I
  embedded-product high-risk systems by 2028-08-02.

- Corrected numerous stale or fabricated regulatory citations and overclaiming language across
  the compliance framework modules (`acgs_lite.compliance.*`) and their examples/docs, surfaced
  by a multi-round adversarial legal-citation review. Highlights: EU AI Act Article 52 → 50 and
  Article 72 → 43 renumbering with correct Article 50(1)-(4) transparency sub-paragraph mapping;
  fundamental-rights impact assessment re-cited to Article 27(1) (was 26(9)); GPAI training-data
  summary duty corrected to Article 53(1)(d) (a fabricated Article 53(2) DB-registration duty
  removed); DORA article re-pairs across Articles 6, 8, 9, 12, 17, 19, 26, 28, and 30, including
  the real TLPT citation (Article 26(1), not 25) and a corrected penalty regime description;
  China AI Governance citation re-pairs across the Algorithm Recommendation, Deep Synthesis, and
  Generative AI Interim Measures articles, and a corrected (non-fabricated) CAC filing trigger for
  generative AI services; India DPDP Act section renumbering (notice, accuracy, security, breach,
  erasure, DPO/grievance contact, and Significant Data Fiduciary obligations moved to their
  correct sections); Canada AIDA and other framework `status` fields corrected to reflect real
  enactment state; the true supported-framework count corrected to 20 everywhere it was
  previously stated as 18 or 19; Singapore MAIGF item references reworded to a descriptive,
  non-numbered form after the specific PDPC sub-clause numbering could not be independently
  verified; and several silently-vacuous test assertions (empty-list `all()`/`any()` checks left
  behind by earlier reference renames) hardened to fail loudly instead of passing without
  exercising anything. Overclaiming language ("ensures," "mathematically proves," "immutable")
  was also reworded to accurate, verifiable claims ("supports," "tamper-evident," "detects")
  throughout the affected modules and documentation.

## [2.11.0] - 2026-07-28

### Security

- **BREAKING: `GovernedAgent` now enforces MACI fail-closed by default.** The
  default is `enforce_maci=True`; callers that use `GovernedAgent` must pass a
  `maci_role` at construction time and a `governance_action` for governed runs.
  Misconfigured or missing role/action context now fails closed instead of
  silently treating MACI as advisory.
- Added a bundled fail-closed Claude Code governance hook route so local hook
  enforcement no longer depends on an unbundled `/x402/check` sidecar.
- Closed adversarially proven fail-open paths in framework integrations,
  including delegated `__getattr__` calls, bytes-like and non-first positional
  code/task carriers, dict-keyed smolagents `step_callbacks`, unknown hook
  decision classes, and multi-governor wrapping gaps.
- Hardened validation and code-analysis failure behavior: validator crashes now
  fail closed, blocked CRITICAL decisions are retained in full-audit mode, and
  builtin-laundering / `__builtins__` escape vectors are blocked.
- Added an honest `SECURITY.md` responsible-disclosure policy with scope,
  supported-version posture, and response-window targets. It does not claim
  certification, production readiness, independent staffing, or third-party
  validation.

### Added

- Graduated the Runtime Legitimacy Kernel to a stable public surface, with
  receipt-bound legitimacy contracts documented as the committed membrane story.
- Added the governed execution membrane example and tests for the
  `request -> decision -> receipt -> bounded execution` positioning.
- Added a five-trigger adversarial fail-closed suite with committed evidence
  artifacts covering authorization, constitution version, policy staleness,
  receipt integrity, and audit-evidence verifiability.
- Added a CI governance-regression gate and invariant pinning so previously
  closed bypass vectors, the canonical constitutional hash, and receipt-binding
  assumptions are checked continuously.
- Added a real-LLM experiment harness backed by real `AuditLog` plumbing. This
  release includes the harness only; it does not include or claim empirical
  real-LLM results.
- Added Japan AI Guidelines for Business compliance mapping, Swarms governance
  adapter support, xAI/Grok adapter tests, smolagents adapter coverage, SMT
  boundary verification for governed callables, and a recruiting-domain
  constitution template.
- Added runnable examples and docs for DSPy governance, GitHub Actions,
  pre-commit usage, AI-agent verification, LangChain onboarding, integration
  choice guidance, and what-gets-blocked walkthroughs.
- Added `examples/release_proof.py`, a release-proof demo that runs without API
  keys and emits a deterministic JSON artifact for fresh-venv verification. The
  artifact reports the installed package version rather than a hardcoded one.
- Added `scripts/check_release_coherence.py`, a guard that fails when a version
  is presented as released in `CHANGELOG.md` but has no matching git tag.
- Added `scripts/check_links.py` and wired it into `make validate` and CI so
  broken repository and documentation links fail the build.
- Added an experimental `gove` extra (`acgs_lite.gove`, Python >= 3.11) bridging
  the gove-zone kernel through a `ConstitutionPolicy` adapter. Its receipt format
  is distinct from `legitimacy` and is not translated between the two.

### Changed

- Repositioned the project around the constitutional governance membrane:
  ACGS-Lite checks proposed side effects, emits decisions and receipts, and
  records audit evidence; it does not claim to be an agent framework or a
  compliance-certification layer.
- Completed the public honesty pass: removed unsupported social proof, avoided
  claims of independently confirmed production users, labeled simulations and
  self-assessed compliance coverage, and kept adoption claims limited to
  verifiable evidence.
- Updated smolagents documentation so fail-open/strict-flag behavior matches the
  implementation instead of overstating enforcement.
- Added measurable `GOAL.md` success criteria that separate buildable release
  work from owner-gated or third-party-gated outcomes such as PyPI token
  renewal, curated-list acceptance, independent adoption, and external
  validation.
- Refreshed planning, community, and capability-manifest docs, including Stage 0
  community scaffolding and Stage 1 ignition content.
- Updated Rust dependency pins for `spacetimedb`, `wasm-bindgen-test`, and
  `serde_json`.
- Migrated CI workflows to Blacksmith runners.
- Triaged the nltk CVE-2026-54293 advisory in `BLOCKERS.md`.

### Fixed

- Repaired constitution templates that failed to load and added a guard that
  every shipped template loads and enforces.
- Fixed hook and integration routing so every code/task carrier is gated, not
  just the first positional carrier.
- Pinned strict per-call override behavior against shared-state mutation and
  guarded heavy ML libraries against eager module-level imports.
- Fixed README audit example usage and the lending example load path in the
  constitutions README.
- Preserved distinct audit findings when validator errors occur.
- Capped the `mcp` extra at `mcp>=1.0,<2.0`. MCP SDK 2.0.0 removed
  `Server.list_tools`, which broke `integrations.mcp_server` against the
  previously unbounded `mcp>=1.0` requirement.
- Repaired 49 stale repository URLs that still pointed at the pre-transfer
  `dislovelhl/acgs-lite` path, and absolutized 28 relative README links so they
  resolve on the PyPI project page instead of 404ing.
- Populated the previously blank Security and Changelog documentation pages and
  enabled `check_paths` so `mkdocs build --strict` catches a recurrence.
- Fixed broken CHANGELOG version-compare links, an incorrect clone path, and an
  `acgs2.ai` domain typo; added the two missing GitHub issue templates.
- Corrected the advertised compliance-framework count to the 20 the registry
  actually holds, and fixed the test that passed only incidentally.

### Known limitations

- Simulations and seeded harness runs are not empirical benchmarks. The real-LLM
  experiment harness is present, but real artifacts require provider API keys,
  committed result JSON, stated datasets/sample sizes, and explicit summaries.
- There are no independently confirmed production users in this release.
- PyPI publication is performed by the `Publish to PyPI` workflow on a published
  GitHub Release, using PyPI trusted publishing. Creating that release remains an
  owner-gated action.
- Curated-list submission or acceptance, third-party validation, certification,
  and independent adoption remain external outcomes and are not claimed here.

## [2.10.1] - 2026-05-16

### Changed

- MCP server integration: documented the non-mutating `validate(strict=False)` contract.
  MCP tools (`validate_action`, `check_compliance`, `explain_violation`) pass `strict=False`
  per call and never touch `engine.strict`; concurrent callers and shared engines are
  unaffected. `engine.non_strict()` is still available but not recommended under concurrency.
- EU AI Act deadline wording: CLI output, init templates, compliance module, PDF/Markdown
  reports, and docs now use "main high-risk obligations: August 2, 2026" instead of the
  over-broad "enforcement" framing. Docs note that timeline adjustments may be proposed.
- Performance figures in README, architecture docstrings (`lean_verify.py`, `z3_verify.py`,
  `memoization.py`), and the integration dashboard replaced hardcoded latency numbers
  (`~443 ns`, `<10 ms`, etc.) with workload-dependent language.
- `docs/why-governance.md`: tightened MACI guarantee language from "no single compromised
  agent can bypass governance" to "no single compromised agent can both propose and approve
  its own actions" — reflects what MACI structurally enforces.
- `integrations/agno.py` example model updated to `gpt-5.4` (matches provider capability
  manifest; `gpt-5.4-mini` was not in the manifest).

### Fixed

- `tests/test_server_api_key_auth.py`: two fixtures now call
  `monkeypatch.delenv("ACGS_API_KEY", raising=False)` before constructing the app,
  preventing environment bleed when `ACGS_API_KEY` is already set in the parent process.

### Internal

- `.gitignore` hardened: `.agents/`, `.bt/`, `.env`, `.env.*` (excluding `.env.example`),
  and root-level `/*.pdf` assessment outputs are now excluded.

## 2.10.0 - 2026-04-23

### Breaking Changes

- **`create_governance_app(require_auth=...)` default flipped from `None` to `True`** (`server-secure-by-default` phase 2). The HTTP server now fails closed by default: calling `create_governance_app()` without an `api_key` / `ACGS_API_KEY` raises `ValueError`. To preserve the v2.9.x fail-open behaviour explicitly, pass `require_auth=None` (warns at startup) or `require_auth=False` (silent). Production deployments should set `api_key=...` or the `ACGS_API_KEY` environment variable.

### Added

- **`PostgresBundleStore`** (optional `postgres` extra): multi-instance-safe backend for the constitution lifecycle store. Mirrors the `BundleStore` Protocol with a partial unique index on `(tenant_id) WHERE status='active'` enforcing one-active-per-tenant at the database level, and `SELECT ... FOR UPDATE` serializing CAS updates. Install with `pip install 'acgs-lite[postgres]'`. SQLite remains the default single-host backend.
- **Rust wheel packaging** (`rust/pyo3/pyproject.toml` + `.github/workflows/wheels.yml`): the optional Rust accelerator now builds as a standalone `acgs-lite-rust` companion wheel via maturin. GitHub Actions produces abi3 wheels for manylinux (x86_64, aarch64), macOS (x86_64, arm64), and Windows (x64), plus an sdist, on `rust-v*` tag pushes. Users install with `pip install acgs-lite acgs-lite-rust` to opt into the hot-path speedup; `acgs-lite` itself remains pure-Python.
- **`examples/agent_quickstart/`**: Self-verifying AI-agent quickstart. Run `python examples/agent_quickstart/run.py` to confirm `GovernedCallable`, MACI role gates, and tamper-evident audit all work in a single script that exits 0. Designed as a copy-paste install-verification prompt for AI coding agents (Codex, Claude Code, and similar tools).
- CI: Python fallback job (`python-fallback`) runs the full test suite without the Rust companion installed — ensures the pure-Python path always works independently of the optional accelerator.
- CI: test matrix expanded to Python 3.10, 3.11, 3.12, and 3.13.

### Changed

- `validate()` now accepts a `strict` keyword argument for per-call strict override without mutating `engine.strict`. All built-in integrations use this pattern. `non_strict()` context manager remains available but is not recommended for async/concurrent use (thread-safety caveat documented in its docstring).
- `workflow.py` `GovernanceWorkflowExecutor` migrated to `with engine.non_strict()` context manager.
- `scoring.py` cold import reduced from ~3.5 s to ~218 ms by making the `transformers`/`torch` import lazy.
- `InMemoryTrajectoryStore` operations now use a `threading.RLock` — safe for concurrent agent use.

### Fixed

- Python 3.10 compatibility: `datetime.UTC` (3.11+) replaced with `timezone.utc` throughout; `StrEnum` polyfill added in `_compat.py`; `tomllib` falls back to `tomli` on 3.10.
- `PostgresBundleStore.load_bundles()` used `LIMIT NULL` (PostgreSQL syntax error) — fixed to `LIMIT ALL` when no limit is specified.
- `PostgresBundleStore._init_schema()` race on concurrent first-connection — fixed with `CREATE TABLE ... ON CONFLICT DO NOTHING` in the schema migrations insert.
- `PostgresBundleStore.save_bundle_transactional()` phantom-row CAS race — fixed with `pg_advisory_xact_lock(hashtext(%s)::bigint)` before `SELECT FOR UPDATE`.
- `FrequencyThresholdRule` reported the wrong `agent_id` (used raw list index instead of chronologically-sorted position) — fixed to read `agent_id` from the decision at the correct sorted position.
- `WebhookNotificationChannel` and `InterventionEngine` webhook callers now validate URL scheme (must be `http` or `https`) before calling `urlopen`, preventing SSRF via non-HTTP schemes.
- `SQLiteBundleStore.list_bundles()` used f-string interpolation for `LIMIT`/`OFFSET` — fixed to parameterized queries.

## [2.9.0] - 2026-04-22

### Upgrading from 2.8.1

No API changes. The `GovernanceEngine` core is stable. 

**One behavioral change to be aware of:** If you pass `audit_metadata` to `engine.validate()` in non-strict mode, audit entries are now written (previously, the Rust fast path silently dropped them). This is the correct behavior; if your benchmarks are sensitive to audit write overhead, see the `audit_metadata` parameter docs.

**PyPI stability classifier:** The package classifier changed from `5 - Production/Stable` to `4 - Beta`. This reflects the lifecycle API and newer integrations being Beta, not the core engine. See the Component Stability table in README.md — GovernanceEngine, MACI, AuditLog, and GovernedAgent remain Stable.

---

### Added

- **ARC-Kit bridge** (`acgs_lite.arckit`): parse architecture diagrams, generate and export
  constitution bundles, emit CLI commands, and map to compliance frameworks — full pipeline from
  project structure to governed rules.
- **Governance memory** (`constitution.governance_memory`): unified retrieval layer over rules and
  precedents; MCP `validate_action` tool now returns matched rules and precedents in the response.
- **Policy linter** (`constitution.policy_linter`): static quality analysis of YAML constitution
  files with structured findings and a CI-friendly exit code.
- **`GovernanceStream`**, **`PolicyStorage`**, and DI-scoped service interfaces for framework
  integration (AFFiNE-style architecture patterns).
- **Batch audit writes**: `AuditLog.record_atomic_many()` writes multiple entries atomically to
  durable backends, reducing round-trips for bulk governance events.
- 21 previously internal governance symbols exported from the public API.

### Upgrading from 2.8.1

No API changes. All existing code runs without modification. Two behavior changes worth noting:

- **`audit_metadata` is now written on non-strict fast paths** — callers that pass `audit_metadata`
  to `validate()` in non-strict mode previously had the metadata silently discarded on the Rust
  fast path. It is now written. If you rely on the fast-path throughput benefit, remove
  `audit_metadata` from non-strict calls or accept the ~10% throughput reduction.
- **`check_checkpoint()` is now serialized** — concurrent calls to the same `TrajectoryMonitor`
  instance are now queued. If you have highly concurrent checkpoint calls per monitor, benchmark
  the new behavior under load.

`GovernanceEngine`, `AuditLog`, and all stable-tier components are unaffected. See the Component
Stability table in the README for the stability tier of each subsystem.

### Changed

- PyPI development-status classifier changed from `5 - Production/Stable` to `4 - Beta`.
  This reflects the new subsystems added in 2.9.0 (ARC-Kit, GovernanceStream, lifecycle API,
  MCP server) which are still stabilizing. **Core rule validation, constitution loading, MACI
  enforcement, and audit logging remain `Stable`** — see the Component Stability table in README.
  Package description also rewritten for accuracy.
- README: added "Safety Defaults" section and "Component Stability" table.
- Rust fast path enabled for `strict=False` validation mode (+374% allow-ops throughput).

### Fixed

- **Telegram webhook** (`integrations.telegram_webhook`): handler changed from `async def` to
  `def` so FastAPI runs it in a thread pool and the event loop is not blocked by the synchronous
  `validate()` call.
- **MCP server strict-mode safety** (`integrations.mcp_server`): `engine.strict` is now restored
  inside a `try/finally` block at all three call sites so an exception during `validate()` cannot
  leave strict mode permanently disabled.
- `engine_getter` pattern in `create_telegram_webhook_router` prevents stale engine closure after
  `_rebuild_engine` replaces the module-level engine.
- CDP report generation: `fpdf2` API call updated (`ln=True` → `new_x`/`new_y`) for fpdf2 ≥ 2.8.
- PQC module now catches `SystemExit` and `RuntimeError` from broken oqs/liboqs installations
  instead of propagating them.
- `__init__.py` duplicate-import warnings (F811) removed.
- **Rust fast-path audit guard** (`engine/core.py`): the `strict=False` Rust fast path no longer
  fires when `audit_metadata` is provided. Previously, a caller that passed `audit_metadata` in
  non-strict mode would hit the fast path and have the metadata silently discarded — no audit
  entry written. The fast path is now bypassed when `audit_metadata` is present.
- **`TrajectoryMonitor` thread safety** (`trajectory.py`): `check_checkpoint()` is now
  serialized with a `threading.Lock`. Previously, concurrent calls from different agents sharing
  a `TrajectoryMonitor` instance had a read-modify-write race on the session store. Concurrent
  access is now safe.
- `AuditLog.record()` backend write serialized under state lock (thread-safety regression fix).
- `record_atomic` is now truly atomic for durable backends.

## [2.8.1] - 2026-04-16

### Changed (fail-closed hardening, non-breaking)

- **Streaming validator is now fail-closed on engine exception.** `StreamingValidator._validate_window` previously swallowed any engine exception and returned `passed=True, should_halt=False` — a silent fail-open that defeats constitutional guarantees when the engine is unstable. The default is now `passed=False, should_halt=True` with an `ERROR`-level log line. A new `fail_open_on_error: bool = False` constructor flag restores the legacy behavior for callers that genuinely need it. Existing test coverage was migrated to the explicit opt-in, and new tests pin the fail-closed default.
- **`StreamingValidator` now emits a `UserWarning` when `blocking_severities` is unset.** The empty-set default means no severity level halts the stream; this is a silent safety gap. Pass `blocking_severities={"critical"}` (or higher) to silence the warning. The default will change to `{"critical"}` in 3.0.
- **`GovernedAgent` emits a `DeprecationWarning` when `maci_role` is set but `enforce_maci=False`.** This is the most common misconfiguration surfaced by the v2.8 gap analysis — MACI role separation looks enforced but is advisory. The `enforce_maci` default will flip to `True` in 3.0. Opt in now with `enforce_maci=True` plus `governance_action=...` on every run.

### Added

- **Opt-in quarantine wiring in `InterventionEngine`.** New constructor parameter `quarantine: GovernanceQuarantine | None = None`. When supplied, the `ESCALATE` action submits the offending CDP record to quarantine (with `quarantine_id` surfaced on the outcome metadata) instead of only flagging `requires_review`. The previously orphan `GovernanceQuarantine` module is now reachable from the standard intervention pipeline without any API break — default `None` preserves v2.8.0 behavior.

### Fixed

- **Observable error handling in `GovernedAgent._emit_cdp`.** Three blanket `except Exception: pass` blocks (runtime compliance check, intervention handler, outer CDP emission) are replaced with logged `ERROR` entries including exception type and traceback. Fail-open semantics are preserved for CDP (the governed call never fails from CDP trouble), but failures are now diagnosable instead of silent. The inner `server`-backend import fallback is now logged at `DEBUG`.
- **Thread-safety for `AuditLog.record()`.** `AuditLog._entries` and `AuditLog._chain_hashes` are now protected by a `threading.Lock` during read-modify-write (chain hash computation, append, trim-on-overflow). The backend write is deliberately released outside the lock to avoid serializing all recorders on disk I/O. Eliminates the race where concurrent recorders could corrupt the chain hash.
- **Thread-safety for `InterventionEngine` throttle and cool-off state.** `_handle_throttle` and `_handle_cool_off` now take a `threading.Lock` around dict read-modify-write; `is_cooled_off` takes the lock for the read. Eliminates lost-update and torn-read bugs under concurrent evaluation.

### Deprecation notices

- `StreamingValidator(blocking_severities=None)` — default will change in 3.0.
- `GovernedAgent(maci_role=<role>, enforce_maci=False)` — default will flip in 3.0.

## 2.8.0 - 2026-04-15

### Added

- **Phase A — Real eval integration**: `ConstitutionLifecycle.run_evaluation()` now executes actual `EvalScenario` objects against a `GovernanceEngine` built from the bundle's constitution. Pass rate is recorded in `bundle.eval_summary`. Vacuous-pass bypass (empty/None scenarios) raises `LifecycleError`. Self-approval guard added to `approve()`.
- **Phase B — SQLite persistent BundleStore**: New `SQLiteBundleStore` survives process restarts. WAL journal mode, `BEGIN EXCLUSIVE` transactions for multi-step writes, and a partial unique index enforce one active bundle per tenant at the database level. Raw `sqlite3.OperationalError` is wrapped as `LifecycleError` with context.
- **Phase C — FastAPI lifecycle router**: Thirteen REST endpoints under `/constitution/lifecycle/` expose the full saga lifecycle (10 `POST` mutation endpoints + 3 `GET` read endpoints), including `POST /{id}/reject` for VALIDATOR-role rejection. When configured, all lifecycle endpoints require `X-API-Key` authentication. Pydantic request models provide OpenAPI schema. Active-bundle response includes `engine_binding_active: bool` to surface the Phase C/E gap explicitly.
- **Phase E — BundleAwareGovernanceEngine**: `BundleAwareGovernanceEngine(store).for_active_bundle(tenant_id)` returns a `GovernanceEngine` built from the tenant's active bundle constitution. Engine cache is keyed by `(tenant_id, bundle_hash)` with `threading.Lock`. Host applications must call `invalidate(tenant_id)` after lifecycle changes that should refresh the bound engine.
- **Agno integration adapter**: New `acgs_lite.integrations.agno` adapter for the Agno agent framework (optional `[agno]` extra).
- **`[server]` extra**: `fastapi` + `uvicorn` now installable as `pip install acgs-lite[server]` for the lifecycle HTTP router.
- **Lifecycle quickstart example**: `examples/lifecycle_quickstart.py` demonstrates the full `create_draft → run_evaluation → activate → validate()` flow end-to-end.
- **Lifecycle HTTP API docs**: `docs/api/lifecycle.md` documents all thirteen endpoints with request/response shapes, error codes, and auth requirements.
- **Audit trail parity in `withdraw()`**: `withdraw()` now passes `reason` to `status_history`, matching the audit record written by `reject()`. Both ops now leave a full operator-reason trail.

## [2.7.2] - 2026-04-09

### Fixed
- **Standalone package test compatibility**: Fixed four test files that used monorepo-relative
  `parents[3]` path calculations, updated to `parents[1]` (repo root). Added `skipif` guards
  for tests that require `autoresearch/` data not present in the standalone package
  (`test_autoresearch_scenario_corpus.py`, `test_real_use_case_datasets.py`,
  `test_rule_metrics.py`, `test_provider_capability_manifest.py`).
- **Editable install path**: Updated `.pth` file to point to `src/` in the standalone repo
  rather than the old monorepo location.

## 2.7.1 - 2026-04-09

### Added
- **Constitutional swarm mesh settlement durability**: `SQLiteSettlementStore` provides a
  persistent SQLite-backed settlement store alongside the existing `JSONLSettlementStore`.
  Mesh proofs now survive process restarts. Settlement backends implement a pluggable
  `SettlementStore` protocol; swap adapters at instantiation time.
- **Provider capabilities manifest and session observability**: `provider_capabilities.py`
  ships a `provider_capabilities_manifest.json` with validated model IDs and capability
  flags for all major providers. `observe_session.py` command enables live observation
  logging with structured JSONL output.
- **acgs-lite hardening**: circuit breaker, fail_closed, governed, scoring, and all
  integration adapters (openai, anthropic, langchain, litellm, autogen, pydantic_ai,
  google_genai, haystack) received audit and exception logging improvements.

### Fixed
- **JWT verification error no longer leaks exception details**: `auth.py` error handler
  now logs `type(e).__name__` only, not the full exception string, preventing token
  content or key material from appearing in logs.
- **GovernanceEngine `strict` flag leak**: `openai.py` integration wraps the temporary
  `strict=False` output validation in `try/finally`, guaranteeing the flag is always
  restored even if `validate()` raises. Concurrent callers can no longer observe a
  permanently-disabled strict mode.

### Changed
- **JWT algorithm normalization unified** across `enhanced_agent_bus`, `collaboration`,
  and `enterprise_sso`: all JWT decode paths now use `resolve_jwt_algorithm()` from
  `src.core.shared.security.jwt_algorithms`, enforcing a canonical allowlist of
  `{RS256, RS384, RS512, ES256, ES384, EdDSA, HS256}`.
- **CapabilityPassport tier routing hardened**: T030-T032 integration tests cover
  override, tamper fail-closed, and no-passport fallthrough scenarios.

## [2.7.0] - 2026-04-06

### Added
- **`ViolationAction` enum** (`src/acgs_lite/constitution/rule.py`): Replaces the
  undocumented `workflow_action: str` hint-field with a proper `str, Enum` type.
  Values: `warn`, `block` (default), `block_and_notify`, `require_human_review`,
  `escalate_to_senior`, `halt_and_alert`.  Old string values are still accepted via
  Pydantic coercion; empty string `""` coerces to `BLOCK`.
- **Enforced dispatch in `GovernanceEngine.validate()`**: the engine now routes
  violations by `workflow_action` instead of purely by severity:
  - `WARN` — non-blocking; violation goes to `result.warnings`, not `result.violations`.
  - `BLOCK / BLOCK_AND_NOTIFY / REQUIRE_HUMAN_REVIEW / ESCALATE` — blocks when `strict=True`,
    recorded when `strict=False` (always in `result.violations`).
  - `HALT` — always raises `ConstitutionalViolationError`, ignores `strict=False`.
- **`ValidationResult.warnings`** field (was a severity-derived property): now a first-class
  `list[Violation]` field populated by the engine with WARN-action violations.
- **`ValidationResult.action_taken`**: new `ViolationAction | None` field recording which
  enforcement action was applied (`HALT`, `BLOCK`, `WARN`, or `None` for allow).
- **`ConstitutionalViolationError.enforcement_action`**: new `ViolationAction` attribute
  (default `BLOCK`; set to `HALT` for circuit-breaker raises).
- **`ViolationAction` exported** from `acgs_lite` and `acgs` top-level packages.

### Changed
- `Rule.workflow_action` default changed from `""` to `ViolationAction.BLOCK`.
  MEDIUM/LOW advisory rules should now set `workflow_action=ViolationAction.WARN` explicitly.
- CRITICAL rules with `workflow_action=WARN` skip the hot-path early-exit; they are
  collected and dispatched non-blockingly like any other WARN violation.
- `serialization.py` always emits `workflow_action` in YAML/bundle output (was omitted
  when empty).
- `conflict_resolution.py` / `constitution.py`: conflict detection no longer guards on
  `workflow_action != ""` (now meaningless since the field always has a value).
- `dependency_analysis._KNOWN_WORKFLOW_ACTIONS`: added `halt_and_alert`.

### Fixed
- `ruff` config changed from `exclude` to `extend-exclude` so default dotfile
  exclusions (`.git`, `.venv`, `.codex-home`, etc.) are preserved.
- CI `ruff format --check` failure on `examples/mcp_agent_client.py` (trailing
  whitespace + lines > 100 chars); file auto-formatted.
- Test assertion in `test_coverage_engine_extra.py` for PAT-MED
  (`MEDIUM` severity / `WARN` action): corrected `result.violations` →
  `result.warnings`.

### Tests
- 32 new tests in `tests/test_workflow_action.py` covering `ViolationAction` enum
  coercion, WARN dispatch, HALT circuit-breaker, `action_taken` field, and
  backward-compatible string values.
- **Total: 4,687 passing, 156 skipped** (suite-wide)

## [2.6.0] - 2026-04-05

### Added
- **Leanstral Formal Verification**: `LeanstralVerifier` generates Lean 4 proof certificates
  via Mistral, producing `ProofCertificate` with `.to_audit_dict()` for audit trail attachment.
  Requires `mistralai` extra. 32 tests.
- **Engine correctness**: `_validate_rust_no_context` and `_validate_rust_metadata_context`
  now raise `ConstitutionalViolationError` for `_RUST_DENY` blocking violations (HIGH severity
  in strict mode), closing a gap where Rust dispatch could silently pass HIGH violations.
- **74 new constitutional_swarm tests**: Deep coverage for DAG immutability, MACI enforcement,
  ArtifactStore integrity, CapabilityRegistry routing, concurrency safety, and compiler edge cases.
- **Documentation refresh**: New guides — 2026 compliance landscape, MCP integration, OWASP LLM
  Top 10 mapping, supervisor model patterns, testing governance, use-case catalogue.
- **Stability classifier**: Promoted from Beta → Production/Stable.

### Changed
- `pyproject.toml` description: clearer one-line summary of capabilities.
- Keywords expanded: added `llm-safety`, `agentic-firewall`, `formal-verification`,
  `z3`, `lean4`, `hipaa`, `gdpr`, `nist-ai-rmf`, `ai-act`, `responsible-ai`.
- README: full rewrite — comprehensive feature tour, integration examples,
  compliance table, performance benchmarks, CLI reference, formal verification examples.

### Fixed
- `deploy-clinicalguard.yml`: `_parse_skill` now correctly routes explicit-but-unknown
  skill prefixes to the helpful-error path instead of falling through to `validate_clinical_action`.
- CI: `deploy` steps gated on `env.FLY_API_TOKEN` presence; no more parse errors from
  invalid `secrets` context in job-level `if` conditions.
- `examples/mcp_agent_client.py`: pass `StdioServerParameters` object to `stdio_client`
  instead of a plain dict (mcp SDK no longer accepts dict for server params).

### Deferred to post-v2.6.0
- mypy strict errors in `integrations/` adapters (pre-existing, `ignore_errors = true`)
- bandit security warnings in example scripts (pre-existing)
- LaTeX paper PDF build in release workflow (requires full TeX Live; non-blocking)

## 2026.1.0 - 2026-04-05

### Added
- **2026 Governance Frameworks**: Native support for EU AI Act, Colorado SB 205, and Texas TRAIGA.
- **Agentic Firewall**: New high-performance deterministic engine for runtime action interception.
- **MCP Governance Hub**: Full Model Context Protocol server integration for centralized safety.
- **Verification Kernels**: Support for Z3 SMT formal verification and Lean 4 proof certificates.
- **Governance Circuit Breaker**: Automated halting of "rogue" agents based on violation thresholds.
- **Expanded Documentation**: New guides for 2026 regulatory compliance, OWASP Top 10 for agents, and advanced safety patterns.

### Changed
- **Package Name**: Standardized on `acgs-lite` for the core engine.
- **Architecture**: Refactored to a Zero-Trust architecture with mandatory MACI role separation.
- **Audit Backend**: Optimized `JSONLAuditBackend` with cryptographic chaining (SHA-256).
- **Integrations**: Updated Anthropic, OpenAI, and LangChain adapters for 2026 model release lines.

## 2.5.2 - 2026-04-05

### Added
- Open-source distribution scaffolding: MkDocs documentation site, CONTRIBUTING.md,
  SECURITY.md, CODE_OF_CONDUCT.md, GitHub Actions CI/CD, issue and PR templates
- Apache-2.0 license with Commons Clause

### Fixed
- Updated all package URLs to individual GitHub repositories
- Pinned Node 22 and uv 0.10.9 in eval-rules and GitLab CI

## 2.5.1 - 2026-04-04

### Added
- `to_decision_record()` for cross-layer governance evaluation
- Autonoma E2E scenario definitions and QA test tracking

### Fixed
- CI test failures in tenant context blocking, OIDC mocking, and audit chain validation

## 2.5.0 - 2026-04-03

### Added
- Self-evaluation architecture (Phases 0-3): decision schema, LLM judge, shadow cascade
- Constrained decoding engine (`acgs_lite.constrained_decoding`)
- Multi-framework compliance assessor covering 9 regulatory frameworks (125 items)
- EU AI Act one-shot assessment CLI command
- CrewAI integration adapter
- A2A (Agent-to-Agent) integration
- PDF report generation (`acgs-lite[pdf]`)
- OpenTelemetry export (`acgs otel`)
- Policy lifecycle management (`acgs lifecycle`)
- Governance denial explanation (`acgs refusal`)

### Changed
- Upgraded MACI enforcer with risk-level-based escalation paths
- Improved constitutional validation performance with memoization

## 2.4.0 - 2026-03-15

### Added
- GitLab CI/CD integration with merge request governance bot
- Google GenAI integration adapter
- LlamaIndex integration adapter
- AutoGen integration adapter
- Cloud Run deployment support
- Hackathon starter examples

### Changed
- Expanded compliance coverage to HIPAA + AI, GDPR Art. 22, ECOA/FCRA, NYC LL 144

## 2.3.0 - 2026-02-20

### Added
- MCP Server integration (`acgs-lite[mcp]`)
- LiteLLM integration adapter
- ASGI/FastAPI governance middleware
- Batch validation support
- Constitutional merge and diff helpers

### Changed
- Improved audit trail with SHA-256 chain verification

## 2.2.0 - 2026-01-15

### Added
- LangChain integration (`GovernanceRunnable`)
- Constitution templates (`general`, `gitlab`)
- `ConstitutionBuilder` fluent API
- CLI: `acgs init`, `acgs lint`, `acgs test`

## 2.1.0 - 2025-12-01

### Added
- OpenAI integration adapter
- Anthropic integration adapter
- YAML constitution loading
- Severity levels (CRITICAL, HIGH, MEDIUM, LOW)

## 2.0.0 - 2025-10-15

### Added
- Initial public release
- `GovernedAgent` wrapper with constitutional validation
- `GovernanceEngine` with deterministic rule matching
- MACI role separation enforcement
- Tamper-evident audit trail
- CLI tool (`acgs` / `acgs-lite`)
- Keyword-based and regex rule matching

[Unreleased]: https://github.com/acgs-ai/acgs-lite/compare/v4.0.0...HEAD
[4.0.0]: https://github.com/acgs-ai/acgs-lite/compare/v3.0.1...v4.0.0
[3.0.1]: https://github.com/acgs-ai/acgs-lite/compare/v3.0.0...v3.0.1
[3.0.0]: https://github.com/acgs-ai/acgs-lite/compare/v2.12.0...v3.0.0
[2.12.0]: https://github.com/acgs-ai/acgs-lite/compare/v2.11.0...v2.12.0
[2.11.0]: https://github.com/acgs-ai/acgs-lite/compare/v2.10.1...v2.11.0
[2.10.1]: https://github.com/acgs-ai/acgs-lite/compare/v2.9.0...v2.10.1
[2.9.0]: https://github.com/acgs-ai/acgs-lite/compare/v2.8.1...v2.9.0
[2.8.1]: https://github.com/acgs-ai/acgs-lite/compare/v2.7.2...v2.8.1
[2.7.2]: https://github.com/acgs-ai/acgs-lite/compare/v2.7.0...v2.7.2
[2.7.0]: https://github.com/acgs-ai/acgs-lite/compare/v2.6.0...v2.7.0
[2.6.0]: https://github.com/acgs-ai/acgs-lite/releases/tag/v2.6.0
