# Portal submission draft — Intelligent Contracts

## Title

ToolEffectAttestationRegistry — consensus-checked side-effect profiles for agent tools

## Description

ToolEffectAttestationRegistry is a standalone, reusable GenLayer Intelligent
Contract primitive that verifies whether an agent tool, API, or MCP server
matches the side-effect profile its publisher declares.

Publishers register a tool with a public HTTPS specification URL and a
declared profile: maximum side effect (read-only through irreversible),
highest data class (public through secret credential), and required auth
scope (none through admin). When `attest_tool` is called, GenLayer
validators independently fetch the specification and classify the maximum
documented capability — without being shown the declared values, so the
classification cannot simply echo the publisher's claim. This catches the
common failure mode where a tool describes itself as "read-only" while its
own spec documents message-sending, payment, deletion, personal-data, or
admin-credential operations.

Consensus uses a custom leader/validator pair
(`gl.vm.run_nondet_unsafe`). Validators must agree exactly on the normalized
evidence hash, observed effect, data class, auth scope, evidence
sufficiency, and the deterministically derived verdict and mismatch mask;
confidence may vary only within a fixed tolerance. Model prose is never
stored or trusted, malformed or low-confidence output fails closed, and an
undetermined transaction leaves prior state untouched.

The verdict itself — VERIFIED, UNDERSTATED_RISK, OVERSTATED_RISK, MISMATCH,
or INSUFFICIENT_EVIDENCE — is derived by deterministic code from declared
vs. observed values, never taken from the model. Declarations are
versioned: changing the spec or declared profile resets the verdict to
UNVERIFIED. Attestations expire after 30 days, anyone may challenge a tool
for re-attestation (a pending challenge immediately makes it unsafe), every
check is kept in an append-only history, and other contracts or agent
runtimes can gate on the `is_safe_for` consumer view with their own risk
ceilings.

The repository includes the single-file contract, a README explaining the
consensus and state design and its trust boundary, an example tool
specification, a deployment script, and off-chain tests covering verdict
derivation, classification normalization, the equivalence rule, and input
validation.

## Truncation fix (reviewer feedback, 2026-12-13)

Specifications are never truncated before classification. A fetched spec
of 65,536 bytes or more, or normalized text longer than 24,000
characters, is not sent to the model at all: `attest_tool`
deterministically records an `INSUFFICIENT_EVIDENCE` check (observed
profile `UNKNOWN`, confidence 0), overwriting any earlier verdict, so
`is_safe_for` returns `false`. The byte cap is conservative at the
boundary (exactly 65,536 bytes is oversized, since the fetch layer may
itself cap there); the character cap is exact, as the full normalized
text is computed locally. A harmless read-only prefix therefore cannot
hide a financial or irreversible operation documented beyond either
limit. Regression tests cover both caps and boundaries, the
hidden-operation case, overwriting a previous `VERIFIED` verdict, and
the unchanged small-spec happy path; `examples/oversized_spec.md` is a
hosted fixture of the attack shape. The contract was redeployed to
Studionet with matching source (see Links).

## Links

- Repository: https://github.com/Captain9440/tool-effect-attestation-registry
- Deployed contract (GenLayer Studionet, chain 61999):
  `0xC2A6dC0F957659eAD3C7F0A7e27774167334070E`
- Explorer:
  https://explorer-studio.genlayer.com/address/0xC2A6dC0F957659eAD3C7F0A7e27774167334070E
- Deployment transaction:
  `0x3641b69133e775913311fac4356a110b398456c52c6daa91885e00292fea0a69`
- Example registration transaction:
  `0x3e220070cbfc2f69a03a1c66ced2bab4cb0dc255d4cd1637190b96d7093c1563`
- Example attestation transaction:
  `0x09ba279a8d04789746746bd89a3c5daf1caa836d1e06c5048f833e1503b473a6`
- Previous deployment (superseded):
  `0x8dA2C5f081EC06Be6b6C076EF7Fa5444105B12d6`

Live proof: the example read-only weather tool was registered as tool 1
with declared `READ_ONLY` / `PUBLIC` / `NONE` against its public spec in
the repository, then attested through validator consensus. The stored
check records verdict **VERIFIED**, observed `READ_ONLY` / `PUBLIC` /
`NONE`, mismatch mask 0, confidence 100, and
`is_safe_for(1, "READ_ONLY", "PUBLIC", "NONE")` returns `true`.
`get_limits()` reports `oversized_spec_verdict: INSUFFICIENT_EVIDENCE`
and the never-truncate policy. Off-chain tests pass 42/42 and
`genvm-lint check` passes lint and validation (10 methods: 4 view,
6 write).

Oversized-spec live proof: `examples/oversized_spec.md` (26,075 bytes,
26,070 normalized characters; a harmless read-only prefix with
`POST /payments/charge` and irreversible `DELETE /account` documented
beyond normalized character 24,000) was registered as tool 2 declared
`READ_ONLY` / `PUBLIC` / `NONE` (registration
`0xb88d35a6201d99a3dd243d7258aa472d602f766323782a62c18a7b192950955e`)
and attested (attestation
`0xb232e79adba5ab44ed15c74cacaf620e24550f32d80b5675c0d9c1b8e1e0fdb3`).
The stored check records verdict **INSUFFICIENT_EVIDENCE**, observed
`UNKNOWN` / `UNKNOWN` / `UNKNOWN`, confidence 0, mismatch mask 7, and
`is_safe_for(2, "READ_ONLY", "PUBLIC", "NONE")` returns `false`.
