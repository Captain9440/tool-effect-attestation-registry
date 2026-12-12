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

## Links

- Repository: https://github.com/Captain9440/tool-effect-attestation-registry
- Deployed contract (GenLayer Studionet, chain 61999):
  `0x8dA2C5f081EC06Be6b6C076EF7Fa5444105B12d6`
- Deployment transaction:
  `0x9370c7c41780dbc181270c8f2538c9e625d78080adc0cfaf1191be4714e83ba9`
- Example registration transaction:
  `0x3eb809381b7b6207c3ac3b3a7581a7563f3629d935592369dbcf0dd0ddc16ce2`
- Example attestation transaction:
  `0xa574cba34df63f40b175e759a7ebb816a1ae09f68e40f5e987fa37c4e31b903d`

Live proof: the example read-only weather tool was registered as tool 1
with declared `READ_ONLY` / `PUBLIC` / `NONE` against its public spec in
the repository, then attested through validator consensus. The stored
check records verdict **VERIFIED**, observed `READ_ONLY` / `PUBLIC` /
`NONE`, mismatch mask 0, confidence 97, and
`is_safe_for(1, "READ_ONLY", "PUBLIC", "NONE")` returns `true`.
Off-chain tests pass 32/32 and `genvm-lint check` passes lint and
validation (10 methods: 4 view, 6 write).
