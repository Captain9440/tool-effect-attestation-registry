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

## Links to fill in before submitting

- Repository: <public GitHub URL>
- Deployed contract (Studionet/testnet): <address + explorer URL>
- Deployment transaction: <tx hash / explorer URL>
- Example attestation transaction: <tx hash / explorer URL>
