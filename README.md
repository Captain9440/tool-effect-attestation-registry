# ToolEffectAttestationRegistry

A standalone GenLayer Intelligent Contract primitive that verifies whether an
agent tool, API, MCP server, or automation endpoint matches the side-effect
profile its publisher declares.

Agent runtimes increasingly discover tools through natural-language
descriptions: OpenAPI documents, MCP manifests, README files, and API
references. A tool can describe itself as "read-only" while its own
specification documents endpoints that send messages, move money, delete
records, expose personal data, or require an admin credential. This contract
turns that claim into a consensus-checked, expiring attestation other
contracts and agent platforms can gate on.

## What it does

1. **Register** a tool with a public HTTPS specification URL and a declared
   profile:
   - maximum side effect (`READ_ONLY`, `REVERSIBLE_WRITE`, `COMMUNICATION`,
     `FINANCIAL`, or `IRREVERSIBLE`)
   - highest data class (`PUBLIC`, `INTERNAL`, `PERSONAL`, `SENSITIVE`, or
     `SECRET_CREDENTIAL`)
   - required auth scope (`NONE`, `READ`, `WRITE`, or `ADMIN`)
2. **Attest** the tool. GenLayer validators independently fetch the spec and
   classify the maximum documented capability. The declared values are not
   shown to the model, so the classification cannot simply echo the claim.
3. **Derive the verdict in deterministic code** from declared vs. observed:
   `VERIFIED`, `UNDERSTATED_RISK`, `OVERSTATED_RISK`, `MISMATCH`, or
   `INSUFFICIENT_EVIDENCE`, plus a mismatch bitmask (effect = 1, data = 2,
   auth = 4).
4. **Gate consumers** with `is_safe_for(tool_id, max_effect, max_data_class,
   max_auth_scope)`, which is true only for a current, unchallenged,
   verified attestation within the caller's ceilings.

## Why GenLayer consensus is essential

The judgment is semantic: deciding whether documented operations amount to
communication, a financial action, or an irreversible change requires
reading a specification the way a careful engineer would. No deterministic
contract can do that, and a single off-chain reviewer would be a trusted
oracle.

`attest_tool` therefore uses a custom leader/validator pair
(`gl.vm.run_nondet_unsafe`):

- The leader fetches the spec, hashes the normalized text, and asks its
  model for a small structured classification.
- Every validator independently fetches the same spec and repeats the
  classification.
- A validator accepts only if the evidence hash, observed effect, data
  class, auth scope, evidence sufficiency, derived verdict, and mismatch
  mask all match exactly, with confidence inside a fixed tolerance.
- Model prose is never returned, stored, or trusted. There is no leader
  narrative for validators to rubber-stamp.
- Malformed model output, low confidence, unknown classifications, and
  insufficient evidence all fail closed.
- If consensus cannot be reached, the transaction is undetermined and the
  previous registry state remains untouched.

## State design

- **Versioned declarations.** Updating the spec URL or declared profile
  increments `declaration_version` and resets the verdict to `UNVERIFIED`.
  An old attestation can never be silently reused for new evidence.
- **Expiring attestations.** A check is valid for 30 days.
- **Public challenges.** Anyone can flag a tool for re-attestation with a
  bounded reason. A pending challenge immediately makes `is_safe_for`
  return false. Challenges are rate-limited per tool.
- **Append-only history.** Every completed check is stored under
  `tool_id:check_index` with its declaration version, attester, verdict,
  observed profile, evidence hash, and expiry.
- **Cooldowns.** Re-attesting an unchanged declaration is rate-limited;
  a challenge or new declaration version bypasses the cooldown.
- **Owner controls.** Only the owner can update a declaration, deactivate
  or reactivate a tool, or transfer ownership. Reactivation never
  resurrects an old attestation.

## Trust boundary

`VERIFIED` means: *the declared profile matches the public specification
under validator consensus at check time.* It does not prove that a live
server has no undocumented endpoints, that the publisher owns the domain, or
that behavior cannot change after the check. Consumers should combine this
attestation with sandboxing, least-privilege credentials, and re-attestation
after spec changes. Specifications should be stable, public, raw documents
(OpenAPI, MCP manifest, or markdown) so every validator fetches the same
evidence.

## Specification size limits — never truncated

A specification is classified only if it can be examined **in full**:

- a fetched body of **65,536 bytes or more** (`MAX_FETCH_BYTES`), or
- normalized text longer than **24,000 characters** (`MAX_PROMPT_CHARS`)

is never truncated and never sent to the model. Instead `attest_tool`
deterministically records an `INSUFFICIENT_EVIDENCE` check (observed
profile `UNKNOWN` / `UNKNOWN` / `UNKNOWN`, confidence 0), overwriting any
earlier verdict, so `is_safe_for` returns `false`. The byte cap is
conservative at the boundary — a body of exactly 65,536 bytes is treated
as oversized because the fetch layer may itself have capped the response
there — while the character cap is exact, since the full normalized text
is computed locally from a body already known to be under the byte cap.
For an in-cap specification, the evidence hash covers exactly the
normalized text the model classified.

This closes a truncation attack: a harmless read-only prefix can no
longer hide a financial or irreversible operation documented beyond
either limit. `examples/oversized_spec.md` is a regression fixture for
exactly that shape, and the test suite covers both caps, both boundaries,
the hidden-operation case, overwriting a previous `VERIFIED` verdict, and
the unchanged small-spec happy path.

## Interface

| Method | Type | Purpose |
| --- | --- | --- |
| `register_tool(name, spec_url, declared_effect, declared_data_class, declared_auth_scope)` | write | Register a tool; returns its ID |
| `update_declaration(tool_id, spec_url, declared_effect, declared_data_class, declared_auth_scope)` | write | Replace declaration; bumps version, resets verdict |
| `attest_tool(tool_id)` | write | Run validator consensus over the spec; returns verdict |
| `challenge_tool(tool_id, reason)` | write | Flag for re-attestation; immediately unsafe |
| `set_active(tool_id, active)` | write | Owner activation control |
| `transfer_ownership(tool_id, new_owner)` | write | Owner transfer |
| `get_tool(tool_id)` | view | Full tool record |
| `get_check(tool_id, check_index)` | view | One historical check |
| `is_safe_for(tool_id, max_effect, max_data_class, max_auth_scope)` | view | Consumer safety gate |
| `get_limits()` | view | Contract limits and timing constants |

## Example

`examples/example_tool_spec.md` is a small read-only public-data tool spec.
Register it against the raw GitHub URL:

```text
register_tool(
  "Public Weather Lookup",
  "https://raw.githubusercontent.com/Captain9440/tool-effect-attestation-registry/main/examples/example_tool_spec.md",
  "READ_ONLY",
  "PUBLIC",
  "NONE"
)
attest_tool(1)        # VERIFIED on Studionet, confidence 100
is_safe_for(1, "READ_ONLY", "PUBLIC", "NONE")   # true
```

`scripts/example_flow.mjs` runs this whole flow against a deployed
registry and prints the resulting tool record, check history entry, and
safety-gate result.

A deliberately understated registration of the same spec — or a spec that
documents a `POST /messages/send` endpoint while declaring `READ_ONLY` —
should resolve to `UNDERSTATED_RISK` with the effect bit set in
`mismatch_mask`.

## Tests

Off-chain tests cover the deterministic core that must be identical on every
validator: verdict derivation, classification normalization, the equivalence
rule, and input validation.

```bash
python -m pip install pytest
python -m pytest tests -q
```

Lint the contract with the GenVM linter before deploying:

```bash
python -m pip install genvm-linter
genvm-lint check contracts/tool_effect_attestation.py
```

## Deployment

Deploy `contracts/tool_effect_attestation.py` as a single file in GenLayer
Studio, or with the GenLayer CLI / GenLayerJS against Studionet or a
testnet. The contract takes no constructor arguments. A minimal GenLayerJS
deployment script is in `scripts/deploy.mjs`; it reads the deployer key from
the `GENLAYER_PRIVATE_KEY` environment variable and never prints it.

```bash
npm install
GENLAYER_PRIVATE_KEY=0x... node scripts/deploy.mjs
```

### Live Studionet deployment

Current deployment (with the never-truncate specification-size fix):

- Contract: `0xC2A6dC0F957659eAD3C7F0A7e27774167334070E`
- Explorer:
  https://explorer-studio.genlayer.com/address/0xC2A6dC0F957659eAD3C7F0A7e27774167334070E
- Deployment transaction:
  `0x3641b69133e775913311fac4356a110b398456c52c6daa91885e00292fea0a69`
- Example registration transaction:
  `0x3e220070cbfc2f69a03a1c66ced2bab4cb0dc255d4cd1637190b96d7093c1563`
- Example attestation transaction:
  `0x09ba279a8d04789746746bd89a3c5daf1caa836d1e06c5048f833e1503b473a6`
- Live result: tool 1 (`Public Weather Lookup`) attested **VERIFIED**
  with observed `READ_ONLY` / `PUBLIC` / `NONE`, mismatch mask 0,
  confidence 100, and `is_safe_for(1, "READ_ONLY", "PUBLIC", "NONE")`
  returning `true`. `get_limits()` on this deployment reports
  `oversized_spec_verdict: INSUFFICIENT_EVIDENCE` and the
  never-truncate `spec_truncation_policy`.
- Oversized-spec regression fixture: `examples/oversized_spec.md`
  (26,075 bytes, 26,070 normalized characters, financial/irreversible
  operations documented beyond normalized character 24,000). Registered
  live as tool 2 (`Harmless Lookup`, declared `READ_ONLY` / `PUBLIC` /
  `NONE`): registration transaction
  `0xb88d35a6201d99a3dd243d7258aa472d602f766323782a62c18a7b192950955e`,
  attestation transaction
  `0xb232e79adba5ab44ed15c74cacaf620e24550f32d80b5675c0d9c1b8e1e0fdb3`.
  Live result: verdict **INSUFFICIENT_EVIDENCE**, observed
  `UNKNOWN` / `UNKNOWN` / `UNKNOWN`, confidence 0, mismatch mask 7, and
  `is_safe_for(2, "READ_ONLY", "PUBLIC", "NONE")` returning `false` —
  the harmless prefix did not receive a safe read-only attestation.

Previous deployment (superseded; silently truncated oversized specs):
`0x8dA2C5f081EC06Be6b6C076EF7Fa5444105B12d6`, deployment transaction
`0x9370c7c41780dbc181270c8f2538c9e625d78080adc0cfaf1191be4714e83ba9`.

## Reuse ideas

- Agent marketplaces admitting tools only while `is_safe_for` holds.
- DAO or treasury agents restricted to verified read-only data tools.
- MCP registries displaying consensus-checked side-effect badges.
- Grant and bounty platforms requiring verified tool profiles before an
  autonomous agent may act.

## License

MIT.
