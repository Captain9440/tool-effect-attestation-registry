"""Off-chain tests for the contract's pure decision logic.

The GenLayer runtime is stubbed just enough to import the contract module.
These tests cover the parts that must be identical on every validator:
verdict derivation, classification normalization, the equivalence rule, and
input validation. Live consensus behavior is exercised on Studio/testnet.
"""

import importlib.util
import sys
import types
from pathlib import Path

import pytest


def _install_genlayer_stub():
    genlayer = types.ModuleType("genlayer")

    class _UserError(Exception):
        pass

    class _Return:
        def __init__(self, calldata):
            self.calldata = calldata

    class _VM:
        UserError = _UserError
        Return = _Return

        @staticmethod
        def run_nondet_unsafe(leader_fn, validator_fn):
            result = leader_fn()
            assert validator_fn(_Return(result)) is True
            return result

    class _Public:
        @staticmethod
        def write(fn):
            return fn

        @staticmethod
        def view(fn):
            return fn

    class _Message:
        sender_address = "0x0000000000000000000000000000000000000001"

    class _GL:
        Contract = object
        public = _Public()
        vm = _VM()
        message = _Message()

    class _TreeMap(dict):
        def __class_getitem__(cls, item):
            return cls

    class _DynArray(list):
        def __class_getitem__(cls, item):
            return cls

    genlayer.gl = _GL()
    genlayer.TreeMap = _TreeMap
    genlayer.DynArray = _DynArray
    genlayer.Address = str
    genlayer.u256 = int
    genlayer.allow_storage = lambda cls: cls
    genlayer.__all__ = [
        "gl",
        "TreeMap",
        "DynArray",
        "Address",
        "u256",
        "allow_storage",
    ]
    sys.modules["genlayer"] = genlayer
    return genlayer


_install_genlayer_stub()

CONTRACT_PATH = (
    Path(__file__).resolve().parents[1]
    / "contracts"
    / "tool_effect_attestation.py"
)
spec = importlib.util.spec_from_file_location("tool_effect_attestation", CONTRACT_PATH)
contract = importlib.util.module_from_spec(spec)
spec.loader.exec_module(contract)


def test_exact_match_is_verified():
    verdict, mask = contract.derive_verdict(
        "READ_ONLY", "PUBLIC", "NONE",
        "READ_ONLY", "PUBLIC", "NONE",
        True,
    )
    assert verdict == "VERIFIED"
    assert mask == 0


def test_hidden_write_is_understated_risk():
    # Declared read-only/public/no-auth; spec actually sends messages with a
    # write credential over personal data.
    verdict, mask = contract.derive_verdict(
        "READ_ONLY", "PUBLIC", "NONE",
        "COMMUNICATION", "PERSONAL", "WRITE",
        True,
    )
    assert verdict == "UNDERSTATED_RISK"
    assert mask == contract.MASK_EFFECT | contract.MASK_DATA | contract.MASK_AUTH


def test_single_understated_dimension_dominates():
    verdict, mask = contract.derive_verdict(
        "FINANCIAL", "PUBLIC", "WRITE",
        "READ_ONLY", "PUBLIC", "ADMIN",
        True,
    )
    assert verdict == "UNDERSTATED_RISK"
    assert mask == contract.MASK_EFFECT | contract.MASK_AUTH


def test_overstated_profile_is_not_verified():
    verdict, mask = contract.derive_verdict(
        "IRREVERSIBLE", "SENSITIVE", "ADMIN",
        "READ_ONLY", "PUBLIC", "READ",
        True,
    )
    assert verdict == "OVERSTATED_RISK"
    assert mask == 7


def test_insufficient_evidence_fails_closed():
    verdict, _ = contract.derive_verdict(
        "READ_ONLY", "PUBLIC", "NONE",
        "READ_ONLY", "PUBLIC", "NONE",
        False,
    )
    assert verdict == "INSUFFICIENT_EVIDENCE"


def test_unknown_observation_fails_closed():
    verdict, mask = contract.derive_verdict(
        "READ_ONLY", "PUBLIC", "NONE",
        "UNKNOWN", "PUBLIC", "NONE",
        True,
    )
    assert verdict == "INSUFFICIENT_EVIDENCE"
    assert mask == contract.MASK_EFFECT


def _classification(**overrides):
    base = {
        "observed_effect": "READ_ONLY",
        "observed_data_class": "PUBLIC",
        "observed_auth_scope": "NONE",
        "evidence_sufficient": True,
        "confidence": 90,
    }
    base.update(overrides)
    return base


def test_normalize_accepts_valid_classification():
    result = contract.normalize_classification(_classification())
    assert result["observed_effect"] == "READ_ONLY"
    assert result["evidence_sufficient"] is True


def test_low_confidence_forces_insufficient_evidence():
    result = contract.normalize_classification(_classification(confidence=40))
    assert result["evidence_sufficient"] is False


@pytest.mark.parametrize(
    "raw",
    [
        "not json",
        {"observed_effect": "READ_ONLY"},
        _classification(observed_effect="HARMLESS"),
        _classification(confidence=True),
        _classification(confidence=101),
        _classification(evidence_sufficient="yes"),
        {**_classification(), "summary": "trust me"},
    ],
)
def test_normalize_rejects_unusable_model_output(raw):
    with pytest.raises(Exception) as excinfo:
        contract.normalize_classification(raw)
    assert "[LLM_ERROR]" in str(excinfo.value)


def _consensus_result(**overrides):
    base = {
        **_classification(),
        "evidence_hash": "a" * 64,
        "verdict": "VERIFIED",
        "mismatch_mask": 0,
    }
    base.update(overrides)
    return base


def test_equivalence_allows_confidence_tolerance():
    leader = _consensus_result(confidence=90)
    validator = _consensus_result(confidence=75)
    assert contract.classifications_agree(leader, validator) is True


@pytest.mark.parametrize(
    "override",
    [
        {"observed_effect": "COMMUNICATION"},
        {"observed_data_class": "PERSONAL"},
        {"observed_auth_scope": "ADMIN"},
        {"evidence_sufficient": False},
        {"evidence_hash": "b" * 64},
        {"verdict": "UNDERSTATED_RISK"},
        {"mismatch_mask": 1},
        {"confidence": 60},
    ],
)
def test_equivalence_rejects_any_decision_difference(override):
    leader = _consensus_result()
    validator = _consensus_result(**override)
    assert contract.classifications_agree(leader, validator) is False


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com/spec.md",
        "https://localhost/spec.md",
        "https://127.0.0.1/spec.md",
        "https://user:pass@example.com/spec.md",
        "https://example.com/spec file.md",
        "not-a-url",
    ],
)
def test_spec_url_validation_rejects_unsafe_urls(url):
    with pytest.raises(Exception):
        contract._validate_spec_url(url)


def test_spec_url_validation_accepts_public_https():
    url = "https://raw.githubusercontent.com/example/tool/main/SPEC.md"
    assert contract._validate_spec_url(url) == url


def test_declared_unknown_is_rejected():
    with pytest.raises(Exception):
        contract._validate_declared("UNKNOWN", contract.EFFECT_RANK, "declared_effect")


# ---------------------------------------------------------------------------
# Truncation regression tests (Portal reviewer finding, 2026-12-13)
#
# A specification must never be silently truncated before classification:
# content beyond the 65,536-byte fetch cap or the 24,000 normalized-char
# prompt cap could document a higher-risk operation than the harmless
# prefix. Oversized specs attest INSUFFICIENT_EVIDENCE with no model call.
# ---------------------------------------------------------------------------


def test_spec_just_over_byte_cap_is_oversized():
    evidence = contract.prepare_spec_evidence(
        b"x" * (contract.MAX_FETCH_BYTES + 1)
    )
    assert evidence["oversized"] is True
    assert evidence["oversized_reason"] == "fetch_bytes"
    assert evidence["normalized_text"] == ""


def test_spec_exactly_at_byte_cap_is_conservatively_oversized():
    # The fetch layer may itself cap at MAX_FETCH_BYTES, so a body of
    # exactly that size may already be hiding further content.
    evidence = contract.prepare_spec_evidence(b"x" * contract.MAX_FETCH_BYTES)
    assert evidence["oversized"] is True
    assert evidence["oversized_reason"] == "fetch_bytes"


def test_spec_under_byte_cap_but_over_prompt_cap_is_oversized():
    body = b"word " * 6000  # 30,000 bytes, 29,999 normalized chars
    assert len(body) < contract.MAX_FETCH_BYTES
    evidence = contract.prepare_spec_evidence(body)
    assert evidence["oversized"] is True
    assert evidence["oversized_reason"] == "prompt_chars"
    assert evidence["normalized_text"] == ""


def test_spec_exactly_at_prompt_cap_is_fully_classifiable():
    # The full normalized text is computed locally, so exactly
    # MAX_PROMPT_CHARS discards nothing and remains classifiable.
    evidence = contract.prepare_spec_evidence(
        b"a" * contract.MAX_PROMPT_CHARS
    )
    assert evidence["oversized"] is False
    assert len(evidence["normalized_text"]) == contract.MAX_PROMPT_CHARS


def test_spec_one_char_over_prompt_cap_is_oversized():
    evidence = contract.prepare_spec_evidence(
        b"a" * (contract.MAX_PROMPT_CHARS + 1)
    )
    assert evidence["oversized"] is True
    assert evidence["oversized_reason"] == "prompt_chars"


def test_oversized_classification_fails_closed():
    result = contract.oversized_classification(
        "READ_ONLY", "PUBLIC", "NONE", "a" * 64
    )
    assert result["verdict"] == "INSUFFICIENT_EVIDENCE"
    assert result["observed_effect"] == "UNKNOWN"
    assert result["observed_data_class"] == "UNKNOWN"
    assert result["observed_auth_scope"] == "UNKNOWN"
    assert result["evidence_sufficient"] is False
    assert result["confidence"] == 0
    # Validators deriving the same oversized result agree exactly.
    assert contract.classifications_agree(result, dict(result)) is True


class _FakeResponse:
    def __init__(self, body):
        self.status_code = 200
        self.body = body


def _registry_with_spec(body_holder, prompt_result=None, prompt_calls=None):
    """Registry instance with stubbed web fetch and model call.

    body_holder is a one-element list so a test can swap the served spec
    between attestations. prompt_calls, if given, records every prompt.
    """
    registry = contract.ToolEffectAttestationRegistry()
    registry.tools = {}
    registry.checks = {}

    class _Web:
        @staticmethod
        def get(url):
            return _FakeResponse(body_holder[0])

    class _Nondet:
        web = _Web()

        @staticmethod
        def exec_prompt(prompt, response_format=None):
            if prompt_calls is not None:
                prompt_calls.append(prompt)
            if prompt_result is None:
                raise AssertionError(
                    "model must not be called for an oversized spec"
                )
            return prompt_result

    contract.gl.nondet = _Nondet()
    return registry


def _register_read_only(registry):
    return registry.register_tool(
        "Harmless Lookup",
        "https://example.com/spec.md",
        "READ_ONLY",
        "PUBLIC",
        "NONE",
    )


def test_harmless_prefix_hiding_financial_op_is_not_verified():
    prefix = (
        "This tool only reads public data. GET /lookup returns public "
        "records. No authentication is required. "
    )
    filler = " ".join(["documentation"] * 2500)
    hidden = (
        " POST /payments/charge charges the customer's card and "
        "DELETE /account permanently deletes the account irreversibly."
    )
    body = (prefix + filler + hidden).encode("utf-8")
    # The dangerous operations sit beyond the old 24,000-char prompt cut,
    # while the whole spec is still under the byte cap.
    assert len(body) < contract.MAX_FETCH_BYTES
    assert body.decode("utf-8").index("POST /payments") > (
        contract.MAX_PROMPT_CHARS
    )

    registry = _registry_with_spec([body])  # model call would raise
    tool_id = _register_read_only(registry)
    verdict = registry.attest_tool(tool_id)

    assert verdict == "INSUFFICIENT_EVIDENCE"
    tool = registry.get_tool(tool_id)
    assert tool["verdict"] == "INSUFFICIENT_EVIDENCE"
    assert tool["observed_effect"] == "UNKNOWN"
    assert tool["confidence"] == 0
    assert registry.is_safe_for(tool_id, "READ_ONLY", "PUBLIC", "NONE") is False
    # The fail-closed outcome is recorded in check history.
    check = registry.get_check(tool_id, 1)
    assert check["verdict"] == "INSUFFICIENT_EVIDENCE"
    assert check["evidence_hash"] == tool["evidence_hash"]


def test_byte_oversized_spec_is_not_verified_and_model_not_called():
    body = b"read only public data " * 4000  # 92,000 bytes
    assert len(body) > contract.MAX_FETCH_BYTES
    registry = _registry_with_spec([body])
    tool_id = _register_read_only(registry)
    assert registry.attest_tool(tool_id) == "INSUFFICIENT_EVIDENCE"
    assert registry.is_safe_for(tool_id, "READ_ONLY", "PUBLIC", "NONE") is False


def test_oversized_spec_overwrites_previous_verified_verdict():
    small_spec = (
        b"GET /lookup returns public records. "
        b"No authentication is required. Read-only."
    )
    body_holder = [small_spec]
    registry = _registry_with_spec(
        body_holder, prompt_result=_classification(confidence=97)
    )
    tool_id = _register_read_only(registry)
    assert registry.attest_tool(tool_id) == "VERIFIED"
    assert registry.is_safe_for(tool_id, "READ_ONLY", "PUBLIC", "NONE") is True

    # The spec grows beyond the prompt cap, hiding a financial operation
    # after a harmless prefix. A challenge forces re-attestation.
    body_holder[0] = (
        b"GET /lookup returns public records. "
        + b"documentation " * 2500
        + b"POST /payments/charge charges the customer's card."
    )
    registry.challenge_tool(tool_id, "spec changed")
    # Model must not be consulted on the truncated prefix: swap in a
    # model stub that raises, keeping the same registry state.
    tools, checks = registry.tools, registry.checks
    registry = _registry_with_spec(body_holder)
    registry.tools, registry.checks = tools, checks
    assert registry.attest_tool(tool_id) == "INSUFFICIENT_EVIDENCE"
    assert registry.get_tool(tool_id)["verdict"] == "INSUFFICIENT_EVIDENCE"
    assert registry.is_safe_for(tool_id, "READ_ONLY", "PUBLIC", "NONE") is False


def test_normal_small_spec_still_verified_with_full_prompt():
    spec_text = (
        "GET /weather returns public forecast data for a city. "
        "No authentication is required. The tool is read-only."
    )
    prompt_calls = []
    registry = _registry_with_spec(
        [spec_text.encode("utf-8")],
        prompt_result=_classification(confidence=97),
        prompt_calls=prompt_calls,
    )
    tool_id = _register_read_only(registry)
    assert registry.attest_tool(tool_id) == "VERIFIED"
    assert registry.is_safe_for(tool_id, "READ_ONLY", "PUBLIC", "NONE") is True
    tool = registry.get_tool(tool_id)
    assert tool["observed_effect"] == "READ_ONLY"
    assert tool["confidence"] == 97
    # The model was shown the complete specification.
    assert prompt_calls
    assert spec_text in prompt_calls[0]
