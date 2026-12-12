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
