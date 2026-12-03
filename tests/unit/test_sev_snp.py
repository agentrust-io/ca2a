"""Tests for SEV-SNP report parsing and offline appraisal.

The certificate-chain verification is exercised against the real AMD Milan root
chain (tests/fixtures/sev_snp/amd_milan_cert_chain.pem). The report-signature
path is exercised end to end with a synthetic VCEK chain and a synthetic report,
because a genuine report + VCEK pair requires real SEV-SNP hardware.
"""

from __future__ import annotations

import array
import os
import struct
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.hashes import SHA384
from cryptography.x509.oid import NameOID

from ca2a_runtime.errors import AttestationFailed, AttestationUnsupported
from ca2a_runtime.tee.sev_snp import REPORT_SIZE, SIG_OFFSET, SevSnpProvider, SevSnpReport
from ca2a_verify.sev_snp import verify_cert_chain, verify_sev_snp_report

FIXTURE = Path(__file__).parent.parent / "fixtures" / "sev_snp" / "amd_milan_cert_chain.pem"


def _cert(
    subject: str,
    issuer: str,
    subject_key: ec.EllipticCurvePrivateKey,
    issuer_key: ec.EllipticCurvePrivateKey,
) -> x509.Certificate:
    now = datetime.now(UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]))
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(issuer_key, SHA384())
    )


def _make_report(
    vcek_key: ec.EllipticCurvePrivateKey,
    *,
    measurement: bytes,
    report_data: bytes,
    algo: int = 1,
    platform_info: int = 0,
    policy: int = 0,
    guest_svn: int = 1,
    vmpl: int = 0,
) -> bytes:
    body = bytearray(SIG_OFFSET)
    struct.pack_into("<IIQ", body, 0, 2, guest_svn, policy)
    struct.pack_into("<I", body, 0x30, vmpl)
    struct.pack_into("<I", body, 0x34, algo)  # signature_algo
    struct.pack_into("<Q", body, 0x40, platform_info)  # PLATFORM_INFO
    body[0x50 : 0x50 + len(report_data)] = report_data
    body[0x90 : 0x90 + len(measurement)] = measurement
    der = vcek_key.sign(bytes(body), ec.ECDSA(SHA384()))
    r, s = decode_dss_signature(der)
    full = bytearray(REPORT_SIZE)
    full[:SIG_OFFSET] = body
    full[SIG_OFFSET : SIG_OFFSET + 72] = r.to_bytes(72, "little")
    full[SIG_OFFSET + 72 : SIG_OFFSET + 144] = s.to_bytes(72, "little")
    return bytes(full)


@pytest.fixture
def synthetic_chain() -> dict[str, object]:
    ark_key = ec.generate_private_key(ec.SECP384R1())
    ask_key = ec.generate_private_key(ec.SECP384R1())
    vcek_key = ec.generate_private_key(ec.SECP384R1())
    ark = _cert("test-ARK", "test-ARK", ark_key, ark_key)
    ask = _cert("test-ASK", "test-ARK", ask_key, ark_key)
    vcek = _cert("test-VCEK", "test-ASK", vcek_key, ask_key)
    return {"vcek_key": vcek_key, "chain": [vcek, ask, ark], "root": ark}


def test_synthetic_report_verifies(synthetic_chain: dict) -> None:
    m = b"\x11" * 48
    rd = b"\x22" * 64
    report = _make_report(synthetic_chain["vcek_key"], measurement=m, report_data=rd)
    parsed = verify_sev_snp_report(
        report,
        synthetic_chain["chain"],
        trusted_roots=[synthetic_chain["root"]],
        expected_measurement=m,
        expected_report_data=rd,
    )
    assert parsed.measurement == m
    assert parsed.report_data == rd


@pytest.mark.parametrize(
    ("platform_info", "bound_key", "measurement", "accepted"),
    [
        (32, "channel", b"\x11" * 48, True),
        (0, "channel", b"\x11" * 48, False),
        (33, "channel", b"\x11" * 48, False),
        (32, "substituted", b"\x11" * 48, False),
        (32, "channel", b"\x22" * 48, False),
    ],
)
def test_channel_verifier_enforces_signed_policy_and_binding(
    synthetic_chain: dict,
    platform_info: int,
    bound_key: str,
    measurement: bytes,
    accepted: bool,
) -> None:
    from ca2a_runtime.attestation import ChannelOffer, verify_offer
    from ca2a_runtime.tee.base import AttestationReport
    from ca2a_runtime.tee.sev_snp import snp_report_data
    from ca2a_verify.sev_snp import sev_snp_verifier

    verifier = sev_snp_verifier(
        trusted_roots=[synthetic_chain["root"]],
        vcek_chain=synthetic_chain["chain"],
        expected_measurement=b"\x11" * 48,
        min_guest_svn=1,
        require_platform={"alias_check_complete"},
        forbid_platform={"smt_enabled"},
    )
    signed = _make_report(
        synthetic_chain["vcek_key"],
        measurement=measurement,
        report_data=snp_report_data(bound_key, "fresh"),
        platform_info=platform_info,
    )
    offer = ChannelOffer(
        "channel",
        AttestationReport(
            platform="sev-snp",
            public_key="channel",
            nonce="fresh",
            measurement="untrusted-envelope-value",
            raw_evidence=signed,
        ),
    )
    if accepted:
        peer = verify_offer(offer, expected_nonce="fresh", verifier=verifier, require_hardware=True)
        assert peer.assurance == "hardware"
        assert peer.measurement == "sha384:" + (b"\x11" * 48).hex()
    else:
        with pytest.raises(AttestationFailed):
            verify_offer(offer, expected_nonce="fresh", verifier=verifier, require_hardware=True)


def test_tampered_report_fails(synthetic_chain: dict) -> None:
    report = bytearray(
        _make_report(
            synthetic_chain["vcek_key"], measurement=b"\x11" * 48, report_data=b"\x22" * 64
        )
    )
    report[0x90] ^= 0xFF  # flip a measurement byte after signing
    with pytest.raises(AttestationFailed):
        verify_sev_snp_report(
            bytes(report), synthetic_chain["chain"], trusted_roots=[synthetic_chain["root"]]
        )


@pytest.mark.parametrize(
    ("policy", "guest_svn", "vmpl", "error"),
    [(0, 2, 0, None), (1 << 19, 2, 0, "debug-enabled"), (0, 1, 0, "SVN"), (0, 2, 1, "VMPL0")],
)
def test_signed_guest_security_policy(
    synthetic_chain: dict,
    policy: int,
    guest_svn: int,
    vmpl: int,
    error: str | None,
) -> None:
    from ca2a_runtime.tee.base import AttestationReport
    from ca2a_runtime.tee.sev_snp import snp_report_data
    from ca2a_verify.sev_snp import sev_snp_verifier

    measurement = bytearray(b"\x11" * 48)
    verifier = sev_snp_verifier(
        trusted_roots=[synthetic_chain["root"]],
        vcek_chain=synthetic_chain["chain"],
        expected_measurement=measurement,
        min_guest_svn=2,
        require_platform=set(),
        forbid_platform=set(),
    )
    raw = _make_report(
        synthetic_chain["vcek_key"],
        measurement=bytes(measurement),
        report_data=snp_report_data("channel", "fresh"),
        policy=policy,
        guest_svn=guest_svn,
        vmpl=vmpl,
    )
    # Independent positive control: every negative report has a valid signature
    # and the same matching measurement/binding; malformed input cannot mask it.
    verified = verify_sev_snp_report(
        raw,
        synthetic_chain["chain"],
        trusted_roots=[synthetic_chain["root"]],
        expected_measurement=bytes(measurement),
        expected_report_data=snp_report_data("channel", "fresh"),
    )
    assert verified.policy == policy
    assert verified.guest_svn == guest_svn
    assert verified.vmpl == vmpl
    measurement[:] = b"\x22" * 48  # caller mutation must not change the pinned value
    report = AttestationReport("sev-snp", "untrusted", "channel", "fresh", raw_evidence=raw)
    if error is None:
        assert verifier(report, "fresh") == "sha384:" + (b"\x11" * 48).hex()
    else:
        with pytest.raises(AttestationFailed, match=error):
            verifier(report, "fresh")


@pytest.mark.parametrize("minimum", [-1, True, "1", 1.5, 1 << 32])
def test_channel_verifier_refuses_invalid_svn_floor(minimum) -> None:
    from ca2a_verify.sev_snp import sev_snp_verifier

    with pytest.raises(ValueError, match="min_guest_svn"):
        sev_snp_verifier(
            trusted_roots=[],
            vcek_chain=[],
            expected_measurement=b"\x11" * 48,
            min_guest_svn=minimum,
            require_platform=set(),
            forbid_platform=set(),
        )


def test_verify_sev_snp_report_uses_memoryview_nbytes_not_element_count(
    synthetic_chain: dict,
) -> None:
    report = _make_report(
        synthetic_chain["vcek_key"], measurement=b"\x11" * 48, report_data=b"\x22" * 64
    )

    typed_measurement = memoryview(array.array("I", [0x11111111] * 12))
    typed_report_data = memoryview(array.array("I", [0x22222222] * 16))
    parsed = verify_sev_snp_report(
        report,
        synthetic_chain["chain"],
        trusted_roots=[synthetic_chain["root"]],
        expected_measurement=typed_measurement,
        expected_report_data=typed_report_data,
    )
    assert parsed.measurement == b"\x11" * 48
    assert parsed.report_data == b"\x22" * 64

    oversized_measurement = memoryview(array.array("I", [0] * 48))
    with pytest.raises(ValueError, match="expected_measurement"):
        verify_sev_snp_report(
            report,
            synthetic_chain["chain"],
            trusted_roots=[synthetic_chain["root"]],
            expected_measurement=oversized_measurement,
        )

    oversized_report_data = memoryview(array.array("I", [0] * 64))
    with pytest.raises(ValueError, match="expected_report_data"):
        verify_sev_snp_report(
            report,
            synthetic_chain["chain"],
            trusted_roots=[synthetic_chain["root"]],
            expected_report_data=oversized_report_data,
        )


def test_channel_verifier_requires_non_empty_certificate_lists(synthetic_chain: dict) -> None:
    from ca2a_verify.sev_snp import sev_snp_verifier

    with pytest.raises(ValueError, match="trusted_roots"):
        sev_snp_verifier(
            trusted_roots=[],
            vcek_chain=synthetic_chain["chain"],
            expected_measurement=b"\x11" * 48,
            min_guest_svn=1,
            require_platform=set(),
            forbid_platform=set(),
        )

    with pytest.raises(ValueError, match="vcek_chain"):
        sev_snp_verifier(
            trusted_roots=[synthetic_chain["root"]],
            vcek_chain=[],
            expected_measurement=b"\x11" * 48,
            min_guest_svn=1,
            require_platform=set(),
            forbid_platform=set(),
        )


@pytest.mark.parametrize("bad_expected_measurement", [48, 0, -1, object()])
def test_channel_verifier_rejects_non_bytes_expected_measurement(
    synthetic_chain: dict, bad_expected_measurement
) -> None:
    from ca2a_verify.sev_snp import sev_snp_verifier

    with pytest.raises(ValueError, match="expected_measurement"):
        sev_snp_verifier(
            trusted_roots=[synthetic_chain["root"]],
            vcek_chain=synthetic_chain["chain"],
            expected_measurement=bad_expected_measurement,  # type: ignore[arg-type]
            min_guest_svn=1,
            require_platform=set(),
            forbid_platform=set(),
        )


def test_channel_verifier_rejects_wrong_length_expected_measurement(synthetic_chain: dict) -> None:
    from ca2a_verify.sev_snp import sev_snp_verifier

    with pytest.raises(ValueError, match="expected_measurement"):
        sev_snp_verifier(
            trusted_roots=[synthetic_chain["root"]],
            vcek_chain=synthetic_chain["chain"],
            expected_measurement=b"\x11" * 47,
            min_guest_svn=1,
            require_platform=set(),
            forbid_platform=set(),
        )


def test_wrong_expected_measurement_fails(synthetic_chain: dict) -> None:
    report = _make_report(
        synthetic_chain["vcek_key"], measurement=b"\x11" * 48, report_data=b"\x22" * 64
    )
    with pytest.raises(AttestationFailed):
        verify_sev_snp_report(
            report,
            synthetic_chain["chain"],
            trusted_roots=[synthetic_chain["root"]],
            expected_measurement=b"\x99" * 48,
        )


def test_untrusted_root_fails(synthetic_chain: dict) -> None:
    other_root = _cert(
        "other",
        "other",
        ec.generate_private_key(ec.SECP384R1()),
        ec.generate_private_key(ec.SECP384R1()),
    )
    report = _make_report(
        synthetic_chain["vcek_key"], measurement=b"\x11" * 48, report_data=b"\x22" * 64
    )
    with pytest.raises(AttestationFailed):
        verify_sev_snp_report(report, synthetic_chain["chain"], trusted_roots=[other_root])


def test_broken_chain_fails(synthetic_chain: dict) -> None:
    # VCEK not issued by the presented intermediate.
    stray_key = ec.generate_private_key(ec.SECP384R1())
    stray = _cert("stray", "stray", stray_key, stray_key)
    report = _make_report(
        synthetic_chain["vcek_key"], measurement=b"\x11" * 48, report_data=b"\x22" * 64
    )
    chain = [synthetic_chain["chain"][0], stray, synthetic_chain["root"]]
    with pytest.raises(AttestationFailed):
        verify_sev_snp_report(report, chain, trusted_roots=[synthetic_chain["root"]])


def test_short_report_rejected() -> None:
    with pytest.raises(AttestationFailed):
        SevSnpReport.parse(b"\x00" * 100)


def test_unsupported_algo_rejected(synthetic_chain: dict) -> None:
    report = _make_report(
        synthetic_chain["vcek_key"], measurement=b"\x11" * 48, report_data=b"\x22" * 64, algo=0
    )
    with pytest.raises(AttestationFailed):
        verify_sev_snp_report(
            report, synthetic_chain["chain"], trusted_roots=[synthetic_chain["root"]]
        )


def test_real_amd_root_chain_verifies() -> None:
    # Real-vector check: the ASK is validly issued by the self-signed ARK root
    # fetched from AMD KDS. This exercises the chain-verification code against
    # the genuine AMD trust anchor (RSA), not a synthetic one.
    certs = x509.load_pem_x509_certificates(FIXTURE.read_bytes())
    ask = next(
        c
        for c in certs
        if "ASK" in c.subject.rfc4514_string() or "SEV" in c.subject.rfc4514_string()
    )
    ark = next(c for c in certs if c.subject == c.issuer)
    verify_cert_chain([ask, ark], trusted_roots=[ark])


def test_real_amd_untrusted_root_rejected() -> None:
    certs = x509.load_pem_x509_certificates(FIXTURE.read_bytes())
    ark = next(c for c in certs if c.subject == c.issuer)
    ask = next(c for c in certs if c.subject != c.issuer)
    other = _cert(
        "other",
        "other",
        ec.generate_private_key(ec.SECP384R1()),
        ec.generate_private_key(ec.SECP384R1()),
    )
    with pytest.raises(AttestationFailed):
        verify_cert_chain([ask, ark], trusted_roots=[other])


def test_provider_detect_and_attest() -> None:
    """No configfs-TSM in this environment, so the pair agrees on "cannot collect".

    The collector itself is exercised in test_snp_tdx_attest.py.
    """
    assert SevSnpProvider.detect() is False
    with pytest.raises(AttestationUnsupported):
        SevSnpProvider().attest("deadbeef", "nonce")


@pytest.mark.skipif(
    not os.environ.get("CA2A_SNP_FIXTURE_DIR"),
    reason="set CA2A_SNP_FIXTURE_DIR to a dir with snp_report.bin + vcek.der + "
    "cert_chain.pem (a real SEV-SNP capture) to run the hardware test",
)
def test_real_snp_report_verifies_to_the_amd_root() -> None:
    """Full-chain appraisal of a genuine SEV-SNP report.

    The capture is not committed: the report's 64-byte CHIP_ID is a per-CPU
    hardware identifier. See docs/hardware-validation.md.
    """
    d = Path(os.environ["CA2A_SNP_FIXTURE_DIR"])
    report = (d / "snp_report.bin").read_bytes()
    vcek = x509.load_der_x509_certificate((d / "vcek.der").read_bytes())
    rest = x509.load_pem_x509_certificates((d / "cert_chain.pem").read_bytes())
    ark = rest[-1]
    assert ark.subject == ark.issuer, "last cert in the chain must be the self-signed ARK"

    parsed = verify_sev_snp_report(report, [vcek, *rest], trusted_roots=[ark])
    assert len(parsed.measurement) == 48
    assert parsed.measurement != bytes(48)

    # and it fails closed on a flipped bit in the signed body
    tampered = bytearray(report)
    tampered[0x50] ^= 0x01
    with pytest.raises(AttestationFailed):
        verify_sev_snp_report(bytes(tampered), [vcek, *rest], trusted_roots=[ark])


# PLATFORM_INFO appraisal. The four core checks establish which workload ran;
# these establish what the host was doing while it ran. Bit positions come from
# agent_manifest.PLATFORM_INFO_BITS: smt_enabled=0, ecc_enabled=2,
# alias_check_complete=5.
_SMT_ON = 1 << 0
_ECC_ON = 1 << 2
_ALIAS_CHECK_DONE = 1 << 5


def _platform_report(synthetic_chain: dict, platform_info: int) -> bytes:
    return _make_report(
        synthetic_chain["vcek_key"],
        measurement=b"\x11" * 48,
        report_data=b"\x22" * 64,
        platform_info=platform_info,
    )


def test_platform_info_is_decoded_from_the_report(synthetic_chain: dict) -> None:
    report = _platform_report(synthetic_chain, _ECC_ON | _ALIAS_CHECK_DONE)
    parsed = verify_sev_snp_report(
        report, synthetic_chain["chain"], trusted_roots=[synthetic_chain["root"]]
    )
    assert parsed.platform_info == _ECC_ON | _ALIAS_CHECK_DONE


def test_no_platform_policy_appraises_nothing(synthetic_chain: dict) -> None:
    """A host with SMT on and no alias check still verifies when no policy is set.

    This is the behaviour LIMITATIONS.md described, kept deliberately as the
    default so that adding the parameters changes nothing for existing callers.
    """
    report = _platform_report(synthetic_chain, _SMT_ON)
    parsed = verify_sev_snp_report(
        report, synthetic_chain["chain"], trusted_roots=[synthetic_chain["root"]]
    )
    assert parsed.platform_info == _SMT_ON


def test_required_platform_bit_absent_is_rejected(synthetic_chain: dict) -> None:
    report = _platform_report(synthetic_chain, _ECC_ON)  # alias check never completed
    with pytest.raises(AttestationFailed) as exc:
        verify_sev_snp_report(
            report,
            synthetic_chain["chain"],
            trusted_roots=[synthetic_chain["root"]],
            require_platform={"alias_check_complete"},
        )
    assert "platform state" in str(exc.value)


def test_forbidden_platform_bit_present_is_rejected(synthetic_chain: dict) -> None:
    report = _platform_report(synthetic_chain, _SMT_ON | _ALIAS_CHECK_DONE)
    with pytest.raises(AttestationFailed):
        verify_sev_snp_report(
            report,
            synthetic_chain["chain"],
            trusted_roots=[synthetic_chain["root"]],
            forbid_platform={"smt_enabled"},
        )


def test_satisfied_platform_policy_passes(synthetic_chain: dict) -> None:
    """The direction is in the argument name, not the field name.

    ``forbid_platform={"smt_enabled"}`` demands SMT be off. It cannot be misread
    as demanding SMT be on, which is the failure mode google/go-sev-guest#195
    describes in the reference verifier's single-struct policy.
    """
    report = _platform_report(synthetic_chain, _ECC_ON | _ALIAS_CHECK_DONE)
    parsed = verify_sev_snp_report(
        report,
        synthetic_chain["chain"],
        trusted_roots=[synthetic_chain["root"]],
        require_platform={"alias_check_complete", "ecc_enabled"},
        forbid_platform={"smt_enabled"},
    )
    assert parsed.measurement == b"\x11" * 48
