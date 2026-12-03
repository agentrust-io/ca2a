"""Tests for Intel TDX quote parsing and offline appraisal.

The certificate-chain verification is exercised against the real Intel SGX Root
CA (tests/fixtures/tdx/intel_sgx_root_ca.pem). The multi-level signature path
(PCK -> QE report -> attestation key -> quote) is exercised end to end with a
synthetic self-consistent quote, because a genuine quote requires a TDX guest.
"""

from __future__ import annotations

import array
import hashlib
import os
import struct
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ca2a_runtime.errors import AttestationFailed, AttestationUnsupported
from ca2a_runtime.tee.tdx import (
    MRTD_OFFSET,
    QE_REPORT_DATA_OFFSET,
    SIGNED_LEN,
    TdxProvider,
    TdxQuote,
)
from ca2a_verify.sev_snp import verify_cert_chain
from ca2a_verify.tdx import verify_tdx_quote
from tests.unit.conftest import make_ec_cert

FIXTURE = Path(__file__).parent.parent / "fixtures" / "tdx" / "intel_sgx_root_ca.pem"


def _raw_p256(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)[1:]


def _sig_rs(key: ec.EllipticCurvePrivateKey, message: bytes) -> bytes:
    r, s = decode_dss_signature(key.sign(message, ec.ECDSA(SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def build_quote(mrtd: bytes, report_data: bytes, *, root_key, root_name="test-intel-root"):
    """Build a synthetic, self-consistent TDX v4 quote and its trusted root."""
    root = make_ec_cert(root_name, root_name, root_key, root_key)
    pck_key = ec.generate_private_key(ec.SECP256R1())
    pck = make_ec_cert("PCK", root_name, pck_key, root_key)
    att_key = ec.generate_private_key(ec.SECP256R1())
    att_raw = _raw_p256(att_key)

    header = struct.pack("<HHI", 4, 2, 0x81) + b"\x00" * 40  # 48 bytes
    td_report = bytearray(584)
    td_report[MRTD_OFFSET - 48 : MRTD_OFFSET - 48 + 48] = mrtd
    td_report[520 : 520 + 64] = report_data
    signed = header + bytes(td_report)

    quote_sig = _sig_rs(att_key, signed)

    qe_auth = b"qe-auth"
    qe_report = bytearray(384)
    binding = hashlib.sha256(att_raw + qe_auth).digest()
    qe_report[QE_REPORT_DATA_OFFSET : QE_REPORT_DATA_OFFSET + 32] = binding
    qe_report_sig = _sig_rs(pck_key, bytes(qe_report))

    pem = pck.public_bytes(Encoding.PEM) + root.public_bytes(Encoding.PEM)
    # Intel DCAP v4 nests the QE material under a type-6 certification-data header;
    # the type-5 PCK chain sits inside it. Emitting the flat shape here is what let
    # the six-byte-early parse pass CI while every genuine quote was rejected.
    cert_data = (
        bytes(qe_report)
        + qe_report_sig
        + struct.pack("<H", len(qe_auth))
        + qe_auth
        + struct.pack("<HI", 5, len(pem))
        + pem
    )
    sig = quote_sig + att_raw + struct.pack("<HI", 6, len(cert_data)) + cert_data
    quote = signed + struct.pack("<I", len(sig)) + sig
    return quote, root


@pytest.fixture
def quote_and_root():
    root_key = ec.generate_private_key(ec.SECP256R1())
    mrtd = b"\x11" * 48
    rd = b"\x22" * 64
    quote, root = build_quote(mrtd, rd, root_key=root_key)
    return {"quote": quote, "root": root, "mrtd": mrtd, "rd": rd}


def test_valid_quote_verifies(quote_and_root) -> None:
    q = verify_tdx_quote(
        quote_and_root["quote"],
        trusted_roots=[quote_and_root["root"]],
        expected_mrtd=quote_and_root["mrtd"],
        expected_report_data=quote_and_root["rd"],
    )
    assert q.measurement == quote_and_root["mrtd"]
    assert q.tee_type == 0x81


def test_tampered_mrtd_fails(quote_and_root) -> None:
    q = bytearray(quote_and_root["quote"])
    q[MRTD_OFFSET] ^= 0xFF  # flip an MRTD byte after signing -> quote sig breaks
    with pytest.raises(AttestationFailed):
        verify_tdx_quote(bytes(q), trusted_roots=[quote_and_root["root"]])


def test_wrong_expected_mrtd_fails(quote_and_root) -> None:
    with pytest.raises(AttestationFailed):
        verify_tdx_quote(
            quote_and_root["quote"],
            trusted_roots=[quote_and_root["root"]],
            expected_mrtd=b"\x99" * 48,
        )


def test_wrong_expected_report_data_fails(quote_and_root) -> None:
    with pytest.raises(AttestationFailed, match="report data does not match"):
        verify_tdx_quote(
            quote_and_root["quote"],
            trusted_roots=[quote_and_root["root"]],
            expected_report_data=b"\x99" * 64,
        )


def test_untrusted_root_fails(quote_and_root) -> None:
    stranger = make_ec_cert(
        "x", "x", ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    )
    with pytest.raises(AttestationFailed):
        verify_tdx_quote(quote_and_root["quote"], trusted_roots=[stranger])


def test_qe_report_tampered_fails(quote_and_root) -> None:
    # Corrupt the attestation-key binding in the QE report data.
    q = bytearray(quote_and_root["quote"])
    # Locate the QE report data: signed body + 4 + quote_sig(64) + att_key(64) + qe_report.
    base = SIGNED_LEN + 4 + 64 + 64
    q[base + QE_REPORT_DATA_OFFSET] ^= 0xFF
    with pytest.raises(AttestationFailed):
        verify_tdx_quote(bytes(q), trusted_roots=[quote_and_root["root"]])


def test_non_tdx_tee_type_rejected(quote_and_root) -> None:
    q = bytearray(quote_and_root["quote"])
    struct.pack_into("<I", q, 4, 0x00)  # tee_type = SGX, not TDX
    with pytest.raises(AttestationFailed):
        verify_tdx_quote(bytes(q), trusted_roots=[quote_and_root["root"]])


def test_short_quote_rejected() -> None:
    with pytest.raises(AttestationFailed):
        TdxQuote.parse(b"\x00" * 100)


def test_parse_rejects_non_v4_before_v4_layout_parsing() -> None:
    blob = bytearray(SIGNED_LEN + 4)
    struct.pack_into("<H", blob, 0, 3)
    with pytest.raises(AttestationFailed, match="unsupported TDX quote version"):
        TdxQuote.parse(bytes(blob))


def test_real_intel_root_accepted_and_stranger_rejected() -> None:
    intel_root = x509.load_pem_x509_certificates(FIXTURE.read_bytes())[0]
    # The genuine, self-signed Intel SGX Root CA is accepted as its own trust anchor.
    verify_cert_chain([intel_root], trusted_roots=[intel_root])
    stranger = make_ec_cert(
        "x", "x", ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    )
    with pytest.raises(AttestationFailed):
        verify_cert_chain([intel_root], trusted_roots=[stranger])


def test_provider_detect_and_attest() -> None:
    """No configfs-TSM in this environment, so the pair agrees on "cannot collect".

    The collector itself is exercised in test_snp_tdx_attest.py.
    """
    assert TdxProvider.detect() is False
    with pytest.raises(AttestationUnsupported):
        TdxProvider().attest("deadbeef", "nonce")


def test_flat_signature_layout_rejected(quote_and_root) -> None:
    """A quote without the type-6 QE wrapper is malformed, not silently misread.

    The flat shape is what the parser used to assume; genuine DCAP v4 quotes nest
    the QE material, so anything claiming the flat layout must fail closed.
    """
    off = 48 + 584 + 4 + 128  # header + TD report + sig_len + quote_sig + att_key
    flat = bytearray(quote_and_root["quote"])
    flat[off : off + 2] = struct.pack("<H", 5)  # PCK chain where the QE report belongs
    with pytest.raises(AttestationFailed, match="certification data type"):
        TdxQuote.parse(bytes(flat))


@pytest.mark.skipif(
    not os.environ.get("CA2A_TDX_QUOTE"),
    reason="set CA2A_TDX_QUOTE to a real DCAP v4 quote file to run the hardware test",
)
def test_real_tdx_quote_verifies_to_the_intel_root() -> None:
    """Full-chain appraisal of a genuine TDX quote (see docs/hardware-validation.md)."""
    from ca2a_verify.tdx import verify_tdx_quote

    intel_root = x509.load_pem_x509_certificates(FIXTURE.read_bytes())[0]
    quote_bytes = Path(os.environ["CA2A_TDX_QUOTE"]).read_bytes()
    quote = verify_tdx_quote(quote_bytes, trusted_roots=[intel_root])
    assert quote.version == 4
    assert quote.tee_type == 0x81
    assert len(quote.measurement) == 48
    assert quote.measurement != bytes(48)


def _truncated_quotes(quote: bytes) -> dict[str, bytes]:
    signed = 48 + 584
    sig = quote[signed + 4 :]
    head = quote[:signed]

    def with_sig(body: bytes) -> bytes:
        return head + struct.pack("<I", len(body)) + body

    qe = 128 + 6  # quote signature + attestation key, then the type-6 header
    cert_data = sig[qe:]
    return {
        # Signature length declared as zero: the old parser read the type-6
        # header past the end of the buffer.
        "empty-signature-section": with_sig(b""),
        # Declared section ends inside the type-6 header.
        "cut-in-outer-header": with_sig(sig[: qe - 2]),
        # Type-6 header claims more certification data than the section holds.
        "outer-length-overruns": with_sig(sig[: qe - 6] + struct.pack("<HI", 6, 65535) + cert_data),
        # QE auth length pushes the type-5 header past the certification data.
        "auth-length-overruns": with_sig(
            sig[:qe] + cert_data[: 384 + 64] + struct.pack("<H", 0xFFFF) + cert_data[384 + 64 + 2 :]
        ),
        # Bytes after the declared section are not read as signature data.
        "section-shorter-than-content": head + struct.pack("<I", 200) + sig,
    }


@pytest.mark.parametrize(
    "case",
    [
        "empty-signature-section",
        "cut-in-outer-header",
        "outer-length-overruns",
        "auth-length-overruns",
        "section-shorter-than-content",
    ],
)
def test_lying_lengths_fail_closed(quote_and_root, case: str) -> None:
    """Every length in the signature section comes from the unverified quote.

    Before the bounds checks, the first two cases raised struct.error out of
    TdxQuote.parse, past verify_tdx_quote's "raises AttestationFailed on any
    failure" contract.
    """
    blob = _truncated_quotes(quote_and_root["quote"])[case]
    with pytest.raises(AttestationFailed, match="truncated"):
        TdxQuote.parse(blob)
    with pytest.raises(AttestationFailed):
        verify_tdx_quote(blob, trusted_roots=[quote_and_root["root"]])


def test_trailing_padding_after_the_signature_section_is_ignored(quote_and_root) -> None:
    """Collected quotes arrive zero-padded; the GCP capture is 8000 bytes for 4935."""
    padded = quote_and_root["quote"] + bytes(3000)
    verify_tdx_quote(
        padded,
        trusted_roots=[quote_and_root["root"]],
        expected_mrtd=quote_and_root["mrtd"],
        expected_report_data=quote_and_root["rd"],
    )


def test_nonzero_trailing_bytes_or_nested_container_slack_rejected(
    quote_and_root, monkeypatch: pytest.MonkeyPatch
) -> None:
    quote: bytes = quote_and_root["quote"]
    with pytest.raises(AttestationFailed, match="non-zero trailing bytes"):
        TdxQuote.parse(quote + b"\x01")

    signed = 48 + 584
    sig = quote[signed + 4 :]
    head = quote[:signed]

    # Trailing byte inside sig after outer QE certification data
    sig_with_slack = sig + b"\x00"
    with pytest.raises(AttestationFailed, match="trailing bytes after QE certification data"):
        TdxQuote.parse(head + struct.pack("<I", len(sig_with_slack)) + sig_with_slack)

    # Trailing byte inside outer QE certification data after PCK chain
    qe = 128 + 6
    cert_data = sig[qe:] + b"\x00"
    new_sig = sig[:128] + struct.pack("<HI", 6, len(cert_data)) + cert_data
    with pytest.raises(AttestationFailed, match="trailing bytes after PCK certificate chain"):
        TdxQuote.parse(head + struct.pack("<I", len(new_sig)) + new_sig)

    # Empty PCK certificate chain returned by loader
    monkeypatch.setattr("ca2a_runtime.tee.tdx.x509.load_pem_x509_certificates", lambda _: [])
    with pytest.raises(AttestationFailed, match="PCK certificate chain is empty"):
        TdxQuote.parse(quote)


@pytest.mark.parametrize("bad_version", [3, 5, 0])
def test_verify_tdx_quote_rejects_non_v4_version(quote_and_root, bad_version: int) -> None:
    q = bytearray(quote_and_root["quote"])
    struct.pack_into("<H", q, 0, bad_version)
    with pytest.raises(AttestationFailed, match="unsupported TDX quote version"):
        verify_tdx_quote(bytes(q), trusted_roots=[quote_and_root["root"]])


@pytest.mark.parametrize(
    ("bad_mrtd", "bad_rd"),
    [
        (b"\x11" * 47, None),
        (b"\x11" * 49, None),
        ("not-bytes", None),
        (None, b"\x22" * 63),
        (None, b"\x22" * 65),
        (None, "not-bytes"),
    ],
)
def test_verify_tdx_quote_and_sev_snp_reject_malformed_expected_digests(
    quote_and_root, bad_mrtd, bad_rd
) -> None:
    from ca2a_verify.sev_snp import sev_snp_verifier, verify_sev_snp_report

    with pytest.raises(ValueError):
        verify_tdx_quote(
            quote_and_root["quote"],
            trusted_roots=[quote_and_root["root"]],
            expected_mrtd=bad_mrtd,
            expected_report_data=bad_rd,
        )
    with pytest.raises(ValueError):
        verify_sev_snp_report(
            b"\x00" * 1184,
            [],
            trusted_roots=[],
            expected_measurement=bad_mrtd,
            expected_report_data=bad_rd,
        )
    with pytest.raises(ValueError, match="reject_unrecognized_platform_bits"):
        verify_sev_snp_report(
            b"\x00" * 1184,
            [],
            trusted_roots=[],
            reject_unrecognized_platform_bits="yes",  # type: ignore[arg-type]
        )
    with pytest.raises(ValueError, match="reject_unrecognized_platform_bits"):
        sev_snp_verifier(
            trusted_roots=[],
            vcek_chain=[],
            expected_measurement=b"\x11" * 48,
            min_guest_svn=1,
            require_platform=set(),
            forbid_platform=set(),
            reject_unrecognized_platform_bits="yes",  # type: ignore[arg-type]
        )


def test_verify_tdx_quote_uses_memoryview_nbytes_not_element_count(quote_and_root) -> None:
    typed_mrtd = memoryview(array.array("I", [0x11111111] * 12))
    typed_report_data = memoryview(array.array("I", [0x22222222] * 16))
    verified = verify_tdx_quote(
        quote_and_root["quote"],
        trusted_roots=[quote_and_root["root"]],
        expected_mrtd=typed_mrtd,
        expected_report_data=typed_report_data,
    )
    assert verified.measurement == quote_and_root["mrtd"]
    assert verified.report_data == quote_and_root["rd"]

    oversized_mrtd = memoryview(array.array("I", [0] * 48))
    with pytest.raises(ValueError, match="expected_mrtd"):
        verify_tdx_quote(
            quote_and_root["quote"],
            trusted_roots=[quote_and_root["root"]],
            expected_mrtd=oversized_mrtd,
        )

    oversized_report_data = memoryview(array.array("I", [0] * 64))
    with pytest.raises(ValueError, match="expected_report_data"):
        verify_tdx_quote(
            quote_and_root["quote"],
            trusted_roots=[quote_and_root["root"]],
            expected_report_data=oversized_report_data,
        )
