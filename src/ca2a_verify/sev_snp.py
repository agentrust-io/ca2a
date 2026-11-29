"""Offline appraisal of an AMD SEV-SNP attestation report.

Appraisal has three parts, all fail-closed:

1. Certificate chain: the VCEK is verified up to a trusted AMD root (ARK) via
   ARK (self-signed) -> ASK -> VCEK. The chain-verification path is exercised
   against the real AMD root chain in the test suite.
2. Report signature: the ECDSA-P384 report signature is verified against the
   VCEK public key over the report body.
3. Binding: the launch measurement and the report data (which carries the
   runtime key and nonce) are checked against expected values.

Any missing or mismatched step raises AttestationFailed. The verifier needs no
hardware.
"""

from __future__ import annotations

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.hashes import SHA384

from ca2a_runtime.attestation import Verifier
from ca2a_runtime.errors import AttestationFailed
from ca2a_runtime.tee.base import AttestationReport
from ca2a_runtime.tee.sev_snp import (
    SEV_GUEST_DEVICE,
    SIG_ALGO_ECDSA_P384_SHA384,
    SevSnpReport,
    snp_report_data,
)

__all__ = ["SEV_GUEST_DEVICE", "verify_cert_chain", "verify_sev_snp_report", "sev_snp_verifier"]


def _normalize_expected_bytes(
    value: bytes | bytearray | memoryview, *, field: str, size: int, label: str
) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise ValueError(f"{field} must be a {size}-byte {label}")
    normalized = value.tobytes() if isinstance(value, memoryview) else bytes(value)
    if len(normalized) != size:
        raise ValueError(f"{field} must be a {size}-byte {label}")
    return normalized


def verify_cert_chain(chain: list[x509.Certificate], trusted_roots: list[x509.Certificate]) -> None:
    """Verify a leaf-to-root certificate chain against a set of trusted roots.

    ``chain`` is ordered leaf first (VCEK), root last (ARK). Delegates to
    agent-manifest's shared, algorithm-agnostic cert-chain verifier (one
    implementation across the org, consumed via PyPI) and re-raises its failure
    as AttestationFailed to preserve ca2a's error contract. Used for the SEV-SNP
    VCEK chain, the TDX PCK chain, and the TPM AK chain alike. Raises
    AttestationFailed on any failure.
    """
    from agent_manifest import CertChainError
    from agent_manifest import verify_cert_chain as _shared_verify_cert_chain

    try:
        _shared_verify_cert_chain(chain, trusted_roots)
    except CertChainError as exc:
        raise AttestationFailed("certificate chain verification failed", detail=str(exc)) from exc


def verify_sev_snp_report(
    report_bytes: bytes,
    vcek_chain: list[x509.Certificate],
    *,
    trusted_roots: list[x509.Certificate],
    expected_measurement: bytes | None = None,
    expected_report_data: bytes | None = None,
    require_platform: set[str] | None = None,
    forbid_platform: set[str] | None = None,
    reject_unrecognized_platform_bits: bool = False,
) -> SevSnpReport:
    """Appraise a SEV-SNP report offline. Raises AttestationFailed on any failure.

    ``vcek_chain`` is ordered leaf (VCEK) first, root (ARK) last.

    The four checks below (signature algorithm, certificate chain, report
    signature, measurement binding) establish that a report is authentic and
    which workload it describes. **They do not ask what kind of machine it came
    from.** A report from a host with SMT enabled and the firmware DRAM alias
    check never completed verifies exactly as cleanly as one from a host with
    neither condition.

    ``require_platform`` names PLATFORM_INFO fields that MUST be true and
    ``forbid_platform`` names fields that MUST be false. **The direction lives in
    the argument name, never in the field name**, so ``forbid_platform={"smt_enabled"}``
    cannot be misread as demanding SMT. Field names come from
    ``agent_manifest.PLATFORM_INFO_BITS``. Both default to ``None``, which
    appraises nothing and leaves prior behaviour unchanged.
    """
    normalized_measurement = (
        _normalize_expected_bytes(
            expected_measurement,
            field="expected_measurement",
            size=48,
            label="SNP measurement",
        )
        if expected_measurement is not None
        else None
    )
    normalized_report_data = (
        _normalize_expected_bytes(
            expected_report_data,
            field="expected_report_data",
            size=64,
            label="SNP report_data value",
        )
        if expected_report_data is not None
        else None
    )
    if not isinstance(reject_unrecognized_platform_bits, bool):
        raise ValueError("reject_unrecognized_platform_bits must be a boolean")
    report = SevSnpReport.parse(report_bytes)

    if report.signature_algo != SIG_ALGO_ECDSA_P384_SHA384:
        raise AttestationFailed(
            "unsupported report signature algorithm",
            detail=f"algo={report.signature_algo}, expected {SIG_ALGO_ECDSA_P384_SHA384}",
        )

    verify_cert_chain(vcek_chain, trusted_roots)

    vcek_key = vcek_chain[0].public_key()
    if not isinstance(vcek_key, ec.EllipticCurvePublicKey):
        raise AttestationFailed("VCEK does not carry an elliptic-curve public key")

    r, s = report.signature_rs
    der_sig = encode_dss_signature(r, s)
    try:
        vcek_key.verify(der_sig, report.signed_body, ec.ECDSA(SHA384()))
    except InvalidSignature as exc:
        raise AttestationFailed("SEV-SNP report signature failed to verify") from exc

    if normalized_measurement is not None and report.measurement != normalized_measurement:
        raise AttestationFailed(
            "measurement does not match the expected value",
            detail=f"got {report.measurement.hex()}",
        )
    if normalized_report_data is not None and report.report_data != normalized_report_data:
        raise AttestationFailed("report data does not match the expected binding")

    if require_platform or forbid_platform or reject_unrecognized_platform_bits:
        from agent_manifest import appraise_platform_info, parse_platform_info

        info = parse_platform_info(report.platform_info)
        try:
            appraise_platform_info(
                info,
                require=require_platform,
                forbid=forbid_platform,
                reject_unrecognized_bits=reject_unrecognized_platform_bits,
            )
        except Exception as exc:
            raise AttestationFailed(
                "platform state does not satisfy the configured policy",
                detail=f"platform_info=0x{report.platform_info:016x}: {exc}",
            ) from exc

    return report


def sev_snp_verifier(
    *,
    trusted_roots: list[x509.Certificate],
    vcek_chain: list[x509.Certificate],
    expected_measurement: bytes,
    min_guest_svn: int,
    require_platform: set[str],
    forbid_platform: set[str],
    reject_unrecognized_platform_bits: bool = True,
) -> Verifier:
    """Build a channel verifier with explicit workload and platform requirements.

    The VCEK chain is provisioned by the relying party for the target host. This
    wrapper does not fetch endorsement collateral or establish its revocation
    status. Empty platform sets explicitly opt out of those checks. This
    non-paravisor confidentiality profile always rejects POLICY.DEBUG and
    nonzero VMPL. GUEST_SVN is a guest-owner version floor, not firmware TCB.
    """
    if not isinstance(expected_measurement, (bytes, bytearray, memoryview)):
        raise ValueError("expected_measurement must be a 48-byte SNP measurement")
    expected_measurement = (
        expected_measurement.tobytes()
        if isinstance(expected_measurement, memoryview)
        else bytes(expected_measurement)
    )
    if len(expected_measurement) != 48:
        raise ValueError("expected_measurement must be a 48-byte SNP measurement")
    if type(min_guest_svn) is not int or not 0 <= min_guest_svn <= 0xFFFFFFFF:
        raise ValueError("min_guest_svn must be an unsigned 32-bit integer")
    if not isinstance(reject_unrecognized_platform_bits, bool):
        raise ValueError("reject_unrecognized_platform_bits must be a boolean")
    roots, chain = list(trusted_roots), list(vcek_chain)
    if not roots:
        raise ValueError("trusted_roots must be a non-empty certificate list")
    if not chain:
        raise ValueError("vcek_chain must be a non-empty certificate list")
    required, forbidden = set(require_platform), set(forbid_platform)

    def verify(report: AttestationReport, nonce: str) -> str:
        if report.platform != "sev-snp" or report.raw_evidence is None:
            raise AttestationFailed("SEV-SNP channel verification requires signed SNP evidence")
        if report.nonce != nonce:
            raise AttestationFailed("report nonce does not match the expected nonce")
        verified = verify_sev_snp_report(
            report.raw_evidence,
            chain,
            trusted_roots=roots,
            expected_measurement=expected_measurement,
            # role selects the binding prefix, so relabelling an offer's role fails.
            expected_report_data=snp_report_data(report.public_key, nonce, role=report.role),
            require_platform=required,
            forbid_platform=forbidden,
            reject_unrecognized_platform_bits=reject_unrecognized_platform_bits,
        )
        # AMD 56860, Guest Policy: DEBUG is bit 19. These fields are appraised
        # only after the report signature, chain, workload and binding verify.
        if verified.policy & (1 << 19):
            raise AttestationFailed("debug-enabled SNP guests are forbidden")
        if verified.vmpl != 0:
            raise AttestationFailed("SNP channel verification requires VMPL0")
        if verified.guest_svn < min_guest_svn:
            raise AttestationFailed("SNP guest SVN is below the configured minimum")
        return f"sha384:{verified.measurement.hex()}"

    return verify
