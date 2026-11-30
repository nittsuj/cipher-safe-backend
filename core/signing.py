"""Sign and verify PDFs with a user's own RSA key and certificate.

Who does what (the assignment allows libraries only for key pairs, hashing,
encryption/decryption and reading/writing PDF files):

* **pyHanko** only *writes and reads the PDF file*: it appends an incremental
  update holding the signature field and a ``/Sig`` dictionary with a
  zero-filled ``/Contents`` placeholder and a ``/ByteRange``, and on
  verification it locates that dictionary. It never hashes, signs or
  validates anything here.
* **This module** does the signing and verification logic: it reads the
  ``/ByteRange`` itself, hashes the covered bytes (SHA-256), builds the signed
  attributes and the CMS ``SignedData`` (``asn1crypto`` is used only as a DER
  encoder/decoder), and on verification re-hashes the ranges, compares the
  ``messageDigest``, checks the RSA signature over the signed attributes, and
  matches the signer's certificate against the record owner's.
* **cryptography** performs the RSA PKCS#1 v1.5 operation itself (an allowed
  "encryption" primitive; it is constant-time and blinded, unlike Python's
  ``pow``).

The signature uses ``/SubFilter /adbe.pkcs7.detached`` (ISO 32000-1), so
readers such as Adobe Acrobat check it without Cipher Safe. Because the update
is appended, the original bytes stay unchanged.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from io import BytesIO

from asn1crypto import algos, cms, core
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.misc import PdfReadError
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign import fields
from pyhanko.sign.signers.cms_embedder import PdfCMSEmbedder, SigIOSetup, SigObjSetup
from pyhanko.sign.signers.pdf_byterange import SignatureObject

#: Name of the signature field Cipher Safe adds.
SIGNATURE_FIELD = "CipherSafe"

#: Reason shown in the reader's signature panel.
SIGNATURE_REASON = "Signed in Cipher Safe"

#: Bytes reserved for the DER CMS (one RSA-3072 signature + one certificate
#: is ~1.3 KB); the /Contents placeholder is twice this in hex.
CMS_RESERVED_BYTES = 8192

for _name in ("pyhanko", "pyhanko_certvalidator"):
    logging.getLogger(_name).setLevel(logging.CRITICAL)


class PdfSigningError(ValueError):
    """Base class: the bytes can't be signed. The message is safe to show."""


class NotAPdf(PdfSigningError):
    pass


class EncryptedPdf(PdfSigningError):
    pass


class AlreadySigned(PdfSigningError):
    pass


def is_pdf(data: bytes) -> bool:
    """A PDF starts with ``%PDF-`` (the content type alone can be wrong)."""

    return data[:5] == b"%PDF-"


def _open(data: bytes) -> IncrementalPdfFileWriter:
    if not is_pdf(data):
        raise NotAPdf("This file is not a PDF.")
    try:
        writer = IncrementalPdfFileWriter(BytesIO(data))
    except (PdfReadError, ValueError, KeyError) as exc:
        raise NotAPdf("This PDF could not be read.") from exc
    if writer.prev.encrypted:
        raise EncryptedPdf("This PDF is password-protected and can't be signed.")
    return writer


def _signature_dict(data: bytes):
    """The ``/V`` dictionary of our signature field, or ``None`` (PDF reading only)."""

    reader = PdfFileReader(BytesIO(data))
    if "/AcroForm" not in reader.root:
        return None
    form = reader.root["/AcroForm"].get_object()
    for ref in form.get("/Fields", generic.ArrayObject()).get_object():
        field = ref.get_object()
        if field.get("/FT") == "/Sig" and field.get("/T") == SIGNATURE_FIELD and "/V" in field:
            return field["/V"].get_object()
    return None


def has_cipher_safe_signature(data: bytes) -> bool:
    """Whether the PDF already carries a Cipher Safe signature."""

    try:
        return _signature_dict(data) is not None
    except (PdfReadError, ValueError, KeyError):
        return False


# ------------------------------------------------------------------ signing

_BYTE_RANGE = re.compile(rb"/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]")


def _covered_bytes(data: bytes, byte_range: tuple[int, int, int, int]) -> bytes:
    """The two signed slices of the file, i.e. everything except ``/Contents``."""

    start1, length1, start2, length2 = byte_range
    return data[start1 : start1 + length1] + data[start2 : start2 + length2]


def _signed_attributes(document_digest: bytes, signing_time: datetime) -> cms.CMSAttributes:
    """contentType + messageDigest + signingTime; asn1crypto emits the SET OF in DER order."""

    return cms.CMSAttributes(
        [
            cms.CMSAttribute({"type": "content_type", "values": ["data"]}),
            cms.CMSAttribute({"type": "message_digest", "values": [document_digest]}),
            cms.CMSAttribute({"type": "signing_time", "values": [cms.Time({"utc_time": core.UTCTime(signing_time)})]}),
        ]
    )


def _build_cms(
    document_digest: bytes, private_key: rsa.RSAPrivateKey, certificate: x509.Certificate, signing_time: datetime
) -> cms.ContentInfo:
    """Detached CMS SignedData over the document digest (RFC 5652)."""

    attributes = _signed_attributes(document_digest, signing_time)
    # RFC 5652 §5.4: the signature covers the attributes DER-encoded as a SET OF (tag 0x31).
    signature = private_key.sign(attributes.dump(), padding.PKCS1v15(), hashes.SHA256())
    cert = asn1_x509.Certificate.load(certificate.public_bytes(serialization.Encoding.DER))
    sha256 = algos.DigestAlgorithm({"algorithm": "sha256"})
    signer_info = cms.SignerInfo(
        {
            "version": "v1",
            "sid": cms.SignerIdentifier(
                {"issuer_and_serial_number": {"issuer": cert.issuer, "serial_number": cert.serial_number}}
            ),
            "digest_algorithm": sha256,
            "signed_attrs": attributes,  # re-tagged [0] IMPLICIT on output
            "signature_algorithm": algos.SignedDigestAlgorithm({"algorithm": "rsassa_pkcs1v15"}),
            "signature": signature,
        }
    )
    signed_data = cms.SignedData(
        {
            "version": "v1",
            "digest_algorithms": [sha256],
            "encap_content_info": {"content_type": "data"},  # detached: no content
            "certificates": [cert],
            "signer_infos": [signer_info],
        }
    )
    return cms.ContentInfo({"content_type": "signed_data", "content": signed_data})


def sign_pdf(
    data: bytes, private_key: rsa.RSAPrivateKey, certificate: x509.Certificate, signer_name: str
) -> tuple[bytes, float]:
    """Sign ``data`` and return ``(signed_bytes, sign_ms)``.

    Raises :class:`NotAPdf`, :class:`EncryptedPdf` or :class:`AlreadySigned`.
    The original bytes are a prefix of the result.
    """

    writer = _open(data)
    if has_cipher_safe_signature(data):
        raise AlreadySigned("This PDF is already signed in Cipher Safe.")
    started = time.perf_counter()
    signing_time = datetime.now(timezone.utc).replace(microsecond=0)

    # PDF writing (pyHanko): field + /Sig dictionary with a zero-filled placeholder.
    embedder = PdfCMSEmbedder(new_field_spec=fields.SigFieldSpec(sig_field_name=SIGNATURE_FIELD))
    steps = embedder.write_cms(field_name=SIGNATURE_FIELD, writer=writer)
    next(steps)
    steps.send(
        SigObjSetup(
            sig_placeholder=SignatureObject(
                timestamp=signing_time,
                subfilter=fields.SigSeedSubFilter.ADOBE_PKCS7_DETACHED,
                name=signer_name,
                reason=SIGNATURE_REASON,
                bytes_reserved=CMS_RESERVED_BYTES,
            )
        )
    )
    _, output = steps.send(SigIOSetup(md_algorithm="sha256", in_place=False, output=BytesIO()))

    # Our logic: read the /ByteRange that was written, hash what it covers, sign.
    placeholder = output.getvalue()
    byte_range = tuple(int(n) for n in _BYTE_RANGE.findall(placeholder)[-1])
    document_digest = hashlib.sha256(_covered_bytes(placeholder, byte_range)).digest()
    steps.send(_build_cms(document_digest, private_key, certificate, signing_time))

    sign_ms = (time.perf_counter() - started) * 1000
    return output.getvalue(), round(sign_ms, 3)


# ------------------------------------------------------------ verification


@dataclass(frozen=True)
class VerificationResult:
    """What checking a PDF's Cipher Safe signature found.

    ``status`` sums it up: ``valid``, ``modified`` (content changed or added
    after signing), ``unknown_signer`` (intact, but not the owner's
    certificate), ``invalid`` (unreadable or bad signature) or ``unsigned``.
    """

    status: str
    signed: bool
    intact: bool = False
    valid: bool = False
    signer_common_name: str | None = None
    signer_fingerprint: str | None = None
    signer_matches_owner: bool = False
    coverage: str | None = None
    modified_after_signing: bool = False
    verify_ms: float = 0.0

    def as_dict(self) -> dict:
        return {
            "status": self.status,
            "signed": self.signed,
            "intact": self.intact,
            "valid": self.valid,
            "signer": (
                {"common_name": self.signer_common_name, "fingerprint": self.signer_fingerprint}
                if self.signed
                else None
            ),
            "signer_matches_owner": self.signer_matches_owner,
            "coverage": self.coverage,
            "modified_after_signing": self.modified_after_signing,
            "verify_ms": self.verify_ms,
        }


def _fingerprint(der: bytes) -> str:
    """SHA-256 of a DER certificate as ``AB:CD:...`` (same as ``certificate_fingerprint``)."""

    return ":".join(f"{byte:02X}" for byte in hashlib.sha256(der).digest())


class _Invalid(Exception):
    """The signature dictionary or CMS is malformed (reported as ``invalid``)."""


def _check_byte_range(data: bytes, byte_range, contents: bytes) -> str:
    """Validate the ``/ByteRange`` layout and return its coverage.

    It must start at byte 0 and leave out exactly ``<hex>`` of ``/Contents``.
    ``ENTIRE_FILE`` means it reaches the end of the file; ``ENTIRE_REVISION``
    means bytes were appended afterwards (an incremental update after signing).
    """

    start1, length1, start2, length2 = (int(n) for n in byte_range)
    if start1 != 0 or length1 <= 0 or start2 <= length1 or length2 < 0 or start2 + length2 > len(data):
        raise _Invalid("byte range out of bounds")
    gap = data[length1:start2]
    if not (gap.startswith(b"<") and gap.endswith(b">")):
        raise _Invalid("byte range does not exclude exactly /Contents")
    try:
        gap_bytes = bytes.fromhex(gap[1:-1].decode("ascii"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise _Invalid("/Contents is not hex") from exc
    if gap_bytes.rstrip(b"\x00") != contents.rstrip(b"\x00"):
        raise _Invalid("/Contents differs from the excluded bytes")
    return "ENTIRE_FILE" if start2 + length2 == len(data) else "ENTIRE_REVISION"


def _attribute(attributes: cms.CMSAttributes, name: str):
    values = [a["values"] for a in attributes if a["type"].native == name]
    if len(values) != 1 or len(values[0]) != 1:
        raise _Invalid(f"expected exactly one {name}")
    return values[0][0]


def _check_cms(document_digest: bytes, contents: bytes):
    """Check the CMS against the document digest; return ``(intact, valid, certificate)``."""

    try:
        content_info = cms.ContentInfo.load(contents.rstrip(b"\x00"))
        if content_info["content_type"].native != "signed_data":
            raise _Invalid("not SignedData")
        signed_data = content_info["content"]
        [signer_info] = signed_data["signer_infos"]
        if signer_info["digest_algorithm"]["algorithm"].native != "sha256":
            raise _Invalid("unsupported digest algorithm")
        attributes = signer_info["signed_attrs"]
        if _attribute(attributes, "content_type").native != "data":
            raise _Invalid("contentType is not data")
        message_digest = _attribute(attributes, "message_digest").native
        sid = signer_info["sid"].chosen
        certificate = next(
            c.chosen
            for c in signed_data["certificates"]
            if c.name == "certificate"
            and c.chosen.issuer == sid["issuer"]
            and c.chosen.serial_number == sid["serial_number"].native
        )
    except (_Invalid, StopIteration, ValueError, KeyError, TypeError) as exc:
        raise _Invalid("malformed CMS") from exc

    intact = hmac.compare_digest(message_digest, document_digest)
    public_key = x509.load_der_x509_certificate(certificate.dump()).public_key()
    try:
        # RFC 5652 §5.4: verify over the attributes re-tagged as a SET OF (0x31), not [0].
        public_key.verify(
            signer_info["signature"].native, attributes.untag().dump(), padding.PKCS1v15(), hashes.SHA256()
        )
        valid = True
    except (InvalidSignature, TypeError, ValueError):
        valid = False
    return intact, valid, certificate


def verify_pdf(data: bytes, owner_certificates: list[x509.Certificate]) -> VerificationResult:
    """Check the Cipher Safe signature in ``data``.

    The only trusted certificates are the owner's own (self-signed, so no
    public CA is involved): a valid signature by anyone else is reported as
    ``unknown_signer``. Raises :class:`NotAPdf` for bytes that aren't a PDF.
    """

    if not is_pdf(data):
        raise NotAPdf("This file is not a PDF.")
    started = time.perf_counter()
    try:
        sig = _signature_dict(data)
    except (PdfReadError, ValueError, KeyError) as exc:
        raise NotAPdf("This PDF could not be read.") from exc
    if sig is None:
        return VerificationResult(status="unsigned", signed=False)

    def elapsed() -> float:
        return round((time.perf_counter() - started) * 1000, 3)

    try:
        contents = bytes(sig["/Contents"])
        byte_range = tuple(int(n) for n in sig["/ByteRange"])
        if len(byte_range) != 4:
            raise _Invalid("byte range needs four numbers")
        coverage = _check_byte_range(data, byte_range, contents)
        document_digest = hashlib.sha256(_covered_bytes(data, byte_range)).digest()
        intact, valid, certificate = _check_cms(document_digest, contents)
    except (_Invalid, KeyError, TypeError, ValueError):
        return VerificationResult(status="invalid", signed=True, verify_ms=elapsed())

    owner_fingerprints = {_fingerprint(c.public_bytes(serialization.Encoding.DER)) for c in owner_certificates}
    signer_fingerprint = _fingerprint(certificate.dump())
    matches_owner = signer_fingerprint in owner_fingerprints
    modified_after = coverage != "ENTIRE_FILE"
    if not intact or (valid and modified_after):
        summary = "modified"
    elif not valid:
        summary = "invalid"
    elif not matches_owner:
        summary = "unknown_signer"
    else:
        summary = "valid"
    return VerificationResult(
        status=summary,
        signed=True,
        intact=intact,
        valid=valid,
        signer_common_name=certificate.subject.native.get("common_name"),
        signer_fingerprint=signer_fingerprint,
        signer_matches_owner=matches_owner,
        coverage=coverage,
        modified_after_signing=modified_after,
        verify_ms=elapsed(),
    )
