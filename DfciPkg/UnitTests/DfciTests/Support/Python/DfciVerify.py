# @file
#
# Verify a signed DFCI provisioning packet.
#
# Copyright (c) Microsoft Corporation.
# SPDX-License-Identifier: BSD-2-Clause-Patent

import argparse
import logging
import shutil
import ssl
import struct
import subprocess
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from edk2toollib.uefi.wincert import WinCertUefiGuid
from pyasn1.codec.der.decoder import decode
from pyasn1.codec.der.encoder import encode
from pyasn1.error import PyAsn1Error
from pyasn1_modules import rfc2315, rfc5280
from Data.CertProvisioningVariable import CertProvisioningApplyVariable


def certificate_pem(cert: bytes, label: str) -> str:
    try:
        _, trailing = decode(cert, asn1Spec=rfc5280.Certificate())
    except PyAsn1Error as exc:
        raise ValueError(f"{label} must be a DER-encoded X.509 certificate") from exc
    if trailing:
        raise ValueError(f"{label} contains trailing data")
    return ssl.DER_cert_to_PEM_cert(cert)


def detached_signature(signature: WinCertUefiGuid, label: str) -> bytes:
    raw = bytes(signature.CertData)
    try:
        wrapper, trailing = decode(raw, asn1Spec=rfc2315.ContentInfo())
    except PyAsn1Error:
        # SignTool emits raw SignedData; OpenSSL needs a ContentInfo wrapper.
        wrapper = rfc2315.ContentInfo()
        wrapper["contentType"] = rfc2315.signedData
        wrapper["content"] = raw
    else:
        if trailing or wrapper["contentType"] != rfc2315.signedData or not wrapper["content"].hasValue():
            raise ValueError(f"{label} is not PKCS#7 SignedData")
        raw = wrapper["content"].asOctets()

    try:
        signed_data, trailing = decode(raw, asn1Spec=rfc2315.SignedData())
    except PyAsn1Error as exc:
        raise ValueError(f"{label} is not PKCS#7 SignedData") from exc
    if trailing or signed_data["contentInfo"]["content"].hasValue() or not signed_data["signerInfos"]:
        raise ValueError(f"{label} must contain a detached signature")
    return encode(wrapper)


def verify_signature(openssl: str, directory: Path, signature: WinCertUefiGuid,
                     content: bytes, trust: str, label: str) -> None:
    signature_path = directory / "signature.der"
    content_path = directory / "content.bin"
    trust_path = directory / "trusted.pem"
    signature_path.write_bytes(detached_signature(signature, label))
    content_path.write_bytes(content)
    trust_path.write_text(trust, encoding="ascii")

    # Use only the supplied trust anchor and match firmware's chain verification flags.
    result = subprocess.run(
        [openssl, "cms", "-verify", "-binary", "-inform", "DER", "-in", str(signature_path),
         "-content", str(content_path), "-CAfile", str(trust_path), "-no-CApath", "-no-CAstore",
         "-partial_chain", "-no_check_time", "-purpose", "any"],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, errors="replace",
    )
    if result.returncode == 4:
        raise ValueError(f"{label} verification failed: {result.stderr.strip()}")
    if result.returncode:
        raise RuntimeError(f"OpenSSL exited with code {result.returncode}: {result.stderr.strip()}")
    logging.info("%s verified", label)


def verify_package(package_path: Path, cert_path: Path) -> None:
    trust = certificate_pem(cert_path.read_bytes(), "Signing certificate")
    data = package_path.read_bytes()
    with BytesIO(data) as stream:
        packet = CertProvisioningApplyVariable(stream)
        if stream.tell() != len(data):
            raise ValueError("Unexpected data after the package signature")
    if not isinstance(packet.Signature, WinCertUefiGuid):
        raise ValueError("Missing PKCS#7 package signature")

    openssl = shutil.which("openssl")
    if openssl is None:
        raise RuntimeError("OpenSSL 3 or newer must be on PATH")

    with TemporaryDirectory(prefix="dfci-verify-") as temp:
        directory = Path(temp)
        if packet.TrustedCert is not None:
            if not isinstance(packet.TestSignature, WinCertUefiGuid):
                raise ValueError("Missing PKCS#7 test signature")
            cert = bytes(packet.TrustedCert)
            verify_signature(openssl, directory, packet.TestSignature, cert,
                             certificate_pem(cert, "Provisioned certificate"), "Test signature")

        signed_data = bytearray(data[:-packet.Signature.Hdr_dwLength])
        # The generator writes the session ID after signing the package.
        session_offset = 14 if packet.HeaderVersion == packet.VERSION_V1 else 8
        struct.pack_into("<I", signed_data, session_offset, 0)
        verify_signature(openssl, directory, packet.Signature, bytes(signed_data), trust, "Package signature")


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify a signed DFCI provisioning packet")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show each verified signature")
    parser.add_argument("package", type=Path, help="Signed DFCI provisioning packet")
    parser.add_argument("signing_cert", type=Path, help="Trusted DER-encoded X.509 certificate")
    args = parser.parse_args()
    logging.basicConfig(format="%(message)s", level=logging.INFO if args.verbose else logging.WARNING)

    try:
        verify_package(args.package, args.signing_cert)
    except (ValueError, struct.error) as exc:
        logging.error("DFCI package rejected: %s", str(exc) or "invalid packet data")
        return 1
    except (OSError, RuntimeError) as exc:
        logging.error("Unable to verify DFCI package: %s", exc)
        return 2

    print("DFCI package verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
