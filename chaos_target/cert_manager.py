"""Test-Only Self-Signed X.509 Certificate Manager for SSL Chaos Scenarios.

Generates ephemeral local CA and leaf certificates for controlled test websites
(valid, almost-expired, and expired). Private keys are kept strictly inside the
configured gitignored certificate directory and never committed to source control.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import ipaddress
import logging
from pathlib import Path
from typing import Literal

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

import config

logger = logging.getLogger("aiops.chaos_target.certs")

CertMode = Literal["valid", "almost_expired", "expired"]


@dataclass
class CertificateMetadata:
    """Non-secret metadata describing an active test TLS certificate."""

    mode: str
    common_name: str
    not_before: str
    not_after: str
    days_remaining: int
    serial_number: str
    cert_path: str
    key_path: str
    ca_cert_path: str

    def to_dict(self) -> dict[str, str | int]:
        """Serialize metadata safely without exposing private key material."""
        return {
            "mode": self.mode,
            "common_name": self.common_name,
            "not_before": self.not_before,
            "not_after": self.not_after,
            "days_remaining": self.days_remaining,
            "serial_number": self.serial_number,
            "cert_path": self.cert_path,
            "ca_cert_path": self.ca_cert_path,
        }


class TestCertificateManager:
    """Generates and swaps test-only certificates for the chaos test website."""

    __test__ = False

    def __init__(
        self,
        cert_dir: Path | str | None = None,
        common_name: str = "chaos-target",
        extra_sans: tuple[str, ...] = ("localhost", "chaos-target-proxy"),
    ) -> None:
        self.cert_dir = Path(cert_dir) if cert_dir else config.CHAOS_TLS_DIR
        self.cert_dir.mkdir(parents=True, exist_ok=True)
        self.common_name = common_name
        self.extra_sans = extra_sans

        self.ca_key_path = self.cert_dir / "test_ca.key"
        self.ca_cert_path = self.cert_dir / "test_ca.crt"
        self.leaf_key_path = self.cert_dir / "chaos_target.key"
        self.leaf_cert_path = self.cert_dir / "chaos_target.crt"
        self.current_metadata: CertificateMetadata | None = None

    def _ensure_ca(self) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
        """Load or generate a local test-only Certificate Authority."""
        if self.ca_key_path.exists() and self.ca_cert_path.exists():
            ca_key = serialization.load_pem_private_key(
                self.ca_key_path.read_bytes(), password=None
            )
            ca_cert = x509.load_pem_x509_certificate(self.ca_cert_path.read_bytes())
            return ca_key, ca_cert

        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "AIOps Chaos Test CA"),
                x509.NameAttribute(NameOID.COMMON_NAME, "AIOps-Chaos-Local-Root-CA"),
            ]
        )
        now = datetime.now(timezone.utc)
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=365))
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(ca_key, hashes.SHA256())
        )

        self.ca_key_path.write_bytes(
            ca_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        self.ca_cert_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
        logger.info("Generated local chaos test CA at %s", self.ca_cert_path)
        return ca_key, ca_cert

    def issue_certificate(
        self,
        mode: CertMode = "valid",
        days_until_expiry: int | None = None,
        self_signed: bool = False,
    ) -> CertificateMetadata:
        """Issue and persist a test certificate matching the requested scenario.

        Args:
            mode: 'valid' (~90d), 'almost_expired' (~5d default), or 'expired' (-5d default).
            days_until_expiry: Explicit override for validity delta in days.
            self_signed: If True, sign leaf directly without local test CA.
        """
        now = datetime.now(timezone.utc)
        if days_until_expiry is not None:
            not_after = now + timedelta(days=days_until_expiry)
            not_before = min(now - timedelta(days=1), not_after - timedelta(days=30))
        elif mode == "expired":
            not_before = now - timedelta(days=60)
            not_after = now - timedelta(days=5)
        elif mode == "almost_expired":
            not_before = now - timedelta(days=60)
            not_after = now + timedelta(days=5)
        else:
            mode = "valid"
            not_before = now - timedelta(days=1)
            not_after = now + timedelta(days=90)

        leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "AIOps Chaos Target"),
                x509.NameAttribute(NameOID.COMMON_NAME, self.common_name),
            ]
        )

        san_entries: list[x509.GeneralName] = []
        all_names = [self.common_name, *self.extra_sans]
        seen: set[str] = set()
        for host in all_names:
            clean = host.strip()
            if not clean or clean in seen:
                continue
            seen.add(clean)
            try:
                ip_obj = ipaddress.ip_address(clean)
                san_entries.append(x509.IPAddress(ip_obj))
            except ValueError:
                san_entries.append(x509.DNSName(clean))

        if self_signed:
            issuer_name = subject
            signing_key = leaf_key
            ca_path_str = ""
        else:
            ca_key, ca_cert = self._ensure_ca()
            issuer_name = ca_cert.subject
            signing_key = ca_key
            ca_path_str = str(self.ca_cert_path)

        serial = x509.random_serial_number()
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer_name)
            .public_key(leaf_key.public_key())
            .serial_number(serial)
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(
                x509.SubjectAlternativeName(san_entries),
                critical=False,
            )
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                critical=False,
            )
            .sign(signing_key, hashes.SHA256())
        )

        self.leaf_key_path.write_bytes(
            leaf_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        self.leaf_cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

        days_rem = int((not_after - now).total_seconds() // 86400)
        meta = CertificateMetadata(
            mode=mode,
            common_name=self.common_name,
            not_before=not_before.isoformat(),
            not_after=not_after.isoformat(),
            days_remaining=days_rem,
            serial_number=str(serial),
            cert_path=str(self.leaf_cert_path),
            key_path=str(self.leaf_key_path),
            ca_cert_path=ca_path_str,
        )
        self.current_metadata = meta
        logger.info(
            "Issued test certificate mode='%s' not_after=%s days_remaining=%d",
            mode,
            meta.not_after,
            days_rem,
        )
        return meta
