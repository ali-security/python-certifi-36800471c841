import hashlib
import os
import re
import ssl
import unittest

import certifi

# e-Tugra root certificates distrusted by Mozilla after the e-Tugra
# security incident (CVE-2023-37920), keyed by SHA-256 fingerprint.
DISTRUSTED_E_TUGRA_ROOTS = {
    "b0bfd52bb0d7d9bd92bf5d4dc13da255c02c542f378365ea893911f55e55f23c":
        "E-Tugra Certification Authority",
    "ef66b0b10a3cdb9f2e3648c76bd2af18ead2bfe6f117655e28c4060da1a3f4c2":
        "E-Tugra Global Root CA RSA v3",
    "873f4685fa7f563625252e6d36bcd7f16fc24951f264e47e1b954f4908cdca13":
        "E-Tugra Global Root CA ECC v3",
}

# GLOBALTRUST 2020 root removed by Mozilla after e-commerce monitoring GmbH
# failed to address compliance concerns (CVE-2024-39689).
GLOBALTRUST_2020_SHA256 = (
    "9a296a5182d1d451a2e37f439b74daafa267523329f90f9a0d2007c334e23c9a"
)

# emSign ECC Root CA - G3 removed from the bundle (CVE-2026-144304).
EMSIGN_ECC_ROOT_CA_G3_SHA256 = (
    "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b"
)

# Other eMudhra emSign roots that stay trusted.
RETAINED_EMSIGN_ROOTS = {
    "40f6af0346a99aa1cd1d555a4e9cce62c7f9634603ee406615833dc8c8d00367":
        "emSign Root CA - G1",
    "125609aa301da0a249b97a8239cb6a34216f44dcac9f3954b14292f2e8c8608f":
        "emSign Root CA - C1",
    "bc4d809b15189d78db3e1d8cf4f9726a795da1643ca5f1358e1ddb0edc0d7eb3":
        "emSign ECC Root CA - C3",
}

ISRG_ROOT_X1_SHA256 = (
    "96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6"
)

_PEM_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.DOTALL
)


def _bundle_sha256_fingerprints():
    return {
        hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
        for pem in _PEM_RE.findall(certifi.contents())
    }


class TestCertifi(unittest.TestCase):
    def test_cabundle_exists(self) -> None:
        assert os.path.exists(certifi.where())

    def test_read_contents(self) -> None:
        content = certifi.contents()
        assert "-----BEGIN CERTIFICATE-----" in content

    def test_py_typed_exists(self) -> None:
        assert os.path.exists(
            os.path.join(os.path.dirname(certifi.__file__), 'py.typed')
        )

    def test_e_tugra_roots_not_in_bundle(self) -> None:
        fingerprints = _bundle_sha256_fingerprints()
        # Sanity check: fingerprinting works on a root that must stay trusted.
        assert ISRG_ROOT_X1_SHA256 in fingerprints
        trusted = sorted(
            name
            for fingerprint, name in DISTRUSTED_E_TUGRA_ROOTS.items()
            if fingerprint in fingerprints
        )
        assert trusted == [], trusted

    def test_e_tugra_not_trusted_by_ssl_context(self) -> None:
        context = ssl.create_default_context(cafile=certifi.where())
        trusted_cas = context.get_ca_certs(binary_form=True)
        assert trusted_cas
        fingerprints = {
            hashlib.sha256(der).hexdigest() for der in trusted_cas
        }
        assert ISRG_ROOT_X1_SHA256 in fingerprints
        trusted = sorted(
            name
            for fingerprint, name in DISTRUSTED_E_TUGRA_ROOTS.items()
            if fingerprint in fingerprints
        )
        assert trusted == [], trusted

    def test_e_tugra_not_in_bundle_text(self) -> None:
        content = certifi.contents()
        assert "E-Tugra" not in content
        assert "E-Tu\\u011fra" not in content

    def test_globaltrust_2020_not_in_bundle(self) -> None:
        fingerprints = _bundle_sha256_fingerprints()
        # Sanity check: fingerprinting works on a root that must stay trusted.
        assert ISRG_ROOT_X1_SHA256 in fingerprints
        assert GLOBALTRUST_2020_SHA256 not in fingerprints

    def test_globaltrust_2020_not_trusted_by_ssl_context(self) -> None:
        context = ssl.create_default_context(cafile=certifi.where())
        trusted_cas = context.get_ca_certs(binary_form=True)
        assert trusted_cas
        fingerprints = {
            hashlib.sha256(der).hexdigest() for der in trusted_cas
        }
        assert ISRG_ROOT_X1_SHA256 in fingerprints
        assert GLOBALTRUST_2020_SHA256 not in fingerprints

    def test_globaltrust_2020_not_in_bundle_text(self) -> None:
        content = certifi.contents()
        assert "GLOBALTRUST 2020" not in content
        assert "e-commerce monitoring GmbH" not in content

    def test_emsign_ecc_root_ca_g3_not_in_bundle(self) -> None:
        fingerprints = _bundle_sha256_fingerprints()
        # Sanity check: fingerprinting works on a root that must stay trusted.
        assert ISRG_ROOT_X1_SHA256 in fingerprints
        assert EMSIGN_ECC_ROOT_CA_G3_SHA256 not in fingerprints

    def test_emsign_ecc_root_ca_g3_not_trusted_by_ssl_context(self) -> None:
        context = ssl.create_default_context(cafile=certifi.where())
        trusted_cas = context.get_ca_certs(binary_form=True)
        assert trusted_cas
        fingerprints = {
            hashlib.sha256(der).hexdigest() for der in trusted_cas
        }
        assert ISRG_ROOT_X1_SHA256 in fingerprints
        assert EMSIGN_ECC_ROOT_CA_G3_SHA256 not in fingerprints

    def test_emsign_ecc_root_ca_g3_not_in_bundle_text(self) -> None:
        content = certifi.contents()
        assert "emSign ECC Root CA - G3" not in content

    def test_other_emsign_roots_still_in_bundle(self) -> None:
        fingerprints = _bundle_sha256_fingerprints()
        missing = sorted(
            name
            for fingerprint, name in RETAINED_EMSIGN_ROOTS.items()
            if fingerprint not in fingerprints
        )
        assert missing == [], missing
