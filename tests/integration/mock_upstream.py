#!/usr/bin/env python3
"""
mock_upstream.py - a fake api.chutes.ai / llm.chutes.ai + Intel PCS + NVIDIA NRAS
for integration tests.

Implements the server side of the E2EE protocol AND full cryptographic hardware
attestation collateral with an INDEPENDENT implementation:
  - kyber-py for FIPS 203 ML-KEM-768
  - `cryptography` for HKDF-SHA256, ChaCha20-Poly1305, X.509 v3 PKI & CRLs,
    ECDSA-P256 Intel DCAP v4 TDX quotes & PCS collateral, RSA-2048 responder
    signatures, and ECDSA-P384 NVIDIA GPU Device Identity + NRAS EAT JWTs.
  - Pinned reproducible-build (MRTD, RTMR0..3) measurements loaded directly
    from conf/tdx_measurements.json so proxy containers run with their locked
    production measurement defaults unmodified.

Endpoints
  GET  /v1/models
  GET  /e2e/instances/{chute_id}
  POST /e2e/invoke
  GET  /chutes/{chute_id}/evidence?nonce=<hex>
  GET  /instances/{instance_id}/evidence?nonce=<hex>
  GET  /instances/{instance_id}/attestation?nonce=<hex>
  GET  /sgx/certification/v4/rootcacrl
  GET  /sgx/certification/v4/pckcrl
  GET  /tdx/certification/v4/tcb
  GET  /tdx/certification/v4/qe/identity
  GET  /.well-known/jwks.json
  POST /v4/attest/gpu  (and /v3/attest/gpu)
  GET  /_mock/trust            test root CAs & NRAS intermediate SHA-256 pin
  GET  /_mock/stats            counters for assertions
  POST /_mock/reset
  POST /_mock/config           {"down": [...], "reject_next_nonce": bool,
                                "attest_all_bad": bool,
                                "attest_forge_quote_sig": bool,
                                "attest_unpinned_mrtd": bool,
                                "attest_bad_gpu": bool}

Run:  python3 tests/integration/mock_upstream.py --port 9100
"""
import argparse
import base64
import datetime as dt
import gzip
import hashlib
import json
import os
import pathlib
import secrets
import struct
import threading
import time
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import NameOID
from kyber_py.ml_kem import ML_KEM_768

MLKEM_CT = 1088
MLKEM_PK = 1184
NONCE_TTL = 55

INTEL_QE_VENDOR_ID = bytes.fromhex("939a7233f79c4ca9940a0db3957f0607")
INTEL_TD_QE_MRSIGNER = bytes.fromhex(
    "dc9e2a7c6f948f17474e34a7fc43ed030f7c1563f1babddf6340c82e0e54a8c5"
)
TEST_FMSPC_HEX = "B0C06F000000"
TEST_FMSPC_BYTES = bytes.fromhex(TEST_FMSPC_HEX)

CHUTE_TEE = str(uuid.uuid5(uuid.NAMESPACE_DNS, "tee"))
CHUTE_TEE_B = str(uuid.uuid5(uuid.NAMESPACE_DNS, "tee-b"))
CHUTE_TEE_C = str(uuid.uuid5(uuid.NAMESPACE_DNS, "tee-c"))
CHUTE_PLAIN = str(uuid.uuid5(uuid.NAMESPACE_DNS, "plain"))
MODELS = [
    {"id": "mock/TEE-model", "chute_id": CHUTE_TEE, "confidential_compute": True},
    # Second TEE model: routing tests use it to get fresh per-chute proxy state
    # (ring / stickiness / nonce batch) independent of the other tests.
    {"id": "mock/TEE-model-b", "chute_id": CHUTE_TEE_B, "confidential_compute": True},
    {"id": "mock/TEE-model-c", "chute_id": CHUTE_TEE_C, "confidential_compute": True},
    {"id": "mock/plain-model", "chute_id": CHUTE_PLAIN, "confidential_compute": False},
]


def hkdf(ikm: bytes, salt: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def der_tlv(tag: int, val: bytes) -> bytes:
    n = len(val)
    if n < 0x80:
        hdr = bytes([tag, n])
    elif n <= 0xFF:
        hdr = bytes([tag, 0x81, n])
    else:
        hdr = bytes([tag, 0x82, (n >> 8) & 0xFF, n & 0xFF])
    return hdr + val


def build_sgx_pck_extension_der(fmspc: bytes, cpusvn: bytes, pcesvn: int) -> bytes:
    """Build ASN.1 DER value for Intel SGX PCK extension OID 1.2.840.113741.1.13.1."""
    oid_tcb = bytes.fromhex("2a864886f84d010d0102")
    oid_pcesvn = bytes.fromhex("2a864886f84d010d010211")
    oid_cpusvn = bytes.fromhex("2a864886f84d010d010212")
    oid_fmspc = bytes.fromhex("2a864886f84d010d0104")

    cpusvn_seq = der_tlv(0x30, der_tlv(0x06, oid_cpusvn) + der_tlv(0x04, cpusvn))
    pcesvn_bytes = bytes([pcesvn]) if pcesvn < 0x80 else pcesvn.to_bytes(2, "big")
    pcesvn_seq = der_tlv(0x30, der_tlv(0x06, oid_pcesvn) + der_tlv(0x02, pcesvn_bytes))
    tcb_outer = der_tlv(0x30, der_tlv(0x06, oid_tcb) + der_tlv(0x30, cpusvn_seq + pcesvn_seq))
    fmspc_seq = der_tlv(0x30, der_tlv(0x06, oid_fmspc) + der_tlv(0x04, fmspc))
    return der_tlv(0x30, fmspc_seq + tcb_outer)


def sign_ecdsa_raw(priv_key, msg: bytes, hash_alg, coord_len: int) -> bytes:
    der_sig = priv_key.sign(msg, ec.ECDSA(hash_alg))
    r, s = utils.decode_dss_signature(der_sig)
    return r.to_bytes(coord_len, "big") + s.to_bytes(coord_len, "big")


def load_pinned_162_measurement_row() -> dict:
    manifest = pathlib.Path(__file__).resolve().parents[2] / "conf" / "tdx_measurements.json"
    rows = json.loads(manifest.read_text(encoding="utf-8"))
    for row in rows:
        if (
            row.get("version") == "1.6.2"
            and "b300" in (row.get("expected_gpus") or [])
            and row.get("nvswitch_count") == 0
        ):
            return row
    return rows[0]


class AttestationPKI:
    """Generates an independent full hardware attestation PKI at mock startup."""

    def __init__(self):
        now = dt.datetime.now(dt.timezone.utc)
        not_before = now - dt.timedelta(days=2)
        not_after = now + dt.timedelta(days=365)

        self.row = load_pinned_162_measurement_row()

        # 1. Intel SGX Root CA -> PCK Platform CA + TCB Signing -> PCK Certificate
        self.intel_root_key = ec.generate_private_key(ec.SECP256R1())
        root_name = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "Intel SGX Root CA"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Intel Corporation"),
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        ])
        self.intel_root_cert = self._make_cert(
            subject=root_name,
            issuer=root_name,
            pub_key=self.intel_root_key.public_key(),
            signer_key=self.intel_root_key,
            is_ca=True,
            path_len=1,
            not_before=not_before,
            not_after=not_after,
            hash_alg=hashes.SHA256(),
        )
        self.intel_root_pem = self.intel_root_cert.public_bytes(serialization.Encoding.PEM).decode()

        self.pck_ca_key = ec.generate_private_key(ec.SECP256R1())
        pck_ca_name = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "Intel SGX PCK Platform CA"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Intel Corporation"),
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        ])
        self.pck_ca_cert = self._make_cert(
            subject=pck_ca_name,
            issuer=root_name,
            pub_key=self.pck_ca_key.public_key(),
            signer_key=self.intel_root_key,
            is_ca=True,
            path_len=0,
            not_before=not_before,
            not_after=not_after,
            hash_alg=hashes.SHA256(),
        )
        self.pck_ca_pem = self.pck_ca_cert.public_bytes(serialization.Encoding.PEM).decode()

        self.pck_leaf_key = ec.generate_private_key(ec.SECP256R1())
        pck_leaf_name = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "Intel SGX PCK Certificate"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Intel Corporation"),
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        ])
        sgx_ext_der = build_sgx_pck_extension_der(TEST_FMSPC_BYTES, b"\x05" * 16, 11)
        self.pck_leaf_cert = self._make_cert(
            subject=pck_leaf_name,
            issuer=pck_ca_name,
            pub_key=self.pck_leaf_key.public_key(),
            signer_key=self.pck_ca_key,
            is_ca=False,
            path_len=None,
            not_before=not_before,
            not_after=not_after,
            hash_alg=hashes.SHA256(),
            extra_exts=[
                (x509.UnrecognizedExtension(x509.ObjectIdentifier("1.2.840.113741.1.13.1"), sgx_ext_der), False),
            ],
        )
        self.pck_leaf_pem = self.pck_leaf_cert.public_bytes(serialization.Encoding.PEM).decode()
        self.pck_chain_pem_bytes = (self.pck_leaf_pem + self.pck_ca_pem).encode()

        self.tcb_sign_key = ec.generate_private_key(ec.SECP256R1())
        tcb_sign_name = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "Intel SGX TCB Signing"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Intel Corporation"),
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        ])
        self.tcb_sign_cert = self._make_cert(
            subject=tcb_sign_name,
            issuer=root_name,
            pub_key=self.tcb_sign_key.public_key(),
            signer_key=self.intel_root_key,
            is_ca=False,
            path_len=None,
            not_before=not_before,
            not_after=not_after,
            hash_alg=hashes.SHA256(),
        )
        self.tcb_sign_pem = self.tcb_sign_cert.public_bytes(serialization.Encoding.PEM).decode()
        self.tcb_issuer_chain_header = urllib.parse.quote(self.tcb_sign_pem + self.intel_root_pem, safe="")

        # Root CA CRL & PCK Platform CA CRL (DER)
        self.root_crl_der = self._make_crl(root_name, self.intel_root_key, not_before, not_after)
        self.pck_crl_der = self._make_crl(pck_ca_name, self.pck_ca_key, not_before, not_after)

        # Signed Intel PCS v4 TCB Info & TD_QE Enclave Identity
        issue_iso = (now - dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        next_iso = (now + dt.timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
        tcb_info_obj = {
            "id": "TDX",
            "version": 3,
            "issueDate": issue_iso,
            "nextUpdate": next_iso,
            "fmspc": TEST_FMSPC_HEX,
            "pceId": "0000",
            "tcbType": 0,
            "tcbEvaluationDataNumber": 18,
            "tdxModule": {
                "mrsigner": "0" * 96,
                "attributes": "0" * 16,
                "attributesMask": "f" * 16,
            },
            "tdxModuleIdentities": [
                {
                    "id": "TDX_01",
                    "mrsigner": "0" * 96,
                    "attributes": "0" * 16,
                    "attributesMask": "f" * 16,
                    "tcbLevels": [
                        {"tcb": {"isvsvn": 11}, "tcbDate": issue_iso, "tcbStatus": "UpToDate"},
                    ],
                }
            ],
            "tcbLevels": [
                {
                    "tcb": {
                        "pcesvn": 11,
                        "sgxtcbcomponents": [{"svn": 4} for _ in range(16)],
                        "tdxtcbcomponents": [{"svn": (4 if i == 2 else 0)} for i in range(16)],
                    },
                    "tcbDate": issue_iso,
                    "tcbStatus": "UpToDate",
                }
            ],
        }
        tcb_info_raw = json.dumps(tcb_info_obj, separators=(",", ":")).encode()
        tcb_sig_hex = sign_ecdsa_raw(self.tcb_sign_key, tcb_info_raw, hashes.SHA256(), 32).hex()
        self.pcs_tcb_body = b'{"tcbInfo":' + tcb_info_raw + b',"signature":"' + tcb_sig_hex.encode() + b'"}'

        qe_obj = {
            "id": "TD_QE",
            "version": 2,
            "issueDate": issue_iso,
            "nextUpdate": next_iso,
            "tcbEvaluationDataNumber": 18,
            "miscselect": "00000000",
            "miscselectMask": "FFFFFFFF",
            "attributes": "11000000000000000000000000000000",
            "attributesMask": "FBFFFFFFFFFFFFFF0000000000000000",
            "mrsigner": INTEL_TD_QE_MRSIGNER.hex().upper(),
            "isvprodid": 2,
            "tcbLevels": [
                {"tcb": {"isvsvn": 8}, "tcbDate": issue_iso, "tcbStatus": "UpToDate"},
            ],
        }
        qe_raw = json.dumps(qe_obj, separators=(",", ":")).encode()
        qe_sig_hex = sign_ecdsa_raw(self.tcb_sign_key, qe_raw, hashes.SHA256(), 32).hex()
        self.pcs_qe_body = b'{"enclaveIdentity":' + qe_raw + b',"signature":"' + qe_sig_hex.encode() + b'"}'

        # Attestation Key (P-256) + QE Report signed by PCK leaf
        self.att_key = ec.generate_private_key(ec.SECP256R1())
        att_nums = self.att_key.public_key().public_numbers()
        self.att_pub_xy = att_nums.x.to_bytes(32, "big") + att_nums.y.to_bytes(32, "big")
        self.qe_auth_data = bytes(range(32))

        qe_rep = bytearray(384)
        struct.pack_into("<I", qe_rep, 16, 0)  # miscselect = 0
        qe_rep[48] = 0x11                      # attributes
        qe_rep[128:160] = INTEL_TD_QE_MRSIGNER
        struct.pack_into("<HH", qe_rep, 256, 2, 8)  # isv_prod_id=2, isv_svn=8
        qe_rep[320:352] = hashlib.sha256(self.att_pub_xy + self.qe_auth_data).digest()
        self.qe_report = bytes(qe_rep)
        self.qe_report_sig = sign_ecdsa_raw(self.pck_leaf_key, self.qe_report, hashes.SHA256(), 32)

        # Prebuild static tail of AuthDataV4 after quote_sig(64)
        qe_cert_inner = (
            self.qe_report
            + self.qe_report_sig
            + struct.pack("<H", len(self.qe_auth_data))
            + self.qe_auth_data
            + struct.pack("<HI", 5, len(self.pck_chain_pem_bytes))
            + self.pck_chain_pem_bytes
        )
        self.auth_tail_after_sig = (
            self.att_pub_xy
            + struct.pack("<HI", 6, len(qe_cert_inner))
            + qe_cert_inner
        )

        # 2. Responder RSA-2048 certificate (SPKI SHA-256 bound in report_data[32:64])
        self.resp_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        resp_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "chutes-miner-responder")])
        self.resp_cert = self._make_cert(
            subject=resp_name,
            issuer=resp_name,
            pub_key=self.resp_key.public_key(),
            signer_key=self.resp_key,
            is_ca=False,
            path_len=None,
            not_before=not_before,
            not_after=not_after,
            hash_alg=hashes.SHA256(),
        )
        self.resp_cert_der = self.resp_cert.public_bytes(serialization.Encoding.DER)
        self.resp_cert_b64 = base64.b64encode(self.resp_cert_der).decode()
        resp_spki = self.resp_cert.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        self.resp_spki_sha256 = hashlib.sha256(resp_spki).digest()

        # 3. NVIDIA Device Identity CA (P-384) -> GPU leaf cert (BLACKWELL)
        self.gpu_root_key = ec.generate_private_key(ec.SECP384R1())
        gpu_root_name = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "NVIDIA Device Identity CA"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "NVIDIA"),
        ])
        self.gpu_root_cert = self._make_cert(
            subject=gpu_root_name,
            issuer=gpu_root_name,
            pub_key=self.gpu_root_key.public_key(),
            signer_key=self.gpu_root_key,
            is_ca=True,
            path_len=1,
            not_before=not_before,
            not_after=not_after,
            hash_alg=hashes.SHA384(),
        )
        self.gpu_root_pem = self.gpu_root_cert.public_bytes(serialization.Encoding.PEM).decode()

        gpu_leaf_key = ec.generate_private_key(ec.SECP384R1())
        gpu_leaf_name = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "NVIDIA B300 GPU 0"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "NVIDIA"),
        ])
        gpu_leaf_cert = self._make_cert(
            subject=gpu_leaf_name,
            issuer=gpu_root_name,
            pub_key=gpu_leaf_key.public_key(),
            signer_key=self.gpu_root_key,
            is_ca=False,
            path_len=None,
            not_before=not_before,
            not_after=not_after,
            hash_alg=hashes.SHA384(),
        )
        gpu_chain_pem = (
            gpu_leaf_cert.public_bytes(serialization.Encoding.PEM)
            + self.gpu_root_cert.public_bytes(serialization.Encoding.PEM)
        )
        self.gpu_evidence_list = [
            {
                "arch": "BLACKWELL",
                "certificate": base64.b64encode(gpu_chain_pem).decode(),
                "evidence": base64.b64encode(b"MOCK_BLACKWELL_SPDM_MEASUREMENT_0").decode(),
            }
        ]
        self.gpu_evidence_raw = json.dumps(self.gpu_evidence_list, separators=(",", ":"))
        self.nvswitch_evidence_raw = "[]"

        # 4. NVIDIA NRAS Intermediate CA (P-384) -> NRAS ES384 JWT signing leaf
        nras_root_key = ec.generate_private_key(ec.SECP384R1())
        nras_root_name = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "NVIDIA NRAS Root CA"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "NVIDIA Corporation"),
        ])
        nras_inter_key = ec.generate_private_key(ec.SECP384R1())
        nras_inter_name = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "NVIDIA Attestation Service GPU Intermediate Test"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "NVIDIA Corporation"),
        ])
        self.nras_inter_cert = self._make_cert(
            subject=nras_inter_name,
            issuer=nras_root_name,
            pub_key=nras_inter_key.public_key(),
            signer_key=nras_root_key,
            is_ca=True,
            path_len=0,
            not_before=not_before,
            not_after=not_after,
            hash_alg=hashes.SHA384(),
        )
        self.nras_inter_der = self.nras_inter_cert.public_bytes(serialization.Encoding.DER)
        self.nras_inter_sha256 = hashlib.sha256(self.nras_inter_der).hexdigest()

        self.nras_leaf_key = ec.generate_private_key(ec.SECP384R1())
        nras_leaf_name = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "NVIDIA NRAS GPU Signer"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "NVIDIA Corporation"),
        ])
        self.nras_leaf_cert = self._make_cert(
            subject=nras_leaf_name,
            issuer=nras_inter_name,
            pub_key=self.nras_leaf_key.public_key(),
            signer_key=nras_inter_key,
            is_ca=False,
            path_len=None,
            not_before=not_before,
            not_after=not_after,
            hash_alg=hashes.SHA384(),
        )
        self.nras_leaf_der = self.nras_leaf_cert.public_bytes(serialization.Encoding.DER)
        self.nras_kid = "mock-nras-es384-kid-1"
        self.nras_jwks = {
            "keys": [
                {
                    "kty": "EC",
                    "crv": "P-384",
                    "alg": "ES384",
                    "use": "sig",
                    "kid": self.nras_kid,
                    "x5c": [
                        base64.b64encode(self.nras_leaf_der).decode(),
                        base64.b64encode(self.nras_inter_der).decode(),
                    ],
                }
            ]
        }

    @staticmethod
    def _make_cert(
        subject, issuer, pub_key, signer_key, is_ca, path_len,
        not_before, not_after, hash_alg, extra_exts=None
    ):
        bld = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(pub_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=is_ca, path_length=path_len), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=is_ca,
                    crl_sign=is_ca,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub_key), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer_key.public_key()), critical=False)
        )
        for ext, crit in (extra_exts or []):
            bld = bld.add_extension(ext, critical=crit)
        return bld.sign(private_key=signer_key, algorithm=hash_alg)

    @staticmethod
    def _make_crl(issuer_name, signer_key, last_update, next_update) -> bytes:
        crl = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(issuer_name)
            .last_update(last_update)
            .next_update(next_update)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer_key.public_key()), critical=False)
            .add_extension(x509.CRLNumber(1), critical=False)
            .sign(private_key=signer_key, algorithm=hashes.SHA256())
        )
        return crl.public_bytes(serialization.Encoding.DER)

    def sign_es384_jwt(self, claims: dict) -> str:
        hdr_b64 = b64url(json.dumps({"alg": "ES384", "typ": "JWT", "kid": self.nras_kid}, separators=(",", ":")).encode())
        pay_b64 = b64url(json.dumps(claims, separators=(",", ":")).encode())
        signing_input = f"{hdr_b64}.{pay_b64}".encode()
        raw_sig = sign_ecdsa_raw(self.nras_leaf_key, signing_input, hashes.SHA384(), 48)
        return f"{hdr_b64}.{pay_b64}.{b64url(raw_sig)}"

    def build_nras_response(self, nonce_hex: str, n_gpus: int, bad_gpu: bool) -> dict:
        now = int(time.time())
        sub_tokens = {}
        submods = {}
        for idx in range(n_gpus):
            label = f"GPU-{idx}"
            g_jwt = self.sign_es384_jwt({
                "iss": "https://nras.attestation.nvidia.com",
                "sub": label,
                "eat_nonce": nonce_hex,
                "iat": now - 10,
                "nbf": now - 60,
                "exp": now + 3600,
                "secboot": not bad_gpu,
                "dbgstat": "disabled",
                "measres": "success",
                "x-nvidia-gpu-arch-check": True,
                "x-nvidia-gpu-attestation-report-nonce-match": True,
                "x-nvidia-gpu-attestation-report-signature-verified": True,
                "x-nvidia-gpu-attestation-report-cert-chain": {
                    "x-nvidia-cert-status": "valid",
                    "x-nvidia-cert-ocsp-status": "good",
                },
                "x-nvidia-gpu-attestation-report-cert-chain-fwid-match": True,
                "x-nvidia-gpu-driver-rim-signature-verified": True,
                "x-nvidia-gpu-driver-rim-cert-chain": {"x-nvidia-cert-status": "valid"},
                "x-nvidia-gpu-vbios-rim-signature-verified": True,
                "x-nvidia-gpu-vbios-rim-cert-chain": {"x-nvidia-cert-status": "valid"},
            })
            sub_tokens[label] = g_jwt
            submods[label] = ["DIGEST", ["SHA-256", hashlib.sha256(g_jwt.encode()).hexdigest()]]

        overall_jwt = self.sign_es384_jwt({
            "iss": "https://nras.attestation.nvidia.com",
            "sub": "NVIDIA-PLATFORM-ATTESTATION",
            "eat_nonce": nonce_hex,
            "iat": now - 10,
            "nbf": now - 60,
            "exp": now + 3600,
            "x-nvidia-overall-att-result": not bad_gpu,
            "submods": submods,
        })
        return [["JWT", overall_jwt], sub_tokens]

    def build_signed_quote(
        self, report_data_lo: bytes, forge_sig: bool = False, unpinned_mrtd: bool = False
    ) -> bytes:
        header = struct.pack("<HHIHH", 4, 2, 0x81, 0, 0) + INTEL_QE_VENDOR_ID + b"\0" * 20
        assert len(header) == 48

        mr_td = b"\x66" * 48 if unpinned_mrtd else bytes.fromhex(self.row["mrtd"])
        rtmr0 = bytes.fromhex(self.row["rtmr0"])
        rtmr1 = bytes.fromhex(self.row["rtmr1"])
        rtmr2 = b"\xfe" * 48 if unpinned_mrtd else bytes.fromhex(self.row["rtmr2"])
        rtmr3 = bytes.fromhex(self.row["rtmr3"])

        tee_tcb_svn = b"\x0d\x01\x04" + b"\0" * 13
        report_data = report_data_lo + self.resp_spki_sha256
        assert len(report_data) == 64

        body = (
            tee_tcb_svn            # +0   tee_tcb_svn (16)
            + b"\0" * 48           # +16  mr_seam (48)
            + b"\0" * 48           # +64  mr_signer_seam (48)
            + b"\0" * 8            # +112 seam_attributes (8)
            + b"\0" * 8            # +120 td_attributes (8, debug=0, MBZ=0)
            + b"\5" * 8            # +128 xfam (8)
            + mr_td                # +136 mr_td (48)
            + b"\0" * 48           # +184 mr_config_id (48)
            + b"\0" * 48           # +232 mr_owner (48)
            + b"\0" * 48           # +280 mr_owner_config (48)
            + rtmr0                # +328 rtmr0 (48)
            + rtmr1                # +376 rtmr1 (48)
            + rtmr2                # +424 rtmr2 (48)
            + rtmr3                # +472 rtmr3 (48)
            + report_data          # +520 report_data (64)
        )
        assert len(body) == 584

        signed_prefix = header + body
        if forge_sig:
            quote_sig = b"\xee" * 64
        else:
            quote_sig = sign_ecdsa_raw(self.att_key, signed_prefix, hashes.SHA256(), 32)
        sig_data = quote_sig + self.auth_tail_after_sig
        return signed_prefix + struct.pack("<I", len(sig_data)) + sig_data

    def build_instance_evidence(
        self,
        instance_id: str,
        chute_id: str | None,
        ek: bytes,
        nonce_hex: str,
        bad_key: bool = False,
        forge_sig: bool = False,
        unpinned_mrtd: bool = False,
    ) -> dict:
        pk_bytes = bytes(reversed(ek)) if bad_key else ek
        pk_b64 = base64.b64encode(pk_bytes).decode()
        key_hash = hashlib.sha256((nonce_hex + pk_b64).encode()).digest()

        eff_chute = chute_id or CHUTE_TEE
        img_hex = "ab" * 32
        workload = {
            "chute_id": eff_chute,
            "config_id": "mock-cfg-162",
            "image_digest": "sha256:" + img_hex,
        }
        report_data_lo = hashlib.sha256(
            key_hash
            + bytes.fromhex(img_hex)
            + hashlib.sha256(eff_chute.encode()).digest()
            + hashlib.sha256(workload["config_id"].encode()).digest()
            + hashlib.sha256(self.gpu_evidence_raw.encode()).digest()
            + hashlib.sha256(self.nvswitch_evidence_raw.encode()).digest()
        ).digest()

        quote_bin = self.build_signed_quote(
            report_data_lo, forge_sig=forge_sig, unpinned_mrtd=unpinned_mrtd
        )
        quote_b64 = base64.b64encode(quote_bin).decode()

        attested_obj = {
            "nonce": nonce_hex,
            "evidence": {
                "quote": quote_b64,
                "gpu_evidence": self.gpu_evidence_raw,
                "nvswitch_evidence": self.nvswitch_evidence_raw,
                "workload": workload,
            },
        }
        attested_bytes = json.dumps(attested_obj, separators=(",", ":")).encode()
        resp_sig = self.resp_key.sign(attested_bytes, padding.PKCS1v15(), hashes.SHA256())

        return {
            "tee_type": "tdx",
            "instance_id": instance_id,
            "quote": quote_b64,
            "gpu_evidence": self.gpu_evidence_list,
            "gpu_evidence_raw": self.gpu_evidence_raw,
            "nvswitch_evidence_raw": self.nvswitch_evidence_raw,
            "workload": workload,
            "certificate": self.resp_cert_b64,
            "attested_body": base64.b64encode(attested_bytes).decode(),
            "signature": base64.b64encode(resp_sig).decode(),
        }


PKI = AttestationPKI()


class Instance:
    def __init__(self, iid: str):
        self.id = iid
        self.ek, self.dk = ML_KEM_768.keygen()
        assert len(self.ek) == MLKEM_PK
        self.nonces = {}  # nonce -> expiry
        self.requests = 0
        self.attest_bad = iid.endswith("-bad")

    def issue_nonces(self, n=10):
        out = []
        for _ in range(n):
            nonce = secrets.token_hex(16)
            self.nonces[nonce] = time.time() + NONCE_TTL
            out.append(nonce)
        return out

    def consume(self, nonce):
        exp = self.nonces.pop(nonce, None)
        return exp is not None and exp > time.time()


class State:
    def __init__(self, n_instances):
        self.lock = threading.Lock()
        self.n_instances = n_instances
        self.reset()

    def reset(self):
        # Instances (and their ML-KEM keys) survive resets on purpose: the proxy
        # caches nonces for ~55 s and verified keys for 10 min, so regenerating
        # them between tests would inject artificial 403s/decrypt failures.
        if not hasattr(self, "instances"):
            self.instances = {f"inst-{i}": Instance(f"inst-{i}") for i in range(1, self.n_instances + 1)}
            self.attest_calls_total = 0
        self.down = set()
        self.reject_next_nonce = False
        self.attest_all_bad = False
        self.attest_forge_quote_sig = False
        self.attest_unpinned_mrtd = False
        self.attest_bad_gpu = False
        self.stats = {
            "invoke": 0, "invoke_by_instance": {}, "nonce_rejects": 0,
            "instances_calls": 0, "attest_calls": 0, "attest_by_instance": {},
            "pcs_calls": 0, "nras_calls": 0,
            "models_calls": 0, "stream": 0, "paths": {},
        }


STATE = State(int(os.environ.get("MOCK_INSTANCES", "5")))


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        if os.environ.get("MOCK_VERBOSE"):
            super().log_message(fmt, *args)

    # -- helpers ---------------------------------------------------------
    def _json(self, code, obj, headers=None):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _bytes(self, code, body, ctype="application/octet-stream", headers=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _auth_ok(self):
        auth = self.headers.get("Authorization", "")
        return auth.startswith("Bearer cpk_")

    def _read_body(self):
        n = int(self.headers.get("Content-Length", "0"))
        return self.rfile.read(n) if n else b""

    # -- GET --------------------------------------------------------------
    def do_GET(self):
        u = urlparse(self.path)
        parts = [p for p in u.path.split("/") if p]
        with STATE.lock:
            if u.path == "/v1/models":
                STATE.stats["models_calls"] += 1
                if not self._auth_ok():
                    return self._json(401, {"detail": "unauthorized"})
                return self._json(200, {"object": "list", "data": MODELS},
                                  {"Access-Control-Allow-Origin": "*"})

            if len(parts) == 3 and parts[0] == "e2e" and parts[1] == "instances":
                STATE.stats["instances_calls"] += 1
                if not self._auth_ok():
                    return self._json(401, {"detail": "unauthorized"})
                chute = parts[2]
                if chute not in (CHUTE_TEE, CHUTE_TEE_B, CHUTE_TEE_C, CHUTE_PLAIN):
                    return self._json(404, {"detail": "chute not found"})
                insts = []
                for inst in STATE.instances.values():
                    insts.append({
                        "instance_id": inst.id,
                        "e2e_pubkey": base64.b64encode(inst.ek).decode(),
                        "nonces": inst.issue_nonces(),
                    })
                return self._json(200, {"instances": insts, "nonce_expires_in": NONCE_TTL})

            # Chutes multi-instance evidence endpoint: GET /chutes/{chute_id}/evidence?nonce=<hex>
            if len(parts) == 3 and parts[0] == "chutes" and parts[2] == "evidence":
                chute = parts[1]
                if chute not in (CHUTE_TEE, CHUTE_TEE_B, CHUTE_TEE_C):
                    return self._json(404, {"detail": "chute not found"})
                nonce_hex = parse_qs(u.query).get("nonce", [""])[0]
                if len(nonce_hex) != 64:
                    return self._json(400, {"detail": "nonce must be 32 bytes hex"})
                STATE.stats["attest_calls"] += 1
                STATE.attest_calls_total += 1
                entries = []
                for inst in STATE.instances.values():
                    bad = inst.attest_bad or STATE.attest_all_bad
                    entries.append(
                        PKI.build_instance_evidence(
                            instance_id=inst.id,
                            chute_id=chute,
                            ek=inst.ek,
                            nonce_hex=nonce_hex,
                            bad_key=bad,
                            forge_sig=STATE.attest_forge_quote_sig,
                            unpinned_mrtd=STATE.attest_unpinned_mrtd,
                        )
                    )
                return self._json(200, {"evidence": entries, "failed_instance_ids": []})

            # Per-instance evidence / attestation endpoint
            if len(parts) == 3 and parts[0] == "instances" and parts[2] in ("evidence", "attestation"):
                STATE.stats["attest_calls"] += 1
                STATE.attest_calls_total += 1
                iid = parts[1]
                STATE.stats["attest_by_instance"][iid] = STATE.stats["attest_by_instance"].get(iid, 0) + 1
                inst = STATE.instances.get(iid)
                if not inst:
                    return self._json(404, {"detail": "instance not found"})
                nonce_hex = parse_qs(u.query).get("nonce", [""])[0]
                if len(nonce_hex) != 64:
                    return self._json(400, {"detail": "nonce must be 32 bytes hex"})
                bad = inst.attest_bad or STATE.attest_all_bad
                entry = PKI.build_instance_evidence(
                    instance_id=iid,
                    chute_id=CHUTE_TEE,
                    ek=inst.ek,
                    nonce_hex=nonce_hex,
                    bad_key=bad,
                    forge_sig=STATE.attest_forge_quote_sig,
                    unpinned_mrtd=STATE.attest_unpinned_mrtd,
                )
                return self._json(200, entry)

            # Intel PCS v4 collateral endpoints
            if u.path == "/sgx/certification/v4/rootcacrl":
                STATE.stats["pcs_calls"] += 1
                return self._bytes(200, PKI.root_crl_der, "application/pkix-crl")

            if u.path == "/sgx/certification/v4/pckcrl":
                STATE.stats["pcs_calls"] += 1
                return self._bytes(200, PKI.pck_crl_der, "application/pkix-crl")

            if u.path == "/tdx/certification/v4/tcb":
                STATE.stats["pcs_calls"] += 1
                return self._bytes(
                    200,
                    PKI.pcs_tcb_body,
                    "application/json",
                    {"TCB-Info-Issuer-Chain": PKI.tcb_issuer_chain_header},
                )

            if u.path == "/tdx/certification/v4/qe/identity":
                STATE.stats["pcs_calls"] += 1
                return self._bytes(
                    200,
                    PKI.pcs_qe_body,
                    "application/json",
                    {"SGX-Enclave-Identity-Issuer-Chain": PKI.tcb_issuer_chain_header},
                )

            # NVIDIA NRAS JWKS endpoint
            if u.path == "/.well-known/jwks.json":
                STATE.stats["nras_calls"] += 1
                return self._json(200, PKI.nras_jwks)

            # Test trust anchors for configuring integration proxy containers
            if u.path == "/_mock/trust":
                return self._json(200, {
                    "intel_root_ca_pem": PKI.intel_root_pem,
                    "gpu_root_ca_pem": PKI.gpu_root_pem,
                    "nras_inter_sha256": PKI.nras_inter_sha256,
                })

            if u.path == "/_mock/stats":
                out = dict(STATE.stats)
                out["attest_calls_total"] = STATE.attest_calls_total
                return self._json(200, out)

        return self._json(404, {"detail": f"no route for {u.path}"})

    # -- POST -------------------------------------------------------------
    def do_POST(self):
        u = urlparse(self.path)
        body = self._read_body()

        if u.path == "/_mock/reset":
            with STATE.lock:
                STATE.reset()
            return self._json(200, {"ok": True})

        if u.path == "/_mock/config":
            cfg = json.loads(body or b"{}")
            with STATE.lock:
                if "down" in cfg:
                    STATE.down = set(cfg["down"])
                if "reject_next_nonce" in cfg:
                    STATE.reject_next_nonce = bool(cfg["reject_next_nonce"])
                if "attest_all_bad" in cfg:
                    STATE.attest_all_bad = bool(cfg["attest_all_bad"])
                if "attest_forge_quote_sig" in cfg:
                    STATE.attest_forge_quote_sig = bool(cfg["attest_forge_quote_sig"])
                if "attest_unpinned_mrtd" in cfg:
                    STATE.attest_unpinned_mrtd = bool(cfg["attest_unpinned_mrtd"])
                if "attest_bad_gpu" in cfg:
                    STATE.attest_bad_gpu = bool(cfg["attest_bad_gpu"])
            return self._json(200, {"ok": True})

        # NVIDIA NRAS GPU attestation endpoint
        if u.path in ("/v4/attest/gpu", "/v3/attest/gpu"):
            req = json.loads(body or b"{}")
            nonce_hex = req.get("nonce", "")
            ev_list = req.get("evidence_list") or []
            with STATE.lock:
                STATE.stats["nras_calls"] += 1
                bad_gpu = STATE.attest_bad_gpu
            return self._json(200, PKI.build_nras_response(nonce_hex, max(1, len(ev_list)), bad_gpu))

        if u.path != "/e2e/invoke":
            return self._json(404, {"detail": f"no route for {u.path}"})

        if not self._auth_ok():
            return self._json(401, {"detail": "unauthorized"})

        iid = self.headers.get("X-Instance-Id", "")
        nonce = self.headers.get("X-E2E-Nonce", "")
        streaming = self.headers.get("X-E2E-Stream", "false").lower() == "true"
        path = self.headers.get("X-E2E-Path", "")

        with STATE.lock:
            STATE.stats["invoke"] += 1
            STATE.stats["invoke_by_instance"][iid] = STATE.stats["invoke_by_instance"].get(iid, 0) + 1
            STATE.stats["paths"][path] = STATE.stats["paths"].get(path, 0) + 1
            inst = STATE.instances.get(iid)
            if not inst:
                return self._json(404, {"detail": "unknown instance"})
            if STATE.reject_next_nonce:
                STATE.reject_next_nonce = False
                STATE.stats["nonce_rejects"] += 1
                return self._json(403, {"detail": "invalid or expired nonce"})
            if not inst.consume(nonce):
                STATE.stats["nonce_rejects"] += 1
                return self._json(403, {"detail": "invalid or expired nonce"})
            if iid in STATE.down:
                return self._json(502, {"detail": "instance unavailable"})
            inst.requests += 1

        # ---- decrypt request -------------------------------------------------
        if len(body) < MLKEM_CT + 12 + 16:
            return self._json(400, {"detail": "blob too short"})
        mlkem_ct, aead_nonce, ct_tag = body[:MLKEM_CT], body[MLKEM_CT:MLKEM_CT + 12], body[MLKEM_CT + 12:]
        try:
            ss = ML_KEM_768.decaps(inst.dk, mlkem_ct)
            key = hkdf(ss, mlkem_ct[:16], b"e2e-req-v1")
            plain = ChaCha20Poly1305(key).decrypt(aead_nonce, ct_tag, None)
            payload = json.loads(gzip.decompress(plain))
        except Exception as e:  # noqa: BLE001
            return self._json(400, {"detail": f"decrypt failed: {type(e).__name__}: {e}"})

        resp_pk = base64.b64decode(payload.get("e2e_response_pk", ""))
        if len(resp_pk) != MLKEM_PK:
            return self._json(400, {"detail": "missing/invalid e2e_response_pk"})

        # ---- build a chat completion echoing the last user message ----------
        msgs = payload.get("messages") or []
        last = ""
        for m in reversed(msgs):
            if m.get("role") == "user":
                c = m.get("content")
                last = c if isinstance(c, str) else json.dumps(c)
                break
        prompt_chars = sum(len(json.dumps(m)) for m in msgs)
        prompt_tokens = max(1, prompt_chars // 4)
        cached = (prompt_tokens // 512) * 512 if inst.requests > 1 else 0
        text = f"echo({iid}): {last}"
        usage = {
            "prompt_tokens": prompt_tokens, "completion_tokens": 7,
            "total_tokens": prompt_tokens + 7,
            "prompt_tokens_details": {"cached_tokens": cached},
        }
        cid = "chatcmpl-mock-" + secrets.token_hex(4)
        model = payload.get("model", "mock/TEE-model")

        if not streaming:
            completion = {
                "id": cid, "object": "chat.completion", "created": int(time.time()), "model": model,
                "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
                "usage": usage,
            }
            ss2, ct2 = ML_KEM_768.encaps(resp_pk)  # kyber-py returns (K, c)
            key2 = hkdf(ss2, ct2[:16], b"e2e-resp-v1")
            n2 = secrets.token_bytes(12)
            sealed = ChaCha20Poly1305(key2).encrypt(n2, gzip.compress(json.dumps(completion).encode()), None)
            return self._bytes(200, ct2 + n2 + sealed)

        # ---- streaming: e2e_init + encrypted chunks + [DONE] ----------------
        with STATE.lock:
            STATE.stats["stream"] += 1
        ss2, ct2 = ML_KEM_768.encaps(resp_pk)  # kyber-py returns (K, c)
        skey = hkdf(ss2, ct2[:16], b"e2e-stream-v1")
        aead = ChaCha20Poly1305(skey)

        def enc_line(line: str) -> bytes:
            n = secrets.token_bytes(12)
            blob = n + aead.encrypt(n, line.encode(), None)
            return b"data: " + json.dumps({"e2e": base64.b64encode(blob).decode()}).encode() + b"\n\n"

        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()

        def chunk(data: bytes):
            self.wfile.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
            self.wfile.flush()

        chunk(b"data: " + json.dumps({"e2e_init": base64.b64encode(ct2).decode()}).encode() + b"\n\n")
        words = text.split(" ")
        for i, w in enumerate(words):
            delta = {"id": cid, "object": "chat.completion.chunk", "created": int(time.time()), "model": model,
                     "choices": [{"index": 0, "delta": {"content": (w if i == 0 else " " + w)}, "finish_reason": None}]}
            if i == 0:
                delta["choices"][0]["delta"]["role"] = "assistant"
            chunk(enc_line("data: " + json.dumps(delta)))
            time.sleep(0.01)
        final = {"id": cid, "object": "chat.completion.chunk", "created": int(time.time()), "model": model,
                 "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}], "usage": usage}
        chunk(enc_line("data: " + json.dumps(final)))
        chunk(b"data: [DONE]\n\n")
        chunk(b"")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=9100)
    ap.add_argument("--host", default="0.0.0.0")
    args = ap.parse_args()
    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"mock upstream on http://{args.host}:{args.port}  chute_tee={CHUTE_TEE}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
