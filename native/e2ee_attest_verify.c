/*
 * e2ee_attest_verify.c - Hardware attestation cryptographic verifiers.
 *
 * Implements offline/collateral cryptographic verification on top of OpenSSL 3
 * (libcrypto), with zero external runtime dependencies:
 *
 *   1. Intel DCAP TDX Quote v4/v5 verification:
 *      - Quote header/body/AuthDataV4 structural bounds
 *      - PCK X.509 certificate chain up to pinned Intel SGX Root CA
 *      - Optional Root CA + PCK CA DER CRL revocation check
 *      - PCK SGX X.509 extension (1.2.840.113741.1.13.1) FMSPC/CPUSVN/PCESVN
 *      - Quoting Enclave (QE) Report ECDSA-P256 signature by PCK leaf
 *      - Intel TD_QE enclave identity (MRSIGNER, ISVPRODID=2, attributes/mask)
 *      - Attestation Key binding in QE report_data = SHA256(att_key || auth_data) || 0^32
 *      - Quote ECDSA-P256 signature over header + TD report body
 *   2. Intel PCS v4 TCB Info & QE Identity ECDSA-P256 signature + TCB Signing chain
 *   3. Responder X.509 certificate SPKI SHA-256 binding + attested_body signature
 *   4. NVIDIA GPU PEM X.509 certificate chain to pinned NVIDIA Device Identity CA
 *   5. NVIDIA NRAS ES384 JWT signature + JWKS x5c chain to pinned NRAS Intermediates
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "e2ee_proxy_api.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

/* ------------------------------------------------------------------------- */
/* Pinned vendor hardware trust anchors (public vendor PKI certificates)     */
/* ------------------------------------------------------------------------- */

/*
 * Intel SGX / TDX Provisioning Certification Root CA
 * Source: https://certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.pem
 * Subject/Issuer: CN=Intel SGX Root CA, O=Intel Corporation, L=Santa Clara, ST=CA, C=US
 * Validity: 2018-05-21 .. 2049-12-31
 * SHA-256(DER): 44a0196b2b99f889b8e149e95b807a350e7424964399e885a7cbb8ccfab674d3
 */
static const char INTEL_SGX_ROOT_CA_PEM[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIICjzCCAjSgAwIBAgIUImUM1lqdNInzg7SVUr9QGzknBqwwCgYIKoZIzj0EAwIw\n"
    "aDEaMBgGA1UEAwwRSW50ZWwgU0dYIFJvb3QgQ0ExGjAYBgNVBAoMEUludGVsIENv\n"
    "cnBvcmF0aW9uMRQwEgYDVQQHDAtTYW50YSBDbGFyYTELMAkGA1UECAwCQ0ExCzAJ\n"
    "BgNVBAYTAlVTMB4XDTE4MDUyMTEwNDUxMFoXDTQ5MTIzMTIzNTk1OVowaDEaMBgG\n"
    "A1UEAwwRSW50ZWwgU0dYIFJvb3QgQ0ExGjAYBgNVBAoMEUludGVsIENvcnBvcmF0\n"
    "aW9uMRQwEgYDVQQHDAtTYW50YSBDbGFyYTELMAkGA1UECAwCQ0ExCzAJBgNVBAYT\n"
    "AlVTMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEC6nEwMDIYZOj/iPWsCzaEKi7\n"
    "1OiOSLRFhWGjbnBVJfVnkY4u3IjkDYYL0MxO4mqsyYjlBalTVYxFP2sJBK5zlKOB\n"
    "uzCBuDAfBgNVHSMEGDAWgBQiZQzWWp00ifODtJVSv1AbOScGrDBSBgNVHR8ESzBJ\n"
    "MEegRaBDhkFodHRwczovL2NlcnRpZmljYXRlcy50cnVzdGVkc2VydmljZXMuaW50\n"
    "ZWwuY29tL0ludGVsU0dYUm9vdENBLmRlcjAdBgNVHQ4EFgQUImUM1lqdNInzg7SV\n"
    "Ur9QGzknBqwwDgYDVR0PAQH/BAQDAgEGMBIGA1UdEwEB/wQIMAYBAf8CAQEwCgYI\n"
    "KoZIzj0EAwIDSQAwRgIhAOW/5QkR+S9CiSDcNoowLuPRLsWGf/Yi7GSX94BgwTwg\n"
    "AiEA4J0lrHoMs+Xo5o/sX6O9QWxHRAvZUGOdRQ7cvqRXaqI=\n"
    "-----END CERTIFICATE-----\n";

/*
 * NVIDIA Device Identity CA (NDIS root for Hopper / Blackwell GPU attestation chains)
 * Source: https://docs.ndis.nvidia.com/NDIS%20Certificate%20Chains/NDIS%20Device%20Identity.html
 * Subject/Issuer: CN=NVIDIA Device Identity CA, O=NVIDIA
 * Validity: 2021-11-05 .. 9999-12-31
 * SHA-256(DER): 102bf659d5419614c9d8e6aecebc80454eb26b1df6a769ac720b9a690b167b48
 */
static const char NVIDIA_DEVICE_IDENTITY_CA_PEM[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIICCzCCAZCgAwIBAgIQLTZwscoQBBHB/sDoKgZbVDAKBggqhkjOPQQDAzA1MSIw\n"
    "IAYDVQQDDBlOVklESUEgRGV2aWNlIElkZW50aXR5IENBMQ8wDQYDVQQKDAZOVklE\n"
    "SUEwIBcNMjExMTA1MDAwMDAwWhgPOTk5OTEyMzEyMzU5NTlaMDUxIjAgBgNVBAMM\n"
    "GU5WSURJQSBEZXZpY2UgSWRlbnRpdHkgQ0ExDzANBgNVBAoMBk5WSURJQTB2MBAG\n"
    "ByqGSM49AgEGBSuBBAAiA2IABA5MFKM7+KViZljbQSlgfky/RRnEQScW9NDZF8SX\n"
    "gAW96r6u/Ve8ZggtcYpPi2BS4VFu6KfEIrhN6FcHG7WP05W+oM+hxj7nyA1r1jkB\n"
    "2Ry70YfThX3Ba1zOryOP+MJ9vaNjMGEwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8B\n"
    "Af8EBAMCAQYwHQYDVR0OBBYEFFeF/4PyY8xlfWi3Olv0jUrL+0lfMB8GA1UdIwQY\n"
    "MBaAFFeF/4PyY8xlfWi3Olv0jUrL+0lfMAoGCCqGSM49BAMDA2kAMGYCMQCPeFM3\n"
    "TASsKQVaT+8S0sO9u97PVGCpE9d/I42IT7k3UUOLSR/qvJynVOD1vQKVXf0CMQC+\n"
    "EY55WYoDBvs2wPAH1Gw4LbcwUN8QCff8bFmV4ZxjCRr4WXTLFHBKjbfneGSBWwA=\n"
    "-----END CERTIFICATE-----\n";

/*
 * Pinned SHA-256(DER) fingerprints of NVIDIA Remote Attestation Service (NRAS)
 * Intermediate CAs (x5c[1] in https://nras.attestation.nvidia.com/.well-known/jwks.json):
 *   004: CN=NVIDIA Attestation Service GPU Intermediate 004, O=NVIDIA Corporation, C=US
 *   005: CN=NVIDIA Attestation Service GPU Intermediate 005, O=NVIDIA Corporation, C=US
 */
static const uint8_t NRAS_INTERMEDIATE_004_SHA256[32] = {
    0x2d, 0xf8, 0x90, 0x7c, 0xf4, 0xd6, 0xc2, 0x77,
    0xb8, 0x55, 0xd4, 0x07, 0xec, 0x17, 0x8a, 0x64,
    0x99, 0x30, 0xa8, 0xe7, 0x3f, 0x72, 0x94, 0xe8,
    0xfc, 0xe6, 0x6e, 0x6e, 0xe2, 0x7c, 0x51, 0x75
};
static const uint8_t NRAS_INTERMEDIATE_005_SHA256[32] = {
    0x38, 0xe3, 0xda, 0xf3, 0xcd, 0xbd, 0x52, 0x43,
    0xbb, 0x15, 0xdd, 0x79, 0x93, 0xed, 0xcd, 0xd8,
    0x3a, 0x72, 0x38, 0xcb, 0x67, 0x45, 0xb9, 0x80,
    0xf8, 0xf3, 0xbf, 0x0a, 0x31, 0xa0, 0xd3, 0x43
};

/* Intel Quoting Enclave Vendor UUID: 939a7233-f79c-4ca9-940a-0db3957f0607 */
static const uint8_t INTEL_QE_VENDOR_ID[16] = {
    0x93, 0x9a, 0x72, 0x33, 0xf7, 0x9c, 0x4c, 0xa9,
    0x94, 0x0a, 0x0d, 0xb3, 0x95, 0x7f, 0x06, 0x07
};

/*
 * Intel production TD Quoting Enclave (TD_QE) identity constants
 * (from Intel PCS /tdx/certification/v4/qe/identity):
 *   mrsigner       = DC9E2A7C6F948F17474E34A7FC43ED030F7C1563F1BABDDF6340C82E0E54A8C5
 *   isvprodid      = 2
 *   miscselect     = 0x00000000 (mask 0xFFFFFFFF)
 *   attributes     = 1100000000000000 0000000000000000
 *   attributesMask = FBFFFFFFFFFFFFFF 0000000000000000 (bit 1 DEBUG must be 0)
 */
static const uint8_t INTEL_TD_QE_MRSIGNER[32] = {
    0xdc, 0x9e, 0x2a, 0x7c, 0x6f, 0x94, 0x8f, 0x17,
    0x47, 0x4e, 0x34, 0xa7, 0xfc, 0x43, 0xed, 0x03,
    0x0f, 0x7c, 0x15, 0x63, 0xf1, 0xba, 0xbd, 0xdf,
    0x63, 0x40, 0xc8, 0x2e, 0x0e, 0x54, 0xa8, 0xc5
};
static const uint8_t INTEL_TD_QE_ATTR_EXPECTED[16] = {
    0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};
static const uint8_t INTEL_TD_QE_ATTR_MASK[16] = {
    0xfb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

/* Intel TDX Module ABI 348551-008US Table 3.23 reserved MBZ bits in td_attributes:
 * bits 1..3, 7..15, 23..26, 32..61 must be zero. */
#define TD_ATTR_RESERVED_MBZ_MASK UINT64_C(0x3fffffff0780ff8e)

#define MAX_CHAIN_CERTS 16

/* ------------------------------------------------------------------------- */
/* Helpers                                                                   */
/* ------------------------------------------------------------------------- */

static void set_err(char *buf, size_t len, const char *fmt, ...) {
    if (!buf || len == 0) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, len, fmt, ap);
    va_end(ap);
}

static uint16_t read_le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static uint64_t read_le64(const uint8_t *p) {
    return (uint64_t)read_le32(p) | ((uint64_t)read_le32(p + 4) << 32);
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int hex_to_bytes32(const char *hex, uint8_t out[32]) {
    if (!hex) return -1;
    for (int i = 0; i < 32; i++) {
        int hi = hex_nibble(hex[i * 2]);
        int lo = hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return hex[64] == '\0' ? 0 : -1;
}

/* Convert raw fixed-width ECDSA signature (r || s, big-endian) to DER ECDSA_SIG
 * and verify over msg with the given EVP_PKEY and hash (SHA-256 or SHA-384). */
static int verify_raw_ecdsa(EVP_PKEY *pkey, const EVP_MD *md,
                            const uint8_t *msg, size_t msg_len,
                            const uint8_t *raw_sig, size_t coord_len) {
    if (!pkey || !md || (!msg && msg_len > 0) || !raw_sig || coord_len == 0) return -1;

    int rc = -1;
    ECDSA_SIG *esig = ECDSA_SIG_new();
    BIGNUM *r = BN_bin2bn(raw_sig, (int)coord_len, NULL);
    BIGNUM *s = BN_bin2bn(raw_sig + coord_len, (int)coord_len, NULL);
    unsigned char *der = NULL;
    EVP_MD_CTX *mctx = NULL;

    if (!esig || !r || !s) {
        BN_free(r);
        BN_free(s);
        ECDSA_SIG_free(esig);
        return -1;
    }
    if (BN_is_zero(r) || BN_is_zero(s)) {
        BN_free(r);
        BN_free(s);
        ECDSA_SIG_free(esig);
        return -1;
    }
    if (ECDSA_SIG_set0(esig, r, s) != 1) {
        BN_free(r);
        BN_free(s);
        ECDSA_SIG_free(esig);
        return -1;
    }
    /* r and s are now owned by esig */

    int der_len = i2d_ECDSA_SIG(esig, &der);
    if (der_len <= 0 || !der) goto out;

    mctx = EVP_MD_CTX_new();
    if (!mctx) goto out;
    if (EVP_DigestVerifyInit(mctx, NULL, md, NULL, pkey) != 1) goto out;
    if (EVP_DigestVerify(mctx, der, (size_t)der_len, msg, msg_len) != 1) goto out;
    rc = 0;

out:
    EVP_MD_CTX_free(mctx);
    OPENSSL_free(der);
    ECDSA_SIG_free(esig);
    ERR_clear_error();
    return rc;
}

/* Build a validated P-256 EVP_PKEY from 64-byte raw coordinates (x[32] || y[32]). */
static EVP_PKEY *pkey_from_p256_xy(const uint8_t xy[64]) {
    uint8_t sec1[65];
    sec1[0] = 0x04;
    memcpy(sec1 + 1, xy, 64);

    EVP_PKEY *pkey = NULL;
    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    OSSL_PARAM *params = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    EVP_PKEY_CTX *chk = NULL;

    if (!bld) return NULL;
    if (OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0) != 1) goto out;
    if (OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, sec1, sizeof(sec1)) != 1) goto out;
    params = OSSL_PARAM_BLD_to_param(bld);
    if (!params) goto out;

    pctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    if (!pctx) goto out;
    if (EVP_PKEY_fromdata_init(pctx) <= 0) goto out;
    if (EVP_PKEY_fromdata(pctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) <= 0 || !pkey) {
        pkey = NULL;
        goto out;
    }

    chk = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    if (!chk || EVP_PKEY_public_check(chk) != 1) {
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }

out:
    EVP_PKEY_CTX_free(chk);
    EVP_PKEY_CTX_free(pctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    ERR_clear_error();
    return pkey;
}

static int pkey_is_ec_curve(EVP_PKEY *pkey, const char *want1, const char *want2) {
    if (!pkey || !EVP_PKEY_is_a(pkey, "EC")) return 0;
    char grp[64] = {0};
    size_t glen = 0;
    if (EVP_PKEY_get_utf8_string_param(pkey, OSSL_PKEY_PARAM_GROUP_NAME, grp, sizeof(grp), &glen) != 1) {
        ERR_clear_error();
        return 0;
    }
    if (want1 && strcmp(grp, want1) == 0) return 1;
    if (want2 && strcmp(grp, want2) == 0) return 1;
    return 0;
}

/* Parse 1..MAX_CHAIN_CERTS PEM X.509 certificates from a memory buffer. */
static int parse_pem_certs(const char *pem, size_t pem_len, X509 *out_certs[MAX_CHAIN_CERTS]) {
    if (!pem || pem_len == 0) return -1;
    while (pem_len > 0 && pem[pem_len - 1] == '\0') {
        pem_len--;
    }
    if (pem_len == 0 || pem_len > 1024 * 1024) return -1;

    BIO *bio = BIO_new_mem_buf(pem, (int)pem_len);
    if (!bio) return -1;

    int count = 0;
    while (count < MAX_CHAIN_CERTS) {
        X509 *c = PEM_read_bio_X509(bio, NULL, NULL, NULL);
        if (!c) {
            unsigned long err = ERR_peek_last_error();
            if (count > 0 && ERR_GET_LIB(err) == ERR_LIB_PEM &&
                ERR_GET_REASON(err) == PEM_R_NO_START_LINE) {
                ERR_clear_error();
                break;
            }
            ERR_clear_error();
            for (int i = 0; i < count; i++) X509_free(out_certs[i]);
            BIO_free(bio);
            return -1;
        }
        out_certs[count++] = c;
    }
    /* Reject excessively long chains (> MAX_CHAIN_CERTS) */
    if (count == MAX_CHAIN_CERTS) {
        X509 *extra = PEM_read_bio_X509(bio, NULL, NULL, NULL);
        if (extra) {
            X509_free(extra);
            for (int i = 0; i < count; i++) X509_free(out_certs[i]);
            BIO_free(bio);
            ERR_clear_error();
            return -1;
        }
        ERR_clear_error();
    }
    BIO_free(bio);
    return count;
}

static void free_certs(X509 **certs, int n) {
    for (int i = 0; i < n; i++) {
        X509_free(certs[i]);
    }
}

static int add_der_crl_to_store(X509_STORE *store, const uint8_t *der, size_t len) {
    const unsigned char *p = der;
    X509_CRL *crl = d2i_X509_CRL(NULL, &p, (long)len);
    if (!crl || (size_t)(p - der) != len) {
        X509_CRL_free(crl);
        ERR_clear_error();
        return -1;
    }
    int ok = X509_STORE_add_crl(store, crl);
    X509_CRL_free(crl);
    ERR_clear_error();
    return ok == 1 ? 0 : -1;
}

/* Verify leaf + untrusted intermediates against ONLY trusted_roots_pem.
 * Never trusts self-signed certificates carried in the untrusted chain itself.
 * Enforces that leaf is NOT a CA certificate (X509_check_ca(leaf) == 0). */
static int verify_x509_chain(X509 *leaf, X509 **untrusted_arr, int untrusted_n,
                             const char *trusted_roots_pem,
                             const uint8_t *crl1_der, size_t crl1_len,
                             const uint8_t *crl2_der, size_t crl2_len,
                             int partial_chain,
                             int64_t verify_time_unix,
                             int *out_verified_depth,
                             char *err_buf, size_t err_buf_len) {
    if (!leaf || !trusted_roots_pem) return -1;

    /* Leaf certificate must NEVER be a CA certificate (prevents root/CA masquerading as leaf). */
    if (X509_check_ca(leaf) != 0) {
        set_err(err_buf, err_buf_len, "leaf certificate has CA basicConstraints/keyUsage");
        return -1;
    }

    X509 *roots[MAX_CHAIN_CERTS];
    int n_roots = parse_pem_certs(trusted_roots_pem, strlen(trusted_roots_pem), roots);
    if (n_roots <= 0) {
        set_err(err_buf, err_buf_len, "failed to parse trusted root CA PEM");
        return -1;
    }

    int rc = -1;
    X509_STORE *store = X509_STORE_new();
    STACK_OF(X509) *untrusted = sk_X509_new_null();
    X509_STORE_CTX *sctx = X509_STORE_CTX_new();
    if (!store || !untrusted || !sctx) {
        set_err(err_buf, err_buf_len, "OpenSSL X509 allocation failed");
        goto out;
    }

    for (int i = 0; i < n_roots; i++) {
        if (X509_STORE_add_cert(store, roots[i]) != 1) {
            set_err(err_buf, err_buf_len, "failed to load root CA into X509_STORE");
            goto out;
        }
    }
    for (int i = 0; i < untrusted_n; i++) {
        if (!sk_X509_push(untrusted, untrusted_arr[i])) {
            set_err(err_buf, err_buf_len, "failed to build untrusted cert stack");
            goto out;
        }
    }

    unsigned long flags = X509_V_FLAG_X509_STRICT;
    if (partial_chain) {
        flags |= X509_V_FLAG_PARTIAL_CHAIN;
    }
    if (crl1_der && crl1_len > 0) {
        if (add_der_crl_to_store(store, crl1_der, crl1_len) != 0) {
            set_err(err_buf, err_buf_len, "malformed DER CRL (root)");
            goto out;
        }
        flags |= X509_V_FLAG_CRL_CHECK;
        if (crl2_der && crl2_len > 0) {
            if (add_der_crl_to_store(store, crl2_der, crl2_len) != 0) {
                set_err(err_buf, err_buf_len, "malformed DER CRL (intermediate)");
                goto out;
            }
            flags |= X509_V_FLAG_CRL_CHECK_ALL;
        }
    }

    X509_VERIFY_PARAM *vpm = X509_STORE_get0_param(store);
    if (!vpm) goto out;
    if (verify_time_unix > 0) {
        X509_VERIFY_PARAM_set_time(vpm, (time_t)verify_time_unix);
    } else {
        flags |= X509_V_FLAG_NO_CHECK_TIME;
        /* Wait: when verify_time_unix <= 0 we SHOULD check current wall clock! */
        flags &= ~X509_V_FLAG_NO_CHECK_TIME;
        X509_VERIFY_PARAM_set_time(vpm, time(NULL));
    }
    X509_VERIFY_PARAM_set_flags(vpm, flags);

    if (X509_STORE_CTX_init(sctx, store, leaf, untrusted) != 1) {
        set_err(err_buf, err_buf_len, "X509_STORE_CTX_init failed");
        goto out;
    }
    if (X509_verify_cert(sctx) != 1) {
        int verr = X509_STORE_CTX_get_error(sctx);
        int vdepth = X509_STORE_CTX_get_error_depth(sctx);
        set_err(err_buf, err_buf_len, "X.509 certificate chain verification failed at depth %d: %s",
                vdepth, X509_verify_cert_error_string(verr));
        goto out;
    }

    if (out_verified_depth) {
        STACK_OF(X509) *chain = X509_STORE_CTX_get0_chain(sctx);
        *out_verified_depth = chain ? sk_X509_num(chain) : 0;
    }
    rc = 0;

out:
    X509_STORE_CTX_free(sctx);
    sk_X509_free(untrusted); /* elements owned by caller */
    X509_STORE_free(store);
    free_certs(roots, n_roots);
    ERR_clear_error();
    return rc;
}

static int get_cn_str(X509_NAME *nm, char *out, size_t out_len) {
    if (!nm || !out || out_len == 0) return -1;
    int len = X509_NAME_get_text_by_NID(nm, NID_commonName, out, (int)out_len);
    if (len < 0) {
        out[0] = '\0';
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Intel SGX PCK Certificate Extension (OID 1.2.840.113741.1.13.1) DER parse */
/* ------------------------------------------------------------------------- */

/* DER-encoded OID bytes (without tag 0x06 and length):
 *   1.2.840.113741.1.13.1.4    (FMSPC)   = 2a 86 48 86 f8 4d 01 0d 01 04
 *   1.2.840.113741.1.13.1.2.17 (PCESVN)  = 2a 86 48 86 f8 4d 01 0d 01 02 11
 *   1.2.840.113741.1.13.1.2.18 (CPUSVN)  = 2a 86 48 86 f8 4d 01 0d 01 02 12 */
static const uint8_t OID_SGX_FMSPC[10]  = { 0x2a, 0x86, 0x48, 0x86, 0xf8, 0x4d, 0x01, 0x0d, 0x01, 0x04 };
static const uint8_t OID_SGX_PCESVN[11] = { 0x2a, 0x86, 0x48, 0x86, 0xf8, 0x4d, 0x01, 0x0d, 0x01, 0x02, 0x11 };
static const uint8_t OID_SGX_CPUSVN[11] = { 0x2a, 0x86, 0x48, 0x86, 0xf8, 0x4d, 0x01, 0x0d, 0x01, 0x02, 0x12 };

typedef struct {
    int got_fmspc;
    int got_cpusvn;
    int got_pcesvn;
    uint8_t fmspc[6];
    uint8_t cpu_svn[16];
    uint16_t pce_svn;
} pck_ext_parsed_t;

static int der_read_tlv(const uint8_t *buf, size_t len,
                        uint8_t *tag, const uint8_t **val, size_t *vlen, size_t *total) {
    if (len < 2) return -1;
    *tag = buf[0];
    size_t l = buf[1];
    size_t hdr = 2;
    if (l & 0x80) {
        size_t nbytes = l & 0x7f;
        if (nbytes == 0 || nbytes > 3 || 2 + nbytes > len) return -1;
        l = 0;
        for (size_t i = 0; i < nbytes; i++) {
            l = (l << 8) | buf[2 + i];
        }
        hdr = 2 + nbytes;
    }
    if (hdr + l > len) return -1;
    *val = buf + hdr;
    *vlen = l;
    *total = hdr + l;
    return 0;
}

static int walk_sgx_ext_seq(const uint8_t *buf, size_t len, int depth, pck_ext_parsed_t *out) {
    if (depth > 6) return -1;
    size_t off = 0;
    while (off < len) {
        uint8_t tag = 0;
        const uint8_t *val = NULL;
        size_t vlen = 0, step = 0;
        if (der_read_tlv(buf + off, len - off, &tag, &val, &vlen, &step) != 0) return -1;
        off += step;
        if (tag != 0x30) continue; /* expect SEQUENCE items */

        /* Check if item starts with an OID (tag 0x06) followed by value */
        uint8_t t1 = 0;
        const uint8_t *oid = NULL;
        size_t oid_len = 0, s1 = 0;
        if (der_read_tlv(val, vlen, &t1, &oid, &oid_len, &s1) != 0) return -1;
        if (t1 == 0x06 && s1 < vlen) {
            uint8_t t2 = 0;
            const uint8_t *v2 = NULL;
            size_t v2_len = 0, s2 = 0;
            if (der_read_tlv(val + s1, vlen - s1, &t2, &v2, &v2_len, &s2) != 0) return -1;
            if (s1 + s2 != vlen) return -1;

            if (oid_len == sizeof(OID_SGX_FMSPC) && memcmp(oid, OID_SGX_FMSPC, oid_len) == 0) {
                if (t2 != 0x04 || v2_len != 6) return -1;
                memcpy(out->fmspc, v2, 6);
                out->got_fmspc = 1;
            } else if (oid_len == sizeof(OID_SGX_CPUSVN) && memcmp(oid, OID_SGX_CPUSVN, oid_len) == 0) {
                if (t2 != 0x04 || v2_len != 16) return -1;
                memcpy(out->cpu_svn, v2, 16);
                out->got_cpusvn = 1;
            } else if (oid_len == sizeof(OID_SGX_PCESVN) && memcmp(oid, OID_SGX_PCESVN, oid_len) == 0) {
                if (t2 != 0x02 || v2_len == 0 || v2_len > 3 || (v2[0] & 0x80)) return -1;
                uint32_t svn = 0;
                for (size_t k = 0; k < v2_len; k++) svn = (svn << 8) | v2[k];
                if (svn > 0xffffu) return -1;
                out->pce_svn = (uint16_t)svn;
                out->got_pcesvn = 1;
            } else if (t2 == 0x30) {
                if (walk_sgx_ext_seq(v2, v2_len, depth + 1, out) != 0) return -1;
            }
        } else if (t1 == 0x30) {
            if (walk_sgx_ext_seq(val, vlen, depth + 1, out) != 0) return -1;
        }
    }
    return 0;
}

static int parse_pck_sgx_extension(X509 *leaf, pck_ext_parsed_t *out) {
    memset(out, 0, sizeof(*out));
    ASN1_OBJECT *oid = OBJ_txt2obj("1.2.840.113741.1.13.1", 1);
    if (!oid) return -1;
    int idx = X509_get_ext_by_OBJ(leaf, oid, -1);
    ASN1_OBJECT_free(oid);
    if (idx < 0) return -1;

    X509_EXTENSION *ext = X509_get_ext(leaf, idx);
    if (!ext) return -1;
    const ASN1_OCTET_STRING *oct = X509_EXTENSION_get_data(ext);
    if (!oct) return -1;

    const uint8_t *raw = ASN1_STRING_get0_data(oct);
    int raw_len = ASN1_STRING_length(oct);
    if (!raw || raw_len <= 2) return -1;

    uint8_t top_tag = 0;
    const uint8_t *seq = NULL;
    size_t seq_len = 0, total = 0;
    if (der_read_tlv(raw, (size_t)raw_len, &top_tag, &seq, &seq_len, &total) != 0) return -1;
    if (top_tag != 0x30 || total != (size_t)raw_len) return -1;

    if (walk_sgx_ext_seq(seq, seq_len, 0, out) != 0) return -1;
    if (!out->got_fmspc || !out->got_cpusvn || !out->got_pcesvn) return -1;
    return 0;
}

/* ------------------------------------------------------------------------- */
/* 1. Intel DCAP TDX Quote v4/v5 verifier                                    */
/* ------------------------------------------------------------------------- */

E2EE_API int e2ee_verify_tdx_quote(
    const uint8_t *quote, size_t quote_len,
    const char *root_ca_pem,
    const uint8_t *root_crl_der, size_t root_crl_len,
    const uint8_t *pck_crl_der, size_t pck_crl_len,
    int64_t verify_time_unix,
    e2ee_tdx_quote_info_t *out_info,
    char *err_buf, size_t err_buf_len) {
    if (!quote || quote_len < 48 + 584 + 4) {
        set_err(err_buf, err_buf_len, "TDX quote truncated (%zu bytes)", quote_len);
        return -1;
    }

    uint16_t version = read_le16(quote + 0);
    uint16_t att_key_type = read_le16(quote + 2);
    uint32_t tee_type = read_le32(quote + 4);
    if (version != 4 && version != 5) {
        set_err(err_buf, err_buf_len, "unsupported TDX quote version %u (expected 4 or 5)", version);
        return -1;
    }
    if (att_key_type != 2) {
        set_err(err_buf, err_buf_len, "unsupported attestation key type %u (expected 2 = ECDSA-P256)", att_key_type);
        return -1;
    }
    if (tee_type != 0x81u) {
        set_err(err_buf, err_buf_len, "not a TDX quote (tee_type=0x%x)", tee_type);
        return -1;
    }
    if (CRYPTO_memcmp(quote + 12, INTEL_QE_VENDOR_ID, 16) != 0) {
        set_err(err_buf, err_buf_len, "unknown QE vendor ID in quote header");
        return -1;
    }

    uint16_t body_type = 2;
    size_t body_off = 48;
    size_t body_size = 584;
    if (version == 5) {
        if (quote_len < 54 + 584 + 4) {
            set_err(err_buf, err_buf_len, "TDX quote v5 descriptor truncated");
            return -1;
        }
        body_type = read_le16(quote + 48);
        uint32_t bsz = read_le32(quote + 50);
        size_t expected_bsz = 0;
        if (body_type == 2) expected_bsz = 584;
        else if (body_type == 3) expected_bsz = 648;
        else if (body_type == 4) expected_bsz = 885;
        else {
            set_err(err_buf, err_buf_len, "unsupported TDX quote v5 body_type %u", body_type);
            return -1;
        }
        if (bsz != expected_bsz) {
            set_err(err_buf, err_buf_len, "TDX quote v5 body size %u != %zu", bsz, expected_bsz);
            return -1;
        }
        body_off = 54;
        body_size = expected_bsz;
    }

    size_t signed_len = body_off + body_size;
    if (quote_len < signed_len + 4) {
        set_err(err_buf, err_buf_len, "TDX quote missing signature length");
        return -1;
    }
    uint32_t sig_data_len = read_le32(quote + signed_len);
    /* AuthDataV4 minimum: sig(64) + pubkey(64) + cert_type(2) + cert_size(4) +
     * qe_report(384) + qe_sig(64) + auth_len(2) + auth(32) + pck_type(2) + pck_size(4) = 622 */
    if (sig_data_len < 622 || signed_len + 4 + (size_t)sig_data_len > quote_len) {
        set_err(err_buf, err_buf_len, "TDX quote signature section missing or truncated (declared=%u, avail=%zu)",
                sig_data_len, quote_len - signed_len - 4);
        return -1;
    }

    const uint8_t *sig_data = quote + signed_len + 4;
    const uint8_t *quote_sig = sig_data;          /* 64 bytes */
    const uint8_t *att_pub_key = sig_data + 64;   /* 64 bytes */
    uint16_t outer_cert_type = read_le16(sig_data + 128);
    uint32_t outer_cert_size = read_le32(sig_data + 130);
    if (outer_cert_type != 6) {
        set_err(err_buf, err_buf_len, "unsupported DCAP v4 outer certification data type %u (expected 6)",
                outer_cert_type);
        return -1;
    }
    if (134u + (size_t)outer_cert_size != (size_t)sig_data_len) {
        set_err(err_buf, err_buf_len, "DCAP QE certification container length mismatch (%u vs %u)",
                134u + outer_cert_size, sig_data_len);
        return -1;
    }

    const uint8_t *qe_cert = sig_data + 134;
    if (outer_cert_size < 384 + 64 + 2 + 6) {
        set_err(err_buf, err_buf_len, "DCAP QE report certification data too short");
        return -1;
    }
    const uint8_t *qe_report = qe_cert;           /* 384 bytes */
    const uint8_t *qe_report_sig = qe_cert + 384; /* 64 bytes */
    uint16_t qe_auth_len = read_le16(qe_cert + 448);
    if (qe_auth_len != 32 || 450u + (size_t)qe_auth_len + 6u > (size_t)outer_cert_size) {
        set_err(err_buf, err_buf_len, "invalid DCAP QE auth_data length %u (expected 32)", qe_auth_len);
        return -1;
    }
    const uint8_t *qe_auth_data = qe_cert + 450;
    size_t inner_off = 450u + (size_t)qe_auth_len;
    uint16_t pck_cert_type = read_le16(qe_cert + inner_off);
    uint32_t pck_cert_size = read_le32(qe_cert + inner_off + 2);
    if (pck_cert_type != 5) {
        set_err(err_buf, err_buf_len, "unsupported PCK certification data type %u (expected 5 = PEM chain)",
                pck_cert_type);
        return -1;
    }
    if (pck_cert_size == 0 || inner_off + 6u + (size_t)pck_cert_size != (size_t)outer_cert_size) {
        set_err(err_buf, err_buf_len, "PCK certificate chain length mismatch");
        return -1;
    }
    const char *pck_pem = (const char *)(qe_cert + inner_off + 6);

    /* Validate TD attributes reserved MBZ bits from TDReport10 */
    const uint8_t *td = quote + body_off;
    uint64_t td_attr_u64 = read_le64(td + 120);
    if ((td_attr_u64 & TD_ATTR_RESERVED_MBZ_MASK) != 0) {
        set_err(err_buf, err_buf_len, "TD attributes has reserved MBZ bits set");
        return -1;
    }

    /* Step 1: Parse and verify PCK certificate chain up to pinned Root CA */
    int custom_root = (root_ca_pem != NULL && root_ca_pem[0] != '\0') ? 1 : 0;
    const char *active_root = custom_root ? root_ca_pem : INTEL_SGX_ROOT_CA_PEM;

    X509 *pck_certs[MAX_CHAIN_CERTS];
    int n_pck = parse_pem_certs(pck_pem, pck_cert_size, pck_certs);
    if (n_pck < 2) {
        if (n_pck > 0) free_certs(pck_certs, n_pck);
        set_err(err_buf, err_buf_len, "PCK PEM chain in quote has fewer than 2 certificates");
        return -1;
    }

    int rc = -1;
    EVP_PKEY *pck_pkey = NULL;
    EVP_PKEY *att_pkey = NULL;
    int verified_depth = 0;

    if (verify_x509_chain(pck_certs[0], pck_certs + 1, n_pck - 1,
                          active_root,
                          root_crl_der, root_crl_len,
                          pck_crl_der, pck_crl_len,
                          0 /* full chain to root */,
                          verify_time_unix,
                          &verified_depth,
                          err_buf, err_buf_len) != 0) {
        goto out;
    }
    if (verified_depth != 3) {
        set_err(err_buf, err_buf_len, "PCK chain depth must be 3 (Root -> PCK CA -> PCK Leaf), got %d",
                verified_depth);
        goto out;
    }

    char leaf_cn[128] = {0};
    char iss_cn[128] = {0};
    get_cn_str(X509_get_subject_name(pck_certs[0]), leaf_cn, sizeof(leaf_cn));
    get_cn_str(X509_get_issuer_name(pck_certs[0]), iss_cn, sizeof(iss_cn));

    uint8_t pck_ca_type = 1; /* default processor */
    if (strstr(iss_cn, "Platform") != NULL) {
        pck_ca_type = 2;
    } else if (strstr(iss_cn, "Processor") != NULL) {
        pck_ca_type = 1;
    } else if (!custom_root) {
        set_err(err_buf, err_buf_len, "unexpected PCK issuer CN '%s'", iss_cn);
        goto out;
    }
    if (!custom_root && strcmp(leaf_cn, "Intel SGX PCK Certificate") != 0) {
        set_err(err_buf, err_buf_len, "unexpected PCK leaf CN '%s'", leaf_cn);
        goto out;
    }

    pck_ext_parsed_t pck_ext;
    if (parse_pck_sgx_extension(pck_certs[0], &pck_ext) != 0) {
        set_err(err_buf, err_buf_len, "missing or malformed Intel SGX extension (1.2.840.113741.1.13.1) in PCK certificate");
        goto out;
    }

    pck_pkey = X509_get_pubkey(pck_certs[0]);
    if (!pkey_is_ec_curve(pck_pkey, "prime256v1", "P-256")) {
        set_err(err_buf, err_buf_len, "PCK leaf public key is not ECDSA P-256");
        goto out;
    }

    /* Step 2: Verify QE Report signature under PCK leaf certificate */
    if (verify_raw_ecdsa(pck_pkey, EVP_sha256(), qe_report, 384, qe_report_sig, 32) != 0) {
        set_err(err_buf, err_buf_len, "QE report ECDSA-P256 signature verification failed");
        goto out;
    }

    /* Step 3: Verify Intel TD_QE enclave identity on signed QE Report */
    uint32_t qe_misc = read_le32(qe_report + 16);
    if (qe_misc != 0) {
        set_err(err_buf, err_buf_len, "QE report miscselect=0x%x != 0", qe_misc);
        goto out;
    }
    for (int i = 0; i < 16; i++) {
        if ((qe_report[48 + i] & INTEL_TD_QE_ATTR_MASK[i]) != INTEL_TD_QE_ATTR_EXPECTED[i]) {
            set_err(err_buf, err_buf_len, "QE report attributes mismatch (debug or unexpected enclave mode)");
            goto out;
        }
    }
    if (!custom_root && CRYPTO_memcmp(qe_report + 128, INTEL_TD_QE_MRSIGNER, 32) != 0) {
        set_err(err_buf, err_buf_len, "QE report MRSIGNER is not Intel's TD Quoting Enclave");
        goto out;
    }
    uint16_t qe_prod_id = read_le16(qe_report + 256);
    uint16_t qe_isv_svn = read_le16(qe_report + 258);
    if (qe_prod_id != 2) {
        set_err(err_buf, err_buf_len, "QE report isv_prod_id=%u (expected 2 for TD_QE)", qe_prod_id);
        goto out;
    }
    if (qe_isv_svn < 1) {
        set_err(err_buf, err_buf_len, "QE report isv_svn=0 rejected");
        goto out;
    }

    /* Step 4: Verify QE Report binds Attestation Key:
     * qe_report.report_data[0..32]  == SHA256(att_pub_key[64] || qe_auth_data[32])
     * qe_report.report_data[32..64] == 0^32 */
    {
        uint8_t ak_preimage[96];
        uint8_t ak_digest[32];
        uint8_t zero32[32] = {0};
        memcpy(ak_preimage, att_pub_key, 64);
        memcpy(ak_preimage + 64, qe_auth_data, 32);
        SHA256(ak_preimage, sizeof(ak_preimage), ak_digest);
        if (CRYPTO_memcmp(qe_report + 320, ak_digest, 32) != 0) {
            set_err(err_buf, err_buf_len, "QE report_data[0:32] does not bind the quote's attestation key");
            goto out;
        }
        if (CRYPTO_memcmp(qe_report + 352, zero32, 32) != 0) {
            set_err(err_buf, err_buf_len, "QE report_data[32:64] must be zero");
            goto out;
        }
    }

    /* Step 5: Verify Quote ECDSA-P256 signature over header + TD report body */
    att_pkey = pkey_from_p256_xy(att_pub_key);
    if (!att_pkey) {
        set_err(err_buf, err_buf_len, "attestation public key is not a valid P-256 curve point");
        goto out;
    }
    if (verify_raw_ecdsa(att_pkey, EVP_sha256(), quote, signed_len, quote_sig, 32) != 0) {
        set_err(err_buf, err_buf_len, "TDX quote ECDSA-P256 hardware signature verification failed");
        goto out;
    }

    if (out_info) {
        memset(out_info, 0, sizeof(*out_info));
        out_info->version = version;
        out_info->body_type = body_type;
        out_info->qe_isv_svn = qe_isv_svn;
        out_info->pce_svn = pck_ext.pce_svn;
        out_info->pck_ca_type = pck_ca_type;
        out_info->debug = (td[120] != 0) ? 1 : 0; /* TUD byte bits 7:0 */
        out_info->crl_checked = (root_crl_der && root_crl_len > 0 && pck_crl_der && pck_crl_len > 0) ? 1 : 0;
        out_info->custom_root = (uint8_t)custom_root;
        memcpy(out_info->fmspc, pck_ext.fmspc, 6);
        memcpy(out_info->cpu_svn, pck_ext.cpu_svn, 16);
        memcpy(out_info->tee_tcb_svn, td + 0, 16);
        if (body_type >= 3 && body_size >= 648) {
            memcpy(out_info->tee_tcb_svn2, td + 584, 16);
        }
        memcpy(out_info->mr_seam, td + 16, 48);
        memcpy(out_info->mr_signer_seam, td + 64, 48);
        memcpy(out_info->seam_attributes, td + 112, 8);
        memcpy(out_info->td_attributes, td + 120, 8);
        memcpy(out_info->xfam, td + 128, 8);
        memcpy(out_info->mr_td, td + 136, 48);
        memcpy(out_info->rtmr0, td + 328, 48);
        memcpy(out_info->rtmr1, td + 376, 48);
        memcpy(out_info->rtmr2, td + 424, 48);
        memcpy(out_info->rtmr3, td + 472, 48);
        memcpy(out_info->report_data, td + 520, 64);
    }
    rc = 0;

out:
    EVP_PKEY_free(att_pkey);
    EVP_PKEY_free(pck_pkey);
    free_certs(pck_certs, n_pck);
    ERR_clear_error();
    return rc;
}

/* ------------------------------------------------------------------------- */
/* 2. Intel PCS v4 TCB Info & QE Identity signature verifier                 */
/* ------------------------------------------------------------------------- */

E2EE_API int e2ee_verify_intel_pcs_jws(
    const uint8_t *msg, size_t msg_len,
    const uint8_t *raw_sig64, size_t sig_len,
    const char *issuer_chain_pem,
    const char *root_ca_pem,
    const uint8_t *root_crl_der, size_t root_crl_len,
    int64_t verify_time_unix,
    char *err_buf, size_t err_buf_len) {
    if (!msg || msg_len == 0 || !raw_sig64 || sig_len != 64 || !issuer_chain_pem) {
        set_err(err_buf, err_buf_len, "invalid Intel PCS collateral arguments");
        return -1;
    }

    int custom_root = (root_ca_pem != NULL && root_ca_pem[0] != '\0') ? 1 : 0;
    const char *active_root = custom_root ? root_ca_pem : INTEL_SGX_ROOT_CA_PEM;

    X509 *certs[MAX_CHAIN_CERTS];
    int n_certs = parse_pem_certs(issuer_chain_pem, strlen(issuer_chain_pem), certs);
    if (n_certs < 1) {
        set_err(err_buf, err_buf_len, "failed to parse Intel PCS issuer certificate chain");
        return -1;
    }

    int rc = -1;
    EVP_PKEY *pkey = NULL;
    int verified_depth = 0;

    if (verify_x509_chain(certs[0], certs + 1, n_certs - 1,
                          active_root,
                          root_crl_der, root_crl_len,
                          NULL, 0,
                          0 /* full chain to root */,
                          verify_time_unix,
                          &verified_depth,
                          err_buf, err_buf_len) != 0) {
        goto out;
    }
    /* TCB Signing certificate MUST be issued directly by Intel SGX Root CA (depth 2). */
    if (verified_depth != 2) {
        set_err(err_buf, err_buf_len, "Intel PCS signer must be issued directly by Root CA (depth=%d)",
                verified_depth);
        goto out;
    }
    if (!custom_root) {
        char cn[128] = {0};
        get_cn_str(X509_get_subject_name(certs[0]), cn, sizeof(cn));
        if (strcmp(cn, "Intel SGX TCB Signing") != 0) {
            set_err(err_buf, err_buf_len, "unexpected Intel PCS signer CN '%s'", cn);
            goto out;
        }
    }

    pkey = X509_get_pubkey(certs[0]);
    if (!pkey_is_ec_curve(pkey, "prime256v1", "P-256")) {
        set_err(err_buf, err_buf_len, "Intel PCS signer key is not ECDSA P-256");
        goto out;
    }
    if (verify_raw_ecdsa(pkey, EVP_sha256(), msg, msg_len, raw_sig64, 32) != 0) {
        set_err(err_buf, err_buf_len, "Intel PCS collateral ECDSA-P256 signature invalid");
        goto out;
    }
    rc = 0;

out:
    EVP_PKEY_free(pkey);
    free_certs(certs, n_certs);
    ERR_clear_error();
    return rc;
}

/* ------------------------------------------------------------------------- */
/* 3. Responder certificate SPKI hash + attested_body signature verifier     */
/* ------------------------------------------------------------------------- */

E2EE_API int e2ee_verify_responder_sig(
    const uint8_t *cert_der, size_t cert_der_len,
    const uint8_t expected_spki_sha256[32],
    const uint8_t *attested_body, size_t attested_body_len,
    const uint8_t *sig, size_t sig_len,
    char *err_buf, size_t err_buf_len) {
    if (!cert_der || cert_der_len == 0 || !expected_spki_sha256) {
        set_err(err_buf, err_buf_len, "missing responder certificate DER");
        return -1;
    }

    const unsigned char *p = cert_der;
    X509 *cert = d2i_X509(NULL, &p, (long)cert_der_len);
    if (!cert || (size_t)(p - cert_der) != cert_der_len) {
        X509_free(cert);
        ERR_clear_error();
        set_err(err_buf, err_buf_len, "malformed responder DER certificate");
        return -1;
    }

    int rc = -1;
    unsigned char *spki_der = NULL;
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mctx = NULL;

    X509_PUBKEY *xpub = X509_get_X509_PUBKEY(cert);
    int spki_len = xpub ? i2d_X509_PUBKEY(xpub, &spki_der) : -1;
    if (spki_len <= 0 || !spki_der) {
        set_err(err_buf, err_buf_len, "failed to encode responder certificate SPKI");
        goto out;
    }

    uint8_t digest[32];
    SHA256(spki_der, (size_t)spki_len, digest);
    if (CRYPTO_memcmp(digest, expected_spki_sha256, 32) != 0) {
        set_err(err_buf, err_buf_len, "quote report_data[32:64] does not match responder certificate SPKI SHA-256");
        goto out;
    }

    if (sig != NULL || attested_body != NULL) {
        if (!sig || sig_len == 0 || !attested_body || attested_body_len == 0) {
            set_err(err_buf, err_buf_len, "incomplete responder signature / attested_body");
            goto out;
        }
        pkey = X509_get_pubkey(cert);
        if (!pkey) {
            set_err(err_buf, err_buf_len, "cannot extract public key from responder certificate");
            goto out;
        }
        if (EVP_PKEY_is_a(pkey, "RSA")) {
            if (EVP_PKEY_get_bits(pkey) < 2048) {
                set_err(err_buf, err_buf_len, "responder RSA key too small (<2048 bits)");
                goto out;
            }
            BIGNUM *e = NULL;
            if (EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_E, &e) != 1 || !e ||
                !BN_is_odd(e) || BN_num_bits(e) < 17) {
                BN_free(e);
                set_err(err_buf, err_buf_len, "responder RSA public exponent invalid");
                goto out;
            }
            BN_free(e);
        } else if (!pkey_is_ec_curve(pkey, "prime256v1", "secp384r1")) {
            set_err(err_buf, err_buf_len, "unsupported responder certificate key algorithm");
            goto out;
        }

        mctx = EVP_MD_CTX_new();
        if (!mctx) goto out;
        if (EVP_DigestVerifyInit(mctx, NULL, EVP_sha256(), NULL, pkey) != 1 ||
            EVP_DigestVerify(mctx, sig, sig_len, attested_body, attested_body_len) != 1) {
            set_err(err_buf, err_buf_len, "responder signature over attested_body failed verification");
            goto out;
        }
    }
    rc = 0;

out:
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    OPENSSL_free(spki_der);
    X509_free(cert);
    ERR_clear_error();
    return rc;
}

/* ------------------------------------------------------------------------- */
/* 4. NVIDIA GPU certificate chain & NRAS ES384 JWT verifiers                */
/* ------------------------------------------------------------------------- */

E2EE_API int e2ee_verify_gpu_cert_chain(
    const char *cert_chain_pem, size_t cert_chain_len,
    const char *root_ca_pem,
    int64_t verify_time_unix,
    uint8_t out_leaf_sha256[32],
    char *err_buf, size_t err_buf_len) {
    if (!cert_chain_pem || cert_chain_len == 0) {
        set_err(err_buf, err_buf_len, "empty GPU certificate chain");
        return -1;
    }

    int custom_root = (root_ca_pem != NULL && root_ca_pem[0] != '\0') ? 1 : 0;
    const char *active_root = custom_root ? root_ca_pem : NVIDIA_DEVICE_IDENTITY_CA_PEM;

    X509 *certs[MAX_CHAIN_CERTS];
    int n_certs = parse_pem_certs(cert_chain_pem, cert_chain_len, certs);
    if (n_certs < 2) {
        if (n_certs > 0) free_certs(certs, n_certs);
        set_err(err_buf, err_buf_len, "GPU PEM certificate chain has fewer than 2 certificates");
        return -1;
    }

    int rc = -1;
    if (verify_x509_chain(certs[0], certs + 1, n_certs - 1,
                          active_root,
                          NULL, 0, NULL, 0,
                          0 /* full chain to NVIDIA Device Identity CA */,
                          verify_time_unix,
                          NULL,
                          err_buf, err_buf_len) != 0) {
        goto out;
    }

    if (out_leaf_sha256) {
        unsigned int md_len = 0;
        if (X509_digest(certs[0], EVP_sha256(), out_leaf_sha256, &md_len) != 1 || md_len != 32) {
            set_err(err_buf, err_buf_len, "failed to hash GPU leaf certificate");
            goto out;
        }
    }
    rc = 0;

out:
    free_certs(certs, n_certs);
    ERR_clear_error();
    return rc;
}

E2EE_API int e2ee_verify_nras_jwt(
    const uint8_t *signing_input, size_t signing_input_len,
    const uint8_t *raw_sig, size_t raw_sig_len,
    const uint8_t *leaf_cert_der, size_t leaf_cert_len,
    const uint8_t *inter_cert_der, size_t inter_cert_len,
    const char *custom_inter_sha256_hex,
    int64_t verify_time_unix,
    char *err_buf, size_t err_buf_len) {
    if (!signing_input || signing_input_len == 0 || !raw_sig || raw_sig_len != 96 ||
        !leaf_cert_der || leaf_cert_len == 0 || !inter_cert_der || inter_cert_len == 0) {
        set_err(err_buf, err_buf_len, "invalid NRAS ES384 JWT or x5c certificate inputs");
        return -1;
    }

    /* Check x5c[1] intermediate CA against pinned NVIDIA NRAS Intermediate fingerprints */
    uint8_t inter_sha256[32];
    SHA256(inter_cert_der, inter_cert_len, inter_sha256);

    if (custom_inter_sha256_hex != NULL && custom_inter_sha256_hex[0] != '\0') {
        uint8_t custom_pin[32];
        if (hex_to_bytes32(custom_inter_sha256_hex, custom_pin) != 0 ||
            CRYPTO_memcmp(inter_sha256, custom_pin, 32) != 0) {
            set_err(err_buf, err_buf_len, "NRAS JWKS intermediate does not match configured test pin");
            return -1;
        }
    } else {
        if (CRYPTO_memcmp(inter_sha256, NRAS_INTERMEDIATE_004_SHA256, 32) != 0 &&
            CRYPTO_memcmp(inter_sha256, NRAS_INTERMEDIATE_005_SHA256, 32) != 0) {
            set_err(err_buf, err_buf_len, "NRAS JWKS intermediate CA is not a pinned NVIDIA NRAS Intermediate (004/005)");
            return -1;
        }
    }

    const unsigned char *p0 = leaf_cert_der;
    const unsigned char *p1 = inter_cert_der;
    X509 *leaf = d2i_X509(NULL, &p0, (long)leaf_cert_len);
    X509 *inter = d2i_X509(NULL, &p1, (long)inter_cert_len);
    if (!leaf || (size_t)(p0 - leaf_cert_der) != leaf_cert_len ||
        !inter || (size_t)(p1 - inter_cert_der) != inter_cert_len) {
        X509_free(leaf);
        X509_free(inter);
        ERR_clear_error();
        set_err(err_buf, err_buf_len, "malformed DER certificate in NRAS JWKS x5c");
        return -1;
    }

    int rc = -1;
    BIO *pem_bio = BIO_new(BIO_s_mem());
    EVP_PKEY *pkey = NULL;
    if (!pem_bio || PEM_write_bio_X509(pem_bio, inter) != 1) {
        set_err(err_buf, err_buf_len, "failed to serialize NRAS intermediate CA");
        goto out;
    }
    char *inter_pem_ptr = NULL;
    long inter_pem_len = BIO_get_mem_data(pem_bio, &inter_pem_ptr);
    if (inter_pem_len <= 0 || !inter_pem_ptr) goto out;

    /* Null-terminated copy for verify_x509_chain with partial_chain=1 */
    char *inter_pem = malloc((size_t)inter_pem_len + 1);
    if (!inter_pem) goto out;
    memcpy(inter_pem, inter_pem_ptr, (size_t)inter_pem_len);
    inter_pem[inter_pem_len] = '\0';

    int vdepth = 0;
    int chain_ok = verify_x509_chain(leaf, NULL, 0, inter_pem,
                                     NULL, 0, NULL, 0,
                                     1 /* partial chain anchored at pinned NRAS intermediate */,
                                     verify_time_unix, &vdepth,
                                     err_buf, err_buf_len);
    free(inter_pem);
    if (chain_ok != 0) goto out;
    if (vdepth != 2) {
        set_err(err_buf, err_buf_len, "NRAS signing leaf must chain directly to pinned intermediate");
        goto out;
    }

    pkey = X509_get_pubkey(leaf);
    if (!pkey_is_ec_curve(pkey, "secp384r1", "P-384")) {
        set_err(err_buf, err_buf_len, "NRAS signing certificate key is not ECDSA P-384");
        goto out;
    }
    if (verify_raw_ecdsa(pkey, EVP_sha384(), signing_input, signing_input_len, raw_sig, 48) != 0) {
        set_err(err_buf, err_buf_len, "NRAS JWT ES384 signature verification failed");
        goto out;
    }
    rc = 0;

out:
    EVP_PKEY_free(pkey);
    BIO_free(pem_bio);
    X509_free(leaf);
    X509_free(inter);
    ERR_clear_error();
    return rc;
}
