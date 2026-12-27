/*
 * selftest.c - offline verification of libe2ee_proxy primitives.
 *
 * Built and executed by native/build.sh --selftest, which the Docker build
 * runs as a gate. Every check here is against a published vector or a
 * property that must hold for the Chutes wire format:
 *
 *   ML-KEM-768        NIST ACVP FIPS 203 KATs (keyGen, encaps, decaps, implicit
 *                     rejection). These pass ONLY for FIPS 203 ML-KEM; a Kyber
 *                     round-3 build fails them by design.
 *   HKDF-SHA256       RFC 5869 A.1-A.3
 *   ChaCha20          RFC 8439 2.4.2 keystream (through the seal path)
 *   AEAD (no AAD)     Wycheproof chacha20_poly1305 empty-AAD cases + tamper checks
 *   gzip              round-trip, framing, garbage rejection
 *   random            basic sanity
 *
 * What this cannot prove: that Chutes' instances speak the same ML-KEM
 * variant. Only a real end-to-end request proves that (README).
 */
#include "e2ee_proxy_api.h"
#include "mlkem_backend.h"
#include "selftest_kat.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

static int failures = 0;
static int checks = 0;

#define CHECK(cond, ...) do { \
    checks++; \
    if (!(cond)) { \
        failures++; \
        fprintf(stderr, "  FAIL %s:%d: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
    } \
} while (0)

static void hexdump_prefix(const char *label, const uint8_t *b, size_t n) {
    fprintf(stderr, "    %s=", label);
    for (size_t i = 0; i < n && i < 16; i++) fprintf(stderr, "%02x", b[i]);
    fprintf(stderr, "%s\n", n > 16 ? "..." : "");
}

/* ------------------------------------------------------------------------- */

static void test_mlkem_sizes_and_roundtrip(void) {
    printf("[mlkem] backend: %s\n", E2EE_MLKEM_BACKEND_NAME);
    CHECK(E2EE_MLKEM_PK_SIZE == 1184 && E2EE_MLKEM_SK_SIZE == 2400 &&
          E2EE_MLKEM_CT_SIZE == 1088 && E2EE_MLKEM_SS_SIZE == 32, "size constants");

    for (int i = 0; i < 10; i++) {
        uint8_t pk[E2EE_MLKEM_PK_SIZE], sk[E2EE_MLKEM_SK_SIZE];
        uint8_t ct[E2EE_MLKEM_CT_SIZE], ss1[32], ss2[32];
        CHECK(e2ee_mlkem_keygen(pk, sk) == 0, "keygen rc");
        CHECK(e2ee_mlkem_encapsulate(pk, ct, ss1) == 0, "encaps rc");
        CHECK(e2ee_mlkem_decapsulate(sk, ct, ss2) == 0, "decaps rc");
        CHECK(memcmp(ss1, ss2, 32) == 0, "round-trip shared secret mismatch (iter %d)", i);

        /* Tampered ciphertext must yield a different (implicit-rejection) secret. */
        uint8_t bad[E2EE_MLKEM_CT_SIZE];
        memcpy(bad, ct, sizeof bad);
        bad[i * 97 % E2EE_MLKEM_CT_SIZE] ^= 0x01;
        uint8_t ss3[32];
        CHECK(e2ee_mlkem_decapsulate(sk, bad, ss3) == 0, "decaps(bad) rc");
        CHECK(memcmp(ss1, ss3, 32) != 0, "tampered ct produced the same secret (iter %d)", i);
    }
    /* Two keygens must differ (RNG actually wired in). */
    uint8_t pk1[E2EE_MLKEM_PK_SIZE], sk1[E2EE_MLKEM_SK_SIZE];
    uint8_t pk2[E2EE_MLKEM_PK_SIZE], sk2[E2EE_MLKEM_SK_SIZE];
    e2ee_mlkem_keygen(pk1, sk1);
    e2ee_mlkem_keygen(pk2, sk2);
    CHECK(memcmp(pk1, pk2, sizeof pk1) != 0, "two keygens produced identical pk");
}

static void test_mlkem_kat(void) {
#if E2EE_MLKEM_HAS_DERAND
    printf("[mlkem] NIST ACVP FIPS 203 KATs (keyGen vsId=%d, encapDecap vsId=%d)\n",
           KAT_ACVP_KEYGEN_VSID, KAT_ACVP_ENCAPDECAP_VSID);

    /* keyGen: coins = d || z */
    {
        uint8_t coins[64], pk[E2EE_MLKEM_PK_SIZE], sk[E2EE_MLKEM_SK_SIZE];
        memcpy(coins, KAT_KEYGEN_D, 32);
        memcpy(coins + 32, KAT_KEYGEN_Z, 32);
        CHECK(mlkem_keypair_derand(pk, sk, coins) == 0, "keypair_derand rc");
        CHECK(memcmp(pk, KAT_KEYGEN_EK, E2EE_MLKEM_PK_SIZE) == 0, "keyGen KAT: ek mismatch");
        CHECK(memcmp(sk, KAT_KEYGEN_DK, E2EE_MLKEM_SK_SIZE) == 0, "keyGen KAT: dk mismatch");
    }
    /* encaps: coins = m */
    {
        uint8_t ct[E2EE_MLKEM_CT_SIZE], ss[32];
        CHECK(mlkem_enc_derand(ct, ss, KAT_ENCAP_EK, KAT_ENCAP_M) == 0, "enc_derand rc");
        CHECK(memcmp(ct, KAT_ENCAP_C, E2EE_MLKEM_CT_SIZE) == 0, "encaps KAT: ciphertext mismatch");
        CHECK(memcmp(ss, KAT_ENCAP_K, 32) == 0, "encaps KAT: shared secret mismatch");
        if (memcmp(ss, KAT_ENCAP_K, 32) != 0) {
            hexdump_prefix("got ", ss, 32);
            hexdump_prefix("want", KAT_ENCAP_K, 32);
        }
        /* and the public decaps path recovers it */
        uint8_t ss2[32];
        CHECK(e2ee_mlkem_decapsulate(KAT_ENCAP_DK, KAT_ENCAP_C, ss2) == 0, "decaps rc");
        CHECK(memcmp(ss2, KAT_ENCAP_K, 32) == 0, "decaps of KAT ciphertext mismatch");
    }
    /* decaps: valid */
    {
        uint8_t ss[32];
        CHECK(e2ee_mlkem_decapsulate(KAT_DECAP_VALID_DK, KAT_DECAP_VALID_C, ss) == 0, "decaps rc");
        CHECK(memcmp(ss, KAT_DECAP_VALID_K, 32) == 0, "decaps KAT (valid): mismatch");
    }
    /* decaps: modified ciphertext -> implicit rejection value must match FIPS 203 J(z||c) */
    {
        uint8_t ss[32];
        CHECK(e2ee_mlkem_decapsulate(KAT_DECAP_REJECT_DK, KAT_DECAP_REJECT_C, ss) == 0, "decaps rc");
        CHECK(memcmp(ss, KAT_DECAP_REJECT_K, 32) == 0,
              "decaps KAT (implicit rejection): mismatch -- not FIPS 203 behaviour");
    }
#else
    printf("[mlkem] backend has no deterministic API; NIST FIPS 203 KATs skipped "
           "(this backend is NOT FIPS 203 and will not interoperate with a FIPS 203 peer)\n");
#endif
}

/* ------------------------------------------------------------------------- */

static void test_hkdf(void) {
    printf("[hkdf] RFC 5869 SHA-256 cases: %zu\n", (size_t)HKDF_CASES_N);
    for (size_t i = 0; i < HKDF_CASES_N; i++) {
        const hkdf_case_t *c = &HKDF_CASES[i];
        uint8_t okm[256];
        int rc = e2ee_hkdf_sha256(c->ikm, c->ikm_len,
                                  c->salt_len ? c->salt : NULL, c->salt_len,
                                  c->info_len ? c->info : NULL, c->info_len,
                                  okm, c->okm_len);
        CHECK(rc == 0, "%s: rc=%d", c->name, rc);
        CHECK(memcmp(okm, c->okm, c->okm_len) == 0, "%s: OKM mismatch", c->name);
    }
    /* Shape used by the protocol: 32-byte ss, 16-byte salt, ascii info, 32-byte key. */
    {
        uint8_t ss[32], salt[16], key1[32], key2[32];
        e2ee_random_bytes(ss, 32);
        e2ee_random_bytes(salt, 16);
        CHECK(e2ee_hkdf_sha256(ss, 32, salt, 16, (const uint8_t *)"e2e-req-v1", 10, key1, 32) == 0, "protocol hkdf");
        CHECK(e2ee_hkdf_sha256(ss, 32, salt, 16, (const uint8_t *)"e2e-resp-v1", 11, key2, 32) == 0, "protocol hkdf");
        CHECK(memcmp(key1, key2, 32) != 0, "req/resp keys must differ (domain separation)");
        CHECK(e2ee_hkdf_sha256(ss, 32, salt, 16, (const uint8_t *)"x", 1, key1, 255 * 32 + 1) != 0,
              "must reject okm_len > 255*HashLen");
    }
}

/* ------------------------------------------------------------------------- */

static void test_chacha20_rfc8439(void) {
    printf("[aead] RFC 8439 2.4.2 keystream via seal (%zu bytes)\n", (size_t)KAT_RFC8439_PT_LEN);
    uint8_t ct[KAT_RFC8439_PT_LEN], tag[16];
    CHECK(e2ee_chacha20_seal(KAT_RFC8439_KEY, KAT_RFC8439_NONCE,
                             KAT_RFC8439_PT, KAT_RFC8439_PT_LEN, ct, tag) == 0, "seal rc");
    CHECK(memcmp(ct, KAT_RFC8439_CT, KAT_RFC8439_PT_LEN) == 0,
          "ChaCha20 keystream mismatch (wrong counter or nonce handling)");
    uint8_t pt[KAT_RFC8439_PT_LEN];
    CHECK(e2ee_chacha20_open(KAT_RFC8439_KEY, KAT_RFC8439_NONCE, ct, sizeof ct, tag, pt) == 0, "open rc");
    CHECK(memcmp(pt, KAT_RFC8439_PT, sizeof pt) == 0, "open plaintext mismatch");
}

static void test_aead_wycheproof(void) {
    printf("[aead] Wycheproof chacha20_poly1305 empty-AAD cases: %zu\n", (size_t)AEAD_CASES_N);
    for (size_t i = 0; i < AEAD_CASES_N; i++) {
        const aead_case_t *c = &AEAD_CASES[i];
        uint8_t *ct = malloc(c->msg_len + 1);
        uint8_t *pt = malloc(c->msg_len + 1);
        uint8_t tag[16];

        CHECK(e2ee_chacha20_seal(c->key, c->iv, c->msg, c->msg_len, ct, tag) == 0, "tc%d seal rc", c->tcId);
        CHECK(memcmp(ct, c->ct, c->msg_len) == 0, "tc%d ciphertext mismatch", c->tcId);
        CHECK(memcmp(tag, c->tag, 16) == 0, "tc%d tag mismatch", c->tcId);

        CHECK(e2ee_chacha20_open(c->key, c->iv, c->ct, c->msg_len, c->tag, pt) == 0, "tc%d open rc", c->tcId);
        CHECK(memcmp(pt, c->msg, c->msg_len) == 0, "tc%d plaintext mismatch", c->tcId);

        /* tamper: tag bit flip */
        uint8_t badtag[16];
        memcpy(badtag, c->tag, 16);
        badtag[i % 16] ^= 0x80;
        CHECK(e2ee_chacha20_open(c->key, c->iv, c->ct, c->msg_len, badtag, pt) != 0,
              "tc%d accepted a corrupted tag", c->tcId);

        /* tamper: ciphertext bit flip (only when there is ciphertext) */
        if (c->msg_len > 0) {
            memcpy(ct, c->ct, c->msg_len);
            ct[c->msg_len / 2] ^= 0x01;
            CHECK(e2ee_chacha20_open(c->key, c->iv, ct, c->msg_len, c->tag, pt) != 0,
                  "tc%d accepted corrupted ciphertext", c->tcId);
            /* and the output was scrubbed */
            int allzero = 1;
            for (size_t k = 0; k < c->msg_len; k++) if (pt[k]) { allzero = 0; break; }
            CHECK(allzero, "tc%d leaked plaintext on auth failure", c->tcId);
        }
        /* nonce change must fail */
        uint8_t badiv[12];
        memcpy(badiv, c->iv, 12);
        badiv[0] ^= 0x01;
        CHECK(e2ee_chacha20_open(c->key, badiv, c->ct, c->msg_len, c->tag, pt) != 0,
              "tc%d accepted wrong nonce", c->tcId);
        free(ct);
        free(pt);
    }
    /* large in-place style buffer (1 MiB) round-trips */
    {
        size_t n = 1u << 20;
        uint8_t *buf = malloc(n), *ct = malloc(n), *pt = malloc(n);
        uint8_t key[32], nonce[12], tag[16];
        e2ee_random_bytes(key, 32);
        e2ee_random_bytes(nonce, 12);
        for (size_t k = 0; k < n; k++) buf[k] = (uint8_t)(k * 31u);
        CHECK(e2ee_chacha20_seal(key, nonce, buf, n, ct, tag) == 0, "1MiB seal");
        CHECK(e2ee_chacha20_open(key, nonce, ct, n, tag, pt) == 0, "1MiB open");
        CHECK(memcmp(buf, pt, n) == 0, "1MiB round-trip");
        free(buf); free(ct); free(pt);
    }
}

/* ------------------------------------------------------------------------- */

static void test_gzip(void) {
    printf("[gzip] round-trip / framing\n");
    const char *msg = "{\"model\":\"x\",\"messages\":[{\"role\":\"user\",\"content\":\"hello hello hello\"}]}";
    size_t n = strlen(msg);
    uint8_t comp[4096], decomp[4096];
    size_t clen = e2ee_gzip_compress((const uint8_t *)msg, n, comp, sizeof comp);
    CHECK(clen > 0, "compress failed");
    CHECK(clen >= 18 && comp[0] == 0x1f && comp[1] == 0x8b, "output is not gzip-framed (got %02x%02x)", comp[0], comp[1]);
    /* ISIZE trailer = uncompressed length (the Lua side relies on this to size buffers) */
    if (clen >= 4) {
        uint32_t isize = (uint32_t)comp[clen - 4] | ((uint32_t)comp[clen - 3] << 8)
                       | ((uint32_t)comp[clen - 2] << 16) | ((uint32_t)comp[clen - 1] << 24);
        CHECK(isize == n, "gzip ISIZE trailer %u != %zu", isize, n);
    }
    size_t dlen = e2ee_gzip_decompress(comp, clen, decomp, sizeof decomp);
    CHECK(dlen == n, "decompress length %zu != %zu", dlen, n);
    CHECK(dlen == n && memcmp(decomp, msg, n) == 0, "decompress content mismatch");

    /* Output buffer too small must fail cleanly, not truncate. */
    CHECK(e2ee_gzip_decompress(comp, clen, decomp, 8) == 0, "undersized output accepted");
    CHECK(e2ee_gzip_compress((const uint8_t *)msg, n, comp, 4) == 0, "undersized compress output accepted");

    /* Garbage rejected. */
    uint8_t junk[64];
    e2ee_random_bytes(junk, sizeof junk);
    junk[0] = 0x00;
    CHECK(e2ee_gzip_decompress(junk, sizeof junk, decomp, sizeof decomp) == 0, "garbage decompressed");

    /* Incompressible payload (simulates base64 image) with a deflateBound-ish buffer. */
    {
        size_t big = 512 * 1024;
        uint8_t *in = malloc(big);
        e2ee_random_bytes(in, big);
        size_t bound = big + (big >> 12) + (big >> 14) + (big >> 25) + 64;
        uint8_t *out = malloc(bound);
        size_t got = e2ee_gzip_compress(in, big, out, bound);
        CHECK(got > 0, "incompressible 512KiB failed within bound %zu", bound);
        uint8_t *back = malloc(big);
        CHECK(e2ee_gzip_decompress(out, got, back, big) == big, "incompressible round-trip len");
        CHECK(memcmp(in, back, big) == 0, "incompressible round-trip content");
        free(in); free(out); free(back);
    }
    /* Empty input compresses to a valid empty gzip member. */
    {
        size_t got = e2ee_gzip_compress((const uint8_t *)"", 0, comp, sizeof comp);
        CHECK(got > 0, "empty compress");
        /* empty decompress is defined as failure (0) by our API; ensure no crash */
        (void)e2ee_gzip_decompress(comp, got, decomp, sizeof decomp);
    }
}

/* ------------------------------------------------------------------------- */

static void test_random_and_stubs(void) {
    printf("[misc] random / init / cert stubs\n");
    uint8_t a[32] = {0}, b[32] = {0};
    e2ee_random_bytes(a, 32);
    e2ee_random_bytes(b, 32);
    CHECK(memcmp(a, b, 32) != 0, "two random draws identical");
    int nz = 0;
    for (int i = 0; i < 32; i++) nz |= a[i];
    CHECK(nz != 0, "random draw all zero");

    CHECK(e2ee_init() == 0, "init");
    CHECK(e2ee_build_info() != NULL && strstr(e2ee_build_info(), "mlkem=") != NULL, "build info");

    uint8_t buf[8];
    size_t len = sizeof buf;
    CHECK(e2ee_get_cert_der(buf, &len) != 0 && len == 0, "cert stub must fail with len=0");
    len = sizeof buf;
    CHECK(e2ee_get_privkey_der(buf, &len) != 0 && len == 0, "privkey stub must fail with len=0");
}

/* ------------------------------------------------------------------------- */
/* Hardware attestation verifier self-tests                                  */
/* ------------------------------------------------------------------------- */

static EVP_PKEY *gen_ec_key(const char *curve) {
    EVP_PKEY *k = EVP_EC_gen(curve);
    return k;
}

static EVP_PKEY *gen_rsa_key(unsigned int bits) {
    return EVP_RSA_gen(bits);
}

static int add_x509_ext(X509 *issuer, X509 *subj, int nid, const char *val) {
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, subj, NULL, NULL, 0);
    X509_EXTENSION *ex = X509V3_EXT_conf_nid(NULL, &ctx, nid, (char *)val);
    if (!ex) return -1;
    int ok = X509_add_ext(subj, ex, -1);
    X509_EXTENSION_free(ex);
    return ok == 1 ? 0 : -1;
}

/* Minimal valid Intel SGX PCK extension (OID 1.2.840.113741.1.13.1):
 * FMSPC = B0C06F000000, PCESVN = 11, CPUSVN = 04040202040100050000000000000000 */
static int add_pck_sgx_ext(X509 *leaf) {
    static const uint8_t sgx_ext_der[] = {
        0x30, 0x59,
        /* TCB container: SEQUENCE { OID 1.2.840.113741.1.13.1.2, SEQUENCE { PCESVN, CPUSVN } } */
        0x30, 0x41,
        0x06, 0x0a, 0x2a, 0x86, 0x48, 0x86, 0xf8, 0x4d, 0x01, 0x0d, 0x01, 0x02,
        0x30, 0x33,
        /* PCESVN (.2.17) = 11 */
        0x30, 0x10,
        0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf8, 0x4d, 0x01, 0x0d, 0x01, 0x02, 0x11,
        0x02, 0x01, 0x0b,
        /* CPUSVN (.2.18) = 16 bytes */
        0x30, 0x1f,
        0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf8, 0x4d, 0x01, 0x0d, 0x01, 0x02, 0x12,
        0x04, 0x10,
        0x04, 0x04, 0x02, 0x02, 0x04, 0x01, 0x00, 0x05,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        /* FMSPC (.4) = B0C06F000000 */
        0x30, 0x14,
        0x06, 0x0a, 0x2a, 0x86, 0x48, 0x86, 0xf8, 0x4d, 0x01, 0x0d, 0x01, 0x04,
        0x04, 0x06, 0xb0, 0xc0, 0x6f, 0x00, 0x00, 0x00
    };
    ASN1_OBJECT *oid = OBJ_txt2obj("1.2.840.113741.1.13.1", 1);
    ASN1_OCTET_STRING *oct = ASN1_OCTET_STRING_new();
    if (!oid || !oct) return -1;
    ASN1_OCTET_STRING_set(oct, sgx_ext_der, sizeof(sgx_ext_der));
    X509_EXTENSION *ex = X509_EXTENSION_create_by_OBJ(NULL, oid, 0, oct);
    ASN1_OCTET_STRING_free(oct);
    ASN1_OBJECT_free(oid);
    if (!ex) return -1;
    int ok = X509_add_ext(leaf, ex, -1);
    X509_EXTENSION_free(ex);
    return ok == 1 ? 0 : -1;
}

static X509 *make_cert(const char *cn, EVP_PKEY *subj_key,
                       X509 *issuer_cert, EVP_PKEY *issuer_key,
                       long serial, int is_ca, int add_sgx, const EVP_MD *md) {
    X509 *c = X509_new();
    if (!c) return NULL;
    X509_set_version(c, 2); /* X.509 v3 */
    ASN1_INTEGER_set(X509_get_serialNumber(c), serial);
    X509_gmtime_adj(X509_getm_notBefore(c), -3600);
    X509_gmtime_adj(X509_getm_notAfter(c), 86400 * 30);
    X509_set_pubkey(c, subj_key);

    X509_NAME *nm = X509_get_subject_name(c);
    X509_NAME_add_entry_by_txt(nm, "C", MBSTRING_ASC, (const unsigned char *)"US", -1, -1, 0);
    X509_NAME_add_entry_by_txt(nm, "O", MBSTRING_ASC, (const unsigned char *)"Test", -1, -1, 0);
    X509_NAME_add_entry_by_txt(nm, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0);
    X509_set_issuer_name(c, issuer_cert ? X509_get_subject_name(issuer_cert) : nm);

    X509 *iss = issuer_cert ? issuer_cert : c;
    add_x509_ext(iss, c, NID_basic_constraints, is_ca ? "critical,CA:TRUE" : "critical,CA:FALSE");
    add_x509_ext(iss, c, NID_key_usage,
                 is_ca ? "critical,keyCertSign,cRLSign" : "critical,digitalSignature");
    add_x509_ext(iss, c, NID_subject_key_identifier, "hash");
    add_x509_ext(iss, c, NID_authority_key_identifier, "keyid:always");
    if (add_sgx) add_pck_sgx_ext(c);

    if (X509_sign(c, issuer_key, md) <= 0) {
        X509_free(c);
        return NULL;
    }
    return c;
}

static char *certs_to_pem(X509 **certs, int n) {
    BIO *b = BIO_new(BIO_s_mem());
    for (int i = 0; i < n; i++) PEM_write_bio_X509(b, certs[i]);
    char *p = NULL;
    long len = BIO_get_mem_data(b, &p);
    char *out = malloc((size_t)len + 1);
    memcpy(out, p, (size_t)len);
    out[len] = '\0';
    BIO_free(b);
    return out;
}

static size_t make_der_crl(X509 *issuer, EVP_PKEY *issuer_key, long revoked_serial,
                           uint8_t *out, size_t out_max) {
    X509_CRL *crl = X509_CRL_new();
    X509_CRL_set_version(crl, 1);
    X509_CRL_set_issuer_name(crl, X509_get_subject_name(issuer));
    ASN1_TIME *t0 = ASN1_TIME_new(), *t1 = ASN1_TIME_new();
    X509_gmtime_adj(t0, -3600);
    X509_gmtime_adj(t1, 86400);
    X509_CRL_set1_lastUpdate(crl, t0);
    X509_CRL_set1_nextUpdate(crl, t1);
    if (revoked_serial > 0) {
        X509_REVOKED *rev = X509_REVOKED_new();
        ASN1_INTEGER *ser = ASN1_INTEGER_new();
        ASN1_INTEGER_set(ser, revoked_serial);
        X509_REVOKED_set_serialNumber(rev, ser);
        X509_REVOKED_set_revocationDate(rev, t0);
        X509_CRL_add0_revoked(crl, rev);
        ASN1_INTEGER_free(ser);
    }
    ASN1_TIME_free(t0);
    ASN1_TIME_free(t1);
    X509_CRL_sort(crl);
    X509_CRL_sign(crl, issuer_key, EVP_sha256());
    unsigned char *der = NULL;
    int len = i2d_X509_CRL(crl, &der);
    X509_CRL_free(crl);
    if (len <= 0 || (size_t)len > out_max) {
        OPENSSL_free(der);
        return 0;
    }
    memcpy(out, der, (size_t)len);
    OPENSSL_free(der);
    return (size_t)len;
}

static int sign_raw_ecdsa(EVP_PKEY *pkey, const EVP_MD *md,
                          const uint8_t *msg, size_t msg_len,
                          uint8_t *out_rs, size_t coord_len) {
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    size_t dlen = 0;
    if (EVP_DigestSignInit(mctx, NULL, md, NULL, pkey) != 1) return -1;
    if (EVP_DigestSign(mctx, NULL, &dlen, msg, msg_len) != 1) return -1;
    uint8_t *der = malloc(dlen);
    if (EVP_DigestSign(mctx, der, &dlen, msg, msg_len) != 1) { free(der); return -1; }
    EVP_MD_CTX_free(mctx);

    const unsigned char *p = der;
    ECDSA_SIG *es = d2i_ECDSA_SIG(NULL, &p, (long)dlen);
    free(der);
    if (!es) return -1;
    const BIGNUM *r = NULL, *s = NULL;
    ECDSA_SIG_get0(es, &r, &s);
    BN_bn2binpad(r, out_rs, (int)coord_len);
    BN_bn2binpad(s, out_rs + coord_len, (int)coord_len);
    ECDSA_SIG_free(es);
    return 0;
}

static void write_le16_st(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)((v >> 8) & 0xff);
}
static void write_le32_st(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)((v >> 8) & 0xff);
    p[2] = (uint8_t)((v >> 16) & 0xff);
    p[3] = (uint8_t)((v >> 24) & 0xff);
}

static void test_attest_verifiers(void) {
    printf("[attest] Intel DCAP TDX quote / PCS / responder / NVIDIA GPU & NRAS verifiers\n");

    EVP_PKEY *root_k = gen_ec_key("prime256v1");
    EVP_PKEY *pck_ca_k = gen_ec_key("prime256v1");
    EVP_PKEY *pck_leaf_k = gen_ec_key("prime256v1");
    EVP_PKEY *tcb_sign_k = gen_ec_key("prime256v1");
    EVP_PKEY *ak_k = gen_ec_key("prime256v1");
    EVP_PKEY *rogue_root_k = gen_ec_key("prime256v1");

    X509 *root_c = make_cert("Intel SGX Root CA", root_k, NULL, root_k, 1, 1, 0, EVP_sha256());
    X509 *rogue_root_c = make_cert("Rogue Root CA", rogue_root_k, NULL, rogue_root_k, 1, 1, 0, EVP_sha256());
    X509 *pck_ca_c = make_cert("Intel SGX PCK Platform CA", pck_ca_k, root_c, root_k, 2, 1, 0, EVP_sha256());
    X509 *pck_leaf_c = make_cert("Intel SGX PCK Certificate", pck_leaf_k, pck_ca_c, pck_ca_k, 10, 0, 1, EVP_sha256());
    X509 *tcb_sign_c = make_cert("Intel SGX TCB Signing", tcb_sign_k, root_c, root_k, 20, 0, 0, EVP_sha256());

    char *root_pem = certs_to_pem(&root_c, 1);
    char *rogue_root_pem = certs_to_pem(&rogue_root_c, 1);
    X509 *pck_chain_arr[3] = { pck_leaf_c, pck_ca_c, root_c };
    char *pck_chain_pem = certs_to_pem(pck_chain_arr, 3);
    X509 *tcb_chain_arr[2] = { tcb_sign_c, root_c };
    char *tcb_chain_pem = certs_to_pem(tcb_chain_arr, 2);

    /* Extract raw 64-byte x||y from ak_k */
    uint8_t ak_pub_sec1[65];
    size_t ak_pub_len = 0;
    EVP_PKEY_get_octet_string_param(ak_k, "encoded-pub-key", ak_pub_sec1, sizeof(ak_pub_sec1), &ak_pub_len);
    CHECK(ak_pub_len == 65 && ak_pub_sec1[0] == 0x04, "AK uncompressed P-256 point");

    /* Build QE Report (384 bytes) + signature */
    uint8_t qe_auth[32];
    memset(qe_auth, 0xA5, sizeof(qe_auth));
    uint8_t qe_report[384];
    memset(qe_report, 0, sizeof(qe_report));
    qe_report[48] = 0x11; /* SGX attributes: INITTED | MODE64BIT, DEBUG=0 */
    write_le16_st(qe_report + 256, 2); /* isv_prod_id = 2 (TD_QE) */
    write_le16_st(qe_report + 258, 8); /* isv_svn = 8 */
    {
        uint8_t pre[96];
        memcpy(pre, ak_pub_sec1 + 1, 64);
        memcpy(pre + 64, qe_auth, 32);
        SHA256(pre, sizeof(pre), qe_report + 320);
    }
    uint8_t qe_sig[64];
    CHECK(sign_raw_ecdsa(pck_leaf_k, EVP_sha256(), qe_report, sizeof(qe_report), qe_sig, 32) == 0, "sign QE report");

    /* Assemble TDX Quote v4 */
    size_t pck_pem_len = strlen(pck_chain_pem);
    uint32_t outer_size = (uint32_t)(384 + 64 + 2 + 32 + 2 + 4 + pck_pem_len);
    uint32_t sig_data_len = 134u + outer_size;
    size_t quote_len = 636u + sig_data_len;
    uint8_t *quote = calloc(1, quote_len);

    write_le16_st(quote + 0, 4);
    write_le16_st(quote + 2, 2);
    write_le32_st(quote + 4, 0x81);
    static const uint8_t qe_vid[16] = {
        0x93, 0x9a, 0x72, 0x33, 0xf7, 0x9c, 0x4c, 0xa9,
        0x94, 0x0a, 0x0d, 0xb3, 0x95, 0x7f, 0x06, 0x07
    };
    memcpy(quote + 12, qe_vid, 16);
    memset(quote + 48 + 136, 0x26, 48); /* mr_td */
    memset(quote + 48 + 328, 0xAA, 48); /* rtmr0 */
    memset(quote + 48 + 520, 0x55, 64); /* report_data */

    uint8_t quote_sig[64];
    CHECK(sign_raw_ecdsa(ak_k, EVP_sha256(), quote, 632, quote_sig, 32) == 0, "sign TDX quote");

    write_le32_st(quote + 632, sig_data_len);
    uint8_t *sd = quote + 636;
    memcpy(sd, quote_sig, 64);
    memcpy(sd + 64, ak_pub_sec1 + 1, 64);
    write_le16_st(sd + 128, 6);
    write_le32_st(sd + 130, outer_size);
    memcpy(sd + 134, qe_report, 384);
    memcpy(sd + 134 + 384, qe_sig, 64);
    write_le16_st(sd + 134 + 448, 32);
    memcpy(sd + 134 + 450, qe_auth, 32);
    write_le16_st(sd + 134 + 482, 5);
    write_le32_st(sd + 134 + 484, (uint32_t)pck_pem_len);
    memcpy(sd + 134 + 488, pck_chain_pem, pck_pem_len);

    uint8_t root_crl[2048], pck_crl_ok[2048], pck_crl_revoked[2048];
    size_t root_crl_len = make_der_crl(root_c, root_k, 0, root_crl, sizeof(root_crl));
    size_t pck_crl_ok_len = make_der_crl(pck_ca_c, pck_ca_k, 0, pck_crl_ok, sizeof(pck_crl_ok));
    size_t pck_crl_rev_len = make_der_crl(pck_ca_c, pck_ca_k, 10 /* revoke PCK leaf */, pck_crl_revoked, sizeof(pck_crl_revoked));

    e2ee_tdx_quote_info_t info;
    char err[256];

    /* 1a. Valid DCAP quote + valid CRLs must pass */
    CHECK(e2ee_verify_tdx_quote(quote, quote_len, root_pem,
                                root_crl, root_crl_len,
                                pck_crl_ok, pck_crl_ok_len,
                                0, &info, err, sizeof(err)) == 0,
          "valid TDX quote rejected: %s", err);
    CHECK(info.version == 4 && info.pce_svn == 11 && info.qe_isv_svn == 8 &&
          info.pck_ca_type == 2 && info.crl_checked == 1 && info.debug == 0,
          "parsed TDX quote info mismatch");
    CHECK(info.fmspc[0] == 0xb0 && info.fmspc[1] == 0xc0 && info.fmspc[2] == 0x6f, "FMSPC parsed");

    /* 1b. Pinned Intel Root CA MUST reject a quote signed by our synthetic root */
    CHECK(e2ee_verify_tdx_quote(quote, quote_len, NULL /* production Intel Root */,
                                NULL, 0, NULL, 0, 0, &info, err, sizeof(err)) != 0,
          "production Intel Root accepted synthetic PCK chain");

    /* 1c. Rogue custom root MUST reject */
    CHECK(e2ee_verify_tdx_quote(quote, quote_len, rogue_root_pem,
                                NULL, 0, NULL, 0, 0, &info, err, sizeof(err)) != 0,
          "wrong root CA accepted quote");

    /* 1d. Forged quote signature / MITM report_data tamper MUST reject */
    quote[48 + 520] ^= 0x01;
    CHECK(e2ee_verify_tdx_quote(quote, quote_len, root_pem,
                                NULL, 0, NULL, 0, 0, &info, err, sizeof(err)) != 0,
          "tampered report_data accepted without valid hardware signature");
    quote[48 + 520] ^= 0x01;

    /* 1e. Revoked PCK leaf in CRL MUST reject */
    CHECK(e2ee_verify_tdx_quote(quote, quote_len, root_pem,
                                root_crl, root_crl_len,
                                pck_crl_revoked, pck_crl_rev_len,
                                0, &info, err, sizeof(err)) != 0,
          "revoked PCK leaf certificate accepted");

    /* 2. Intel PCS JWS verification */
    const char *pcs_msg = "{\"id\":\"TDX\",\"version\":3,\"fmspc\":\"B0C06F000000\"}";
    uint8_t pcs_sig[64];
    CHECK(sign_raw_ecdsa(tcb_sign_k, EVP_sha256(), (const uint8_t *)pcs_msg, strlen(pcs_msg), pcs_sig, 32) == 0,
          "sign PCS JWS");
    CHECK(e2ee_verify_intel_pcs_jws((const uint8_t *)pcs_msg, strlen(pcs_msg), pcs_sig, 64,
                                    tcb_chain_pem, root_pem, root_crl, root_crl_len,
                                    0, err, sizeof(err)) == 0,
          "valid PCS JWS rejected: %s", err);
    /* PCK leaf trying to sign PCS JWS (depth 3 instead of direct child of Root CA) MUST reject */
    uint8_t bad_pcs_sig[64];
    sign_raw_ecdsa(pck_leaf_k, EVP_sha256(), (const uint8_t *)pcs_msg, strlen(pcs_msg), bad_pcs_sig, 32);
    CHECK(e2ee_verify_intel_pcs_jws((const uint8_t *)pcs_msg, strlen(pcs_msg), bad_pcs_sig, 64,
                                    pck_chain_pem, root_pem, NULL, 0,
                                    0, err, sizeof(err)) != 0,
          "depth-3 leaf accepted as Intel PCS TCB signer");

    /* 3. Responder RSA-2048 certificate SPKI binding & attested_body signature */
    EVP_PKEY *resp_k = gen_rsa_key(2048);
    X509 *resp_c = make_cert("td-attest-responder", resp_k, NULL, resp_k, 1, 0, 0, EVP_sha256());
    unsigned char *resp_der = NULL;
    int resp_der_len = i2d_X509(resp_c, &resp_der);
    unsigned char *spki_der = NULL;
    int spki_len = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(resp_c), &spki_der);
    uint8_t spki_sha[32];
    SHA256(spki_der, (size_t)spki_len, spki_sha);

    const char *att_body = "{\"nonce\":\"1111\",\"evidence\":{\"quote\":\"...\"}}";
    EVP_MD_CTX *rmctx = EVP_MD_CTX_new();
    size_t rsig_len = 0;
    EVP_DigestSignInit(rmctx, NULL, EVP_sha256(), NULL, resp_k);
    EVP_DigestSign(rmctx, NULL, &rsig_len, (const uint8_t *)att_body, strlen(att_body));
    uint8_t *rsig = malloc(rsig_len);
    EVP_DigestSign(rmctx, rsig, &rsig_len, (const uint8_t *)att_body, strlen(att_body));
    EVP_MD_CTX_free(rmctx);

    CHECK(e2ee_verify_responder_sig(resp_der, (size_t)resp_der_len, spki_sha,
                                    (const uint8_t *)att_body, strlen(att_body),
                                    rsig, rsig_len, err, sizeof(err)) == 0,
          "valid responder signature rejected: %s", err);
    rsig[0] ^= 0xff;
    CHECK(e2ee_verify_responder_sig(resp_der, (size_t)resp_der_len, spki_sha,
                                    (const uint8_t *)att_body, strlen(att_body),
                                    rsig, rsig_len, err, sizeof(err)) != 0,
          "corrupted responder signature accepted");

    /* 4. NVIDIA GPU cert chain & NRAS ES384 JWT verification */
    EVP_PKEY *gpu_root_k = gen_ec_key("secp384r1");
    EVP_PKEY *gpu_leaf_k = gen_ec_key("secp384r1");
    X509 *gpu_root_c = make_cert("NVIDIA Device Identity CA", gpu_root_k, NULL, gpu_root_k, 1, 1, 0, EVP_sha384());
    X509 *gpu_leaf_c = make_cert("GH100 GSP", gpu_leaf_k, gpu_root_c, gpu_root_k, 2, 0, 0, EVP_sha384());
    char *gpu_root_pem = certs_to_pem(&gpu_root_c, 1);
    X509 *gpu_chain_arr[2] = { gpu_leaf_c, gpu_root_c };
    char *gpu_chain_pem = certs_to_pem(gpu_chain_arr, 2);
    uint8_t leaf_fp[32];
    CHECK(e2ee_verify_gpu_cert_chain(gpu_chain_pem, strlen(gpu_chain_pem), gpu_root_pem,
                                     0, leaf_fp, err, sizeof(err)) == 0,
          "valid GPU cert chain rejected: %s", err);
    CHECK(e2ee_verify_gpu_cert_chain(gpu_chain_pem, strlen(gpu_chain_pem), NULL /* real NVIDIA root */,
                                     0, leaf_fp, err, sizeof(err)) != 0,
          "real NVIDIA root accepted synthetic GPU chain");

    unsigned char *nras_inter_der = NULL, *nras_leaf_der = NULL;
    int nras_inter_len = i2d_X509(gpu_root_c, &nras_inter_der);
    int nras_leaf_len = i2d_X509(gpu_leaf_c, &nras_leaf_der);
    uint8_t inter_sha[32];
    SHA256(nras_inter_der, (size_t)nras_inter_len, inter_sha);
    char inter_hex[65];
    for (int i = 0; i < 32; i++) snprintf(inter_hex + i * 2, 3, "%02x", inter_sha[i]);

    const char *jwt_in = "eyJhbGciOiJFUzM4NCJ9.eyJ4LW52aWRpYS1vdmVyYWxsLWF0dC1yZXN1bHQiOnRydWV9";
    uint8_t jwt_sig[96];
    CHECK(sign_raw_ecdsa(gpu_leaf_k, EVP_sha384(), (const uint8_t *)jwt_in, strlen(jwt_in), jwt_sig, 48) == 0,
          "sign ES384 JWT");
    CHECK(e2ee_verify_nras_jwt((const uint8_t *)jwt_in, strlen(jwt_in), jwt_sig, 96,
                               nras_leaf_der, (size_t)nras_leaf_len,
                               nras_inter_der, (size_t)nras_inter_len,
                               inter_hex, 0, err, sizeof(err)) == 0,
          "valid NRAS ES384 JWT rejected: %s", err);
    CHECK(e2ee_verify_nras_jwt((const uint8_t *)jwt_in, strlen(jwt_in), jwt_sig, 96,
                               nras_leaf_der, (size_t)nras_leaf_len,
                               nras_inter_der, (size_t)nras_inter_len,
                               NULL /* real NVIDIA NRAS pins */, 0, err, sizeof(err)) != 0,
          "real NVIDIA NRAS pins accepted synthetic intermediate");

    OPENSSL_free(nras_inter_der);
    OPENSSL_free(nras_leaf_der);
    free(gpu_root_pem);
    free(gpu_chain_pem);
    X509_free(gpu_leaf_c);
    X509_free(gpu_root_c);
    EVP_PKEY_free(gpu_leaf_k);
    EVP_PKEY_free(gpu_root_k);
    free(rsig);
    OPENSSL_free(spki_der);
    OPENSSL_free(resp_der);
    X509_free(resp_c);
    EVP_PKEY_free(resp_k);
    free(quote);
    free(tcb_chain_pem);
    free(pck_chain_pem);
    free(rogue_root_pem);
    free(root_pem);
    X509_free(tcb_sign_c);
    X509_free(pck_leaf_c);
    X509_free(pck_ca_c);
    X509_free(rogue_root_c);
    X509_free(root_c);
    EVP_PKEY_free(rogue_root_k);
    EVP_PKEY_free(ak_k);
    EVP_PKEY_free(tcb_sign_k);
    EVP_PKEY_free(pck_leaf_k);
    EVP_PKEY_free(pck_ca_k);
    EVP_PKEY_free(root_k);
}

/* ------------------------------------------------------------------------- */

int main(void) {
    printf("=== libe2ee_proxy self-test ===\n%s\n", e2ee_build_info());
    test_mlkem_sizes_and_roundtrip();
    test_mlkem_kat();
    test_hkdf();
    test_chacha20_rfc8439();
    test_aead_wycheproof();
    test_gzip();
    test_random_and_stubs();
    test_attest_verifiers();
    printf("=== %d checks, %d failures ===\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
