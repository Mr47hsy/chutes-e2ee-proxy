/*
 * E2EE Proxy API - shared library for the OpenResty/Lua proxy.
 *
 * The signatures below are consumed verbatim by lua/e2ee_crypto.lua through
 * LuaJIT FFI (ffi.cdef). Do not change them without changing the cdef.
 *
 * Return-value conventions:
 *   int functions       0 = success, non-zero = failure
 *   size_t gzip funcs   number of bytes written, 0 = failure
 */

#ifndef E2EE_PROXY_API_H
#define E2EE_PROXY_API_H

#include <stdint.h>
#include <stddef.h>

#if defined(_WIN32)
#define E2EE_API __declspec(dllexport)
#else
#define E2EE_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Initialization. Always succeeds in this fork (no anti-debug, no caller checks). */
E2EE_API int e2ee_init(void);

/* Human-readable build description: ML-KEM backend, crypto provider, build date. */
E2EE_API const char *e2ee_build_info(void);

/*
 * TLS certificate & key retrieval (DER).
 *
 * Kept for ABI compatibility with the upstream .so. This fork does not embed
 * any certificate material; all four always return -1 and set *len = 0.
 * TLS is configured from files by entrypoint.sh instead.
 */
E2EE_API int e2ee_get_cert_der(uint8_t *out, size_t *len);
E2EE_API int e2ee_get_intermediate_der(uint8_t *out, size_t *len);
E2EE_API int e2ee_get_root_der(uint8_t *out, size_t *len);
E2EE_API int e2ee_get_privkey_der(uint8_t *out, size_t *len);

/* ML-KEM-768 Post-Quantum Key Encapsulation */

#define E2EE_MLKEM_PK_SIZE   1184
#define E2EE_MLKEM_SK_SIZE   2400
#define E2EE_MLKEM_CT_SIZE   1088
#define E2EE_MLKEM_SS_SIZE   32

E2EE_API int e2ee_mlkem_keygen(uint8_t pk[E2EE_MLKEM_PK_SIZE],
                               uint8_t sk[E2EE_MLKEM_SK_SIZE]);

E2EE_API int e2ee_mlkem_encapsulate(const uint8_t *pk,
                                    uint8_t ct[E2EE_MLKEM_CT_SIZE],
                                    uint8_t ss[E2EE_MLKEM_SS_SIZE]);

E2EE_API int e2ee_mlkem_decapsulate(const uint8_t *sk,
                                    const uint8_t ct[E2EE_MLKEM_CT_SIZE],
                                    uint8_t ss[E2EE_MLKEM_SS_SIZE]);

/* HKDF-SHA256 Key Derivation (RFC 5869) */
E2EE_API int e2ee_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                              const uint8_t *salt, size_t salt_len,
                              const uint8_t *info, size_t info_len,
                              uint8_t *okm, size_t okm_len);

/*
 * ChaCha20-Poly1305 AEAD (RFC 8439), 96-bit nonce, 128-bit tag, NO AAD.
 * ciphertext/plaintext buffers must hold pt_len / ct_len bytes; they may alias.
 */
E2EE_API int e2ee_chacha20_seal(const uint8_t key[32], const uint8_t nonce[12],
                                const uint8_t *plaintext, size_t pt_len,
                                uint8_t *ciphertext, uint8_t tag[16]);

E2EE_API int e2ee_chacha20_open(const uint8_t key[32], const uint8_t nonce[12],
                                const uint8_t *ciphertext, size_t ct_len,
                                const uint8_t tag[16], uint8_t *plaintext);

/* Gzip (RFC 1952 framing, not raw deflate). Returns bytes written, 0 on failure. */
E2EE_API size_t e2ee_gzip_compress(const uint8_t *in, size_t in_len,
                                   uint8_t *out, size_t out_max);

E2EE_API size_t e2ee_gzip_decompress(const uint8_t *in, size_t in_len,
                                     uint8_t *out, size_t out_max);

/* Random bytes (CSPRNG). Aborts the process if no entropy source works. */
E2EE_API void e2ee_random_bytes(uint8_t *out, size_t len);

/*
 * Hardware attestation cryptographic verifiers (OpenSSL libcrypto).
 *
 *   e2ee_verify_tdx_quote       Intel DCAP TDX Quote v4/v5: PCK X.509 chain
 *                               up to pinned Intel SGX Root CA (with optional
 *                               Root/PCK DER CRLs), PCK SGX extension parsing,
 *                               QE Report ECDSA-P256 signature + Intel TD_QE
 *                               identity + AK binding, Quote ECDSA-P256 sig.
 *   e2ee_verify_intel_pcs_jws   Intel PCS v4 TCB Info / QE Identity raw JSON
 *                               ECDSA-P256 signature + TCB Signing X.509 chain.
 *   e2ee_verify_responder_sig   Evidence X.509 certificate SPKI SHA-256 match
 *                               against report_data[32:64] + RSA/ECDSA SHA-256
 *                               signature over attested_body.
 *   e2ee_verify_gpu_cert_chain  NVIDIA GPU PEM X.509 certificate chain up to
 *                               pinned NVIDIA Device Identity CA + leaf SHA-256.
 *   e2ee_verify_nras_jwt        NVIDIA NRAS ES384 JWT signature + JWKS x5c
 *                               chain anchored to pinned NRAS Intermediate CAs.
 */
typedef struct {
    uint16_t version;            /* 4 or 5 */
    uint16_t body_type;          /* 2 = TD10, 3 = TD15, 4 = TD15Ex */
    uint16_t qe_isv_svn;         /* QE Report ISVSVN */
    uint16_t pce_svn;            /* PCK extension PCESVN */
    uint8_t  pck_ca_type;        /* 1 = processor, 2 = platform */
    uint8_t  debug;              /* 1 if td_attributes TUD byte != 0 */
    uint8_t  crl_checked;        /* 1 if Root + PCK CRL revocation ran */
    uint8_t  custom_root;        /* 1 if custom root_ca_pem override used */
    uint8_t  fmspc[6];           /* PCK extension FMSPC */
    uint8_t  cpu_svn[16];        /* PCK extension CPUSVN */
    uint8_t  tee_tcb_svn[16];    /* TDReport10 tee_tcb_svn */
    uint8_t  tee_tcb_svn2[16];   /* TDReport15 tee_tcb_svn2 (zero on TD10) */
    uint8_t  mr_seam[48];        /* TDReport10 mr_seam */
    uint8_t  mr_signer_seam[48]; /* TDReport10 mr_signer_seam */
    uint8_t  seam_attributes[8]; /* TDReport10 seam_attributes */
    uint8_t  td_attributes[8];   /* TDReport10 td_attributes */
    uint8_t  xfam[8];            /* TDReport10 xfam */
    uint8_t  mr_td[48];          /* TDReport10 mr_td */
    uint8_t  rtmr0[48];          /* TDReport10 rtmr0 */
    uint8_t  rtmr1[48];          /* TDReport10 rtmr1 */
    uint8_t  rtmr2[48];          /* TDReport10 rtmr2 */
    uint8_t  rtmr3[48];          /* TDReport10 rtmr3 */
    uint8_t  report_data[64];    /* TDReport10 report_data */
} e2ee_tdx_quote_info_t;

E2EE_API int e2ee_verify_tdx_quote(
    const uint8_t *quote, size_t quote_len,
    const char *root_ca_pem,
    const uint8_t *root_crl_der, size_t root_crl_len,
    const uint8_t *pck_crl_der, size_t pck_crl_len,
    int64_t verify_time_unix,
    e2ee_tdx_quote_info_t *out_info,
    char *err_buf, size_t err_buf_len);

E2EE_API int e2ee_verify_intel_pcs_jws(
    const uint8_t *msg, size_t msg_len,
    const uint8_t *raw_sig64, size_t sig_len,
    const char *issuer_chain_pem,
    const char *root_ca_pem,
    const uint8_t *root_crl_der, size_t root_crl_len,
    int64_t verify_time_unix,
    char *err_buf, size_t err_buf_len);

E2EE_API int e2ee_verify_responder_sig(
    const uint8_t *cert_der, size_t cert_der_len,
    const uint8_t expected_spki_sha256[32],
    const uint8_t *attested_body, size_t attested_body_len,
    const uint8_t *sig, size_t sig_len,
    char *err_buf, size_t err_buf_len);

E2EE_API int e2ee_verify_gpu_cert_chain(
    const char *cert_chain_pem, size_t cert_chain_len,
    const char *root_ca_pem,
    int64_t verify_time_unix,
    uint8_t out_leaf_sha256[32],
    char *err_buf, size_t err_buf_len);

E2EE_API int e2ee_verify_nras_jwt(
    const uint8_t *signing_input, size_t signing_input_len,
    const uint8_t *raw_sig, size_t raw_sig_len,
    const uint8_t *leaf_cert_der, size_t leaf_cert_len,
    const uint8_t *inter_cert_der, size_t inter_cert_len,
    const char *custom_inter_sha256_hex,
    int64_t verify_time_unix,
    char *err_buf, size_t err_buf_len);

#ifdef __cplusplus
}
#endif

#endif /* E2EE_PROXY_API_H */
