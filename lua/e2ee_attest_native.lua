--
-- e2ee_attest_native.lua - LuaJIT FFI bindings for hardware attestation
-- cryptographic verifiers in libe2ee_proxy.so.
--

local ffi = require("ffi")
local config = require("e2ee_config")

pcall(ffi.cdef, [[
    typedef struct {
        uint16_t version;
        uint16_t body_type;
        uint16_t qe_isv_svn;
        uint16_t pce_svn;
        uint8_t  pck_ca_type;
        uint8_t  debug;
        uint8_t  crl_checked;
        uint8_t  custom_root;
        uint8_t  fmspc[6];
        uint8_t  cpu_svn[16];
        uint8_t  tee_tcb_svn[16];
        uint8_t  tee_tcb_svn2[16];
        uint8_t  mr_seam[48];
        uint8_t  mr_signer_seam[48];
        uint8_t  seam_attributes[8];
        uint8_t  td_attributes[8];
        uint8_t  xfam[8];
        uint8_t  mr_td[48];
        uint8_t  rtmr0[48];
        uint8_t  rtmr1[48];
        uint8_t  rtmr2[48];
        uint8_t  rtmr3[48];
        uint8_t  report_data[64];
    } e2ee_tdx_quote_info_t;

    int e2ee_verify_tdx_quote(
        const uint8_t *quote, size_t quote_len,
        const char *root_ca_pem,
        const uint8_t *root_crl_der, size_t root_crl_len,
        const uint8_t *pck_crl_der, size_t pck_crl_len,
        int64_t verify_time_unix,
        e2ee_tdx_quote_info_t *out_info,
        char *err_buf, size_t err_buf_len);

    int e2ee_verify_intel_pcs_jws(
        const uint8_t *msg, size_t msg_len,
        const uint8_t *raw_sig64, size_t sig_len,
        const char *issuer_chain_pem,
        const char *root_ca_pem,
        const uint8_t *root_crl_der, size_t root_crl_len,
        int64_t verify_time_unix,
        char *err_buf, size_t err_buf_len);

    int e2ee_verify_responder_sig(
        const uint8_t *cert_der, size_t cert_der_len,
        const uint8_t expected_spki_sha256[32],
        const uint8_t *attested_body, size_t attested_body_len,
        const uint8_t *sig, size_t sig_len,
        char *err_buf, size_t err_buf_len);

    int e2ee_verify_gpu_cert_chain(
        const char *cert_chain_pem, size_t cert_chain_len,
        const char *root_ca_pem,
        int64_t verify_time_unix,
        uint8_t out_leaf_sha256[32],
        char *err_buf, size_t err_buf_len);

    int e2ee_verify_nras_jwt(
        const uint8_t *signing_input, size_t signing_input_len,
        const uint8_t *raw_sig, size_t raw_sig_len,
        const uint8_t *leaf_cert_der, size_t leaf_cert_len,
        const uint8_t *inter_cert_der, size_t inter_cert_len,
        const char *custom_inter_sha256_hex,
        int64_t verify_time_unix,
        char *err_buf, size_t err_buf_len);
]])

local _M = {}

local lib = nil
local load_err = nil

local function get_lib()
    if lib then
        return lib
    end
    local candidates = {
        config.E2EE_LIB_PATH,
        "native/out/libe2ee_proxy.so",
        "native/out/libe2ee_proxy.dylib",
    }
    local errs = {}
    for _, path in ipairs(candidates) do
        if path and path ~= "" then
            local ok, loaded = pcall(ffi.load, path)
            if ok and loaded then
                lib = loaded
                return lib
            end
            errs[#errs + 1] = tostring(loaded)
        end
    end
    load_err = table.concat(errs, "; ")
    return nil, load_err
end

local function to_hex(s)
    return (s:gsub(".", function(c)
        return string.format("%02x", c:byte())
    end))
end

local function bytes_array(ptr, n)
    local out = {}
    for i = 0, n - 1 do
        out[i + 1] = tonumber(ptr[i])
    end
    return out
end

function _M.available()
    local l, err = get_lib()
    return l ~= nil, err
end

function _M.verify_tdx_quote(quote_bin, opts)
    opts = opts or {}
    local l, lerr = get_lib()
    if not l then
        return nil, "native attestation library unavailable: " .. tostring(lerr)
    end
    if type(quote_bin) ~= "string" or #quote_bin == 0 then
        return nil, "empty TDX quote"
    end

    local info = ffi.new("e2ee_tdx_quote_info_t")
    local err_buf = ffi.new("char[256]")
    local root_pem = (opts.root_ca_pem and opts.root_ca_pem ~= "") and opts.root_ca_pem or nil
    local root_crl = (opts.root_crl_der and #opts.root_crl_der > 0)
        and ffi.cast("const uint8_t*", opts.root_crl_der) or nil
    local root_crl_len = (opts.root_crl_der and #opts.root_crl_der > 0) and #opts.root_crl_der or 0
    local pck_crl = (opts.pck_crl_der and #opts.pck_crl_der > 0)
        and ffi.cast("const uint8_t*", opts.pck_crl_der) or nil
    local pck_crl_len = (opts.pck_crl_der and #opts.pck_crl_der > 0) and #opts.pck_crl_der or 0
    local vtime = tonumber(opts.verify_time) or 0

    local rc = l.e2ee_verify_tdx_quote(
        ffi.cast("const uint8_t*", quote_bin), #quote_bin,
        root_pem,
        root_crl, root_crl_len,
        pck_crl, pck_crl_len,
        vtime,
        info,
        err_buf, 256
    )
    if rc ~= 0 then
        return nil, ffi.string(err_buf)
    end

    return {
        version = tonumber(info.version),
        body_type = tonumber(info.body_type),
        qe_isv_svn = tonumber(info.qe_isv_svn),
        pce_svn = tonumber(info.pce_svn),
        pck_ca = tonumber(info.pck_ca_type) == 2 and "platform" or "processor",
        debug = tonumber(info.debug) ~= 0,
        crl_checked = tonumber(info.crl_checked) ~= 0,
        custom_root = tonumber(info.custom_root) ~= 0,
        fmspc = to_hex(ffi.string(info.fmspc, 6)):upper(),
        cpu_svn = bytes_array(info.cpu_svn, 16),
        tee_tcb_svn = bytes_array(info.tee_tcb_svn, 16),
        tee_tcb_svn2 = bytes_array(info.tee_tcb_svn2, 16),
        mr_seam = ffi.string(info.mr_seam, 48),
        mr_signer_seam = to_hex(ffi.string(info.mr_signer_seam, 48)),
        seam_attributes = ffi.string(info.seam_attributes, 8),
        td_attributes = ffi.string(info.td_attributes, 8),
        xfam = ffi.string(info.xfam, 8),
        mr_td = ffi.string(info.mr_td, 48),
        rtmr0 = ffi.string(info.rtmr0, 48),
        rtmr1 = ffi.string(info.rtmr1, 48),
        rtmr2 = ffi.string(info.rtmr2, 48),
        rtmr3 = ffi.string(info.rtmr3, 48),
        report_data = ffi.string(info.report_data, 64),
    }
end

function _M.verify_intel_pcs_jws(msg_json, raw_sig64, issuer_chain_pem, opts)
    opts = opts or {}
    local l, lerr = get_lib()
    if not l then
        return nil, "native attestation library unavailable: " .. tostring(lerr)
    end
    if type(msg_json) ~= "string" or #msg_json == 0 or type(raw_sig64) ~= "string" or #raw_sig64 ~= 64
       or type(issuer_chain_pem) ~= "string" or #issuer_chain_pem == 0 then
        return nil, "invalid Intel PCS JWS inputs"
    end
    local err_buf = ffi.new("char[256]")
    local root_pem = (opts.root_ca_pem and opts.root_ca_pem ~= "") and opts.root_ca_pem or nil
    local root_crl = (opts.root_crl_der and #opts.root_crl_der > 0)
        and ffi.cast("const uint8_t*", opts.root_crl_der) or nil
    local root_crl_len = (opts.root_crl_der and #opts.root_crl_der > 0) and #opts.root_crl_der or 0
    local vtime = tonumber(opts.verify_time) or 0

    local rc = l.e2ee_verify_intel_pcs_jws(
        ffi.cast("const uint8_t*", msg_json), #msg_json,
        ffi.cast("const uint8_t*", raw_sig64), #raw_sig64,
        issuer_chain_pem,
        root_pem,
        root_crl, root_crl_len,
        vtime,
        err_buf, 256
    )
    if rc ~= 0 then
        return nil, ffi.string(err_buf)
    end
    return true
end

function _M.verify_responder_sig(cert_der, expected_spki_sha256, attested_body, sig)
    local l, lerr = get_lib()
    if not l then
        return nil, "native attestation library unavailable: " .. tostring(lerr)
    end
    if type(cert_der) ~= "string" or #cert_der == 0
       or type(expected_spki_sha256) ~= "string" or #expected_spki_sha256 ~= 32 then
        return nil, "invalid responder certificate or report_data[32:64]"
    end
    local err_buf = ffi.new("char[256]")
    local body_ptr = attested_body and ffi.cast("const uint8_t*", attested_body) or nil
    local body_len = attested_body and #attested_body or 0
    local sig_ptr = sig and ffi.cast("const uint8_t*", sig) or nil
    local sig_len = sig and #sig or 0

    local rc = l.e2ee_verify_responder_sig(
        ffi.cast("const uint8_t*", cert_der), #cert_der,
        ffi.cast("const uint8_t*", expected_spki_sha256),
        body_ptr, body_len,
        sig_ptr, sig_len,
        err_buf, 256
    )
    if rc ~= 0 then
        return nil, ffi.string(err_buf)
    end
    return true
end

function _M.verify_gpu_cert_chain(cert_chain_pem, opts)
    opts = opts or {}
    local l, lerr = get_lib()
    if not l then
        return nil, "native attestation library unavailable: " .. tostring(lerr)
    end
    if type(cert_chain_pem) ~= "string" or #cert_chain_pem == 0 then
        return nil, "empty GPU certificate chain"
    end
    local err_buf = ffi.new("char[256]")
    local leaf_sha = ffi.new("uint8_t[32]")
    local root_pem = (opts.gpu_root_ca_pem and opts.gpu_root_ca_pem ~= "") and opts.gpu_root_ca_pem or nil
    local vtime = tonumber(opts.verify_time) or 0

    local rc = l.e2ee_verify_gpu_cert_chain(
        cert_chain_pem, #cert_chain_pem,
        root_pem,
        vtime,
        leaf_sha,
        err_buf, 256
    )
    if rc ~= 0 then
        return nil, ffi.string(err_buf)
    end
    return to_hex(ffi.string(leaf_sha, 32))
end

function _M.verify_nras_jwt(signing_input, raw_sig, leaf_cert_der, inter_cert_der, opts)
    opts = opts or {}
    local l, lerr = get_lib()
    if not l then
        return nil, "native attestation library unavailable: " .. tostring(lerr)
    end
    if type(signing_input) ~= "string" or #signing_input == 0
       or type(raw_sig) ~= "string" or #raw_sig ~= 96
       or type(leaf_cert_der) ~= "string" or #leaf_cert_der == 0
       or type(inter_cert_der) ~= "string" or #inter_cert_der == 0 then
        return nil, "invalid NRAS JWT or JWKS x5c inputs"
    end
    local err_buf = ffi.new("char[256]")
    local custom_pin = (opts.nras_inter_sha256 and opts.nras_inter_sha256 ~= "")
        and opts.nras_inter_sha256 or nil
    local vtime = tonumber(opts.verify_time) or 0

    local rc = l.e2ee_verify_nras_jwt(
        ffi.cast("const uint8_t*", signing_input), #signing_input,
        ffi.cast("const uint8_t*", raw_sig), #raw_sig,
        ffi.cast("const uint8_t*", leaf_cert_der), #leaf_cert_der,
        ffi.cast("const uint8_t*", inter_cert_der), #inter_cert_der,
        custom_pin,
        vtime,
        err_buf, 256
    )
    if rc ~= 0 then
        return nil, ffi.string(err_buf)
    end
    return true
end

return _M
