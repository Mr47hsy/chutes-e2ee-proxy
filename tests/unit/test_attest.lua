local T = require("ngx_mock")
local sha256 = require("sha256_pure")
local config = require("e2ee_config")
local native = require("e2ee_attest_native")
local attest = require("e2ee_attest")

-- Inject pure-Lua SHA-256 / base64 / deterministic RNG for unit testing
attest._deps.sha256 = sha256
attest._deps.b64decode = ngx.decode_base64

local NONCE = string.rep("\x11", 32)
attest._deps.random_bytes = function(n)
    return NONCE:sub(1, n)
end

local function to_hex(s)
    return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end

local function from_hex(h)
    return (h:gsub("%x%x", function(cc) return string.char(tonumber(cc, 16)) end))
end

local function b64url(s)
    return ngx.encode_base64(s):gsub("%+", "-"):gsub("/", "_"):gsub("=+$", "")
end

local PK_RAW = string.rep("\xAB", 1184)
local PK_B64 = ngx.encode_base64(PK_RAW)

-- Load real pinned rows from conf/tdx_measurements.json so unit tests exercise
-- the actual bundled reproducible-build measurement manifest.
local PINNED_150_ROW, PINNED_162_ROW
do
    local f = assert(io.open("conf/tdx_measurements.json", "rb"))
    local rows = assert(T.json.decode(f:read("*a")))
    f:close()
    for _, r in ipairs(rows) do
        if not PINNED_150_ROW and r.version == "1.5.0" and r.expected_gpus[1] == "h200" then
            PINNED_150_ROW = r
        elseif not PINNED_162_ROW and r.version == "1.6.2" and r.expected_gpus[1] == "b300" and r.nvswitch_count == 0 then
            PINNED_162_ROW = r
        end
    end
    assert(PINNED_150_ROW and PINNED_162_ROW, "expected 1.5.0 and 1.6.2 rows in conf/tdx_measurements.json")
end

local RESP_CERT_DER = "MOCK_RESPONDER_CERT_DER_V1"
local RESP_SPKI_SHA = sha256("SPKI:" .. RESP_CERT_DER)

-- Build a synthetic TDX v4 quote (48-byte header + 584-byte TDReport10 + trailer).
-- Unless signed via OpenSSL, the real native verifier will reject its signature!
local function build_quote(opts)
    opts = opts or {}
    local function le16(v) return string.char(v % 256, math.floor(v / 256) % 256) end
    local function le32(v)
        return string.char(v % 256, math.floor(v / 256) % 256,
                           math.floor(v / 65536) % 256, math.floor(v / 16777216) % 256)
    end
    local qe_vid = opts.qe_vendor_id or attest.INTEL_QE_VENDOR_ID
    local header = le16(opts.version or 4) .. le16(opts.att_key_type or 2) .. le32(opts.tee_type or 0x81)
        .. le16(0) .. le16(0) .. qe_vid .. string.rep("\0", 20)
    assert(#header == 48)

    local row = opts.row or PINNED_150_ROW
    local nonce_hex = opts.nonce_hex or to_hex(NONCE)
    local rd_lo = opts.report_data_lo or sha256(nonce_hex .. PK_B64)
    local rd_hi = opts.report_data_hi or RESP_SPKI_SHA
    local report_data = opts.report_data or (rd_lo .. rd_hi)
    assert(#report_data == 64)

    local td_attributes = opts.td_attributes or string.rep("\0", 8)
    local tee_tcb_svn = opts.tee_tcb_svn or ("\x0d\x01\x04" .. string.rep("\0", 13))
    local body = tee_tcb_svn                                 -- tee_tcb_svn      +0
        .. string.rep("\0", 48)                              -- mr_seam          +16
        .. string.rep("\0", 48)                              -- mr_signer_seam   +64
        .. string.rep("\0", 8)                               -- seam_attributes  +112
        .. td_attributes                                     -- td_attributes    +120
        .. string.rep("\5", 8)                               -- xfam             +128
        .. (opts.mr_td or from_hex(row.mrtd))                -- mr_td            +136
        .. string.rep("\0", 48)                              -- mr_config_id     +184
        .. string.rep("\0", 48)                              -- mr_owner         +232
        .. string.rep("\0", 48)                              -- mr_owner_config  +280
        .. (opts.rtmr0 or from_hex(row.rtmr0))               -- rtmr0            +328
        .. (opts.rtmr1 or from_hex(row.rtmr1))               -- rtmr1            +376
        .. (opts.rtmr2 or from_hex(row.rtmr2))               -- rtmr2            +424
        .. (opts.rtmr3 or from_hex(row.rtmr3))               -- rtmr3            +472
        .. report_data                                       -- report_data      +520
    assert(#body == 584, "body must be 584 bytes, got " .. #body)
    local sig_section = opts.trailer or (le32(64) .. "SYNTH_SIG_OK" .. string.rep("\0", 52))
    return header .. body .. sig_section
end

-- ---------------------------------------------------------------------------
-- 1. Real C OpenSSL FFI regression test for Security Issue #1 (forged quote)
-- ---------------------------------------------------------------------------
T.test("Security Issue #1: forged TDX quote without valid Intel DCAP hardware signature is REJECTED", function()
    local has_native, nerr = native.available()
    T.truthy(has_native, "libe2ee_proxy.so must be built for FFI verification test: " .. tostring(nerr))
    -- Attacker crafts a 632+ byte quote binding their MITM pubkey with a fake 700-byte signature blob
    local mitm_pk_b64 = ngx.encode_base64(string.rep("\xEE", 1184))
    local forged_quote = build_quote({
        report_data = sha256(to_hex(NONCE) .. mitm_pk_b64) .. RESP_SPKI_SHA,
        trailer = "\xbc\x02\x00\x00" .. string.rep("\x42", 700),
    })
    local ok, err = attest.check_quote(forged_quote, NONCE, mitm_pk_b64, { skip_collateral = true })
    T.falsy(ok, "forged quote MUST NOT pass check_quote")
    T.truthy(err and err:find("Intel DCAP hardware signature verification failed", 1, true), err)
end)

T.test("quote layout: 48 + 584 = 632, header checks and helper parsers", function()
    local q = build_quote()
    T.truthy(#q >= attest.MIN_QUOTE_LEN)
    T.eq(attest.MIN_QUOTE_LEN, 632)
    local p = attest._parse_quote(q)
    T.eq(p.version, 4)
    T.eq(p.xfam, string.rep("\5", 8))
    T.eq(to_hex(p.mr_td), PINNED_150_ROW.mrtd)
    T.eq(attest._iso_to_epoch("2026-12-27T00:00:00Z"), 1798329600)
    local raw_slice = attest._extract_json_member_raw('{"tcbInfo":{"id":"TDX","nested":{"a":"}"}},"signature":"00"}', "tcbInfo")
    T.eq(raw_slice, '{"id":"TDX","nested":{"a":"}"}}')

    T.truthy(attest._looks_like_tdx_quote(build_quote()))
    T.truthy(attest._looks_like_tdx_quote(build_quote({ version = 5 })))
    T.falsy(attest._looks_like_tdx_quote(build_quote({ version = 3 })))
    T.falsy(attest._looks_like_tdx_quote(build_quote({ att_key_type = 3 })))
    T.falsy(attest._looks_like_tdx_quote(build_quote({ tee_type = 0 })))
    T.falsy(attest._looks_like_tdx_quote(build_quote():sub(1, 600)))
end)

-- ---------------------------------------------------------------------------
-- Mock cryptographic hooks for deterministic Lua policy-engine unit tests
-- (the C OpenSSL primitives themselves are tested in native/selftest.c and above)
-- ---------------------------------------------------------------------------
local mock_revoked = false

local function install_policy_crypto_mocks()
    mock_revoked = false
    attest._deps.verify_time = 1798329600 -- 2026-12-27T00:00:00Z

    attest._deps.verify_tdx_quote = function(qbin, opts)
        if not qbin:find("SYNTH_SIG_OK", 633, true) then
            return nil, "TDX quote ECDSA-P256 hardware signature verification failed"
        end
        if opts and opts.pck_crl_der == "\x30CRL_REVOKED" then
            return nil, "X.509 certificate chain verification failed at depth 0: certificate revoked"
        end
        local p = attest._parse_quote(qbin)
        local tcb_arr, cpu_arr = {}, {}
        for i = 1, 16 do
            tcb_arr[i] = p.tee_tcb_svn:byte(i)
            cpu_arr[i] = 5
        end
        return {
            version = p.version,
            body_type = 2,
            qe_isv_svn = 8,
            pce_svn = 11,
            pck_ca = "platform",
            debug = (p.td_attributes:byte(1) ~= 0),
            crl_checked = (opts and opts.pck_crl_der ~= nil) or false,
            custom_root = false,
            fmspc = "B0C06F000000",
            cpu_svn = cpu_arr,
            tee_tcb_svn = tcb_arr,
            tee_tcb_svn2 = tcb_arr,
            mr_seam = p.mr_seam,
            mr_signer_seam = to_hex(p.mr_signer_seam),
            seam_attributes = p.seam_attributes,
            td_attributes = p.td_attributes,
            xfam = p.xfam,
            mr_td = p.mr_td,
            rtmr0 = p.rtmr0,
            rtmr1 = p.rtmr1,
            rtmr2 = p.rtmr2,
            rtmr3 = p.rtmr3,
            report_data = p.report_data,
        }
    end

    attest._deps.verify_intel_pcs_jws = function(msg_raw, sig_bin, chain_pem)
        if sig_bin ~= string.rep("\xAA", 64) or not chain_pem:find("BEGIN CERTIFICATE", 1, true) then
            return nil, "Intel PCS collateral ECDSA-P256 signature invalid"
        end
        if not msg_raw or #msg_raw == 0 then
            return nil, "empty PCS message"
        end
        return true
    end

    attest._deps.verify_responder_sig = function(cert_der, spki_sha, att_body, sig)
        if sha256("SPKI:" .. cert_der) ~= spki_sha then
            return nil, "quote report_data[32:64] does not match responder certificate SPKI SHA-256"
        end
        if sig or att_body then
            if sig ~= sha256("RSASIG:" .. cert_der .. ":" .. (att_body or "")) then
                return nil, "responder signature over attested_body failed verification"
            end
        end
        return true
    end

    attest._deps.verify_gpu_cert_chain = function(cert_pem)
        if not cert_pem:find("VALID_GPU_CERT:", 1, true) then
            return nil, "X.509 certificate chain verification failed"
        end
        return to_hex(sha256(cert_pem))
    end

    attest._deps.verify_nras_jwt = function(signing_input, raw_sig, leaf_der, inter_der)
        if leaf_der ~= "NRAS_LEAF_DER" or inter_der ~= "NRAS_INTER_DER" then
            return nil, "NRAS JWKS intermediate CA is not a pinned NVIDIA NRAS Intermediate"
        end
        local expect = sha256("ES384:" .. signing_input) .. string.rep("\x33", 64)
        if raw_sig ~= expect then
            return nil, "NRAS JWT ES384 signature verification failed"
        end
        return true
    end
end

local function make_es384_jwt(claims, bad_sig)
    local h = b64url(T.json.encode({ alg = "ES384", kid = "nv-kid-1" }))
    local p = b64url(T.json.encode(claims))
    local sin = h .. "." .. p
    local sig = bad_sig and string.rep("\x00", 96) or (sha256("ES384:" .. sin) .. string.rep("\x33", 64))
    return sin .. "." .. b64url(sig)
end

local function make_pcs_tcb_body(opts)
    opts = opts or {}
    local comps = {}
    for i = 1, 16 do
        comps[i] = { svn = (i == 3 and 4 or 0) }
    end
    local sgx_comps = {}
    for i = 1, 16 do
        sgx_comps[i] = { svn = 4 }
    end
    local tcb_info = {
        id = "TDX",
        version = 3,
        fmspc = opts.fmspc or "B0C06F000000",
        issueDate = opts.issueDate or "2026-12-01T00:00:00Z",
        nextUpdate = opts.nextUpdate or "2027-01-15T00:00:00Z",
        tdxModule = {
            mrsigner = string.rep("0", 96),
            attributes = string.rep("0", 16),
            attributesMask = string.rep("f", 16),
        },
        tdxModuleIdentities = setmetatable({
            {
                id = "TDX_01",
                mrsigner = string.rep("0", 96),
                attributes = string.rep("0", 16),
                attributesMask = string.rep("f", 16),
                tcbLevels = setmetatable({
                    { tcb = { isvsvn = 11 }, tcbStatus = opts.modStatus or "UpToDate" },
                }, { __jsontype = "array" }),
            },
        }, { __jsontype = "array" }),
        tcbLevels = setmetatable({
            {
                tcb = {
                    pcesvn = 11,
                    sgxtcbcomponents = setmetatable(sgx_comps, { __jsontype = "array" }),
                    tdxtcbcomponents = setmetatable(comps, { __jsontype = "array" }),
                },
                tcbStatus = opts.tcbStatus or "UpToDate",
            },
        }, { __jsontype = "array" }),
    }
    return '{"tcbInfo":' .. T.json.encode(tcb_info) .. ',"signature":"' .. string.rep("aa", 64) .. '"}'
end

local function make_pcs_qe_body(opts)
    opts = opts or {}
    local qe = {
        id = "TD_QE",
        version = 2,
        issueDate = "2026-12-01T00:00:00Z",
        nextUpdate = "2027-01-15T00:00:00Z",
        isvprodid = 2,
        tcbLevels = setmetatable({
            { tcb = { isvsvn = 8 }, tcbStatus = opts.qeStatus or "UpToDate" },
        }, { __jsontype = "array" }),
    }
    return '{"enclaveIdentity":' .. T.json.encode(qe) .. ',"signature":"' .. string.rep("aa", 64) .. '"}'
end

local function make_nras_response(gpu_nonce_hex, n_gpus, opts)
    opts = opts or {}
    local sub_tokens = {}
    local submods = {}
    local secboot = true
    if opts.secboot ~= nil then
        secboot = opts.secboot
    end
    local overall_ok = true
    if opts.overall_ok ~= nil then
        overall_ok = opts.overall_ok
    end
    for i = 0, n_gpus - 1 do
        local label = "GPU-" .. i
        local g_jwt = make_es384_jwt({
            iss = "https://nras.attestation.nvidia.com",
            eat_nonce = opts.gpu_eat_nonce or gpu_nonce_hex,
            nbf = 1798329500,
            exp = 1798333200,
            secboot = secboot,
            dbgstat = opts.dbgstat or "disabled",
            measres = opts.measres or "success",
            ["x-nvidia-gpu-arch-check"] = true,
            ["x-nvidia-gpu-attestation-report-nonce-match"] = true,
            ["x-nvidia-gpu-attestation-report-signature-verified"] = true,
            ["x-nvidia-gpu-attestation-report-cert-chain"] = {
                ["x-nvidia-cert-status"] = opts.cert_status or "valid",
                ["x-nvidia-cert-ocsp-status"] = "good",
            },
            ["x-nvidia-gpu-attestation-report-cert-chain-fwid-match"] = true,
            ["x-nvidia-gpu-driver-rim-signature-verified"] = true,
            ["x-nvidia-gpu-driver-rim-cert-chain"] = { ["x-nvidia-cert-status"] = "valid" },
            ["x-nvidia-gpu-vbios-rim-signature-verified"] = true,
            ["x-nvidia-gpu-vbios-rim-cert-chain"] = { ["x-nvidia-cert-status"] = "valid" },
        })
        sub_tokens[label] = g_jwt
        local bad_digest = opts.tamper_submod_digest and string.rep("0", 64) or to_hex(sha256(g_jwt))
        submods[label] = setmetatable({
            "DIGEST",
            setmetatable({ "SHA-256", bad_digest }, { __jsontype = "array" }),
        }, { __jsontype = "array" })
    end
    local overall_jwt = make_es384_jwt({
        iss = "https://nras.attestation.nvidia.com",
        sub = "NVIDIA-PLATFORM-ATTESTATION",
        eat_nonce = opts.overall_eat_nonce or gpu_nonce_hex,
        nbf = 1798329500,
        exp = 1798333200,
        ["x-nvidia-overall-att-result"] = overall_ok,
        submods = submods,
    }, opts.bad_overall_sig)

    return T.json.encode(setmetatable({
        setmetatable({ "JWT", overall_jwt }, { __jsontype = "array" }),
        sub_tokens,
    }, { __jsontype = "array" }))
end

local function make_gpu_evidence_list(arch, count, dup_certs)
    local arr = {}
    for i = 1, count do
        local id = dup_certs and 1 or i
        arr[i] = {
            arch = arch,
            certificate = ngx.encode_base64("VALID_GPU_CERT:" .. arch .. ":" .. id),
            evidence = ngx.encode_base64("SPDM_REPORT_" .. id),
        }
    end
    return setmetatable(arr, { __jsontype = "array" })
end

local function build_full_evidence_entry(opts)
    opts = opts or {}
    local inst_id = opts.instance_id or "inst-1"
    local chute_id = opts.chute_id or "chute1"
    local nonce_hex = opts.nonce_hex or to_hex(NONCE)
    local pk_b64 = opts.pk_b64 or PK_B64
    local row = opts.row or PINNED_150_ROW
    local gpu_arch = opts.gpu_arch or (row == PINNED_162_ROW and "BLACKWELL" or "HOPPER")
    local gpu_list = opts.gpu_evidence or make_gpu_evidence_list(gpu_arch, opts.gpu_count or 1, opts.dup_gpu_certs)
    local gpu_raw = T.json.encode(gpu_list)
    local nvsw_raw = opts.nvswitch_raw or "[]"

    local workload = nil
    local rd_lo = sha256(nonce_hex .. pk_b64)
    if opts.bound or row == PINNED_162_ROW then
        if not opts.omit_workload then
            workload = {
                chute_id = opts.workload_chute_id or chute_id,
                config_id = "cfg-123",
                image_digest = "sha256:" .. string.rep("ab", 32),
            }
            rd_lo = sha256(
                rd_lo
                .. from_hex(string.rep("ab", 32))
                .. sha256(workload.chute_id)
                .. sha256(workload.config_id)
                .. sha256(gpu_raw)
                .. sha256(nvsw_raw)
            )
        end
    end

    local q = opts.quote_bin or build_quote({
        row = row,
        nonce_hex = nonce_hex,
        report_data_lo = opts.report_data_lo or rd_lo,
        report_data_hi = opts.report_data_hi or RESP_SPKI_SHA,
        mr_td = opts.mr_td,
        rtmr2 = opts.rtmr2,
        td_attributes = opts.td_attributes,
        trailer = opts.forged_sig and ("\x40\x00\x00\x00" .. string.rep("\x99", 64)) or nil,
    })
    local q_b64 = ngx.encode_base64(q)

    local att_inner = {
        nonce = opts.attested_nonce or nonce_hex,
        evidence = {
            quote = opts.tamper_attested_quote and ngx.encode_base64("other") or q_b64,
            gpu_evidence = gpu_raw,
            nvswitch_evidence = nvsw_raw,
            workload = workload,
        },
    }
    local att_bytes = T.json.encode(att_inner)
    local sig_bytes = opts.bad_resp_sig and "BAD_SIG"
        or sha256("RSASIG:" .. RESP_CERT_DER .. ":" .. att_bytes)

    return {
        tee_type = opts.tee_type or "tdx",
        instance_id = inst_id,
        quote = q_b64,
        gpu_evidence = gpu_list,
        gpu_evidence_raw = opts.tamper_gpu_raw and "[]" or gpu_raw,
        nvswitch_evidence_raw = nvsw_raw,
        workload = workload,
        certificate = ngx.encode_base64(RESP_CERT_DER),
        attested_body = ngx.encode_base64(att_bytes),
        signature = ngx.encode_base64(sig_bytes),
    }
end

local function install_http_router(evidence_fn, pcs_opts, nras_opts)
    local calls = { evidence = 0, pcs = 0, nras = 0 }
    attest._deps.http_request = function(url, opts)
        if url:find("trustedservices.intel.com", 1, true) then
            calls.pcs = calls.pcs + 1
            if pcs_opts and pcs_opts.fail then
                return 503, "", nil, {}
            end
            if url:find("rootcacrl", 1, true) then
                return 200, "\x30\x03\x02\x01\x00", nil, {}
            elseif url:find("pckcrl", 1, true) then
                return 200, mock_revoked and "\x30CRL_REVOKED" or "\x30\x03\x02\x01\x00", nil, {}
            elseif url:find("/tcb?", 1, true) then
                return 200, make_pcs_tcb_body(pcs_opts), nil, {
                    ["TCB-Info-Issuer-Chain"] = "-----BEGIN%20CERTIFICATE-----%0AMOCK%0A-----END%20CERTIFICATE-----",
                }
            elseif url:find("/qe/identity", 1, true) then
                return 200, make_pcs_qe_body(pcs_opts), nil, {
                    ["SGX-Enclave-Identity-Issuer-Chain"] = "-----BEGIN%20CERTIFICATE-----%0AMOCK%0A-----END%20CERTIFICATE-----",
                }
            end
            return 404, "", nil, {}
        elseif url:find("nras.attestation.nvidia.com", 1, true) then
            calls.nras = calls.nras + 1
            if nras_opts and nras_opts.fail then
                return 502, "", nil, {}
            end
            if url:find("jwks.json", 1, true) then
                return 200, T.json.encode({
                    keys = setmetatable({
                        {
                            kid = "nv-kid-1",
                            x5c = setmetatable({
                                ngx.encode_base64("NRAS_LEAF_DER"),
                                ngx.encode_base64("NRAS_INTER_DER"),
                            }, { __jsontype = "array" }),
                        },
                    }, { __jsontype = "array" }),
                }), nil, {}
            elseif url:find("/attest/gpu", 1, true) then
                local req = T.json.decode(opts.body)
                return 200, make_nras_response(req.nonce, #req.evidence_list, nras_opts), nil, {}
            end
            return 404, "", nil, {}
        else
            calls.evidence = calls.evidence + 1
            local st, body, err = evidence_fn(url, opts and opts.api_key)
            return st, body, err, {}
        end
    end
    return calls
end

install_policy_crypto_mocks()

-- ---------------------------------------------------------------------------
-- 2. Security Issue #2 regression tests: locked MRTD & RTMR0..3 measurements
-- ---------------------------------------------------------------------------
T.test("Security Issue #2: unapproved MRTD or backdoored RTMR2 is REJECTED by default", function()
    attest._reset()
    install_http_router(function() return 404, "", nil end)

    -- Genuine pinned 1.5.0 row passes
    local ok, err, details = attest.check_quote(build_quote({ row = PINNED_150_ROW }), NONCE, PK_B64)
    T.truthy(ok, err)
    T.eq(details.tcb_status, "UpToDate")
    T.eq(details.row.version, "1.5.0")

    -- Same pinned MRTD (OVMF firmware), but backdoored rootfs/initrd (modified RTMR2) -> REJECTED!
    local backdoor_q = build_quote({
        row = PINNED_150_ROW,
        rtmr2 = string.rep("\xFE", 48),
    })
    ok, err = attest.check_quote(backdoor_q, NONCE, PK_B64)
    T.falsy(ok, "backdoored RTMR2 must be rejected even when MRTD matches")
    T.truthy(err:find("match none of", 1, true), err)

    -- Unapproved MRTD -> REJECTED!
    local bad_mrtd_q = build_quote({
        row = PINNED_150_ROW,
        mr_td = string.rep("\x66", 48),
    })
    ok, err = attest.check_quote(bad_mrtd_q, NONCE, PK_B64)
    T.falsy(ok)
    T.truthy(err:find("measurement check failed", 1, true), err)

    -- Clearing both manifest and MRTD STILL fails closed unless ATTEST_ALLOW_UNPINNED=true
    local saved_m, saved_mrtd = config.ATTEST_MEASUREMENTS, config.ATTEST_MRTD
    config.ATTEST_MEASUREMENTS = "off"
    config.ATTEST_MRTD = ""
    attest._reset()
    install_http_router(function() return 404, "", nil end)
    ok, err = attest.check_quote(bad_mrtd_q, NONCE, PK_B64)
    T.falsy(ok, "empty MRTD + off manifest must fail closed")
    T.truthy(err:find("no TDX measurement pins configured", 1, true), err)

    config.ATTEST_MEASUREMENTS = saved_m
    config.ATTEST_MRTD = saved_mrtd
    attest._reset()
end)

T.test("check_quote: debug TD, wrong nonce, swapped pubkey, revoked PCK, and OutOfDate/Revoked TCB rejected", function()
    attest._reset()
    install_http_router(function() return 404, "", nil end)

    -- Debug TD rejected
    local dq = build_quote({ td_attributes = "\1" .. string.rep("\0", 7) })
    local ok, err = attest.check_quote(dq, NONCE, PK_B64)
    T.falsy(ok)
    T.truthy(err:find("debug mode", 1, true), err)

    -- Wrong nonce (replay) rejected
    local rq = build_quote({ report_data_lo = sha256(string.rep("22", 32) .. PK_B64) })
    ok, err = attest.check_quote(rq, NONCE, PK_B64)
    T.falsy(ok)
    T.truthy(err:find("report_data[0:32] does not match", 1, true), err)

    -- Swapped public key rejected
    local other_pk = ngx.encode_base64(string.rep("\xCD", 1184))
    ok, err = attest.check_quote(build_quote(), NONCE, other_pk)
    T.falsy(ok)
    T.truthy(err:find("report_data[0:32] does not match", 1, true), err)

    -- Revoked PCK leaf in CRL rejected
    attest._reset()
    mock_revoked = true
    ok, err = attest.check_quote(build_quote(), NONCE, PK_B64)
    mock_revoked = false
    T.falsy(ok)
    T.truthy(err:find("revocation check failed", 1, true), err)

    -- OutOfDate TCB status rejected
    attest._reset()
    install_http_router(function() return 404, "", nil end, { tcbStatus = "OutOfDate" })
    ok, err = attest.check_quote(build_quote(), NONCE, PK_B64)
    T.falsy(ok)
    T.truthy(err:find("OutOfDate", 1, true), err)

    -- Expired PCS collateral rejected
    attest._reset()
    install_http_router(function() return 404, "", nil end, { nextUpdate = "2026-12-10T00:00:00Z" })
    ok, err = attest.check_quote(build_quote(), NONCE, PK_B64)
    T.falsy(ok)
    T.truthy(err:find("expired", 1, true), err)
end)

-- ---------------------------------------------------------------------------
-- 3. Full 6-stage verify() tests (1.5.0 & 1.6.2 workload-bound + responder + NRAS GPU)
-- ---------------------------------------------------------------------------
T.test("verify: full 6-stage verification passes for 1.5.0 Hopper and 1.6.2 workload-bound Blackwell", function()
    attest._reset()
    attest._set_mode("enforce")

    -- 1.5.0 unbound Hopper
    install_http_router(function(url, api_key)
        T.eq(api_key, "cpk_test")
        local nhex = url:match("nonce=(%x+)")
        local entry = build_full_evidence_entry({ instance_id = "inst-150", nonce_hex = nhex, row = PINNED_150_ROW })
        return 200, T.json.encode({ evidence = setmetatable({ entry }, { __jsontype = "array" }) }), nil
    end)
    local ok, err = attest.verify("chute1", "inst-150", PK_B64, "cpk_test")
    T.truthy(ok, err)
    T.truthy(T.log_contains("attestation OK instance=inst-150"))
    T.truthy(T.log_contains("tcb=UpToDate gpu=nras(1xHOPPER) binding=sha256(nonce_hex||pk_b64) image=1.5.0"))

    -- 1.6.2 workload-bound Blackwell
    T.reset()
    attest._reset()
    install_http_router(function(url)
        local nhex = url:match("nonce=(%x+)")
        local entry = build_full_evidence_entry({
            instance_id = "inst-162",
            chute_id = "chute-b300",
            nonce_hex = nhex,
            row = PINNED_162_ROW,
            gpu_count = 8,
        })
        return 200, T.json.encode({ evidence = setmetatable({ entry }, { __jsontype = "array" }) }), nil
    end)
    ok, err = attest.verify("chute-b300", "inst-162", PK_B64, "cpk_test")
    T.truthy(ok, err)
    T.truthy(T.log_contains("gpu=nras(8xBLACKWELL) binding=bound:sha256(key||workload||gpu||nvsw) image=1.6.2"))
end)

T.test("verify: rejects 1.6.2 workload downgrade, cross-chute replay, tampered gpu_evidence_raw, and bad responder sig", function()
    attest._set_mode("enforce")

    -- 1.6.2 missing workload (downgrade attempt) -> rejected
    attest._reset()
    install_http_router(function(url)
        local entry = build_full_evidence_entry({
            instance_id = "inst-a", nonce_hex = url:match("nonce=(%x+)"),
            row = PINNED_162_ROW, omit_workload = true,
        })
        return 200, T.json.encode({ evidence = setmetatable({ entry }, { __jsontype = "array" }) }), nil
    end)
    local ok, err = attest.verify("chute1", "inst-a", PK_B64, "cpk_test")
    T.falsy(ok)
    T.truthy(err:find("requires workload binding", 1, true), err)

    -- 1.6.2 cross-chute quote replay -> rejected
    attest._reset()
    install_http_router(function(url)
        local entry = build_full_evidence_entry({
            instance_id = "inst-b", chute_id = "chute1", workload_chute_id = "other-chute",
            nonce_hex = url:match("nonce=(%x+)"), row = PINNED_162_ROW,
        })
        return 200, T.json.encode({ evidence = setmetatable({ entry }, { __jsontype = "array" }) }), nil
    end)
    ok, err = attest.verify("chute1", "inst-b", PK_B64, "cpk_test")
    T.falsy(ok)
    T.truthy(err:find("does not match requested chute", 1, true), err)

    -- Tampered responder signature -> rejected
    attest._reset()
    install_http_router(function(url)
        local entry = build_full_evidence_entry({
            instance_id = "inst-c", nonce_hex = url:match("nonce=(%x+)"), bad_resp_sig = true,
        })
        return 200, T.json.encode({ evidence = setmetatable({ entry }, { __jsontype = "array" }) }), nil
    end)
    ok, err = attest.verify("chute1", "inst-c", PK_B64, "cpk_test")
    T.falsy(ok)
    T.truthy(err:find("responder key-possession check failed", 1, true), err)

    -- Wrong nonce inside signed attested_body -> rejected
    attest._reset()
    install_http_router(function(url)
        local entry = build_full_evidence_entry({
            instance_id = "inst-d", nonce_hex = url:match("nonce=(%x+)"),
            attested_nonce = string.rep("ff", 32),
        })
        return 200, T.json.encode({ evidence = setmetatable({ entry }, { __jsontype = "array" }) }), nil
    end)
    ok, err = attest.verify("chute1", "inst-d", PK_B64, "cpk_test")
    T.falsy(ok)
    T.truthy(err:find("attested_body nonce does not match", 1, true), err)
end)

T.test("verify: rejects forged NVIDIA GPU certs, duplicate GPUs, arch mismatch, and failing NRAS verdicts", function()
    attest._set_mode("enforce")

    -- Duplicate GPU device certs across multi-GPU array -> rejected
    attest._reset()
    install_http_router(function(url)
        local entry = build_full_evidence_entry({
            instance_id = "inst-g1", nonce_hex = url:match("nonce=(%x+)"),
            row = PINNED_150_ROW, gpu_count = 8, dup_gpu_certs = true,
        })
        return 200, T.json.encode({ evidence = setmetatable({ entry }, { __jsontype = "array" }) }), nil
    end)
    local ok, err = attest.verify("chute1", "inst-g1", PK_B64, "cpk_test")
    T.falsy(ok)
    T.truthy(err:find("duplicate GPU device identity certificate", 1, true), err)

    -- BLACKWELL GPU claimed on a HOPPER (h200) TDX measurement row -> rejected
    attest._reset()
    install_http_router(function(url)
        local entry = build_full_evidence_entry({
            instance_id = "inst-g2", nonce_hex = url:match("nonce=(%x+)"),
            row = PINNED_150_ROW, gpu_arch = "BLACKWELL",
        })
        return 200, T.json.encode({ evidence = setmetatable({ entry }, { __jsontype = "array" }) }), nil
    end)
    ok, err = attest.verify("chute1", "inst-g2", PK_B64, "cpk_test")
    T.falsy(ok)
    T.truthy(err:find("incompatible with TDX measurement row", 1, true), err)

    -- NRAS overall verdict false -> rejected
    attest._reset()
    install_http_router(function(url)
        local entry = build_full_evidence_entry({
            instance_id = "inst-g3", nonce_hex = url:match("nonce=(%x+)"),
        })
        return 200, T.json.encode({ evidence = setmetatable({ entry }, { __jsontype = "array" }) }), nil
    end, nil, { overall_ok = false })
    ok, err = attest.verify("chute1", "inst-g3", PK_B64, "cpk_test")
    T.falsy(ok)
    T.truthy(err:find("overall attestation verdict is false", 1, true), err)

    -- NRAS GPU debug enabled -> rejected
    attest._reset()
    install_http_router(function(url)
        local entry = build_full_evidence_entry({
            instance_id = "inst-g4", nonce_hex = url:match("nonce=(%x+)"),
        })
        return 200, T.json.encode({ evidence = setmetatable({ entry }, { __jsontype = "array" }) }), nil
    end, nil, { dbgstat = "enabled" })
    ok, err = attest.verify("chute1", "inst-g4", PK_B64, "cpk_test")
    T.falsy(ok)
    T.truthy(err:find("confidential-compute claims check failed", 1, true), err)

    -- NRAS tampered submod SHA-256 digest -> rejected
    attest._reset()
    install_http_router(function(url)
        local entry = build_full_evidence_entry({
            instance_id = "inst-g5", nonce_hex = url:match("nonce=(%x+)"),
        })
        return 200, T.json.encode({ evidence = setmetatable({ entry }, { __jsontype = "array" }) }), nil
    end, nil, { tamper_submod_digest = true })
    ok, err = attest.verify("chute1", "inst-g5", PK_B64, "cpk_test")
    T.falsy(ok)
    T.truthy(err:find("submod SHA-256 digest mismatch", 1, true), err)
end)

-- ---------------------------------------------------------------------------
-- 4. Multi-instance selection, failed_instance_ids, caching, guard & metrics
-- ---------------------------------------------------------------------------
T.test("verify: selects matching instance_id in multi-instance evidence and reports failed_instance_ids", function()
    attest._reset()
    attest._set_mode("enforce")
    install_http_router(function(url)
        local nhex = url:match("nonce=(%x+)")
        local other = build_full_evidence_entry({
            instance_id = "other", nonce_hex = nhex, pk_b64 = ngx.encode_base64(string.rep("\xCD", 1184)),
        })
        local ours = build_full_evidence_entry({ instance_id = "inst-11", nonce_hex = nhex })
        return 200, T.json.encode({
            evidence = setmetatable({ other, ours }, { __jsontype = "array" }),
            failed_instance_ids = setmetatable({ "inst-down" }, { __jsontype = "array" }),
        }), nil
    end)
    local ok, err = attest.verify("chute1", "inst-11", PK_B64, "cpk_test")
    T.truthy(ok, err)
    T.truthy(T.log_contains("at=.evidence.2.quote"))

    ok, err = attest.verify("chute1", "inst-down", PK_B64, "cpk_test")
    T.falsy(ok)
    T.truthy(err:find("failed_instance_ids", 1, true), err)
end)

T.test("verify: result cached per instance+pubkey, re-verified when key changes or TTL expires", function()
    attest._reset()
    local calls = install_http_router(function(url)
        local entry = build_full_evidence_entry({ instance_id = "inst-5", nonce_hex = url:match("nonce=(%x+)") })
        return 200, T.json.encode({ evidence = setmetatable({ entry }, { __jsontype = "array" }) }), nil
    end)
    T.truthy(attest.verify("chute1", "inst-5", PK_B64, "cpk_test"))
    T.truthy(attest.verify("chute1", "inst-5", PK_B64, "cpk_test"))
    T.eq(calls.evidence, 1, "second call served from cache")
    local other = ngx.encode_base64(string.rep("\xCD", 1184))
    T.falsy(attest.verify("chute1", "inst-5", other, "cpk_test"), "swapped key must re-verify and fail")
    T.eq(calls.evidence, 2)
    T.advance(config.ATTEST_TTL_S + 1)
    T.truthy(attest.verify("chute1", "inst-5", PK_B64, "cpk_test"))
    T.eq(calls.evidence, 3, "expired cache re-fetches")
    T.eq(calls.pcs, 4, "PCS collateral cached across verifications for same FMSPC")
end)

T.test("guard: enforce rejects, observe allows + negatively caches, off skips, metrics recorded", function()
    attest._reset()
    local calls = install_http_router(function() return 404, "", nil end)

    attest._set_mode("enforce")
    local ok, err = attest.guard("chute1", "inst-8", PK_B64, "cpk_test")
    T.falsy(ok)
    T.truthy(err)
    T.truthy(T.log_contains("rejecting instance"))

    T.reset()
    attest._set_mode("observe")
    ok = attest.guard("chute1", "inst-8", PK_B64, "cpk_test")
    T.truthy(ok)
    T.truthy(T.log_contains("observe mode, request allowed"))
    local after_first = calls.evidence
    T.truthy(attest.guard("chute1", "inst-8", PK_B64, "cpk_test"))
    T.eq(calls.evidence, after_first, "observe failure negatively cached")

    T.reset()
    attest._set_mode("off")
    T.truthy(attest.guard("chute1", "inst-8", PK_B64, "cpk_test"))
    T.eq(#T.logs, 0)

    attest._reset()
    attest._set_mode("enforce")
    local metrics = require("metrics")
    metrics.reset()
    install_http_router(function(url)
        local entry = build_full_evidence_entry({ instance_id = "inst-13", nonce_hex = url:match("nonce=(%x+)") })
        return 200, T.json.encode({ evidence = setmetatable({ entry }, { __jsontype = "array" }) }), nil
    end)
    T.truthy(attest.guard("chute1", "inst-13", PK_B64, "cpk_test"))
    T.truthy(attest.guard("chute1", "inst-13", PK_B64, "cpk_test"))
    local text = metrics.render()
    T.truthy(text:find('e2ee_attestation_total{result="ok"} 1', 1, true), text)
    T.truthy(text:find('e2ee_attestation_total{result="cached"} 1', 1, true), text)

    attest.invalidate("inst-13")
    T.truthy(attest.guard("chute1", "inst-13", PK_B64, "cpk_test"))
end)

T.finish("e2ee_attest")
