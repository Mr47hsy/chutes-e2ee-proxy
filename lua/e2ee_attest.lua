--
-- e2ee_attest.lua - Full hardware TEE attestation of instance public keys.
--
-- WHY THIS EXISTS
-- ---------------
-- The proxy encrypts every prompt to the `e2e_pubkey` returned by
-- GET /e2e/instances/{chute_id}. Without cryptographic hardware attestation
-- and measurement pinning, a malicious or compromised control plane
-- (api.chutes.ai) could either:
--   1. forge a 632-byte TDX quote around its own ML-KEM keypair and MITM
--      every request without touching miner nodes, or
--   2. deploy a backdoored VM image on real TDX hardware whose quote carries
--      a valid Intel signature but unapproved MRTD / RTMR0..3 measurements.
--
-- WHAT IS VERIFIED (6-stage pipeline)
--   1. Intel DCAP TDX Quote v4/v5 cryptographic signature & PCK X.509 chain
--      up to the pinned Intel SGX Provisioning Certification Root CA, Intel
--      TD_QE enclave identity (MRSIGNER, ISVPRODID=2, debug=0), and AK binding
--      in QE report_data (via OpenSSL in libe2ee_proxy.so).
--   2. Intel PCS v4 collateral: Root CA + PCK CA DER CRL revocation check on
--      the PCK chain, ECDSA-P256 verification of TCB Info & QE Identity up to
--      Intel SGX Root CA, collateral freshness, TDX Module identity, and TCB
--      status enforcement (UpToDate by default; Revoked/OutOfDate rejected).
--   3. TD debug mode disabled (td_attributes TUD bits 7:0 == 0) and reserved
--      MBZ bits clear.
--   4. Locked reproducible-build measurements: MRTD + RTMR0..3 matched against
--      the bundled pinned manifest (conf/tdx_measurements.json) and pinned
--      E2EE_ATTEST_MRTD / E2EE_ATTEST_RTMR0..3 allowlists (fail-closed by
--      default unless E2EE_ATTEST_ALLOW_UNPINNED=true).
--   5. Fresh nonce + key + workload + responder binding:
--      - VM < 1.6.0:  report_data[0:32] == SHA256(nonce_hex || e2e_pubkey_b64)
--      - VM >= 1.6.0: report_data[0:32] == SHA256(SHA256(nonce_hex || pk_b64)
--                     || image_digest || SHA256(chute_id) || SHA256(config_id)
--                     || SHA256(gpu_evidence_raw) || SHA256(nvswitch_raw)),
--                     with workload.chute_id == chute_id
--      - Responder key-possession: report_data[32:64] == SHA256(SPKI(cert))
--        and RSA/ECDSA-SHA256 signature over attested_body matching nonce,
--        quote, GPU evidence, and workload.
--   6. NVIDIA GPU hardware attestation: every GPU's X.509 device certificate
--      chain verified up to the pinned NVIDIA Device Identity CA (distinct
--      devices, matching the TDX measurement row's GPU architecture/count)
--      plus NVIDIA NRAS ES384 EAT JWT verification anchored to pinned NVIDIA
--      NRAS Intermediate CAs (secboot=true, dbgstat=disabled, measres=success,
--      eat_nonce == SHA256(nonce_hex || e2e_pubkey_b64)).
--

local bit = require("bit")
local config = require("e2ee_config")
local log = require("e2ee_log")
local metrics = require("metrics")
local native = require("e2ee_attest_native")
local cjson = require("cjson.safe")

local _M = {}

local MODE = config.ATTEST_MODE

-- Dependencies are resolved lazily so the module loads (and is unit-testable)
-- outside OpenResty; tests can inject overrides via _M._deps.
local deps = {}
_M._deps = deps

local function sha256_bin(s)
    if deps.sha256 then
        return deps.sha256(s)
    end
    local sha256 = require("resty.sha256")
    local h = sha256:new()
    h:update(s)
    return h:final()
end

local function random_bytes(n)
    if deps.random_bytes then
        return deps.random_bytes(n)
    end
    local rnd = require("resty.random")
    return rnd.bytes(n, true) or rnd.bytes(n, false)
end

local function to_hex(s)
    return (s:gsub(".", function(c)
        return string.format("%02x", c:byte())
    end))
end

local function from_hex_exact(s, expected_bytes)
    if type(s) ~= "string" or #s ~= expected_bytes * 2 or s:find("[^%x]") then
        return nil
    end
    return (s:gsub("%x%x", function(cc)
        return string.char(tonumber(cc, 16))
    end))
end

local function b64decode(s)
    if type(s) ~= "string" then
        return nil
    end
    local fn = deps.b64decode or ngx.decode_base64
    return fn(s)
end

local function b64url_decode(s)
    if type(s) ~= "string" or s == "" then
        return nil
    end
    local std = s:gsub("%-", "+"):gsub("_", "/")
    local rem = #std % 4
    if rem == 2 then
        std = std .. "=="
    elseif rem == 3 then
        std = std .. "="
    elseif rem == 1 then
        return nil
    end
    return b64decode(std)
end

local function url_decode(s)
    if type(s) ~= "string" then
        return nil
    end
    return (s:gsub("%%(%x%x)", function(h)
        return string.char(tonumber(h, 16))
    end))
end

local function wall_time()
    if deps.verify_time then
        return deps.verify_time
    end
    return os.time()
end

--- Parse ISO-8601 UTC ("YYYY-MM-DDTHH:MM:SS[.fff]Z") into Unix seconds.
local function iso_to_epoch(value)
    if type(value) ~= "string" then
        return nil
    end
    value = value:gsub("%.%d+Z$", "Z")
    local y, mo, d, h, mi, s = value:match("^(%d%d%d%d)%-(%d%d)%-(%d%d)T(%d%d):(%d%d):(%d%d)Z$")
    if not y then
        return nil
    end
    y, mo, d = tonumber(y), tonumber(mo), tonumber(d)
    h, mi, s = tonumber(h), tonumber(mi), tonumber(s)
    if mo < 1 or mo > 12 or d < 1 or d > 31 or h > 23 or mi > 59 or s > 60 then
        return nil
    end
    if mo <= 2 then
        y = y - 1
    end
    local era = math.floor(y / 400)
    local yoe = y - era * 400
    local mp = (mo + 9) % 12
    local doy = math.floor((153 * mp + 2) / 5) + d - 1
    local doe = yoe * 365 + math.floor(yoe / 4) - math.floor(yoe / 100) + doy
    local days = era * 146097 + doe - 719468
    return days * 86400 + h * 3600 + mi * 60 + s
end
_M._iso_to_epoch = iso_to_epoch

local function header_ci(headers, want)
    if type(headers) ~= "table" then
        return nil
    end
    if headers[want] then
        return headers[want]
    end
    local low = want:lower()
    for k, v in pairs(headers) do
        if type(k) == "string" and k:lower() == low then
            if type(v) == "table" then
                return v[1]
            end
            return v
        end
    end
    return nil
end

local function http_request(url, opts)
    opts = opts or {}
    if deps.http_request then
        return deps.http_request(url, opts)
    end
    if deps.fetch and (not opts.method or opts.method == "GET") then
        local status, body, err, hdrs = deps.fetch(url, opts.api_key, opts)
        return status, body, err, hdrs
    end
    local http = require("resty.http")
    local httpc = http.new()
    httpc:set_timeout(opts.timeout_ms or config.ATTEST_TIMEOUT_MS)
    local hdrs = {
        ["Cache-Control"] = "no-cache, no-store",
    }
    if opts.api_key and opts.api_key ~= "" then
        hdrs["Authorization"] = "Bearer " .. opts.api_key
    end
    if opts.headers then
        for k, v in pairs(opts.headers) do
            hdrs[k] = v
        end
    end
    local res, err = httpc:request_uri(url, {
        method = opts.method or "GET",
        body = opts.body,
        headers = hdrs,
        ssl_verify = (url:sub(1, 8) == "https://"),
    })
    if not res then
        return nil, nil, err or "request failed", nil
    end
    return res.status, res.body, nil, res.headers
end

-- ---------------------------------------------------------------------------
-- Endpoint candidates
-- ---------------------------------------------------------------------------
local DEFAULT_URLS = {
    "{api}/chutes/{chute_id}/evidence?nonce={nonce_hex}",
    "{api}/instances/{instance_id}/evidence?nonce={nonce_hex}",
    "{api}/instances/{instance_id}/attestation?nonce={nonce_hex}",
    "{api}/e2e/instances/{instance_id}/attestation?nonce={nonce_hex}",
}

local URL_TEMPLATES = DEFAULT_URLS
if config.ATTEST_URLS and config.ATTEST_URLS ~= "" then
    URL_TEMPLATES = {}
    for u in config.ATTEST_URLS:gmatch("[^,]+") do
        u = u:gsub("^%s+", ""):gsub("%s+$", "")
        if u ~= "" then
            URL_TEMPLATES[#URL_TEMPLATES + 1] = u
        end
    end
end

local good_url_template = nil

-- Caches (single-worker OpenResty process; see nginx.conf.template)
local verified = {}
local failed = {}
local collateral_cache = {}
local jwks_cache = { keys = nil, expires_at = 0, url = nil }
local measurements_cache = { path = nil, rows = nil, err = nil }

function _M.mode()
    return MODE
end

-- ---------------------------------------------------------------------------
-- TDX quote binary layout helpers (used to locate candidate quotes in JSON;
-- cryptographic verification is performed by e2ee_verify_tdx_quote in C)
-- ---------------------------------------------------------------------------
local HDR = 48
local BODY_LEN = 584
local MIN_QUOTE = HDR + BODY_LEN
_M.MIN_QUOTE_LEN = MIN_QUOTE

local INTEL_QE_VENDOR_ID = "\x93\x9a\x72\x33\xf7\x9c\x4c\xa9\x94\x0a\x0d\xb3\x95\x7f\x06\x07"

local function le_u16(s, off)
    return s:byte(off + 1) + s:byte(off + 2) * 256
end

local function le_u32(s, off)
    return s:byte(off + 1) + s:byte(off + 2) * 256 + s:byte(off + 3) * 65536 + s:byte(off + 4) * 16777216
end

local function looks_like_tdx_quote(b)
    if type(b) ~= "string" or #b < MIN_QUOTE then
        return false
    end
    local version = le_u16(b, 0)
    if version ~= 4 and version ~= 5 then
        return false
    end
    if le_u16(b, 2) ~= 2 then
        return false
    end
    if le_u32(b, 4) ~= 0x81 then
        return false
    end
    return true
end

local function parse_quote(b)
    local off0 = HDR
    if le_u16(b, 0) == 5 then
        off0 = HDR + 6
    end
    local function field(off, len)
        return b:sub(off0 + off + 1, off0 + off + len)
    end
    return {
        version = le_u16(b, 0),
        qe_vendor_id = b:sub(13, 28),
        tee_tcb_svn = field(0, 16),
        mr_seam = field(16, 48),
        mr_signer_seam = field(64, 48),
        seam_attributes = field(112, 8),
        td_attributes = field(120, 8),
        xfam = field(128, 8),
        mr_td = field(136, 48),
        rtmr0 = field(328, 48),
        rtmr1 = field(376, 48),
        rtmr2 = field(424, 48),
        rtmr3 = field(472, 48),
        report_data = field(520, 64),
    }
end
_M._parse_quote = parse_quote
_M._looks_like_tdx_quote = looks_like_tdx_quote
_M.INTEL_QE_VENDOR_ID = INTEL_QE_VENDOR_ID

-- ---------------------------------------------------------------------------
-- Locate quotes & select per-instance evidence entry
-- ---------------------------------------------------------------------------
local function hex_decode_quote(s)
    if #s < MIN_QUOTE * 2 or #s % 2 ~= 0 or s:find("[^%x]") then
        return nil
    end
    return (s:gsub("%x%x", function(cc)
        return string.char(tonumber(cc, 16))
    end))
end

local MAX_QUOTES = 32

local function find_quotes(node, path, depth, out)
    out = out or {}
    depth = depth or 0
    if depth > 8 or #out >= MAX_QUOTES then
        return out
    end
    local t = type(node)
    if t == "string" then
        if #node >= MIN_QUOTE then
            local raw = b64decode(node)
            if not raw then
                local std = node:gsub("-", "+"):gsub("_", "/")
                raw = b64decode(std)
            end
            if raw and looks_like_tdx_quote(raw) then
                out[#out + 1] = { raw = raw, path = path }
                return out
            end
            local hx = hex_decode_quote(node)
            if hx and looks_like_tdx_quote(hx) then
                out[#out + 1] = { raw = hx, path = path }
            end
        end
    elseif t == "table" then
        for k, v in pairs(node) do
            -- Do not recurse into attested_body string or gpu_evidence certificates
            if k ~= "attested_body" and k ~= "gpu_evidence" and k ~= "gpu_evidence_raw"
               and k ~= "nvswitch_evidence_raw" then
                find_quotes(v, (path or "") .. "." .. tostring(k), depth + 1, out)
            end
        end
    end
    return out
end
_M._find_quotes = find_quotes

local function select_evidence(data, instance_id)
    if type(data) ~= "table" then
        return data, ""
    end
    if type(data.failed_instance_ids) == "table" then
        for _, id in ipairs(data.failed_instance_ids) do
            if id == instance_id then
                return nil, "listed in failed_instance_ids"
            end
        end
    end
    if type(data.evidence) == "table" then
        local saw_named_entries = false
        for i, entry in ipairs(data.evidence) do
            if type(entry) == "table" and entry.instance_id ~= nil then
                saw_named_entries = true
                if entry.instance_id == instance_id then
                    return entry, ".evidence." .. i
                end
            end
        end
        if saw_named_entries then
            return nil, "instance_id not present in evidence array"
        end
    end
    if data.instance_id ~= nil and data.instance_id ~= instance_id then
        return nil, "evidence names instance " .. tostring(data.instance_id)
    end
    return data, ""
end
_M._select_evidence = select_evidence

local function describe(node, depth)
    depth = depth or 0
    local t = type(node)
    if t == "table" then
        if depth > 3 then
            return "{...}"
        end
        local parts = {}
        local n = 0
        for k, v in pairs(node) do
            n = n + 1
            if n > 25 then
                parts[#parts + 1] = "..."
                break
            end
            parts[#parts + 1] = tostring(k) .. ":" .. describe(v, depth + 1)
        end
        return "{" .. table.concat(parts, ",") .. "}"
    elseif t == "string" then
        if #node <= 40 then
            return '"' .. node .. '"'
        end
        return "str[" .. #node .. "]"
    end
    return tostring(node)
end

-- ---------------------------------------------------------------------------
-- Pinned reproducible-build TDX measurement manifest & register locking
-- ---------------------------------------------------------------------------
local function is_hex48(s)
    return type(s) == "string" and #s == 96 and not s:find("[^%x]")
end

local function load_measurements()
    local path = config.ATTEST_MEASUREMENTS
    if not path or path == "" or path == "off" then
        return nil, nil
    end
    if measurements_cache.path == path then
        if measurements_cache.rows then
            return measurements_cache.rows, nil
        end
        return nil, measurements_cache.err
    end

    local f, ferr = io.open(path, "rb")
    if not f then
        local msg = "cannot read pinned TDX measurements file '" .. path .. "': " .. tostring(ferr)
        measurements_cache = { path = path, rows = nil, err = msg }
        return nil, msg
    end
    local raw = f:read("*a")
    f:close()

    local list = raw and cjson.decode(raw)
    if type(list) ~= "table" or #list == 0 then
        local msg = "pinned TDX measurements file '" .. path .. "' is empty or invalid JSON"
        measurements_cache = { path = path, rows = nil, err = msg }
        return nil, msg
    end

    local rows = {}
    for i, item in ipairs(list) do
        if type(item) ~= "table" or not is_hex48(item.mrtd)
           or not is_hex48(item.rtmr0) or not is_hex48(item.rtmr1)
           or not is_hex48(item.rtmr2) or not is_hex48(item.rtmr3) then
            local msg = string.format("pinned TDX measurements row %d in '%s' has invalid 48-byte hex register", i, path)
            measurements_cache = { path = path, rows = nil, err = msg }
            return nil, msg
        end
        local gpus = {}
        if type(item.expected_gpus) == "table" then
            for _, g in ipairs(item.expected_gpus) do
                if type(g) == "string" then
                    gpus[#gpus + 1] = g:lower()
                end
            end
        end
        local nvsw = item.nvswitch_count
        if nvsw == cjson.null then
            nvsw = nil
        end
        rows[#rows + 1] = {
            version = tostring(item.version or "0.0.0"),
            name = tostring(item.name or ("row-" .. i)),
            mrtd = item.mrtd:lower(),
            rtmr0 = item.rtmr0:lower(),
            rtmr1 = item.rtmr1:lower(),
            rtmr2 = item.rtmr2:lower(),
            rtmr3 = item.rtmr3:lower(),
            expected_gpus = gpus,
            gpu_count = tonumber(item.gpu_count),
            nvswitch_count = tonumber(nvsw),
        }
    end

    measurements_cache = { path = path, rows = rows, err = nil }
    return rows, nil
end

local function in_hex_allowlist(allowlist_csv, got_hex)
    for item in allowlist_csv:gmatch("[^,]+") do
        if item == got_hex then
            return true
        end
    end
    return false
end

local function check_measurements(q)
    local got = {
        mrtd = to_hex(q.mr_td),
        rtmr0 = to_hex(q.rtmr0),
        rtmr1 = to_hex(q.rtmr1),
        rtmr2 = to_hex(q.rtmr2),
        rtmr3 = to_hex(q.rtmr3),
    }

    local rows, lerr = load_measurements()
    if lerr then
        return nil, lerr, got, nil
    end

    local matched_row = nil
    local has_pin = false

    if rows then
        has_pin = true
        for _, row in ipairs(rows) do
            if row.mrtd == got.mrtd and row.rtmr0 == got.rtmr0 and row.rtmr1 == got.rtmr1
               and row.rtmr2 == got.rtmr2 and row.rtmr3 == got.rtmr3 then
                matched_row = row
                break
            end
        end
        if not matched_row then
            return nil, string.format(
                "TDX measurements (mrtd=%s... rtmr1=%s... rtmr2=%s... rtmr3=%s...) match none of %d pinned reproducible-build rows",
                got.mrtd:sub(1, 16), got.rtmr1:sub(1, 16), got.rtmr2:sub(1, 16), got.rtmr3:sub(1, 16), #rows
            ), got, nil
        end
    end

    local want = {
        mrtd = config.ATTEST_MRTD,
        rtmr0 = config.ATTEST_RTMR0,
        rtmr1 = config.ATTEST_RTMR1,
        rtmr2 = config.ATTEST_RTMR2,
        rtmr3 = config.ATTEST_RTMR3,
    }
    for _, name in ipairs({ "mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3" }) do
        local pin = want[name]
        if pin and pin ~= "" then
            has_pin = true
            if not in_hex_allowlist(pin, got[name]) then
                return nil, string.format("%s mismatch: expected %s, got %s", name:upper(), pin, got[name]), got, nil
            end
        end
    end

    if not has_pin and not config.ATTEST_ALLOW_UNPINNED then
        return nil, "no TDX measurement pins configured (MRTD/RTMR unlocked); "
            .. "pin E2EE_ATTEST_MEASUREMENTS or E2EE_ATTEST_MRTD/RTMR0..3", got, nil
    end

    return true, nil, got, matched_row
end

-- ---------------------------------------------------------------------------
-- Intel PCS v4 collateral fetch, JWS verification & TDX TCB evaluation
-- ---------------------------------------------------------------------------
local function extract_json_member_raw(json_str, key)
    if type(json_str) ~= "string" then
        return nil
    end
    local pat = '"' .. key .. '"%s*:%s*{'
    local s, e = json_str:find(pat)
    if not s then
        return nil
    end
    local start_brace = e
    local depth = 0
    local in_str = false
    local esc = false
    for i = start_brace, #json_str do
        local c = json_str:sub(i, i)
        if in_str then
            if esc then
                esc = false
            elseif c == "\\" then
                esc = true
            elseif c == '"' then
                in_str = false
            end
        else
            if c == '"' then
                in_str = true
            elseif c == "{" then
                depth = depth + 1
            elseif c == "}" then
                depth = depth - 1
                if depth == 0 then
                    return json_str:sub(start_brace, i)
                end
            end
        end
    end
    return nil
end
_M._extract_json_member_raw = extract_json_member_raw

local function normalize_crl_der(body)
    if type(body) ~= "string" or #body == 0 then
        return nil
    end
    if body:byte(1) == 0x30 then
        return body
    end
    local trimmed = body:gsub("%s+", "")
    if #trimmed >= 4 and #trimmed % 2 == 0 and not trimmed:find("[^%x]") then
        return (trimmed:gsub("%x%x", function(cc)
            return string.char(tonumber(cc, 16))
        end))
    end
    if trimmed:find("-----BEGIN", 1, true) then
        local b64 = trimmed:gsub("-----BEGIN[^-]+-----", ""):gsub("-----END[^-]+-----", "")
        return b64decode(b64)
    end
    return nil
end

local function verify_pcs_jws_call(msg_raw, sig_bin, chain_pem, opts)
    if deps.verify_intel_pcs_jws then
        return deps.verify_intel_pcs_jws(msg_raw, sig_bin, chain_pem, opts)
    end
    return native.verify_intel_pcs_jws(msg_raw, sig_bin, chain_pem, opts)
end

local function verify_tdx_quote_call(quote_bin, opts)
    if deps.verify_tdx_quote then
        return deps.verify_tdx_quote(quote_bin, opts)
    end
    return native.verify_tdx_quote(quote_bin, opts)
end

local function verify_responder_call(cert_der, spki_sha256, att_body, sig)
    if deps.verify_responder_sig then
        return deps.verify_responder_sig(cert_der, spki_sha256, att_body, sig)
    end
    return native.verify_responder_sig(cert_der, spki_sha256, att_body, sig)
end

local function verify_gpu_cert_call(cert_pem, opts)
    if deps.verify_gpu_cert_chain then
        return deps.verify_gpu_cert_chain(cert_pem, opts)
    end
    return native.verify_gpu_cert_chain(cert_pem, opts)
end

local function verify_nras_jwt_call(signing_input, raw_sig, leaf_der, inter_der, opts)
    if deps.verify_nras_jwt then
        return deps.verify_nras_jwt(signing_input, raw_sig, leaf_der, inter_der, opts)
    end
    return native.verify_nras_jwt(signing_input, raw_sig, leaf_der, inter_der, opts)
end

local function is_allowed_tcb_status(status)
    if status == "UpToDate" then
        return true
    end
    if config.ATTEST_ALLOW_TCB_ADVISORIES then
        if status == "SWHardeningNeeded"
           or status == "ConfigurationNeeded"
           or status == "ConfigurationAndSWHardeningNeeded" then
            return true
        end
    end
    return false
end

local function check_seam_identity(qinfo, mod_obj, label)
    if type(mod_obj) ~= "table" then
        return nil, "missing " .. label .. " in Intel PCS TCB Info"
    end
    if type(mod_obj.mrsigner) ~= "string" or #mod_obj.mrsigner ~= 96 then
        return nil, "malformed " .. label .. ".mrsigner in TCB Info"
    end
    if qinfo.mr_signer_seam:lower() ~= mod_obj.mrsigner:lower() then
        return nil, label .. " MRSIGNERSEAM mismatch"
    end
    local exp_attr = from_hex_exact(mod_obj.attributes or "", 8)
    local mask_attr = from_hex_exact(mod_obj.attributesMask or "", 8)
    if not exp_attr or not mask_attr then
        return nil, "malformed " .. label .. " attributes/mask in TCB Info"
    end
    for i = 1, 8 do
        local actual = qinfo.seam_attributes:byte(i)
        local mask = mask_attr:byte(i)
        local exp = exp_attr:byte(i)
        if bit.band(actual, mask) ~= bit.band(exp, mask) or bit.band(actual, bit.bnot(mask)) ~= 0 then
            return nil, label .. " SEAMATTRIBUTES mismatch"
        end
    end
    return true
end

local function evaluate_tdx_svn_against_tcb(qinfo, svn_arr, tcb_info)
    local mod_ver = svn_arr[2] or 0
    local mod_status = "UpToDate"

    if mod_ver > 0 then
        local want_id = string.format("TDX_%02X", mod_ver)
        local found_mod = nil
        if type(tcb_info.tdxModuleIdentities) == "table" then
            for _, m in ipairs(tcb_info.tdxModuleIdentities) do
                if type(m) == "table" and type(m.id) == "string" and m.id:upper() == want_id then
                    found_mod = m
                    break
                end
            end
        end
        if not found_mod then
            return nil, "TDX module identity " .. want_id .. " not found in TCB Info"
        end
        local ok, serr = check_seam_identity(qinfo, found_mod, want_id)
        if not ok then
            return nil, serr
        end
        local matched_mod_lvl = nil
        for _, ml in ipairs(found_mod.tcbLevels or {}) do
            if type(ml) == "table" and type(ml.tcb) == "table" and svn_arr[1] >= (tonumber(ml.tcb.isvsvn) or 999999) then
                matched_mod_lvl = ml
                break
            end
        end
        if not matched_mod_lvl then
            return nil, want_id .. " ISVSVN " .. tostring(svn_arr[1]) .. " below all known TCB levels"
        end
        mod_status = tostring(matched_mod_lvl.tcbStatus or "Unknown")
    else
        local ok, serr = check_seam_identity(qinfo, tcb_info.tdxModule, "tdxModule")
        if not ok then
            return nil, serr
        end
    end

    local start_tdx_idx = (mod_ver > 0) and 3 or 1
    local matched_plat_lvl = nil
    for _, pl in ipairs(tcb_info.tcbLevels or {}) do
        if type(pl) == "table" and type(pl.tcb) == "table" then
            local sgx_c = pl.tcb.sgxtcbcomponents
            local tdx_c = pl.tcb.tdxtcbcomponents
            local pce_req = tonumber(pl.tcb.pcesvn)
            if type(sgx_c) == "table" and #sgx_c == 16 and type(tdx_c) == "table" and #tdx_c == 16
               and pce_req and qinfo.pce_svn >= pce_req then
                local ok = true
                for i = 1, 16 do
                    local req = tonumber(sgx_c[i] and sgx_c[i].svn)
                    if not req or qinfo.cpu_svn[i] < req then
                        ok = false
                        break
                    end
                end
                if ok then
                    for i = start_tdx_idx, 16 do
                        local req = tonumber(tdx_c[i] and tdx_c[i].svn)
                        if not req or svn_arr[i] < req then
                            ok = false
                            break
                        end
                    end
                end
                if ok then
                    matched_plat_lvl = pl
                    break
                end
            end
        end
    end
    if not matched_plat_lvl then
        return nil, "platform CPUSVN/PCESVN/TDXTCB below all TCB levels in Intel PCS TCB Info"
    end

    local plat_status = tostring(matched_plat_lvl.tcbStatus or "Unknown")
    if not is_allowed_tcb_status(mod_status) then
        return nil, "TDX module TCB status '" .. mod_status .. "' rejected by policy"
    end
    if not is_allowed_tcb_status(plat_status) then
        return nil, "platform TDX TCB status '" .. plat_status .. "' rejected by policy"
    end
    return (plat_status ~= "UpToDate" and plat_status) or mod_status
end

local function fetch_and_verify_collateral(qinfo)
    local pcs = config.ATTEST_PCS_URL
    if pcs == "off" then
        if config.ATTEST_REQUIRE_COLLATERAL then
            return nil, "E2EE_ATTEST_PCS_URL=off while E2EE_ATTEST_REQUIRE_COLLATERAL=true"
        end
        return nil, nil
    end

    local cache_key = qinfo.pck_ca .. ":" .. qinfo.fmspc
    local now = ngx.now()
    local vnow = wall_time()
    local cached = collateral_cache[cache_key]
    if cached and now < cached.expires_at and vnow <= cached.valid_until_wall then
        return cached, nil
    end

    local root_crl_url = pcs .. "/sgx/certification/v4/rootcacrl"
    local st1, b1, e1 = http_request(root_crl_url)
    local root_crl_der = (st1 == 200) and normalize_crl_der(b1) or nil
    if not root_crl_der then
        -- Some PCS deployments serve the Root CA CRL from Intel's certificates host
        if pcs == "https://api.trustedservices.intel.com" then
            local st1b, b1b = http_request("https://certificates.trustedservices.intel.com/IntelSGXRootCA.der")
            root_crl_der = (st1b == 200) and normalize_crl_der(b1b) or nil
        end
    end
    if not root_crl_der then
        return nil, "Intel Root CA CRL fetch failed (" .. tostring(st1 or e1) .. ")"
    end

    local pck_crl_url = pcs .. "/sgx/certification/v4/pckcrl?ca=" .. qinfo.pck_ca .. "&encoding=der"
    local st2, b2, e2 = http_request(pck_crl_url)
    local pck_crl_der = (st2 == 200) and normalize_crl_der(b2) or nil
    if not pck_crl_der then
        return nil, "Intel PCK CRL fetch failed (" .. tostring(st2 or e2) .. ")"
    end

    local tcb_url = pcs .. "/tdx/certification/v4/tcb?fmspc=" .. qinfo.fmspc .. "&update=standard"
    local st3, b3, e3, h3 = http_request(tcb_url)
    if st3 ~= 200 or type(b3) ~= "string" then
        return nil, "Intel TDX TCB Info fetch failed (" .. tostring(st3 or e3) .. ")"
    end
    local tcb_chain_hdr = header_ci(h3, "TCB-Info-Issuer-Chain") or header_ci(h3, "SGX-TCB-Info-Issuer-Chain")
    local tcb_chain_pem = url_decode(tcb_chain_hdr)
    local tcb_raw = extract_json_member_raw(b3, "tcbInfo")
    local tcb_outer = cjson.decode(b3)
    local tcb_sig = type(tcb_outer) == "table" and from_hex_exact(tcb_outer.signature, 64) or nil
    if not tcb_chain_pem or not tcb_raw or not tcb_sig or type(tcb_outer.tcbInfo) ~= "table" then
        return nil, "malformed Intel TDX TCB Info response or missing issuer chain"
    end

    local qe_url = pcs .. "/tdx/certification/v4/qe/identity?update=standard"
    local st4, b4, e4, h4 = http_request(qe_url)
    if st4 ~= 200 or type(b4) ~= "string" then
        return nil, "Intel TD QE Identity fetch failed (" .. tostring(st4 or e4) .. ")"
    end
    local qe_chain_hdr = header_ci(h4, "SGX-Enclave-Identity-Issuer-Chain")
    local qe_chain_pem = url_decode(qe_chain_hdr)
    local qe_raw = extract_json_member_raw(b4, "enclaveIdentity")
    local qe_outer = cjson.decode(b4)
    local qe_sig = type(qe_outer) == "table" and from_hex_exact(qe_outer.signature, 64) or nil
    if not qe_chain_pem or not qe_raw or not qe_sig or type(qe_outer.enclaveIdentity) ~= "table" then
        return nil, "malformed Intel TD QE Identity response or missing issuer chain"
    end

    local jws_opts = {
        root_ca_pem = config.ATTEST_ROOT_CA_PEM,
        root_crl_der = root_crl_der,
        verify_time = deps.verify_time or 0,
    }
    local ok_tcb, err_tcb = verify_pcs_jws_call(tcb_raw, tcb_sig, tcb_chain_pem, jws_opts)
    if not ok_tcb then
        return nil, "Intel TCB Info signature verification failed: " .. tostring(err_tcb)
    end
    local ok_qe, err_qe = verify_pcs_jws_call(qe_raw, qe_sig, qe_chain_pem, jws_opts)
    if not ok_qe then
        return nil, "Intel QE Identity signature verification failed: " .. tostring(err_qe)
    end

    local tcb_info = tcb_outer.tcbInfo
    local qe_id = qe_outer.enclaveIdentity
    local tcb_issue = iso_to_epoch(tcb_info.issueDate)
    local tcb_next = iso_to_epoch(tcb_info.nextUpdate)
    local qe_issue = iso_to_epoch(qe_id.issueDate)
    local qe_next = iso_to_epoch(qe_id.nextUpdate)
    if not tcb_issue or not tcb_next or not qe_issue or not qe_next then
        return nil, "Intel PCS collateral missing RFC3339 issueDate/nextUpdate"
    end
    if vnow + 300 < tcb_issue or vnow > tcb_next then
        return nil, "Intel TDX TCB Info is expired or not yet valid"
    end
    if vnow + 300 < qe_issue or vnow > qe_next then
        return nil, "Intel TD QE Identity is expired or not yet valid"
    end
    if tcb_info.id ~= "TDX" or (tonumber(tcb_info.version) or 0) < 3
       or type(tcb_info.fmspc) ~= "string" or tcb_info.fmspc:upper() ~= qinfo.fmspc:upper() then
        return nil, "Intel TCB Info id/version/FMSPC mismatch"
    end
    if qe_id.id ~= "TD_QE" or tonumber(qe_id.isvprodid) ~= 2 then
        return nil, "Intel QE Identity is not TD_QE (isvprodid=2)"
    end

    local valid_until = math.min(tcb_next, qe_next)
    local entry = {
        root_crl_der = root_crl_der,
        pck_crl_der = pck_crl_der,
        tcb_info = tcb_info,
        qe_identity = qe_id,
        valid_until_wall = valid_until,
        expires_at = now + config.ATTEST_COLLATERAL_TTL_S,
    }
    collateral_cache[cache_key] = entry
    return entry, nil
end

local function evaluate_collateral_policy(qinfo, col)
    -- 1. QE ISVSVN against QE Identity tcbLevels
    local qe_lvl = nil
    for _, l in ipairs(col.qe_identity.tcbLevels or {}) do
        if type(l) == "table" and type(l.tcb) == "table"
           and qinfo.qe_isv_svn >= (tonumber(l.tcb.isvsvn) or 999999) then
            qe_lvl = l
            break
        end
    end
    if not qe_lvl then
        return nil, "QE ISVSVN " .. tostring(qinfo.qe_isv_svn) .. " below Intel QE Identity floor"
    end
    local qe_status = tostring(qe_lvl.tcbStatus or "Unknown")
    if not is_allowed_tcb_status(qe_status) then
        return nil, "TD_QE TCB status '" .. qe_status .. "' rejected by policy"
    end

    -- 2. Platform + TDX Module TCB
    local plat_status, perr = evaluate_tdx_svn_against_tcb(qinfo, qinfo.tee_tcb_svn, col.tcb_info)
    if not plat_status then
        return nil, perr
    end
    if qinfo.body_type >= 3 then
        local cur_status, cerr = evaluate_tdx_svn_against_tcb(qinfo, qinfo.tee_tcb_svn2, col.tcb_info)
        if not cur_status then
            return nil, "current TDX 1.5 TCB failed: " .. tostring(cerr)
        end
    end

    return (plat_status ~= "UpToDate" and plat_status) or qe_status
end

-- ---------------------------------------------------------------------------
-- report_data[0:32] key & workload binding + report_data[32:64] responder sig
-- ---------------------------------------------------------------------------
local function parse_semver(v)
    if type(v) ~= "string" then
        return 0, 0, 0
    end
    local ma, mi, pa = v:match("^(%d+)%.(%d+)%.(%d+)")
    if not ma then
        return 0, 0, 0
    end
    return tonumber(ma), tonumber(mi), tonumber(pa)
end

local function is_workload_bound_version(v)
    local ma, mi, _ = parse_semver(v)
    return ma > 1 or (ma == 1 and mi >= 6)
end

local function binding_candidates(nonce_raw, nonce_hex, pk_b64, pk_raw)
    return {
        { name = "sha256(nonce_hex||pk_b64)", digest = sha256_bin(nonce_hex .. pk_b64) },
        { name = "sha256(nonce_raw||pk_raw)", digest = sha256_bin(nonce_raw .. (pk_raw or "")) },
        { name = "sha256(nonce_raw||pk_b64)", digest = sha256_bin(nonce_raw .. pk_b64) },
        { name = "sha256(nonce_hex||pk_raw)", digest = sha256_bin(nonce_hex .. (pk_raw or "")) },
        { name = "sha256(pk_raw||nonce_raw)", digest = sha256_bin((pk_raw or "") .. nonce_raw) },
        { name = "sha256(pk_b64||nonce_hex)", digest = sha256_bin(pk_b64 .. nonce_hex) },
    }
end

local function check_report_data_binding(report_data, nonce_raw, nonce_hex, e2e_pubkey_b64, row, entry, chute_id)
    local key_bind = sha256_bin(nonce_hex .. e2e_pubkey_b64)
    local got32 = report_data:sub(1, 32)

    local use_bound = (row and is_workload_bound_version(row.version))
        or (not row and type(entry) == "table" and type(entry.workload) == "table")

    if use_bound then
        if type(entry) ~= "table" or type(entry.workload) ~= "table" then
            return nil, "VM image >= 1.6.0 requires workload binding in evidence, but workload is missing"
        end
        local wl = entry.workload
        if type(wl.chute_id) ~= "string" or (chute_id and chute_id ~= "" and wl.chute_id ~= chute_id) then
            return nil, "attested workload.chute_id '" .. tostring(wl.chute_id)
                .. "' does not match requested chute '" .. tostring(chute_id) .. "'"
        end
        if type(wl.config_id) ~= "string" or wl.config_id == "" then
            return nil, "attested workload.config_id is missing"
        end
        local img_hex = type(wl.image_digest) == "string" and wl.image_digest:match("^sha256:(%x+)$") or nil
        local img_bytes = img_hex and from_hex_exact(img_hex, 32) or nil
        if not img_bytes then
            return nil, "attested workload.image_digest is not sha256:<64 hex>"
        end
        if type(entry.gpu_evidence_raw) ~= "string" or type(entry.nvswitch_evidence_raw) ~= "string" then
            return nil, "bound quote requires gpu_evidence_raw and nvswitch_evidence_raw"
        end
        local switches = cjson.decode(entry.nvswitch_evidence_raw)
        if type(switches) ~= "table" then
            return nil, "nvswitch_evidence_raw is not a JSON array"
        end
        if row and row.nvswitch_count ~= nil and #switches ~= row.nvswitch_count then
            return nil, string.format("NVSwitch count %d != measurement row's %d", #switches, row.nvswitch_count)
        end
        if type(entry.gpu_evidence) == "table" then
            local parsed_gpu_raw = cjson.decode(entry.gpu_evidence_raw)
            if type(parsed_gpu_raw) ~= "table" or #parsed_gpu_raw ~= #entry.gpu_evidence then
                return nil, "gpu_evidence_raw does not match gpu_evidence array"
            end
            for i = 1, #entry.gpu_evidence do
                local a, b = entry.gpu_evidence[i], parsed_gpu_raw[i]
                if type(a) ~= "table" or type(b) ~= "table"
                   or a.evidence ~= b.evidence or a.certificate ~= b.certificate or a.arch ~= b.arch then
                    return nil, "gpu_evidence[" .. i .. "] differs from signed gpu_evidence_raw"
                end
            end
        end

        local expected_bound = sha256_bin(
            key_bind
            .. img_bytes
            .. sha256_bin(wl.chute_id)
            .. sha256_bin(wl.config_id)
            .. sha256_bin(entry.gpu_evidence_raw)
            .. sha256_bin(entry.nvswitch_evidence_raw)
        )
        if got32 ~= expected_bound then
            return nil, "bound report_data[0:32] does not match nonce + e2e_pubkey + workload + GPU evidence"
        end
        return "bound:sha256(key||workload||gpu||nvsw)"
    end

    -- Unbound layout (< 1.6.0)
    if row then
        -- When matched against a Chutes < 1.6.0 row, enforce the exact Chutes wire binding formula
        if got32 ~= key_bind then
            return nil, "report_data[0:32] does not match sha256(nonce_hex||e2e_pubkey_b64); report_data="
                .. to_hex(got32)
        end
        return "sha256(nonce_hex||pk_b64)"
    end

    local pk_raw = b64decode(e2e_pubkey_b64) or ""
    for _, cand in ipairs(binding_candidates(nonce_raw, nonce_hex, e2e_pubkey_b64, pk_raw)) do
        if got32 == cand.digest then
            return cand.name
        end
    end
    return nil, "report_data does not bind our nonce to this instance's e2e_pubkey "
        .. "(key not generated in the TD, or replayed quote); report_data=" .. to_hex(got32)
end

local function verify_responder(entry, quote_bin, report_data, nonce_hex)
    if type(entry) ~= "table" then
        return true
    end
    local has_fields = entry.certificate ~= nil or entry.signature ~= nil or entry.attested_body ~= nil
    if not has_fields then
        if config.ATTEST_REQUIRE_RESPONDER_SIG then
            return nil, "evidence is missing responder certificate/signature/attested_body"
        end
        return true
    end

    local cert_der = type(entry.certificate) == "string" and b64decode(entry.certificate) or nil
    if not cert_der or #cert_der == 0 then
        return nil, "invalid or missing base64 DER certificate in evidence"
    end

    local att_body_raw = type(entry.attested_body) == "string" and b64decode(entry.attested_body) or nil
    local sig_raw = type(entry.signature) == "string" and b64decode(entry.signature) or nil
    if config.ATTEST_REQUIRE_RESPONDER_SIG and (not att_body_raw or not sig_raw) then
        return nil, "evidence is missing responder signature or attested_body"
    end

    local ok, rerr = verify_responder_call(cert_der, report_data:sub(33, 64), att_body_raw, sig_raw)
    if not ok then
        return nil, "responder key-possession check failed: " .. tostring(rerr)
    end

    if att_body_raw then
        local att = cjson.decode(att_body_raw)
        if type(att) ~= "table" or type(att.evidence) ~= "table" then
            return nil, "signed attested_body is not a valid JSON evidence envelope"
        end
        if att.nonce ~= nonce_hex then
            return nil, "signed attested_body nonce does not match caller nonce"
        end
        local q_b64 = att.evidence.quote or att.evidence.tdx_quote
        if (att.evidence.quote ~= nil and att.evidence.tdx_quote ~= nil) or type(q_b64) ~= "string" then
            return nil, "signed attested_body must carry exactly one of quote / tdx_quote"
        end
        if b64decode(q_b64) ~= quote_bin then
            return nil, "signed attested_body quote differs from evidence quote"
        end
        local g_txt = att.evidence.gpu_evidence or att.evidence.nvtrust_evidence
        if (att.evidence.gpu_evidence ~= nil and att.evidence.nvtrust_evidence ~= nil) then
            return nil, "signed attested_body names both gpu_evidence and nvtrust_evidence"
        end
        if entry.gpu_evidence_raw ~= nil and entry.gpu_evidence_raw ~= cjson.null and g_txt ~= entry.gpu_evidence_raw then
            return nil, "signed attested_body GPU evidence differs from gpu_evidence_raw"
        end
        if type(entry.workload) == "table" then
            local awl = att.evidence.workload
            if type(awl) ~= "table"
               or awl.chute_id ~= entry.workload.chute_id
               or awl.image_digest ~= entry.workload.image_digest
               or awl.config_id ~= entry.workload.config_id then
                return nil, "signed attested_body workload differs from evidence workload"
            end
        end
    end

    return true
end

-- ---------------------------------------------------------------------------
-- NVIDIA GPU hardware attestation (Device Identity CA chain + NRAS EAT JWTs)
-- ---------------------------------------------------------------------------
local ARCH_EXPECTED_GPUS = {
    HOPPER = { h100 = true, h100_nvl = true, h100_sxm = true, h800 = true, h200 = true, h20 = true },
    BLACKWELL = { b200 = true, b300 = true, pro_6000 = true, ["5090"] = true },
}

local function fetch_nras_jwks(force_refresh)
    local now = ngx.now()
    local url = config.ATTEST_NRAS_URL .. "/.well-known/jwks.json"
    if not force_refresh and jwks_cache.keys and jwks_cache.url == url and now < jwks_cache.expires_at then
        return jwks_cache.keys, nil
    end
    local st, body, err = http_request(url)
    if st ~= 200 or type(body) ~= "string" then
        return nil, "NVIDIA NRAS JWKS fetch failed (" .. tostring(st or err) .. ")"
    end
    local parsed = cjson.decode(body)
    if type(parsed) ~= "table" or type(parsed.keys) ~= "table" or #parsed.keys == 0 then
        return nil, "malformed NVIDIA NRAS JWKS response"
    end
    local by_kid = {}
    for _, k in ipairs(parsed.keys) do
        if type(k) == "table" and type(k.kid) == "string" and type(k.x5c) == "table" and #k.x5c >= 2 then
            by_kid[k.kid] = k.x5c
        end
    end
    jwks_cache = { keys = by_kid, expires_at = now + config.ATTEST_JWKS_TTL_S, url = url }
    return by_kid, nil
end

local function verify_one_nras_jwt(jwt_str, jwks_by_kid)
    if type(jwt_str) ~= "string" then
        return nil, "NRAS token is not a JWT string"
    end
    local h_b64, p_b64, s_b64 = jwt_str:match("^([^%.]+)%.([^%.]+)%.([^%.]+)$")
    if not h_b64 then
        return nil, "malformed NRAS JWT structure"
    end
    local hdr_raw = b64url_decode(h_b64)
    local pay_raw = b64url_decode(p_b64)
    local sig_raw = b64url_decode(s_b64)
    local hdr = hdr_raw and cjson.decode(hdr_raw) or nil
    local claims = pay_raw and cjson.decode(pay_raw) or nil
    if type(hdr) ~= "table" or type(claims) ~= "table" or not sig_raw then
        return nil, "cannot decode NRAS JWT header/payload/signature"
    end
    if hdr.alg ~= "ES384" or type(hdr.kid) ~= "string" then
        return nil, "unexpected NRAS JWT alg=" .. tostring(hdr.alg) .. " (expected ES384)"
    end

    local x5c = jwks_by_kid[hdr.kid]
    if not x5c then
        local refreshed, ferr = fetch_nras_jwks(true)
        if not refreshed then
            return nil, ferr
        end
        jwks_by_kid = refreshed
        x5c = jwks_by_kid[hdr.kid]
    end
    if not x5c then
        return nil, "NRAS JWT kid '" .. hdr.kid .. "' not found in NVIDIA JWKS"
    end

    local leaf_der = b64decode(x5c[1])
    local inter_der = b64decode(x5c[2])
    if not leaf_der or not inter_der then
        return nil, "malformed x5c certificate in NVIDIA NRAS JWKS"
    end

    local ok, verr = verify_nras_jwt_call(
        h_b64 .. "." .. p_b64,
        sig_raw,
        leaf_der,
        inter_der,
        {
            nras_inter_sha256 = config.ATTEST_NRAS_INTERMEDIATE_SHA256,
            verify_time = deps.verify_time or 0,
        }
    )
    if not ok then
        return nil, "NRAS JWT cryptographic verification failed: " .. tostring(verr)
    end

    local vnow = wall_time()
    local exp = tonumber(claims.exp)
    local nbf = tonumber(claims.nbf) or tonumber(claims.iat)
    if not exp or vnow > exp + 60 then
        return nil, "NRAS JWT expired"
    end
    if nbf and vnow + 300 < nbf then
        return nil, "NRAS JWT not yet valid"
    end
    if claims.iss ~= "https://nras.attestation.nvidia.com" and claims.iss ~= config.ATTEST_NRAS_URL then
        return nil, "unexpected NRAS JWT issuer '" .. tostring(claims.iss) .. "'"
    end

    return claims, nil, jwks_by_kid
end

local function verify_gpu_attestation(entry, row, nonce_hex, e2e_pubkey_b64)
    if config.ATTEST_GPU_MODE == "off" then
        return "off"
    end
    if type(entry) ~= "table" or type(entry.gpu_evidence) ~= "table" or #entry.gpu_evidence == 0 then
        return nil, "missing or empty gpu_evidence array in attestation response"
    end

    local gpus = entry.gpu_evidence
    local arch = nil
    local seen_leaves = {}
    local ev_list = {}

    for i, g in ipairs(gpus) do
        if type(g) ~= "table" or type(g.arch) ~= "string"
           or type(g.certificate) ~= "string" or type(g.evidence) ~= "string" then
            return nil, "malformed gpu_evidence[" .. i .. "]"
        end
        local a = g.arch:upper()
        if not ARCH_EXPECTED_GPUS[a] then
            return nil, "unsupported GPU architecture '" .. tostring(g.arch) .. "'"
        end
        if arch and arch ~= a then
            return nil, "mixed GPU architectures in gpu_evidence"
        end
        arch = a

        local cert_pem = b64decode(g.certificate)
        if not cert_pem or #cert_pem == 0 then
            return nil, "gpu_evidence[" .. i .. "].certificate is not valid base64"
        end
        local ev_bin = b64decode(g.evidence)
        if not ev_bin or #ev_bin == 0 then
            return nil, "gpu_evidence[" .. i .. "].evidence is not valid base64"
        end

        local leaf_fp, cerr = verify_gpu_cert_call(cert_pem, {
            gpu_root_ca_pem = config.ATTEST_GPU_ROOT_CA_PEM,
            verify_time = deps.verify_time or 0,
        })
        if not leaf_fp then
            return nil, "GPU[" .. i .. "] device certificate chain failed: " .. tostring(cerr)
        end
        if seen_leaves[leaf_fp] then
            return nil, "duplicate GPU device identity certificate across gpu_evidence entries"
        end
        seen_leaves[leaf_fp] = true

        ev_list[#ev_list + 1] = {
            evidence = g.evidence,
            certificate = g.certificate,
        }
    end

    if row then
        if row.gpu_count and row.gpu_count > 0 and #gpus ~= row.gpu_count and #gpus ~= 1 then
            return nil, string.format("GPU count %d matches neither measurement row (%d) nor single-GPU slice (1)",
                                      #gpus, row.gpu_count)
        end
        if type(row.expected_gpus) == "table" and #row.expected_gpus > 0 then
            local arch_map = ARCH_EXPECTED_GPUS[arch]
            local compat = false
            for _, eg in ipairs(row.expected_gpus) do
                if arch_map[eg] then
                    compat = true
                    break
                end
            end
            if not compat then
                return nil, "GPU architecture " .. arch .. " incompatible with TDX measurement row"
            end
        end
    end

    if config.ATTEST_GPU_MODE == "cert" then
        return string.format("cert(%dx%s)", #gpus, arch)
    end

    -- Full NVIDIA NRAS remote attestation + ES384 JWT verification
    local gpu_nonce_hex = to_hex(sha256_bin(nonce_hex .. e2e_pubkey_b64))
    local req_body = cjson.encode({
        nonce = gpu_nonce_hex,
        arch = arch,
        claims_version = "3.0",
        evidence_list = setmetatable(ev_list, { __jsontype = "array" }),
    })
    local req_opts = {
        method = "POST",
        body = req_body,
        headers = {
            ["Content-Type"] = "application/json",
            ["Accept"] = "application/json",
        },
    }

    local nras_url = config.ATTEST_NRAS_URL .. "/v4/attest/gpu"
    local st, nras_body, nerr = http_request(nras_url, req_opts)
    if st == 404 then
        nras_url = config.ATTEST_NRAS_URL .. "/v3/attest/gpu"
        st, nras_body, nerr = http_request(nras_url, req_opts)
    end
    if st ~= 200 or type(nras_body) ~= "string" then
        return nil, "NVIDIA NRAS attestation request failed (" .. tostring(st or nerr) .. ")"
    end

    local ans = cjson.decode(nras_body)
    if type(ans) ~= "table" or type(ans[1]) ~= "table" or ans[1][1] ~= "JWT"
       or type(ans[1][2]) ~= "string" or type(ans[2]) ~= "table" then
        return nil, "malformed NVIDIA NRAS detached EAT response"
    end

    local jwks_by_kid, jerr = fetch_nras_jwks(false)
    if not jwks_by_kid then
        return nil, jerr
    end

    local overall, oerr
    overall, oerr, jwks_by_kid = verify_one_nras_jwt(ans[1][2], jwks_by_kid)
    if not overall then
        return nil, "NRAS overall token failed: " .. tostring(oerr)
    end
    if overall["x-nvidia-overall-att-result"] ~= true then
        return nil, "NVIDIA NRAS overall attestation verdict is false"
    end
    if type(overall.eat_nonce) ~= "string" or overall.eat_nonce:lower() ~= gpu_nonce_hex then
        return nil, "NRAS overall token eat_nonce mismatch"
    end
    if type(overall.submods) ~= "table" then
        return nil, "NRAS overall token missing submods"
    end

    for idx = 0, #gpus - 1 do
        local label = "GPU-" .. idx
        local sub_jwt = ans[2][label]
        local digest_entry = overall.submods[label]
        if type(sub_jwt) ~= "string" or type(digest_entry) ~= "table"
           or digest_entry[1] ~= "DIGEST" or type(digest_entry[2]) ~= "table"
           or digest_entry[2][1] ~= "SHA-256" or type(digest_entry[2][2]) ~= "string" then
            return nil, "NRAS submod missing or malformed for " .. label
        end
        if digest_entry[2][2]:lower() ~= to_hex(sha256_bin(sub_jwt)) then
            return nil, "NRAS submod SHA-256 digest mismatch for " .. label
        end

        local gclaims, gerr
        gclaims, gerr, jwks_by_kid = verify_one_nras_jwt(sub_jwt, jwks_by_kid)
        if not gclaims then
            return nil, "NRAS " .. label .. " token failed: " .. tostring(gerr)
        end
        if type(gclaims.eat_nonce) ~= "string" or gclaims.eat_nonce:lower() ~= gpu_nonce_hex then
            return nil, "NRAS " .. label .. " eat_nonce mismatch"
        end
        local function cert_claim_ok(v)
            if v == true then
                return true
            end
            if type(v) == "table" then
                local ocsp = v["x-nvidia-cert-ocsp-status"]
                return v["x-nvidia-cert-status"] == "valid"
                    and (ocsp == nil or ocsp == cjson.null or ocsp == "good")
            end
            return false
        end
        local warn_claim = gclaims["x-nvidia-attestation-warning"]
        if gclaims["x-nvidia-gpu-attestation-report-nonce-match"] ~= true
           or gclaims["x-nvidia-gpu-attestation-report-signature-verified"] ~= true
           or not cert_claim_ok(gclaims["x-nvidia-gpu-attestation-report-cert-chain"])
           or (gclaims["x-nvidia-gpu-attestation-report-cert-chain-fwid-match"] ~= nil
               and gclaims["x-nvidia-gpu-attestation-report-cert-chain-fwid-match"] ~= true)
           or gclaims["x-nvidia-gpu-arch-check"] ~= true
           or gclaims["secboot"] ~= true
           or gclaims["dbgstat"] ~= "disabled"
           or gclaims["measres"] ~= "success"
           or gclaims["x-nvidia-gpu-driver-rim-signature-verified"] ~= true
           or not cert_claim_ok(gclaims["x-nvidia-gpu-driver-rim-cert-chain"])
           or gclaims["x-nvidia-gpu-vbios-rim-signature-verified"] ~= true
           or not cert_claim_ok(gclaims["x-nvidia-gpu-vbios-rim-cert-chain"])
           or (warn_claim ~= nil and warn_claim ~= cjson.null) then
            return nil, "NRAS " .. label .. " confidential-compute claims check failed"
        end
    end

    return string.format("nras(%dx%s)", #gpus, arch)
end

-- ---------------------------------------------------------------------------
-- Quote + Evidence verification entry points
-- ---------------------------------------------------------------------------
local function fetch_evidence(chute_id, instance_id, nonce_hex, api_key)
    local templates = {}
    if good_url_template then
        templates[1] = good_url_template
    end
    for _, t in ipairs(URL_TEMPLATES) do
        if t ~= good_url_template then
            templates[#templates + 1] = t
        end
    end

    local last_err = "no endpoint tried"
    for _, tmpl in ipairs(templates) do
        local url = tmpl:gsub("{api}", config.API_BASE)
                        :gsub("{chute_id}", chute_id)
                        :gsub("{instance_id}", instance_id)
                        :gsub("{nonce_hex}", nonce_hex)
        local t0 = ngx.now()
        local status, body, err = http_request(url, { api_key = api_key })
        metrics.observe("e2ee_attestation_seconds", nil, ngx.now() - t0)
        if status == 200 then
            local data = cjson.decode(body)
            if data then
                good_url_template = tmpl
                return data, url
            end
            last_err = "non-JSON attestation body from " .. url
        elseif status then
            last_err = "HTTP " .. status .. " from " .. url
        else
            last_err = (err or "request failed") .. " for " .. url
        end
    end
    return nil, nil, last_err
end

--- Verify a raw TDX quote cryptographically (Intel DCAP ECDSA hardware sig +
-- PCK chain + optional PCS collateral/CRLs), check debug bit, check pinned
-- MRTD/RTMR0..3 measurements, and verify report_data binding.
-- @param opts  optional { entry = table, chute_id = string, skip_collateral = bool }
function _M.check_quote(quote_bin, nonce_raw, e2e_pubkey_b64, opts)
    opts = opts or {}
    if config.ATTEST_ROOT_CA_ERR then
        return nil, config.ATTEST_ROOT_CA_ERR
    end
    if config.ATTEST_GPU_ROOT_CA_ERR then
        return nil, config.ATTEST_GPU_ROOT_CA_ERR
    end
    if not looks_like_tdx_quote(quote_bin) then
        return nil, "not a TDX quote"
    end

    -- 1. Cryptographic Intel DCAP TDX Quote v4/v5 signature + PCK chain + QE identity
    local qinfo, qerr = verify_tdx_quote_call(quote_bin, {
        root_ca_pem = config.ATTEST_ROOT_CA_PEM,
        verify_time = deps.verify_time or 0,
    })
    if not qinfo then
        return nil, "Intel DCAP hardware signature verification failed: " .. tostring(qerr)
    end

    -- 2. Intel PCS v4 collateral: Root + PCK CRL revocation + signed TCB Info + QE Identity
    local tcb_status = "offline"
    if not opts.skip_collateral then
        local col, cerr = fetch_and_verify_collateral(qinfo)
        if cerr then
            if config.ATTEST_REQUIRE_COLLATERAL then
                return nil, "Intel DCAP collateral check failed: " .. tostring(cerr)
            end
            log.warn("Intel DCAP collateral unavailable (continuing offline): ", cerr)
        elseif col then
            local qinfo_crl, crl_err = verify_tdx_quote_call(quote_bin, {
                root_ca_pem = config.ATTEST_ROOT_CA_PEM,
                root_crl_der = col.root_crl_der,
                pck_crl_der = col.pck_crl_der,
                verify_time = deps.verify_time or 0,
            })
            if not qinfo_crl then
                return nil, "Intel DCAP PCK certificate revocation check failed: " .. tostring(crl_err)
            end
            local st, perr = evaluate_collateral_policy(qinfo, col)
            if not st then
                return nil, "Intel DCAP TCB policy check failed: " .. tostring(perr)
            end
            tcb_status = st
        end
    end

    -- 3. TD debug flag check (read from authenticated TD report bytes)
    if qinfo.debug and not config.ATTEST_ALLOW_DEBUG_TD then
        return nil, "TD is running in debug mode (td_attributes TUD bit set); memory is host-readable"
    end

    -- 4. Pinned MRTD / RTMR0..3 reproducible-build measurement check
    local ok_m, merr, got, matched_row = check_measurements(qinfo)
    if not ok_m then
        return nil, "measurement check failed: " .. merr
    end

    -- 5. Fresh nonce + e2e_pubkey (+ workload on >= 1.6.0) report_data[0:32] binding
    local nonce_hex = to_hex(nonce_raw)
    local binding, berr = check_report_data_binding(
        qinfo.report_data, nonce_raw, nonce_hex, e2e_pubkey_b64,
        matched_row, opts.entry, opts.chute_id
    )
    if not binding then
        return nil, berr
    end

    return true, nil, {
        version = qinfo.version,
        fmspc = qinfo.fmspc,
        tcb_status = tcb_status,
        binding = binding,
        measurements = got,
        row = matched_row,
        report_data = qinfo.report_data,
        debug = qinfo.debug,
    }
end

--- Verify one instance's e2e_pubkey came from a genuine, measurement-pinned
-- Intel TDX + NVIDIA CC GPU instance.
function _M.verify(chute_id, instance_id, e2e_pubkey_b64, api_key)
    if MODE == "off" then
        return true
    end

    local fp = to_hex(sha256_bin(e2e_pubkey_b64))
    local now = ngx.now()

    local cached = verified[instance_id]
    if cached and cached.pubkey_fp == fp and now < cached.expires_at then
        return true, nil, "cached"
    end

    local nonce_raw = random_bytes(32)
    if not nonce_raw or #nonce_raw ~= 32 then
        return nil, "failed to generate attestation nonce"
    end
    local nonce_hex = to_hex(nonce_raw)

    local data, url, ferr = fetch_evidence(chute_id, instance_id, nonce_hex, api_key)
    if not data then
        return nil, "attestation fetch failed: " .. (ferr or "unknown")
    end

    local node, prefix = select_evidence(data, instance_id)
    if not node then
        return nil, "attestation for instance " .. instance_id .. " unavailable: " .. prefix
            .. " (" .. url .. ")"
    end
    if type(node) == "table" and node.tee_type ~= nil and node.tee_type ~= "tdx" then
        return nil, "unsupported TEE type '" .. tostring(node.tee_type) .. "' (expected 'tdx')"
    end

    local quotes = find_quotes(node, prefix, 0)
    if #quotes == 0 then
        return nil, "no TDX quote found in attestation response from " .. url
            .. "; response shape: " .. describe(data)
            .. " (point E2EE_ATTEST_URLS at the right endpoint if needed)"
    end

    local details, where, chosen_quote, last_err
    for _, q in ipairs(quotes) do
        local ok, err, d = _M.check_quote(q.raw, nonce_raw, e2e_pubkey_b64, {
            entry = node,
            chute_id = chute_id,
        })
        if ok then
            details, where, chosen_quote = d, q.path, q.raw
            break
        end
        last_err = err .. " [quote at " .. q.path .. "]"
    end
    if not details then
        return nil, "none of " .. #quotes .. " quote(s) from " .. url
            .. " passed: " .. (last_err or "unknown")
    end

    -- Stage 5: Responder X.509 certificate SPKI binding & attested_body signature
    local resp_ok, rerr = verify_responder(node, chosen_quote, details.report_data, nonce_hex)
    if not resp_ok then
        return nil, rerr
    end

    -- Stage 6: NVIDIA GPU hardware attestation (Device Identity CA + NRAS ES384 JWTs)
    local gpu_verdict, gerr = verify_gpu_attestation(node, details.row, nonce_hex, e2e_pubkey_b64)
    if not gpu_verdict then
        return nil, "NVIDIA GPU attestation failed: " .. tostring(gerr)
    end

    verified[instance_id] = { pubkey_fp = fp, expires_at = now + config.ATTEST_TTL_S }
    failed[instance_id] = nil

    log.notice("attestation OK instance=", instance_id,
               " quote_v", details.version,
               " fmspc=", details.fmspc,
               " tcb=", details.tcb_status,
               " gpu=", gpu_verdict,
               " binding=", details.binding,
               " image=", details.row and details.row.version or "custom-pin",
               " at=", where, " url=", url,
               " mrtd=", details.measurements.mrtd:sub(1, 16), "...")
    return true
end

--- Decide whether the handler may use this instance.
function _M.guard(chute_id, instance_id, e2e_pubkey_b64, api_key)
    if MODE == "off" then
        metrics.inc("e2ee_attestation_total", { result = "skipped" })
        return true
    end

    if MODE == "observe" then
        local fp = to_hex(sha256_bin(e2e_pubkey_b64))
        local f = failed[instance_id]
        if f and f.pubkey_fp == fp and ngx.now() < f.expires_at then
            metrics.inc("e2ee_attestation_total", { result = "observed_failure_cached" })
            return true
        end
    end

    local ok, err, how = _M.verify(chute_id, instance_id, e2e_pubkey_b64, api_key)
    if ok then
        metrics.inc("e2ee_attestation_total", { result = how == "cached" and "cached" or "ok" })
        return true
    end

    if MODE == "observe" then
        metrics.inc("e2ee_attestation_total", { result = "observed_failure" })
        failed[instance_id] = {
            pubkey_fp = to_hex(sha256_bin(e2e_pubkey_b64)),
            expires_at = ngx.now() + config.ATTEST_FAIL_TTL_S,
            err = err,
        }
        log.warn("ATTESTATION FAILED (observe mode, request allowed): ", err, " instance=", instance_id)
        return true
    end

    metrics.inc("e2ee_attestation_total", { result = "failed" })
    log.err("ATTESTATION FAILED, rejecting instance: ", err, " instance=", instance_id)
    return nil, err
end

--- Drop cached verification state for an instance.
function _M.invalidate(instance_id)
    verified[instance_id] = nil
    failed[instance_id] = nil
end

--- Tests only.
function _M._reset()
    verified = {}
    failed = {}
    collateral_cache = {}
    jwks_cache = { keys = nil, expires_at = 0, url = nil }
    measurements_cache = { path = nil, rows = nil, err = nil }
    good_url_template = nil
end

function _M._set_mode(m)
    MODE = m
end

return _M
