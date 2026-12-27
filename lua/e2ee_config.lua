--
-- e2ee_config.lua - single place where environment variables are read.
--
-- Every variable listed here must also appear as an `env NAME;` directive in
-- conf/nginx.conf.template, otherwise os.getenv() returns nil inside nginx.
--
-- Values are parsed once at module load (worker start). Nothing here is
-- secret; _M.summary() is logged at startup.
--

local _M = {}

local warnings = {}

local function warn(msg)
    warnings[#warnings + 1] = msg
end

local function env(name, default)
    local v = os.getenv(name)
    if v == nil or v == "" then
        return default
    end
    return v
end

local function env_bool(name, default)
    local v = os.getenv(name)
    if v == nil or v == "" then
        return default
    end
    v = v:lower()
    if v == "true" or v == "1" or v == "yes" or v == "on" then
        return true
    end
    if v == "false" or v == "0" or v == "no" or v == "off" then
        return false
    end
    warn(name .. "=" .. v .. " is not a boolean, using " .. tostring(default))
    return default
end

local function env_num(name, default, min, max)
    local v = os.getenv(name)
    if v == nil or v == "" then
        return default
    end
    local n = tonumber(v)
    if not n then
        warn(name .. "=" .. v .. " is not a number, using " .. tostring(default))
        return default
    end
    if min and n < min then
        warn(name .. "=" .. v .. " below minimum " .. min .. ", clamping")
        n = min
    end
    if max and n > max then
        warn(name .. "=" .. v .. " above maximum " .. max .. ", clamping")
        n = max
    end
    return n
end

local function env_enum(name, default, allowed)
    local v = env(name, default)
    v = tostring(v):lower()
    for _, a in ipairs(allowed) do
        if v == a then
            return v
        end
    end
    warn(name .. "=" .. v .. " is not one of " .. table.concat(allowed, "|") .. ", using " .. default)
    return default
end

local function strip_trailing_slash(s)
    return (s:gsub("/+$", ""))
end

-- ---------------------------------------------------------------------------
-- Upstream endpoints
-- ---------------------------------------------------------------------------
_M.API_BASE = strip_trailing_slash(env("API_BASE", "https://api.chutes.ai"))
_M.MODELS_BASE = strip_trailing_slash(env("MODELS_BASE", "https://llm.chutes.ai"))

-- ---------------------------------------------------------------------------
-- Routing
-- ---------------------------------------------------------------------------
_M.ROUTE_MODES = { "agent", "balanced", "performance", "default" }
_M.ROUTE_MODE = env_enum("ROUTE_MODE", "balanced", _M.ROUTE_MODES)
_M.BALANCED_N = env_num("BALANCED_N", 3, 1, 64)
_M.PIN_INSTANCE_ID = env("PIN_INSTANCE_ID", nil)
_M.PERF_EWMA_ALPHA = env_num("PERF_EWMA_ALPHA", 0.3, 0.01, 1)
_M.PERF_HALF_LIFE_S = env_num("PERF_HALF_LIFE_S", 300, 5, 86400)
_M.PERF_COLD_START_S = env_num("PERF_COLD_START_S", 0.5, 0.01, 60)
-- After a 403/5xx from an instance it is avoided for this long (all modes).
_M.ROUTE_BAN_S = env_num("ROUTE_BAN_S", 60, 0, 3600)

-- ---------------------------------------------------------------------------
-- Upstream HTTP behaviour
-- ---------------------------------------------------------------------------
_M.UPSTREAM_CONNECT_TIMEOUT_MS = env_num("UPSTREAM_CONNECT_TIMEOUT_MS", 5000, 100, 600000)
_M.UPSTREAM_SEND_TIMEOUT_MS = env_num("UPSTREAM_SEND_TIMEOUT_MS", 30000, 100, 600000)
_M.UPSTREAM_READ_TIMEOUT_MS = env_num("UPSTREAM_READ_TIMEOUT_MS", 900000, 1000, 3600000)
_M.DISCOVERY_TIMEOUT_MS = env_num("DISCOVERY_TIMEOUT_MS", 30000, 1000, 600000)
_M.MODELS_TIMEOUT_MS = env_num("MODELS_TIMEOUT_MS", 10000, 1000, 600000)
_M.MODEL_MAP_TTL_S = env_num("MODEL_MAP_TTL_S", 300, 5, 86400)
_M.ALLOW_NON_CONFIDENTIAL = env_bool("ALLOW_NON_CONFIDENTIAL", false)

-- ---------------------------------------------------------------------------
-- Attestation
-- ---------------------------------------------------------------------------
-- Pinned reproducible-build TDVF/OVMF MRTD for Chutes confidential TDX VMs.
_M.DEFAULT_ATTEST_MRTD = "261ce538b435e2d0e85fc97e254bc99154c507b7a8e13d59b69f8532384f1d0bfaadfddf3fccc6e0a411203840bbee8d"

local function file_readable(path)
    local f = io.open(path, "rb")
    if f then
        f:close()
        return true
    end
    return false
end

local function default_measurements_path()
    local container_path = "/usr/local/openresty/nginx/conf/tdx_measurements.json"
    if file_readable(container_path) then
        return container_path
    end
    return "conf/tdx_measurements.json"
end

local function env_hex48_list(name, default)
    local raw = os.getenv(name)
    if raw == nil or raw == "" then
        return default, false
    end
    local v = raw:lower():gsub("%s+", "")
    if v == "any" or v == "*" then
        return "", true
    end
    for item in v:gmatch("[^,]+") do
        if #item ~= 96 or item:find("[^%x]") then
            warn(name .. " item '" .. item .. "' is not 96 hex chars (48-byte SHA-384 register)")
        end
    end
    return v, true
end

local function env_pem_or_file(name)
    local v = env(name, nil)
    if not v then
        return nil, nil
    end
    if v:find("-----BEGIN CERTIFICATE-----", 1, true) then
        return v, nil
    end
    local f, ferr = io.open(v, "rb")
    if not f then
        local msg = name .. ": cannot read PEM file '" .. v .. "': " .. tostring(ferr)
        warn(msg)
        return nil, msg
    end
    local content = f:read("*a")
    f:close()
    if not content or not content:find("-----BEGIN CERTIFICATE-----", 1, true) then
        local msg = name .. ": file '" .. v .. "' contains no PEM certificate"
        warn(msg)
        return nil, msg
    end
    return content, nil
end

_M.ATTEST_MODE = env_enum("E2EE_ATTEST", "enforce", { "enforce", "observe", "off" })
_M.ATTEST_TTL_S = env_num("E2EE_ATTEST_TTL", 600, 1, 86400)
_M.ATTEST_FAIL_TTL_S = env_num("E2EE_ATTEST_FAIL_TTL", 300, 0, 86400)
_M.ATTEST_TIMEOUT_MS = env_num("E2EE_ATTEST_TIMEOUT_MS", 10000, 500, 120000)
_M.ATTEST_ALLOW_DEBUG_TD = env_bool("E2EE_ATTEST_ALLOW_DEBUG_TD", false)

-- Measurements are locked by default: both MRTD and the bundled reproducible
-- (MRTD, RTMR0..3) tuple manifest are enforced unless explicitly overridden.
_M.ATTEST_MRTD, _M.ATTEST_MRTD_EXPLICIT = env_hex48_list("E2EE_ATTEST_MRTD", _M.DEFAULT_ATTEST_MRTD)
_M.ATTEST_RTMR0 = env_hex48_list("E2EE_ATTEST_RTMR0", "")
_M.ATTEST_RTMR1 = env_hex48_list("E2EE_ATTEST_RTMR1", "")
_M.ATTEST_RTMR2 = env_hex48_list("E2EE_ATTEST_RTMR2", "")
_M.ATTEST_RTMR3 = env_hex48_list("E2EE_ATTEST_RTMR3", "")

do
    local m = env("E2EE_ATTEST_MEASUREMENTS", nil)
    if not m then
        _M.ATTEST_MEASUREMENTS = default_measurements_path()
        _M.ATTEST_MEASUREMENTS_EXPLICIT = false
    else
        local low = m:lower()
        if low == "off" or low == "none" or low == "false" then
            _M.ATTEST_MEASUREMENTS = "off"
        else
            _M.ATTEST_MEASUREMENTS = m
        end
        _M.ATTEST_MEASUREMENTS_EXPLICIT = true
    end
end
_M.ATTEST_ALLOW_UNPINNED = env_bool("E2EE_ATTEST_ALLOW_UNPINNED", false)
_M.ATTEST_URLS = env("E2EE_ATTEST_URLS", nil)

-- Intel DCAP PCS v4 collateral (CRLs, TCB Info, QE Identity)
do
    local pcs = env("E2EE_ATTEST_PCS_URL", "https://api.trustedservices.intel.com")
    local low = pcs:lower()
    if low == "off" or low == "none" or low == "false" then
        _M.ATTEST_PCS_URL = "off"
    else
        _M.ATTEST_PCS_URL = strip_trailing_slash(pcs)
    end
end
_M.ATTEST_COLLATERAL_TTL_S = env_num("E2EE_ATTEST_COLLATERAL_TTL", 3600, 60, 86400)
_M.ATTEST_REQUIRE_COLLATERAL = env_bool("E2EE_ATTEST_REQUIRE_COLLATERAL", true)
_M.ATTEST_ALLOW_TCB_ADVISORIES = env_bool("E2EE_ATTEST_ALLOW_TCB_ADVISORIES", false)

-- Responder key-possession proof (certificate SPKI in report_data[32:64] + signature)
_M.ATTEST_REQUIRE_RESPONDER_SIG = env_bool("E2EE_ATTEST_REQUIRE_RESPONDER_SIG", true)

-- NVIDIA GPU hardware attestation (device certificate chain + NRAS EAT JWTs)
_M.ATTEST_GPU_MODE = env_enum("E2EE_ATTEST_GPU", "nras", { "nras", "cert", "off" })
_M.ATTEST_NRAS_URL = strip_trailing_slash(env("E2EE_ATTEST_NRAS_URL", "https://nras.attestation.nvidia.com"))
_M.ATTEST_JWKS_TTL_S = env_num("E2EE_ATTEST_JWKS_TTL", 1800, 60, 86400)

-- Optional trust-anchor overrides for offline/integration testing only
_M.ATTEST_ROOT_CA_PEM, _M.ATTEST_ROOT_CA_ERR = env_pem_or_file("E2EE_ATTEST_ROOT_CA_PEM")
_M.ATTEST_GPU_ROOT_CA_PEM, _M.ATTEST_GPU_ROOT_CA_ERR = env_pem_or_file("E2EE_ATTEST_GPU_ROOT_CA_PEM")
_M.ATTEST_NRAS_INTERMEDIATE_SHA256 = env("E2EE_ATTEST_NRAS_INTERMEDIATE_SHA256", nil)
if _M.ATTEST_NRAS_INTERMEDIATE_SHA256 then
    _M.ATTEST_NRAS_INTERMEDIATE_SHA256 = _M.ATTEST_NRAS_INTERMEDIATE_SHA256:lower()
    if #_M.ATTEST_NRAS_INTERMEDIATE_SHA256 ~= 64 or _M.ATTEST_NRAS_INTERMEDIATE_SHA256:find("[^%x]") then
        warn("E2EE_ATTEST_NRAS_INTERMEDIATE_SHA256 is not 64 hex characters")
    end
end

-- ---------------------------------------------------------------------------
-- HTTP surface
-- ---------------------------------------------------------------------------
_M.CORS_ALLOWED_ORIGINS = env("CORS_ALLOWED_ORIGINS", nil)
_M.METRICS_ENABLED = env_bool("METRICS_ENABLED", true)
_M.ALLOW_PLAINTEXT = env_bool("ALLOW_PLAINTEXT", false)

-- ---------------------------------------------------------------------------
-- Native library
-- ---------------------------------------------------------------------------
_M.E2EE_LIB_PATH = env("E2EE_LIB_PATH", "/usr/local/openresty/lib/libe2ee_proxy.so")

-- ---------------------------------------------------------------------------

function _M.warnings()
    return warnings
end

--- One-line summary for the startup log. Contains no secrets.
function _M.summary()
    return table.concat({
        "api_base=" .. _M.API_BASE,
        "models_base=" .. _M.MODELS_BASE,
        "route_mode=" .. _M.ROUTE_MODE,
        "balanced_n=" .. _M.BALANCED_N,
        "pin_instance=" .. (_M.PIN_INSTANCE_ID or "-"),
        "attest=" .. _M.ATTEST_MODE,
        "attest_gpu=" .. _M.ATTEST_GPU_MODE,
        "measurements=" .. _M.ATTEST_MEASUREMENTS,
        "mrtd_pinned=" .. tostring(_M.ATTEST_MRTD ~= ""),
        "read_timeout_ms=" .. _M.UPSTREAM_READ_TIMEOUT_MS,
        "allow_non_confidential=" .. tostring(_M.ALLOW_NON_CONFIDENTIAL),
        "allow_plaintext=" .. tostring(_M.ALLOW_PLAINTEXT),
        "metrics=" .. tostring(_M.METRICS_ENABLED),
    }, " ")
end

return _M
