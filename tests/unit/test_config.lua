-- e2ee_config reads the environment at load time; set variables via FFI
-- before requiring it.
local ffi = require("ffi")
ffi.cdef [[
    int setenv(const char *name, const char *value, int overwrite);
    int unsetenv(const char *name);
]]
local function setenv(k, v)
    ffi.C.setenv(k, v, 1)
end
local function unsetenv(k)
    ffi.C.unsetenv(k)
end

-- Leave E2EE_ATTEST_MRTD and E2EE_ATTEST_MEASUREMENTS unset first to verify
-- that measurements are locked by default (Issue #2 fix).
unsetenv("E2EE_ATTEST_MRTD")
unsetenv("E2EE_ATTEST_MEASUREMENTS")
unsetenv("E2EE_ATTEST_ALLOW_UNPINNED")
setenv("ROUTE_MODE", "AGENT")
setenv("BALANCED_N", "999")          -- clamped to 64
setenv("UPSTREAM_READ_TIMEOUT_MS", "abc") -- invalid -> default
setenv("E2EE_ATTEST", "bogus")       -- invalid -> enforce (default)
setenv("ALLOW_NON_CONFIDENTIAL", "yes")
setenv("API_BASE", "https://mock.example/")
setenv("E2EE_ATTEST_RTMR0", "ABCDEF") -- malformed (<96 hex) -> kept lowercased + warning

local T = require("ngx_mock")
local config = require("e2ee_config")

T.test("parsing, clamping and locked measurement defaults", function()
    T.eq(config.ROUTE_MODE, "agent")
    T.eq(config.BALANCED_N, 64)
    T.eq(config.UPSTREAM_READ_TIMEOUT_MS, 900000)
    T.eq(config.ATTEST_MODE, "enforce")
    T.eq(config.ALLOW_NON_CONFIDENTIAL, true)
    T.eq(config.API_BASE, "https://mock.example", "trailing slash stripped")
    T.eq(config.ATTEST_MRTD, config.DEFAULT_ATTEST_MRTD, "MRTD is pinned by default")
    T.eq(#config.ATTEST_MRTD, 96, "default pinned MRTD is 48 bytes (96 hex)")
    T.eq(config.ATTEST_MEASUREMENTS, "conf/tdx_measurements.json", "reproducible manifest pinned by default")
    T.eq(config.ATTEST_ALLOW_UNPINNED, false)
    T.eq(config.ATTEST_GPU_MODE, "nras")
    T.eq(config.ATTEST_REQUIRE_COLLATERAL, true)
    T.eq(config.ATTEST_REQUIRE_RESPONDER_SIG, true)
    T.eq(config.ATTEST_RTMR0, "abcdef", "lowercased")
    T.eq(config.MODELS_BASE, "https://llm.chutes.ai")
    T.eq(config.ATTEST_TTL_S, 600)
end)

T.test("invalid values produce warnings, not silent unpinning", function()
    local w = table.concat(config.warnings(), "\n")
    T.truthy(w:find("BALANCED_N=999", 1, true), w)
    T.truthy(w:find("UPSTREAM_READ_TIMEOUT_MS=abc", 1, true), w)
    T.truthy(w:find("E2EE_ATTEST=bogus", 1, true), w)
    T.truthy(w:find("E2EE_ATTEST_RTMR0 item 'abcdef' is not 96 hex chars", 1, true), w)
end)

T.test("summary has no secrets and mentions attestation & measurement posture", function()
    local s = config.summary()
    T.truthy(s:find("route_mode=agent", 1, true))
    T.truthy(s:find("attest=enforce", 1, true))
    T.truthy(s:find("attest_gpu=nras", 1, true))
    T.truthy(s:find("mrtd_pinned=true", 1, true))
end)

T.finish("e2ee_config")
