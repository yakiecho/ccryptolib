local expect = require "cc.expect".expect
local hw = require "ccryptolib.internal.hw"
local blake3 = require "ccryptolib.blake3"
local chacha20 = require "ccryptolib.chacha20"
local util = require "ccryptolib.internal.util"

local lassert = util.lassert

local CONTEXT = "ccryptolib ChaCha20 DRBG v2"
local CHUNK_SIZE = 65536
local HARDWARE_RESEED_CALLS = 64
local HARDWARE_RESEED_SECONDS = 60

-- This context is deliberately not treated as secret entropy. It only makes
-- independently-created generator instances start from different states.
local ctx = {
    CONTEXT,
    os.epoch("utc"),
    os.day(),
    os.time(),
    math.random(0, 2 ^ 24 - 1),
    math.random(0, 2 ^ 24 - 1),
    tostring({}),
    tostring({}),
}

local state = blake3.digest(table.concat(ctx, "|"))
local initialized = false
local externalSeeded = false
local timingSeeded = false
local hardwareSeeded = false

local requestCounter = 0
local requestCount = 0
local generatedBytes = 0
local hardwareReseeds = 0
local lastHardwareAttempt = -math.huge

local function absorb(data, label)
    state = blake3.digestKeyed(
        state,
        CONTEXT .. "\0" .. label .. "\0" .. tostring(#data) .. ":" .. data,
        32
    )
end

-- Mixes the one-time seed obtained when a compatible cryptographic
-- accelerator is discovered.
local function mixHardwareSeed()
    local seed = hw.takeSeed()
    if type(seed) ~= "string" or #seed ~= 32 then return false end

    absorb(seed, "hardware-initial-seed")
    hardwareSeeded = true
    return true
end

--- Mixes caller-provided seed material into the generator and initializes it.
--- The caller is responsible for providing unpredictable seed material.
--- @param seed string The seed data.
local function init(seed)
    expect(1, seed, "string")
    lassert(#seed > 0, "seed must not be empty", 2)

    mixHardwareSeed()
    absorb(seed, "external-seed")
    externalSeeded = true
    initialized = true
end

--- Returns whether the generator has been initialized.
--- @return boolean
local function isInit()
    return initialized
end

local function timingSample(readBatch)
    -- The first index at which the millisecond clock changes is the sample.
    -- A bounded retry avoids hanging forever on a broken/coarse clock source.
    for _ = 1, 16 do
        local values = readBatch()
        local first = values[1]
        if values[256] ~= first then
            for index = 2, 256 do
                if values[index] ~= first then return index - 1 end
            end
        end
    end
    return nil
end

--- Initializes using VM instruction timing noise.
---
--- Samples are pairwise processed with a Von Neumann extractor to remove
--- first-order bias, assuming independent samples. This is only a heuristic:
--- VM scheduling and millisecond clock behavior are not a trusted CSPRNG
--- source and the extractor cannot guarantee entropy or independence.
local function initWithTiming()
    mixHardwareSeed()
    lassert(type(os.epoch) == "function" and os.epoch("utc") ~= 0,
        "UTC millisecond clock is unavailable", 2)

    local readBatch = assert(load(
        "local epoch = os.epoch return {" .. ("epoch('utc'),"):rep(256) .. "}"
    ))

    local bits = {}
    local bitCount = 0
    local packed = 0
    local attempts = 0
    local maxAttempts = 4096

    while bitCount < 256 and attempts < maxAttempts do
        local first = timingSample(readBatch)
        local second = timingSample(readBatch)
        attempts = attempts + 2

        if first == nil or second == nil then
            error("timing source did not advance at millisecond resolution", 2)
        end

        local bit
        if first < second then
            bit = 0
        elseif first > second then
            bit = 1
        end

        if bit ~= nil then
            packed = packed * 2 + bit
            bitCount = bitCount + 1
            if bitCount % 8 == 0 then
                bits[#bits + 1] = string.char(packed)
                packed = 0
            end
        end
    end

    lassert(bitCount >= 256,
        "timing source did not yield enough non-tied samples", 2)

    absorb(table.concat(bits), "timing-fallback")
    timingSeeded = true
    initialized = true
end

--- Initializes using a trusted source currently available.
---
--- A compatible cryptographic accelerator is mixed into the generator when
--- available. Timing noise is never selected unless allowTiming is true.
--- Returns false when no trusted seed has been provided and no accelerator
--- seed is available.
--- @param allowTiming boolean? Explicitly permit the weaker timing fallback.
--- @return boolean initialized
--- @return string? error
local function initAuto(allowTiming)
    allowTiming = expect(1, allowTiming, "boolean", "nil") or false

    if initialized and (externalSeeded or hardwareSeeded) then
        return true
    end

    if mixHardwareSeed() or hardwareSeeded then
        initialized = true
        return true
    end

    if allowTiming then
        initWithTiming()
        return true
    end

    return false,
        "No trusted entropy source found. Supply a seed, attach a compatible cryptographic accelerator, or explicitly allow timing noise with initAuto(true)."
end

--- Mixes additional caller-provided material into the current state.
--- Mixing data does not initialize an uninitialized generator.
--- @param data string Additional seed material.
local function mix(data)
    expect(1, data, "string")
    absorb(data, "additional-mix")
    mixHardwareSeed()
end

local function sourceName()
    if not initialized then return "uninitialized" end
    if externalSeeded and hardwareSeeded then return "external+hardware" end
    if externalSeeded then return "external" end
    if hardwareSeeded and timingSeeded then return "hardware+timing" end
    if hardwareSeeded then return "hardware" end
    if timingSeeded then return "timing" end
    return "mixed"
end

--- Returns non-secret generator diagnostics. This does not estimate entropy.
--- @return table status
local function status()
    return {
        initialized = initialized,
        source = sourceName(),
        externalSeeded = externalSeeded,
        hardwareSeeded = hardwareSeeded,
        timingSeeded = timingSeeded,
        timingOnly = initialized and timingSeeded and not externalSeeded and not hardwareSeeded,
        hardwareReseeds = hardwareReseeds,
        requests = requestCount,
        generatedBytes = generatedBytes,
    }
end

local function mixHardwareRandom(force)
    local now = os.clock()
    if not force
        and requestCount % HARDWARE_RESEED_CALLS ~= 0
        and now - lastHardwareAttempt < HARDWARE_RESEED_SECONDS then
        return false
    end

    lastHardwareAttempt = now
    local ok, bytes = hw.random(32)
    if not ok or type(bytes) ~= "string" or #bytes ~= 32 then
        return false
    end

    absorb(bytes, "hardware-reseed-" .. tostring(requestCounter))
    hardwareSeeded = true
    hardwareReseeds = hardwareReseeds + 1
    return true
end

local function generateChunk(length)
    requestCounter = requestCounter + 1
    local sequence = tostring(requestCounter)
    local domain = CONTEXT .. "\0stream\0" .. sequence
    local nonce = blake3.digestKeyed(state, domain .. "\0nonce", 12)

    -- Keep temporary memory bounded. The extra 32 bytes are discarded after
    -- use and become the next internal state.
    local stream = chacha20.crypt(
        state, nonce, ("\0"):rep(length + 32), 20, 0
    )

    local output = stream:sub(1, length)
    local rekeyMaterial = stream:sub(length + 1, length + 32)
    state = blake3.digestKeyed(
        state,
        domain .. "\0rekey\0" .. rekeyMaterial,
        32
    )

    generatedBytes = generatedBytes + length
    return output
end

--- Generates pseudorandom bytes from the initialized ChaCha20 DRBG.
--- Hardware output is mixed into the state; it is never returned directly.
--- The state is re-keyed after every chunk and each chunk uses a fresh nonce.
--- @param len number Desired output length in bytes.
--- @return string bytes
local function random(len)
    len = expect(1, len, "number")
    lassert(len == len and len % 1 == 0,
        "desired output length must be an integer", 2)
    lassert(len >= 0, "desired output length must be nonnegative", 2)
    lassert(len <= 2 ^ 31 - 1, "desired output length is too large", 2)
    lassert(initialized, "attempt to use an uninitialized random generator", 2)

    if len == 0 then return "" end

    requestCount = requestCount + 1
    mixHardwareRandom(requestCount == 1)

    local output = {}
    local remaining = len
    while remaining > 0 do
        local chunkLength = math.min(remaining, CHUNK_SIZE)
        output[#output + 1] = generateChunk(chunkLength)
        remaining = remaining - chunkLength
    end

    return table.concat(output)
end

return {
    init = init,
    isInit = isInit,
    initWithTiming = initWithTiming,
    initAuto = initAuto,
    mix = mix,
    random = random,
    status = status,
}
