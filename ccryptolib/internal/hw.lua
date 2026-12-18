local config = require "ccryptolib.config"

local PERIPHERAL_CHECK_INTERVAL = 10

local peripheralName = nil
local peripheralType = nil
local peripheralSeed = nil
local lastCheck = -PERIPHERAL_CHECK_INTERVAL

local function clearPeripheral()
    peripheralName = nil
    peripheralType = nil
    peripheralSeed = nil
end

local function isClassicPeripherals(name)
    if type(peripheral) ~= "table" or type(peripheral.getMethods) ~= "function" then
        return false
    end

    local ok, methods = pcall(peripheral.getMethods, name)
    if not ok or type(methods) ~= "table" then return false end

    local available = {}
    for _, method in ipairs(methods) do
        available[method] = true
    end

    return available.computeSharedSecret
        and available.deriveEcdhPublicKey
        and available.derivePublicKey
        and available.randomBytes
        and available.sha256
        and available.sha512
        and available.sign
        and available.verify
        or false
end

local function findPeripheral()
    if peripheralName ~= nil then return end
    if os.clock() - lastCheck < PERIPHERAL_CHECK_INTERVAL then return end
    lastCheck = os.clock()

    if type(peripheral) ~= "table"
        or type(peripheral.find) ~= "function"
        or type(peripheral.call) ~= "function" then
        config.usePeripherals(false)
        return
    end

    local ok, found = pcall(
        peripheral.find, "cryptographic_accelerator", isClassicPeripherals
    )
    if not ok or not found then return end

    local nameOk, name = pcall(peripheral.getName, found)
    if not nameOk or type(name) ~= "string" then return end

    peripheralName = name
    peripheralType = "cryptographic_accelerator"

    local seedOk, seed = pcall(peripheral.call, peripheralName, "randomBytes", 32)
    if seedOk and type(seed) == "string" and #seed == 32 then
        peripheralSeed = seed
    end
end

local function takeSeed()
    if not config.usePeripherals() then return end
    findPeripheral()

    local seed = peripheralSeed
    peripheralSeed = nil
    if type(seed) == "string" and #seed == 32 then return seed end
end

local function checkedCall(method, ...)
    if not config.usePeripherals() then return false end
    findPeripheral()
    if not peripheralName then return false end

    local typeOk, present = pcall(
        peripheral.hasType, peripheralName, peripheralType
    )
    if not typeOk or not present then
        clearPeripheral()
        return false
    end

    local ok, out = pcall(peripheral.call, peripheralName, method, ...)
    if not ok or out == nil then return false end
    return true, out
end

local function x25519Exchange(sk, pk)
    return checkedCall("computeSharedSecret", sk, pk)
end

local function x25519PublicKey(sk)
    return checkedCall("deriveEcdhPublicKey", sk)
end

local function ed25519PublicKey(sk)
    return checkedCall("derivePublicKey", sk)
end

local function random(length)
    local ok, out = checkedCall("randomBytes", length)
    if not ok or type(out) ~= "string" or #out ~= length then
        return false
    end
    return true, out
end

local function sha256(input)
    return checkedCall("sha256", input, false)
end

local function sha512(input)
    return checkedCall("sha512", input, false)
end

local function ed25519Sign(message, secret)
    return checkedCall("sign", message, secret)
end

local function ed25519Verify(message, signature, public)
    return checkedCall("verify", message, signature, public)
end

return {
    takeSeed = takeSeed,
    x25519Exchange = x25519Exchange,
    x25519PublicKey = x25519PublicKey,
    ed25519PublicKey = ed25519PublicKey,
    random = random,
    sha256 = sha256,
    sha512 = sha512,
    ed25519Sign = ed25519Sign,
    ed25519Verify = ed25519Verify,
}
