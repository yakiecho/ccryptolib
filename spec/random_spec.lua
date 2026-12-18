local config = require "ccryptolib.config"
config.usePeripherals(false)

local random = require "ccryptolib.random"

describe("random", function()
    it("fails closed when no trusted source is available", function()
        local ok, err = random.initAuto()
        expect(ok):eq(false)
        expect(type(err)):eq("string")
        expect(random.isInit()):eq(false)
        expect(random.status().source):eq("uninitialized")
    end)

    it("validates seed and additional input", function()
        expect.error(random.init, ""):eq("seed must not be empty")
        expect.error(random.mix, nil)
            :eq("bad argument #1 (string expected, got nil)")
    end)

    it("validates output lengths", function()
        expect.error(random.random, nil)
            :eq("bad argument #1 (number expected, got nil)")
        expect.error(random.random, 1.5)
            :eq("desired output length must be an integer")
        expect.error(random.random, -1)
            :eq("desired output length must be nonnegative")
        expect.error(random.random, 2 ^ 31)
            :eq("desired output length is too large")
        expect.error(random.random, 0 / 0)
            :eq("desired output length must be an integer")
    end)

    it("generates output and re-keys across multiple chunks", function()
        random.init("CCryptoLib random_spec deterministic test seed")

        local before = random.status()
        expect(before.initialized):eq(true)
        expect(before.externalSeeded):eq(true)
        expect(before.timingOnly):eq(false)

        expect(random.random(0)):eq("")
        local first = random.random(128)
        local second = random.random(128)
        local large = random.random(65536 + 37)

        expect(#first):eq(128)
        expect(#second):eq(128)
        expect(#large):eq(65573)
        expect(first == second):eq(false)

        local after = random.status()
        expect(after.source):eq("external")
        expect(after.requests):eq(3)
        expect(after.generatedBytes - before.generatedBytes):eq(128 + 128 + 65573)
    end)
end)
