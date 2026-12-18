# CCryptoLib

An integrated collection of cryptographic primitives written in Lua using the ComputerCraft system API.

## Random number generator

CC:Tweaked does not expose a documented operating-system CSPRNG. CCryptoLib therefore requires the caller to provide unpredictable seed material or use a compatible cryptographic accelerator. Clock values, `math.random`, table addresses and other local runtime details are not treated as secret entropy.

The generator uses a ChaCha20-based DRBG. It derives a fresh 96-bit nonce for each output chunk using keyed BLAKE3, emits at most 64 KiB per chunk, discards 32 additional stream bytes and uses those bytes to re-key its internal state. Large requests are split into chunks. Hardware random bytes are mixed into the state and are never returned directly.

### Initialize with a trusted external seed

Use a seed from a source you trust. The caller is responsible for ensuring that the seed is unpredictable and has not been exposed to an attacker.

For example, the Krist WebSocket endpoint can issue a one-use connection token. Complete the WebSocket handshake before mixing the token into the generator:

```lua
local random = require "ccryptolib.random"

local post = assert(http.post("https://krist.dev/ws/start", ""))
local response = textutils.unserializeJSON(post.readAll())
post.close()

assert(type(response) == "table" and type(response.url) == "string")

-- Consume the one-use token by completing the WebSocket handshake first.
local socket = assert(http.websocket(response.url))
socket.close()

random.init(response.url)
```

Do not replace the external token with a fixed string, computer ID, timestamp or `math.random` output. `random.init(seed)` cannot determine whether the supplied seed is actually unpredictable.

### Initialize from a compatible cryptographic accelerator

CCryptoLib looks for a `cryptographic_accelerator` peripheral that exposes its supported cryptographic methods, including `randomBytes`. A 32-byte seed is mixed during peripheral discovery. Further 32-byte random values are mixed on the first non-empty output request, every 64 requests, or after 60 seconds.

```lua
local random = require "ccryptolib.random"
local ok, err = random.initAuto()
if not ok then
    error(err)
end
```

`initAuto()` now fails closed when there is no externally supplied seed and no compatible accelerator seed. It does not silently initialize from timing noise.

### Timing fallback (explicit opt-in)

`initWithTiming()` and `initAuto(true)` allow VM instruction timing noise as a weaker fallback. Samples are pairwise processed with a Von Neumann extractor, which can reduce first-order bias only under an independence assumption. VM scheduling and millisecond clock behavior are not a trusted entropy source. The extractor cannot prove that samples contain entropy or are independent.

```lua
local random = require "ccryptolib.random"
random.initWithTiming()
-- Or explicitly allow it through initAuto:
-- local ok, err = random.initAuto(true)
```

Do not use timing-only initialization for security-sensitive keys unless the target environment's entropy characteristics have been independently assessed.

### API and diagnostics

- `random.init(seed)`: mix caller-provided seed material and initialize the generator.
- `random.initAuto()`: initialize from a compatible accelerator, or return `false, error`.
- `random.initAuto(true)`: explicitly permit timing fallback when no trusted source is available.
- `random.initWithTiming()`: explicitly initialize from timing noise.
- `random.mix(data)`: mix additional material without initializing an uninitialized generator.
- `random.random(length)`: return pseudorandom bytes. Length must be an integer from 0 to 2^31-1.
- `random.isInit()`: report whether output generation has been initialized.
- `random.status()`: return source flags and diagnostic counters.

The status table reports `source`, `externalSeeded`, `hardwareSeeded`, `timingSeeded`, `timingOnly`, `hardwareReseeds`, `requests` and `generatedBytes`. These fields describe how the state was initialized and used; they do not estimate entropy or certify that a source is trustworthy.

Run the test suite with the project's Busted-compatible test runner. The random generator tests check API behavior, fail-closed initialization, output lengths and re-keying across multi-chunk requests. They are functional tests, not statistical entropy tests.
