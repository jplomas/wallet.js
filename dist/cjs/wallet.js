'use strict';

/**
 * Constants used across wallet components.
 * @module wallet/common/constants
 */

/** @type {number} Size in bytes of the 3-byte descriptor */
const DESCRIPTOR_SIZE = 3;

/**
 * @type {number} QRL address length in bytes. 64 bytes (512 bits)
 * exceeds NIST Category 5 collision targets and produces a `Q` + 128
 * hex-character address string. Matches go-qrllib's `AddressSize` and
 * rust-qrllib's `ADDRESS_SIZE` constants — one canonical size across
 * implementations.
 */
const ADDRESS_SIZE = 64;

/** @type {number} Seed length in bytes */
const SEED_SIZE = 48;

/** @type {number} Extended seed length in bytes */
const EXTENDED_SEED_SIZE = DESCRIPTOR_SIZE + SEED_SIZE;

/**
 * Checks if something is Uint8Array. Be careful: nodejs Buffer will return true.
 * @param a - value to test
 * @returns `true` when the value is a Uint8Array-compatible view.
 * @example
 * Check whether a value is a Uint8Array-compatible view.
 * ```ts
 * isBytes(new Uint8Array([1, 2, 3]));
 * ```
 */
function isBytes$1(a) {
    // Plain `instanceof Uint8Array` is too strict for some Buffer / proxy / cross-realm cases.
    // The fallback still requires a real ArrayBuffer view, so plain
    // JSON-deserialized `{ constructor: ... }` spoofing is rejected, and
    // `BYTES_PER_ELEMENT === 1` keeps the fallback on byte-oriented views.
    return (a instanceof Uint8Array ||
        (ArrayBuffer.isView(a) &&
            a.constructor.name === 'Uint8Array' &&
            'BYTES_PER_ELEMENT' in a &&
            a.BYTES_PER_ELEMENT === 1));
}
// Shared error-message prefix builder. Only called on throw paths, so assert
// success paths never pay for the string concatenation.
const atitle = (title) => (title ? `"${title}" ` : '');
const hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
/**
 * Asserts something is a non-negative integer.
 * @param n - number to validate
 * @param title - label included in thrown errors
 * @returns The validated number.
 * @throws On wrong argument types. {@link TypeError}
 * @throws On wrong argument ranges or values. {@link RangeError}
 * @example
 * Validate a non-negative integer option.
 * ```ts
 * anumber(32, 'length');
 * ```
 */
function anumber(n, title = '') {
    if (typeof n !== 'number')
        throw new TypeError(atitle(title) + 'expected number, got ' + typeof n);
    if (!Number.isSafeInteger(n) || n < 0)
        throw new RangeError(atitle(title) + 'expected integer >= 0, got ' + n);
    return n;
}
/**
 * Validates an output length for APIs that allocate their own output.
 * @param length - Requested number of bytes.
 * @param title - Argument name used in errors.
 * @returns The validated length.
 * @throws If the length is not a number. {@link TypeError}
 * @throws If the length is invalid or reaches 512 MiB. {@link RangeError}
 * @example
 * ```ts
 * import { _checkOutputLength } from '@noble/hashes/utils.js';
 * const out = new Uint8Array(_checkOutputLength(32));
 * ```
 * @internal
 */
function _checkOutputLength(length, title = 'outputLen') {
    anumber(length, title);
    if (length >= 2 ** 29)
        throw new RangeError(atitle(title) + 'expected fewer than 2^29 bytes');
    return length;
}
/**
 * Asserts something is a boolean.
 * @param value - value to validate
 * @param title - label included in thrown errors
 * @returns The validated boolean.
 * @throws On wrong argument types. {@link TypeError}
 * @example
 * Validate a boolean option.
 * ```ts
 * abool(true, 'enableXOF');
 * ```
 */
function abool(value, title = '') {
    if (typeof value !== 'boolean')
        throw new TypeError(atitle(title) + 'expected boolean, got type=' + typeof value);
    return value;
}
/**
 * Asserts something is Uint8Array.
 * @param value - value to validate
 * @param length - optional exact length constraint
 * @param title - label included in thrown errors
 * @returns The validated byte array.
 * @throws On wrong argument types. {@link TypeError}
 * @throws On wrong argument ranges or values. {@link RangeError}
 * @example
 * Validate that a value is a byte array.
 * ```ts
 * abytes(new Uint8Array([1, 2, 3]));
 * ```
 */
function abytes(value, length, title = '') {
    // Success path first: this runs at the start of every update() / digestInto(), and the
    // common `abytes(data)` form must not pay for length handling it does not use.
    if (isBytes$1(value) && (length === undefined))
        return value;
    const bytes = isBytes$1(value);
    const ofLen = '';
    const got = bytes ? `length=${value.length}` : `type=${typeof value}`;
    const message = atitle(title) + 'expected Uint8Array' + ofLen + ', got ' + got;
    if (!bytes)
        throw new TypeError(message);
    throw new RangeError(message);
}
// Brand check via the built-in tag: plain, null-prototype, class-instance, cross-realm and Proxy
// objects all report "[object Object]"; exotic built-ins (Date, Map, RegExp, Error, Promise, boxed
// primitives, ArrayBuffer, typed arrays, arguments...) report their own tag and are rejected
// instead of being silently treated as an empty options object.
const aobject = (value, label) => {
    if (value === null ||
        typeof value !== 'object' ||
        Array.isArray(value) ||
        Object.prototype.toString.call(value) !== '[object Object]')
        throw new TypeError(atitle(label === 'object' ? '' : label) + 'expected object, got type=' + typeof value);
};
const aopts = (value, label) => {
    aobject(value, label);
    // Prototype does not matter (class instances, null-prototype and cross-realm objects are
    // fine); known keys are checked one by one in checkOpts() instead.
    if (ArrayBuffer.isView(value))
        throw new TypeError(`"${label}" expected object, got ArrayBuffer view`);
    // Object.assign() treats an own "__proto__" source key as a write to the target's legacy
    // prototype setter. Reject it before merging so inherited option values cannot be injected.
    if (hasOwn(value, '__proto__'))
        throw new TypeError(`"${label}.__proto__" is not allowed`);
};
/**
 * Asserts a hash instance has not been destroyed or finished.
 * @param instance - hash instance to validate
 * @param checkFinished - whether to reject finalized instances
 * @throws If `checkFinished` is not a boolean. {@link TypeError}
 * @throws If the hash instance has already been destroyed or finalized. {@link Error}
 * @example
 * Validate that a hash instance is still usable.
 * ```ts
 * import { aexists } from '@noble/hashes/utils.js';
 * import { sha256 } from '@noble/hashes/sha2.js';
 * const hash = sha256.create();
 * aexists(hash);
 * ```
 */
function aexists(instance, checkFinished = true) {
    // Runs on every update()/digestInto(); the flags are library-owned booleans, so only their
    // truthiness is checked - re-validating their type per call was pure hot-path overhead.
    // `checkFinished` is caller-provided, so it must still be a real boolean.
    if (checkFinished !== true && checkFinished !== false)
        throw new TypeError('"checkFinished" expected boolean, got type=' + typeof checkFinished);
    if (instance.destroyed)
        throw new Error('hash was destroyed');
    if (checkFinished && instance.finished)
        throw new Error('digest() was already called');
}
/**
 * Asserts output is a sufficiently-sized byte array.
 * @param out - destination buffer
 * @param instance - hash instance providing output length
 * Oversized buffers are allowed; downstream code only promises to fill the first `outputLen` bytes.
 * @throws On wrong argument types. {@link TypeError}
 * @throws On wrong argument ranges or values. {@link RangeError}
 * @example
 * Validate a caller-provided digest buffer.
 * ```ts
 * import { aoutput } from '@noble/hashes/utils.js';
 * import { sha256 } from '@noble/hashes/sha2.js';
 * const hash = sha256.create();
 * aoutput(new Uint8Array(hash.outputLen), hash);
 * ```
 */
function aoutput(out, instance) {
    abytes(out, undefined, 'output');
    // `outputLen` is a library-owned readonly number; the negated comparison keeps failing fast
    // when it is missing/NaN (comparisons with undefined/NaN are false) without an anumber() call.
    const min = instance.outputLen;
    if (!(out.length >= min)) {
        throw new RangeError('"output" expected length >= ' + min);
    }
}
/**
 * Signed word view for SHA-3 and scrypt. Keep byte lengths full-width for large inputs.
 * @param arr - source view with a four-byte-aligned offset
 * @returns Signed view over the complete words in the source.
 * @internal
 */
function _i32(arr) {
    return new Int32Array(arr.buffer, arr.byteOffset, Math.floor(arr.byteLength / 4));
}
/**
 * Zeroizes typed arrays in place. Warning: JS provides no guarantees.
 * @param arrays - arrays to overwrite with zeros
 * @example
 * Zeroize sensitive buffers in place.
 * ```ts
 * clean(new Uint8Array([1, 2, 3]));
 * ```
 */
function clean(...arrays) {
    for (let i = 0; i < arrays.length; i++) {
        arrays[i].fill(0);
    }
}
/**
 * Creates a DataView for byte-level manipulation.
 * @param arr - source typed array
 * @returns DataView over the same buffer region.
 * @example
 * Create a DataView over an existing buffer.
 * ```ts
 * createView(new Uint8Array(4));
 * ```
 */
function createView(arr) {
    return new DataView(arr.buffer, arr.byteOffset, arr.byteLength);
}
/** Whether the current platform is little-endian. */
const isLE = /* @__PURE__ */ (() => new Uint8Array(new Uint32Array([0x11223344]).buffer)[0] === 0x44)();
/**
 * Byte-swap operation for uint32 values.
 * @param word - source word
 * @returns Word with reversed byte order.
 * @example
 * Reverse the byte order of a 32-bit word.
 * ```ts
 * byteSwap(0x11223344);
 * ```
 */
function byteSwap(word) {
    return (((word << 24) & 0xff000000) |
        ((word << 8) & 0xff0000) |
        ((word >>> 8) & 0xff00) |
        ((word >>> 24) & 0xff));
}
/**
 * Byte-swaps every word of a Uint32Array in place.
 * @param arr - array to mutate
 * @returns The same array after mutation; callers pass live state arrays here.
 * @example
 * Reverse the byte order of every word in place.
 * ```ts
 * byteSwap32(new Uint32Array([0x11223344]));
 * ```
 */
function byteSwap32(arr) {
    for (let i = 0; i < arr.length; i++) {
        arr[i] = byteSwap(arr[i]);
    }
    return arr;
}
/**
 * Conditionally byte-swaps a Uint32Array on big-endian platforms.
 * @param u - array to normalize for host endianness
 * @returns Original or byte-swapped array depending on platform endianness.
 *   On big-endian runtimes this mutates `u` in place via `byteSwap32(...)`.
 * @example
 * Normalize a word array for host endianness.
 * ```ts
 * swap32IfBE(new Uint32Array([0x11223344]));
 * ```
 */
const swap32IfBE = isLE
    ? (u) => u
    : byteSwap32;
// Built-in hex conversion https://caniuse.com/mdn-javascript_builtins_uint8array_fromhex
const hasHexBuiltin = /* @__PURE__ */ (() =>
// @ts-ignore
typeof Uint8Array.from([]).toHex === 'function' && typeof Uint8Array.fromHex === 'function')();
// Array where index 0xf0 (240) is mapped to string 'f0'
const hexes = /* @__PURE__ */ Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'));
/**
 * Convert byte array to hex string.
 * Uses the built-in function when available and assumes it matches the tested
 * fallback semantics.
 * @param bytes - bytes to encode
 * @returns Lowercase hexadecimal string.
 * @throws On wrong argument types. {@link TypeError}
 * @example
 * Convert bytes to lowercase hexadecimal.
 * ```ts
 * bytesToHex(Uint8Array.from([0xca, 0xfe, 0x01, 0x23])); // 'cafe0123'
 * ```
 */
function bytesToHex(bytes) {
    abytes(bytes);
    // @ts-ignore
    if (hasHexBuiltin)
        return bytes.toHex();
    // `hex += hexes[byte]` per byte would keep millions of tiny string pieces alive for large
    // inputs. Joining 4096 bytes at a time adds one flat string per batch instead.
    // for-of (not an index loop) throws TypeError on detached buffers instead of returning ''.
    const batch = [];
    let hex = '';
    for (const byte of bytes) {
        batch.push(hexes[byte]);
        if (batch.length === 4096) {
            hex += batch.join('');
            batch.length = 0;
        }
    }
    return hex + batch.join('');
}
// Strict ASCII nibble parser: non-ASCII hex lookalikes are rejected as undefined.
// ASCII codes: '0'..'9' = 48..57, 'A'..'F' = 65..70, 'a'..'f' = 97..102.
// prettier-ignore
function asciiToBase16(ch) {
    return ch >= 48 && ch <= 57 ? ch - 48 // '2' => 50-48
        : ch >= 65 && ch <= 70 ? ch - (65 - 10) // 'B' => 66-(65-10)
            : ch >= 97 && ch <= 102 ? ch - (97 - 10) // 'b' => 98-(97-10)
                : undefined;
}
/**
 * Convert hex string to byte array. Uses built-in function, when available.
 * @param hex - hexadecimal string to decode
 * @returns Decoded bytes.
 * @throws On wrong argument types. {@link TypeError}
 * @throws On wrong argument ranges or values. {@link RangeError}
 * @example
 * Decode lowercase hexadecimal into bytes.
 * ```ts
 * hexToBytes('cafe0123'); // Uint8Array.from([0xca, 0xfe, 0x01, 0x23])
 * ```
 */
function hexToBytes$1(hex) {
    if (typeof hex !== 'string')
        throw new TypeError('hex string expected, got ' + typeof hex);
    if (hasHexBuiltin) {
        try {
            return Uint8Array.fromHex(hex);
        }
        catch (error) {
            if (error instanceof SyntaxError)
                throw new RangeError(error.message);
            throw error;
        }
    }
    const hl = hex.length;
    const al = hl / 2;
    if (hl % 2)
        throw new RangeError('hex string expected, got unpadded hex of length ' + hl);
    const array = new Uint8Array(al);
    for (let ai = 0, hi = 0; ai < al; ai++, hi += 2) {
        const n1 = asciiToBase16(hex.charCodeAt(hi)); // parse first char, multiply it by 16
        const n2 = asciiToBase16(hex.charCodeAt(hi + 1)); // parse second char
        if (n1 === undefined || n2 === undefined) {
            const char = hex[hi] + hex[hi + 1];
            throw new RangeError('hex string expected, got non-hex character "' + char + '" at index ' + hi);
        }
        array[ai] = n1 * 16 + n2; // example: 'A9' => 10*16 + 9
    }
    return array;
}
/**
 * Merges default options and passed options.
 * @param defaults - base option object
 * @param opts - user overrides
 * @param title - label included in thrown override errors
 * @param keys - extra option keys the caller reads (besides `defaults` keys). Each must be an own
 *   property of `opts` if present; values inherited from `Object.prototype` are ignored and other
 *   inherited values throw.
 * @returns Fresh merged option object with a null prototype.
 * @throws On wrong argument types. {@link TypeError}
 * @example
 * Merge user overrides onto default options.
 * ```ts
 * checkOpts({ dkLen: 32 }, { asyncTick: 10 });
 * ```
 */
function checkOpts(defaults, opts, title = 'opts', keys = []) {
    aopts(defaults, 'defaults');
    if (opts !== undefined)
        aopts(opts, title);
    // Callers read optional fields directly, so omitted values must not fall through to ambient
    // Object.prototype pollution (for example a forged `dkLen` changing SHAKE's default output).
    const merged = Object.assign(Object.create(null), defaults, opts);
    if (opts === undefined)
        return merged;
    // Fast path: a plain / null-prototype object can only inherit from Object.prototype, whose
    // values Object.assign() already skipped (pollution ignored). Only own non-enumerable keys remain.
    const proto = Object.getPrototypeOf(opts);
    if ((proto === Object.prototype || proto === null) &&
        Object.getOwnPropertyNames(opts).length === Object.keys(opts).length)
        return merged;
    for (const k of keys.concat(Object.keys(defaults))) {
        // Object.assign() only copies own enumerable keys: pick up own non-enumerable ones too.
        if (hasOwn(opts, k)) {
            if (!Object.prototype.propertyIsEnumerable.call(opts, k))
                merged[k] = opts[k];
        }
        else if (k in opts) {
            // Reject inherited option keys unless they come from polluted Object.prototype.
            for (let p = proto; p !== null; p = Object.getPrototypeOf(p)) {
                if (!hasOwn(p, k))
                    continue;
                if (p === Object.prototype)
                    break; // pollution: ignore
                throw new TypeError(`"${k}" option must be an own property`);
            }
        }
    }
    return merged;
}
/**
 * Absorbs a message and digests it, destroying the owned instance if either step throws.
 * @param hash - Owned hash instance.
 * @param message - Message to absorb.
 * @returns Digest bytes.
 * @example
 * ```ts
 * import { sha256 } from '@noble/hashes/sha2.js';
 * import { _hashOnce } from '@noble/hashes/utils.js';
 * const digest = _hashOnce(sha256.create(), Uint8Array.of(1));
 * ```
 * @internal
 */
function _hashOnce(hash, message) {
    try {
        // Fail on an unusable output length (e.g. a huge XOF dkLen) before absorbing a possibly
        // large message, instead of hashing it all and only then rejecting the allocation.
        _checkOutputLength(hash.outputLen);
        return hash.update(message).digest();
    }
    catch (error) {
        hash.destroy();
        throw error;
    }
}
/**
 * Allocates and fills an owned digest buffer, wiping it and the hash on failure.
 * @param hash - Hash instance to finalize.
 * @returns Digest bytes.
 * @throws If the digest size has the wrong type. {@link TypeError}
 * @throws If the digest size is out of range. {@link RangeError}
 * @example
 * ```ts
 * import { shake128 } from '@noble/hashes/sha3.js';
 * import { _digestOutput } from '@noble/hashes/utils.js';
 * const digest = _digestOutput(shake128.create().update(Uint8Array.of(1)));
 * ```
 * @internal
 */
function _digestOutput(hash) {
    let out;
    try {
        out = new Uint8Array(_checkOutputLength(hash.outputLen));
        hash.digestInto(out);
        return out;
    }
    catch (error) {
        if (out)
            clean(out);
        hash.destroy();
        throw error;
    }
}
/**
 * Wraps a stateful hash with a bounded direct path for ordinary byte arrays.
 * Algorithm-specific padding, scratch leasing, reentry, and cleanup remain inside `direct`.
 * @param stateful - Existing createHasher-compatible fallback.
 * @param maxLen - Largest input length accepted by the direct path, inclusive.
 * @param direct - Closed short-input implementation.
 * @param onlyDefaultOpts - Whether any supplied options object must use the stateful path.
 * @returns Frozen callable hash with the stateful wrapper's public metadata.
 * @example
 * Wrap a one-block implementation whose padding accepts at most 55 input bytes.
 * ```ts
 * const hash = _wrapShortHash(stateful, 55, direct);
 * ```
 */
function _wrapShortHash(stateful, maxLen, direct, onlyDefaultOpts = false) {
    const U8_PROTOTYPE = Uint8Array.prototype;
    const GET_PROTOTYPE = Object.getPrototypeOf;
    const IS_VIEW = ArrayBuffer.isView;
    const HAS_OWN = Object.prototype.hasOwnProperty;
    const GET_TAG = Object.getOwnPropertyDescriptor(GET_PROTOTYPE(U8_PROTOTYPE), Symbol.toStringTag).get;
    const oneShot = (msg, opts) =>
    // These intrinsic checks cannot invoke input-controlled code: Proxies fail isView before
    // getPrototypeOf, while subclasses, Buffer, cross-realm views, and forged metadata stay on the
    // stateful path. Passing all checks guarantees a plain Uint8Array, so abytes(msg) is skipped.
    (onlyDefaultOpts && opts !== undefined) ||
        !IS_VIEW(msg) ||
        GET_PROTOTYPE(msg) !== U8_PROTOTYPE ||
        GET_TAG.call(msg) !== 'Uint8Array' ||
        HAS_OWN.call(msg, 'length') ||
        HAS_OWN.call(msg, 'buffer') ||
        HAS_OWN.call(msg, 'byteOffset') ||
        HAS_OWN.call(msg, 'byteLength') ||
        msg.length > maxLen
        ? stateful(msg, opts)
        : direct(msg, msg.length);
    return Object.freeze(Object.assign(oneShot, stateful));
}
function _initHasher(hashC, hashCons, info) {
    const tmp = hashCons(undefined);
    hashC.outputLen = tmp.outputLen;
    hashC.blockLen = tmp.blockLen;
    hashC.canXOF = tmp.canXOF;
    hashC.create = (opts) => hashCons(opts);
    if (info)
        Object.assign(hashC, info);
    return Object.freeze(hashC);
}
/**
 * Internal factory for library-owned fixed-output hashes with static metadata and `outputLen`.
 * Avoids pulling `checkOpts` and `_checkOutputLength` into tree-shaken bundles.
 * @param hashCons - hash constructor or factory
 * @param info - library-owned metadata such as DER OID
 * @returns Frozen callable hash wrapper with `.create()`.
 * @example
 * ```ts
 * import { _createHasher } from '@noble/hashes/utils.js';
 * import { sha256 } from '@noble/hashes/sha2.js';
 * const wrapped = _createHasher(sha256.create);
 * wrapped(new Uint8Array([1]));
 * ```
 * @internal
 */
function _createHasher(hashCons, info) {
    const hashC = (msg, opts) => {
        const h = hashCons(opts);
        try {
            return h.update(msg).digest();
        }
        catch (error) {
            h.destroy();
            throw error;
        }
    };
    return _initHasher(hashC, hashCons, info);
}
/**
 * Internal factory for library-owned XOF / variable-output hashes. Validates `outputLen` before
 * absorbing input via `_hashOnce`, without pulling public `createHasher`'s `info` checks.
 * @param hashCons - hash constructor or factory
 * @param info - library-owned metadata such as DER OID
 * @returns Frozen callable hash wrapper with `.create()`.
 * @example
 * ```ts
 * import { _createXOFHasher } from '@noble/hashes/utils.js';
 * import { shake128 } from '@noble/hashes/sha3.js';
 * const wrapped = _createXOFHasher(shake128.create);
 * wrapped(new Uint8Array([1]));
 * ```
 * @internal
 */
function _createXOFHasher(hashCons, info) {
    const hashC = (msg, opts) => _hashOnce(hashCons(opts), msg);
    return _initHasher(hashC, hashCons, info);
}
/**
 * Creates OID metadata for NIST hashes with prefix `06 09 60 86 48 01 65 03 04 02`.
 * @param suffix - final OID byte for the selected hash.
 *   The helper accepts any byte even though only the documented NIST hash
 *   suffixes are meaningful downstream.
 * @returns Object containing the DER-encoded OID.
 * @example
 * Build OID metadata for a NIST hash.
 * ```ts
 * oidNist(0x01);
 * ```
 */
const oidNist = (suffix) => ({
    // Current NIST hashAlgs suffixes used here fit in one DER subidentifier octet.
    // Larger suffix values would need base-128 OID encoding and a different length byte.
    oid: Uint8Array.from([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, suffix]),
});

/**
 * SHA3 (keccak) hash function, based on a new "Sponge function" design.
 * Different from older hashes, the internal state is bigger than output size.
 *
 * Check out
 * {@link https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf | FIPS-202},
 * {@link https://keccak.team/keccak.html | Website}, and
 * {@link https://crypto.stackexchange.com/q/15727 | the differences between
 * SHA-3 and Keccak}.
 *
 * Check out `sha3-addons` module for cSHAKE, k12, and others.
 * @module
 */
// prettier-ignore
// BEGIN generated SHA3 permutation
// Generated by test/misc/unrolled-sha3.js. Do not edit by hand.
// Every typed array read here is an Int32Array: JSC can speculate that Uint32Array loads fit
// in int32 and then keep deoptimizing on words with bit 31 set. XOR results are identical.
// FIPS 202 Algorithm 5 rc() directly in bit-interleaved form: bit 2^j - 1 is bit 0 of the
// even word for j = 0, and bit 2^(j-1) - 1 of the odd word for j = 1..6.
const SHA3_IOTA = /* @__PURE__ */ (() => {
    const t = new Int32Array(48);
    for (let round = 0, R = 1; round < 24; round++) {
        for (let j = 0; j < 7; j++) {
            R = ((R << 1) ^ ((R >> 7) * 0x71)) & 0xff;
            if (R & 2) {
                if (j === 0)
                    t[round] ^= 1;
                else
                    t[round + 24] ^= 1 << ((1 << (j - 1)) - 1);
            }
        }
    }
    return t;
})();
// Rounds alternate between the caller state and this buffer. The permutation never runs
// caller code, so sharing it is reentrancy-safe; callers zero it before returning.
const SHA3_SCRATCH = /* @__PURE__ */ new Int32Array(50);
// Bit-interleaved, lane-complemented (lanes 1, 7, 8, 14, 17, 22) Keccak-p[1600].
// Caller converts state to/from bit-interleaved form, flips the 6 complemented lanes,
// and wipes SHA3_SCRATCH before returning.
const rotl = (x, s) => (x << s) | (x >>> (32 - s));
// prettier-ignore
function keccakP1600BI(s, rounds) {
    const t = SHA3_SCRATCH;
    let v;
    let c0, c1, c2, c3, c4;
    let c5, c6, c7, c8, c9;
    let d0, d1, d2, d3, d4;
    let d5, d6, d7, d8, d9;
    let e0, e1, e2, e3, e4;
    c0 = s[0] ^ s[10] ^ s[20] ^ s[30] ^ s[40];
    c1 = s[1] ^ s[11] ^ s[21] ^ s[31] ^ s[41];
    c2 = s[2] ^ s[12] ^ s[22] ^ s[32] ^ s[42];
    c3 = s[3] ^ s[13] ^ s[23] ^ s[33] ^ s[43];
    c4 = s[4] ^ s[14] ^ s[24] ^ s[34] ^ s[44];
    c5 = s[5] ^ s[15] ^ s[25] ^ s[35] ^ s[45];
    c6 = s[6] ^ s[16] ^ s[26] ^ s[36] ^ s[46];
    c7 = s[7] ^ s[17] ^ s[27] ^ s[37] ^ s[47];
    c8 = s[8] ^ s[18] ^ s[28] ^ s[38] ^ s[48];
    c9 = s[9] ^ s[19] ^ s[29] ^ s[39] ^ s[49];
    // Rounds run in pairs s -> t -> s; an odd count replaces the first half with a copy.
    // Both halves read `a` and write `b`: identical text, so gzip stores the second half as a
    // back-reference. The aliases are block-scoped constants and cost nothing at run time.
    const start = 24 - rounds;
    for (let round = start & -2; round < 24; round++) {
        if (round < start)
            t.set(s);
        else {
            const a = s, b = t;
            // Theta θ column effects in bit-interleaved form (odd half needs no shift)
            d0 = rotl(c3, 1) ^ c8;
            d1 = c2 ^ c9;
            d2 = rotl(c5, 1) ^ c0;
            d3 = c4 ^ c1;
            d4 = rotl(c7, 1) ^ c2;
            d5 = c6 ^ c3;
            d6 = rotl(c9, 1) ^ c4;
            d7 = c8 ^ c5;
            d8 = rotl(c1, 1) ^ c6;
            d9 = c0 ^ c7;
            // Even-bit half of all 5 planes: Rho ρ, Pi π, Chi χ
            e0 = a[0] ^ d0;
            e1 = rotl(a[12] ^ d2, 22);
            e2 = rotl(a[25] ^ d5, 22);
            e3 = rotl(a[37] ^ d7, 11);
            e4 = rotl(a[48] ^ d8, 7);
            v = e0 ^ (e1 & e2) ^ SHA3_IOTA[round];
            b[0] = v;
            c0 = v;
            v = e1 ^ (~e2 & e3);
            b[2] = v;
            c2 = v;
            v = ~e2 ^ (e3 | e4);
            b[4] = v;
            c4 = v;
            v = e3 ^ (e4 & e0);
            b[6] = v;
            c6 = v;
            v = e4 ^ (e0 | e1);
            b[8] = v;
            c8 = v;
            e0 = rotl(a[6] ^ d6, 14);
            e1 = rotl(a[18] ^ d8, 10);
            e2 = rotl(a[21] ^ d1, 2);
            e3 = rotl(a[33] ^ d3, 23);
            e4 = rotl(a[45] ^ d5, 31);
            v = e0 ^ (e1 & e2);
            b[10] = v;
            c0 ^= v;
            v = e1 ^ (e2 | e3);
            b[12] = v;
            c2 ^= v;
            v = e2 ^ (~e3 | e4);
            b[14] = v;
            c4 ^= v;
            v = e3 ^ (e4 & e0);
            b[16] = v;
            c6 ^= v;
            v = e4 ^ (e0 | e1);
            b[18] = v;
            c8 ^= v;
            e0 = rotl(a[3] ^ d3, 1);
            e1 = rotl(a[14] ^ d4, 3);
            e2 = rotl(a[27] ^ d7, 13);
            e3 = rotl(a[38] ^ d8, 4);
            e4 = rotl(a[40] ^ d0, 9);
            v = e0 ^ (e1 & e2);
            b[20] = v;
            c0 ^= v;
            v = e1 ^ (e2 | e3);
            b[22] = v;
            c2 ^= v;
            v = e2 ^ (e3 & e4);
            b[24] = v;
            c4 ^= v;
            v = e3 ^ (e4 | ~e0);
            b[26] = v;
            c6 ^= v;
            v = e4 ^ (e0 | e1);
            b[28] = v;
            c8 ^= v;
            e0 = rotl(a[9] ^ d9, 14);
            e1 = rotl(a[10] ^ d0, 18);
            e2 = rotl(a[22] ^ d2, 5);
            e3 = rotl(a[35] ^ d5, 8);
            e4 = rotl(a[46] ^ d6, 28);
            v = e0 ^ (e1 | e2);
            b[30] = v;
            c0 ^= v;
            v = e1 ^ (e2 & ~e3);
            b[32] = v;
            c2 ^= v;
            v = e2 ^ (e3 & e4);
            b[34] = v;
            c4 ^= v;
            v = e3 ^ (e4 | e0);
            b[36] = v;
            c6 ^= v;
            v = e4 ^ (e0 & e1);
            b[38] = v;
            c8 ^= v;
            e0 = rotl(a[4] ^ d4, 31);
            e1 = rotl(a[17] ^ d7, 28);
            e2 = rotl(a[29] ^ d9, 20);
            e3 = rotl(a[31] ^ d1, 21);
            e4 = rotl(a[42] ^ d2, 1);
            v = e0 ^ (e1 & e2);
            b[40] = v;
            c0 ^= v;
            v = e1 ^ (e2 | ~e3);
            b[42] = v;
            c2 ^= v;
            v = e2 ^ (e3 | e4);
            b[44] = v;
            c4 ^= v;
            v = e3 ^ (e4 & e0);
            b[46] = v;
            c6 ^= v;
            v = e4 ^ (e0 | e1);
            b[48] = v;
            c8 ^= v;
            // Odd-bit half of all 5 planes: Rho ρ, Pi π, Chi χ
            e0 = a[1] ^ d1;
            e1 = rotl(a[13] ^ d3, 22);
            e2 = rotl(a[24] ^ d4, 21);
            e3 = rotl(a[36] ^ d6, 10);
            e4 = rotl(a[49] ^ d9, 7);
            v = e0 ^ (e1 & e2) ^ SHA3_IOTA[round + 24];
            b[1] = v;
            c1 = v;
            v = e1 ^ (~e2 & e3);
            b[3] = v;
            c3 = v;
            v = ~e2 ^ (e3 | e4);
            b[5] = v;
            c5 = v;
            v = e3 ^ (e4 & e0);
            b[7] = v;
            c7 = v;
            v = e4 ^ (e0 | e1);
            b[9] = v;
            c9 = v;
            e0 = rotl(a[7] ^ d7, 14);
            e1 = rotl(a[19] ^ d9, 10);
            e2 = rotl(a[20] ^ d0, 1);
            e3 = rotl(a[32] ^ d2, 22);
            e4 = rotl(a[44] ^ d4, 30);
            v = e0 ^ (e1 & e2);
            b[11] = v;
            c1 ^= v;
            v = e1 ^ (e2 | e3);
            b[13] = v;
            c3 ^= v;
            v = e2 ^ (~e3 | e4);
            b[15] = v;
            c5 ^= v;
            v = e3 ^ (e4 & e0);
            b[17] = v;
            c7 ^= v;
            v = e4 ^ (e0 | e1);
            b[19] = v;
            c9 ^= v;
            e0 = a[2] ^ d2;
            e1 = rotl(a[15] ^ d5, 3);
            e2 = rotl(a[26] ^ d6, 12);
            e3 = rotl(a[39] ^ d9, 4);
            e4 = rotl(a[41] ^ d1, 9);
            v = e0 ^ (e1 & e2);
            b[21] = v;
            c1 ^= v;
            v = e1 ^ (e2 | e3);
            b[23] = v;
            c3 ^= v;
            v = e2 ^ (e3 & e4);
            b[25] = v;
            c5 ^= v;
            v = e3 ^ (e4 | ~e0);
            b[27] = v;
            c7 ^= v;
            v = e4 ^ (e0 | e1);
            b[29] = v;
            c9 ^= v;
            e0 = rotl(a[8] ^ d8, 13);
            e1 = rotl(a[11] ^ d1, 18);
            e2 = rotl(a[23] ^ d3, 5);
            e3 = rotl(a[34] ^ d4, 7);
            e4 = rotl(a[47] ^ d7, 28);
            v = e0 ^ (e1 | e2);
            b[31] = v;
            c1 ^= v;
            v = e1 ^ (e2 & ~e3);
            b[33] = v;
            c3 ^= v;
            v = e2 ^ (e3 & e4);
            b[35] = v;
            c5 ^= v;
            v = e3 ^ (e4 | e0);
            b[37] = v;
            c7 ^= v;
            v = e4 ^ (e0 & e1);
            b[39] = v;
            c9 ^= v;
            e0 = rotl(a[5] ^ d5, 31);
            e1 = rotl(a[16] ^ d6, 27);
            e2 = rotl(a[28] ^ d8, 19);
            e3 = rotl(a[30] ^ d0, 20);
            e4 = rotl(a[43] ^ d3, 1);
            v = e0 ^ (e1 & e2);
            b[41] = v;
            c1 ^= v;
            v = e1 ^ (e2 | ~e3);
            b[43] = v;
            c3 ^= v;
            v = e2 ^ (e3 | e4);
            b[45] = v;
            c5 ^= v;
            v = e3 ^ (e4 & e0);
            b[47] = v;
            c7 ^= v;
            v = e4 ^ (e0 | e1);
            b[49] = v;
            c9 ^= v;
        }
        round++;
        {
            const a = t, b = s;
            // Theta θ column effects in bit-interleaved form (odd half needs no shift)
            d0 = rotl(c3, 1) ^ c8;
            d1 = c2 ^ c9;
            d2 = rotl(c5, 1) ^ c0;
            d3 = c4 ^ c1;
            d4 = rotl(c7, 1) ^ c2;
            d5 = c6 ^ c3;
            d6 = rotl(c9, 1) ^ c4;
            d7 = c8 ^ c5;
            d8 = rotl(c1, 1) ^ c6;
            d9 = c0 ^ c7;
            // Even-bit half of all 5 planes: Rho ρ, Pi π, Chi χ
            e0 = a[0] ^ d0;
            e1 = rotl(a[12] ^ d2, 22);
            e2 = rotl(a[25] ^ d5, 22);
            e3 = rotl(a[37] ^ d7, 11);
            e4 = rotl(a[48] ^ d8, 7);
            v = e0 ^ (e1 & e2) ^ SHA3_IOTA[round];
            b[0] = v;
            c0 = v;
            v = e1 ^ (~e2 & e3);
            b[2] = v;
            c2 = v;
            v = ~e2 ^ (e3 | e4);
            b[4] = v;
            c4 = v;
            v = e3 ^ (e4 & e0);
            b[6] = v;
            c6 = v;
            v = e4 ^ (e0 | e1);
            b[8] = v;
            c8 = v;
            e0 = rotl(a[6] ^ d6, 14);
            e1 = rotl(a[18] ^ d8, 10);
            e2 = rotl(a[21] ^ d1, 2);
            e3 = rotl(a[33] ^ d3, 23);
            e4 = rotl(a[45] ^ d5, 31);
            v = e0 ^ (e1 & e2);
            b[10] = v;
            c0 ^= v;
            v = e1 ^ (e2 | e3);
            b[12] = v;
            c2 ^= v;
            v = e2 ^ (~e3 | e4);
            b[14] = v;
            c4 ^= v;
            v = e3 ^ (e4 & e0);
            b[16] = v;
            c6 ^= v;
            v = e4 ^ (e0 | e1);
            b[18] = v;
            c8 ^= v;
            e0 = rotl(a[3] ^ d3, 1);
            e1 = rotl(a[14] ^ d4, 3);
            e2 = rotl(a[27] ^ d7, 13);
            e3 = rotl(a[38] ^ d8, 4);
            e4 = rotl(a[40] ^ d0, 9);
            v = e0 ^ (e1 & e2);
            b[20] = v;
            c0 ^= v;
            v = e1 ^ (e2 | e3);
            b[22] = v;
            c2 ^= v;
            v = e2 ^ (e3 & e4);
            b[24] = v;
            c4 ^= v;
            v = e3 ^ (e4 | ~e0);
            b[26] = v;
            c6 ^= v;
            v = e4 ^ (e0 | e1);
            b[28] = v;
            c8 ^= v;
            e0 = rotl(a[9] ^ d9, 14);
            e1 = rotl(a[10] ^ d0, 18);
            e2 = rotl(a[22] ^ d2, 5);
            e3 = rotl(a[35] ^ d5, 8);
            e4 = rotl(a[46] ^ d6, 28);
            v = e0 ^ (e1 | e2);
            b[30] = v;
            c0 ^= v;
            v = e1 ^ (e2 & ~e3);
            b[32] = v;
            c2 ^= v;
            v = e2 ^ (e3 & e4);
            b[34] = v;
            c4 ^= v;
            v = e3 ^ (e4 | e0);
            b[36] = v;
            c6 ^= v;
            v = e4 ^ (e0 & e1);
            b[38] = v;
            c8 ^= v;
            e0 = rotl(a[4] ^ d4, 31);
            e1 = rotl(a[17] ^ d7, 28);
            e2 = rotl(a[29] ^ d9, 20);
            e3 = rotl(a[31] ^ d1, 21);
            e4 = rotl(a[42] ^ d2, 1);
            v = e0 ^ (e1 & e2);
            b[40] = v;
            c0 ^= v;
            v = e1 ^ (e2 | ~e3);
            b[42] = v;
            c2 ^= v;
            v = e2 ^ (e3 | e4);
            b[44] = v;
            c4 ^= v;
            v = e3 ^ (e4 & e0);
            b[46] = v;
            c6 ^= v;
            v = e4 ^ (e0 | e1);
            b[48] = v;
            c8 ^= v;
            // Odd-bit half of all 5 planes: Rho ρ, Pi π, Chi χ
            e0 = a[1] ^ d1;
            e1 = rotl(a[13] ^ d3, 22);
            e2 = rotl(a[24] ^ d4, 21);
            e3 = rotl(a[36] ^ d6, 10);
            e4 = rotl(a[49] ^ d9, 7);
            v = e0 ^ (e1 & e2) ^ SHA3_IOTA[round + 24];
            b[1] = v;
            c1 = v;
            v = e1 ^ (~e2 & e3);
            b[3] = v;
            c3 = v;
            v = ~e2 ^ (e3 | e4);
            b[5] = v;
            c5 = v;
            v = e3 ^ (e4 & e0);
            b[7] = v;
            c7 = v;
            v = e4 ^ (e0 | e1);
            b[9] = v;
            c9 = v;
            e0 = rotl(a[7] ^ d7, 14);
            e1 = rotl(a[19] ^ d9, 10);
            e2 = rotl(a[20] ^ d0, 1);
            e3 = rotl(a[32] ^ d2, 22);
            e4 = rotl(a[44] ^ d4, 30);
            v = e0 ^ (e1 & e2);
            b[11] = v;
            c1 ^= v;
            v = e1 ^ (e2 | e3);
            b[13] = v;
            c3 ^= v;
            v = e2 ^ (~e3 | e4);
            b[15] = v;
            c5 ^= v;
            v = e3 ^ (e4 & e0);
            b[17] = v;
            c7 ^= v;
            v = e4 ^ (e0 | e1);
            b[19] = v;
            c9 ^= v;
            e0 = a[2] ^ d2;
            e1 = rotl(a[15] ^ d5, 3);
            e2 = rotl(a[26] ^ d6, 12);
            e3 = rotl(a[39] ^ d9, 4);
            e4 = rotl(a[41] ^ d1, 9);
            v = e0 ^ (e1 & e2);
            b[21] = v;
            c1 ^= v;
            v = e1 ^ (e2 | e3);
            b[23] = v;
            c3 ^= v;
            v = e2 ^ (e3 & e4);
            b[25] = v;
            c5 ^= v;
            v = e3 ^ (e4 | ~e0);
            b[27] = v;
            c7 ^= v;
            v = e4 ^ (e0 | e1);
            b[29] = v;
            c9 ^= v;
            e0 = rotl(a[8] ^ d8, 13);
            e1 = rotl(a[11] ^ d1, 18);
            e2 = rotl(a[23] ^ d3, 5);
            e3 = rotl(a[34] ^ d4, 7);
            e4 = rotl(a[47] ^ d7, 28);
            v = e0 ^ (e1 | e2);
            b[31] = v;
            c1 ^= v;
            v = e1 ^ (e2 & ~e3);
            b[33] = v;
            c3 ^= v;
            v = e2 ^ (e3 & e4);
            b[35] = v;
            c5 ^= v;
            v = e3 ^ (e4 | e0);
            b[37] = v;
            c7 ^= v;
            v = e4 ^ (e0 & e1);
            b[39] = v;
            c9 ^= v;
            e0 = rotl(a[5] ^ d5, 31);
            e1 = rotl(a[16] ^ d6, 27);
            e2 = rotl(a[28] ^ d8, 19);
            e3 = rotl(a[30] ^ d0, 20);
            e4 = rotl(a[43] ^ d3, 1);
            v = e0 ^ (e1 & e2);
            b[41] = v;
            c1 ^= v;
            v = e1 ^ (e2 | ~e3);
            b[43] = v;
            c3 ^= v;
            v = e2 ^ (e3 | e4);
            b[45] = v;
            c5 ^= v;
            v = e3 ^ (e4 & e0);
            b[47] = v;
            c7 ^= v;
            v = e4 ^ (e0 | e1);
            b[49] = v;
            c9 ^= v;
        }
    }
}
// END generated SHA3 permutation
// Constant-time SWAR conversion between standard split-32 (lo, hi) and bit-interleaved (even, odd)
// lane words. Converts `words` (even, 2 per lane) in place.
function unshuffle32(x) {
    let t = (x ^ (x >>> 1)) & 0x22222222;
    x ^= t ^ (t << 1);
    t = (x ^ (x >>> 2)) & 0x0c0c0c0c;
    x ^= t ^ (t << 2);
    t = (x ^ (x >>> 4)) & 0x00f000f0;
    x ^= t ^ (t << 4);
    t = (x ^ (x >>> 8)) & 0x0000ff00;
    return x ^ t ^ (t << 8);
}
function shuffle32(x) {
    let t = (x ^ (x >>> 8)) & 0x0000ff00;
    x ^= t ^ (t << 8);
    t = (x ^ (x >>> 4)) & 0x00f000f0;
    x ^= t ^ (t << 4);
    t = (x ^ (x >>> 2)) & 0x0c0c0c0c;
    x ^= t ^ (t << 2);
    t = (x ^ (x >>> 1)) & 0x22222222;
    return x ^ t ^ (t << 1);
}
function toBI(s, words) {
    for (let i = 0; i < words; i += 2) {
        const lo = unshuffle32(s[i]);
        const hi = unshuffle32(s[i + 1]);
        s[i] = (lo & 0xffff) | (hi << 16);
        s[i + 1] = (lo >>> 16) | (hi & 0xffff0000);
    }
}
function fromBI(s, words) {
    for (let i = 0; i < words; i += 2) {
        const ev = s[i];
        const od = s[i + 1];
        s[i] = shuffle32((ev & 0xffff) | (od << 16));
        s[i + 1] = shuffle32((ev >>> 16) | (od & 0xffff0000));
    }
}
// Toggle the 6 lane-complemented lanes (1, 7, 8, 14, 17, 22) around keccakP1600BI.
function flipLC(s) {
    s[2] = ~s[2];
    s[3] = ~s[3];
    s[14] = ~s[14];
    s[15] = ~s[15];
    s[16] = ~s[16];
    s[17] = ~s[17];
    s[28] = ~s[28];
    s[29] = ~s[29];
    s[34] = ~s[34];
    s[35] = ~s[35];
    s[44] = ~s[44];
    s[45] = ~s[45];
}
function wipeScratch() {
    for (let i = 0; i < 50; i++)
        SHA3_SCRATCH[i] = 0;
}
function keccakP1600(s, rounds) {
    toBI(s, 50);
    flipLC(s);
    keccakP1600BI(s, rounds);
    flipLC(s);
    fromBI(s, 50);
    wipeScratch();
}
// Keep multi-block absorbs in bit-interleaved, lane-complemented form across blocks so the full
// 25-lane state converts only once per update() call and only rate lanes convert per block.
// XOR commutes with bitwise NOT, so lane complementation stays intact across XOR absorbs.
function absorbBlocksBI(s, data, offset, blocks, rateWords, rounds) {
    toBI(s, 50);
    flipLC(s);
    for (let b = 0; b < blocks; b++, offset += rateWords) {
        for (let i = 0; i < rateWords; i += 2) {
            const lo = unshuffle32(data[offset + i]);
            const hi = unshuffle32(data[offset + i + 1]);
            s[i] ^= (lo & 0xffff) | (hi << 16);
            s[i + 1] ^= (lo >>> 16) | (hi & 0xffff0000);
        }
        keccakP1600BI(s, rounds);
    }
    flipLC(s);
    fromBI(s, 50);
    wipeScratch();
}
// Never pass a view of the sponge state to a destination-defined set method.
const setBytes = Uint8Array.prototype.set;
const checkRounds = (rounds) => {
    anumber(rounds, 'rounds');
    if (rounds < 1 || rounds > 24)
        throw new Error('"rounds" expected integer 1..24');
};
/**
 * Keccak sponge function.
 * @param blockLen - absorb/squeeze rate in bytes
 * @param suffix - domain separation suffix byte
 * @param outputLen - default digest length in bytes. This base sponge only
 *   requires a non-negative integer; wrappers that need positive output
 *   lengths must enforce that themselves.
 * @param enableXOF - whether XOF output is allowed
 * @param rounds - number of Keccak-f rounds
 * @example
 * Build a sponge state, absorb bytes, then finalize a digest.
 * ```ts
 * const hash = new Keccak(136, 0x06, 32);
 * hash.update(new Uint8Array([1, 2, 3]));
 * hash.digest();
 * ```
 */
class Keccak {
    state;
    pos = 0;
    posOut = 0;
    finished = false;
    state32;
    // Int32Array view of `stateI32Src` (normally `state32`) that the permutation runs on.
    stateI32;
    stateI32Src;
    destroyed = false;
    blockLen;
    suffix;
    outputLen;
    canXOF;
    enableXOF = false;
    rounds;
    // NOTE: we accept arguments in bytes instead of bits here.
    constructor(blockLen, suffix, outputLen, enableXOF = false, rounds = 24) {
        anumber(blockLen, 'blockLen');
        anumber(suffix, 'suffix');
        anumber(rounds, 'rounds');
        abool(enableXOF, 'enableXOF');
        this.blockLen = blockLen;
        this.suffix = suffix;
        this.outputLen = outputLen;
        this.enableXOF = enableXOF;
        this.canXOF = enableXOF;
        this.rounds = rounds;
        // Can be passed from user as dkLen
        anumber(outputLen, 'outputLen');
        // Only keccak-f1600 is supported: 1600 bits (5x5 matrix of 64bit) === 200 bytes of state.
        if (!(0 < blockLen && blockLen < 200))
            throw new Error('"blockLen" must be 1..199');
        // One buffer with three views is cheaper than deriving views from a Uint8Array.
        const buffer = new ArrayBuffer(200);
        this.state = new Uint8Array(buffer);
        this.state32 = this.stateI32Src = new Uint32Array(buffer);
        this.stateI32 = new Int32Array(buffer);
    }
    clone() {
        return this._cloneInto();
    }
    keccak() {
        const { state32, rounds } = this;
        // Subclasses can replace `state` / `state32` (as `_KMAC` clone does); follow them.
        if (this.stateI32Src !== state32) {
            this.stateI32 = _i32(state32);
            this.stateI32Src = state32;
        }
        checkRounds(rounds);
        swap32IfBE(state32);
        keccakP1600(this.stateI32, rounds);
        swap32IfBE(state32);
        this.posOut = 0;
        this.pos = 0;
    }
    update(data) {
        aexists(this);
        abytes(data);
        const { blockLen, state, state32 } = this;
        const len = data.length;
        // Absorb full blocks with Int32Array views when both sides are 4-byte aligned.
        // XOR of same-position words equals XOR of same-position bytes, so this is endianness-safe.
        const canUseI32 = blockLen % 4 === 0 && data.byteOffset % 4 === 0;
        const blockLen32 = blockLen >>> 2;
        const dataI32 = canUseI32 && len >= blockLen ? _i32(data) : undefined;
        const canBatchBI = isLE && blockLen % 8 === 0 && this.keccak === Keccak.prototype.keccak;
        for (let pos = 0; pos < len;) {
            if (dataI32 !== undefined && this.pos === 0 && pos % 4 === 0 && len - pos >= blockLen) {
                if (this.stateI32Src !== state32) {
                    this.stateI32 = _i32(state32);
                    this.stateI32Src = state32;
                }
                const stateI32 = this.stateI32;
                const blocks = Math.floor((len - pos) / blockLen);
                if (canBatchBI && blocks >= 2) {
                    checkRounds(this.rounds);
                    absorbBlocksBI(stateI32, dataI32, pos / 4, blocks, blockLen32, this.rounds);
                    pos += blocks * blockLen;
                    this.posOut = 0;
                    continue;
                }
                for (let i = 0, o = pos / 4; i < blockLen32; i++)
                    stateI32[i] ^= dataI32[o + i];
                pos += blockLen;
                // Subclasses (_KeccakPRG) read `this.pos` inside their `keccak()` override,
                // so it must reflect the fully-absorbed block before the permutation fires.
                this.pos = blockLen;
                this.keccak();
                continue;
            }
            const take = Math.min(blockLen - this.pos, len - pos);
            for (let i = 0; i < take; i++)
                state[this.pos++] ^= data[pos++];
            if (this.pos === blockLen)
                this.keccak();
        }
        return this;
    }
    finish() {
        if (this.finished)
            return;
        this.finished = true;
        const { state, suffix, pos, blockLen } = this;
        // FIPS 202 appends the SHA3/SHAKE domain-separation suffix before pad10*1.
        // These byte values already include the first padding bit, while the
        // final `0x80` below supplies the closing `1` bit in the last rate byte.
        state[pos] ^= suffix;
        // If that combined suffix lands in the last rate byte and already sets
        // bit 7, absorb it first so the final pad10*1 bit can be xored into a
        // fresh block.
        if ((suffix & 0x80) !== 0 && pos === blockLen - 1)
            this.keccak();
        state[blockLen - 1] ^= 0x80;
        this.keccak();
    }
    writeInto(out, length) {
        aexists(this, false);
        abytes(out);
        this.finish();
        const bufferOut = this.state;
        const { blockLen } = this;
        for (let pos = 0, len = length ?? out.length; pos < len;) {
            if (this.posOut >= blockLen)
                this.keccak();
            const take = Math.min(blockLen - this.posOut, len - pos);
            setBytes.call(out, bufferOut.subarray(this.posOut, this.posOut + take), pos);
            this.posOut += take;
            pos += take;
        }
        return out;
    }
    xofInto(out) {
        // Plain SHA3/Keccak usage with XOF is probably a mistake, but this base
        // class is also reused by SHAKE/cSHAKE/KMAC/TupleHash/ParallelHash/
        // TurboSHAKE/KangarooTwelve wrappers that intentionally enable XOF.
        if (!this.enableXOF)
            throw new Error('XOF is not enabled');
        return this.writeInto(out);
    }
    xof(bytes) {
        return this.xofInto(new Uint8Array(_checkOutputLength(bytes, 'bytes')));
    }
    digestInto(out) {
        aoutput(out, this);
        if (this.finished)
            throw new Error('digest() was already called');
        // `aoutput(...)` allows oversized buffers; digestInto() must fill only the advertised digest.
        this.writeInto(out, this.outputLen);
        this.destroy();
    }
    digest() {
        aexists(this);
        return _digestOutput(this);
    }
    destroy() {
        this.destroyed = true;
        this.state.fill(0);
    }
    _cloneInto(to) {
        const { blockLen, suffix, outputLen, rounds, enableXOF } = this;
        to ||= new Keccak(blockLen, suffix, outputLen, enableXOF, rounds);
        // Reused destinations can come from a different rate/capacity variant, so clone must rewrite
        // the sponge geometry as well as the state words.
        to.blockLen = blockLen;
        to.state32.set(this.state32);
        // Sponge padding and XOF output are positional, so both offsets are part of the clone state.
        to.pos = this.pos;
        to.posOut = this.posOut;
        to.finished = this.finished;
        to.rounds = rounds;
        // Suffix can change in cSHAKE
        to.suffix = suffix;
        to.outputLen = outputLen;
        to.enableXOF = enableXOF;
        // Clones must preserve the public capability bit too; `_KMAC` reuses this path and deep clone
        // tests compare instance fields directly, so leaving `canXOF` behind makes the clone lie.
        to.canXOF = this.canXOF;
        to.destroyed = this.destroyed;
        return to;
    }
}
const genShake = (suffix, blockLen, outputLen, info = {}) => _createXOFHasher((opts = {}) => {
    opts = checkOpts({}, opts, 'opts', ['dkLen']);
    return new Keccak(blockLen, suffix, opts.dkLen === undefined ? outputLen : opts.dkLen, true);
}, info);
/**
 * SHAKE128 XOF with 128-bit security and a 16-byte default output.
 * @param msg - message bytes to hash
 * @param opts - Optional output-length override. See {@link ShakeOpts}.
 * @returns Digest bytes.
 * @example
 * Hash a message with SHAKE128.
 * ```ts
 * shake128(new Uint8Array([97, 98, 99]), { dkLen: 32 });
 * ```
 */
const shake128 =
/* @__PURE__ */
genShake(0x1f, 168, 16, /* @__PURE__ */ oidNist(0x0b));
/**
 * SHAKE256 XOF with 256-bit security and a 32-byte default output.
 * @param msg - message bytes to hash
 * @param opts - Optional output-length override. See {@link ShakeOpts}.
 * @returns Digest bytes.
 * @example
 * Hash a message with SHAKE256.
 * ```ts
 * shake256(new Uint8Array([97, 98, 99]), { dkLen: 64 });
 * ```
 */
const shake256 =
/* @__PURE__ */
genShake(0x1f, 136, 32, /* @__PURE__ */ oidNist(0x0c));

const Shake128Rate = 168;
const Shake256Rate = 136;
const Stream128BlockBytes = Shake128Rate;
const Stream256BlockBytes = Shake256Rate;

const SeedBytes = 32;
const CRHBytes = 64;
const TRBytes = 64;
const RNDBytes = 32;
const N = 256;
const Q = 8380417;
const QInv = 58728449;
const D = 13;

const K = 8;
const L = 7;
const ETA = 2;
const TAU = 60;
const BETA = 120;
const GAMMA1 = 1 << 19;
const GAMMA2 = Math.floor((Q - 1) / 32);
const OMEGA = 75;
const CTILDEBytes = 64;

const PolyT1PackedBytes = 320;
const PolyT0PackedBytes = 416;
const PolyETAPackedBytes = 96;
const PolyZPackedBytes = 640;
const PolyVecHPackedBytes = OMEGA + K;
const PolyW1PackedBytes = 128;

const CryptoPublicKeyBytes = SeedBytes + K * PolyT1PackedBytes;
const CryptoSecretKeyBytes =
  2 * SeedBytes + TRBytes + L * PolyETAPackedBytes + K * PolyETAPackedBytes + K * PolyT0PackedBytes;
const CryptoBytes = CTILDEBytes + L * PolyZPackedBytes + PolyVecHPackedBytes;

const PolyUniformNBlocks = Math.floor((768 + Stream128BlockBytes - 1) / Stream128BlockBytes);
const PolyUniformETANBlocks = Math.floor((136 + Stream256BlockBytes - 1) / Stream256BlockBytes);
const PolyUniformGamma1NBlocks = Math.floor((PolyZPackedBytes + Stream256BlockBytes - 1) / Stream256BlockBytes);

const zetas = [
  0, 25847, -2608894, -518909, 237124, -777960, -876248, 466468, 1826347, 2353451, -359251, -2091905, 3119733, -2884855,
  3111497, 2680103, 2725464, 1024112, -1079900, 3585928, -549488, -1119584, 2619752, -2108549, -2118186, -3859737,
  -1399561, -3277672, 1757237, -19422, 4010497, 280005, 2706023, 95776, 3077325, 3530437, -1661693, -3592148, -2537516,
  3915439, -3861115, -3043716, 3574422, -2867647, 3539968, -300467, 2348700, -539299, -1699267, -1643818, 3505694,
  -3821735, 3507263, -2140649, -1600420, 3699596, 811944, 531354, 954230, 3881043, 3900724, -2556880, 2071892, -2797779,
  -3930395, -1528703, -3677745, -3041255, -1452451, 3475950, 2176455, -1585221, -1257611, 1939314, -4083598, -1000202,
  -3190144, -3157330, -3632928, 126922, 3412210, -983419, 2147896, 2715295, -2967645, -3693493, -411027, -2477047,
  -671102, -1228525, -22981, -1308169, -381987, 1349076, 1852771, -1430430, -3343383, 264944, 508951, 3097992, 44288,
  -1100098, 904516, 3958618, -3724342, -8578, 1653064, -3249728, 2389356, -210977, 759969, -1316856, 189548, -3553272,
  3159746, -1851402, -2409325, -177440, 1315589, 1341330, 1285669, -1584928, -812732, -1439742, -3019102, -3881060,
  -3628969, 3839961, 2091667, 3407706, 2316500, 3817976, -3342478, 2244091, -2446433, -3562462, 266997, 2434439,
  -1235728, 3513181, -3520352, -3759364, -1197226, -3193378, 900702, 1859098, 909542, 819034, 495491, -1613174, -43260,
  -522500, -655327, -3122442, 2031748, 3207046, -3556995, -525098, -768622, -3595838, 342297, 286988, -2437823, 4108315,
  3437287, -3342277, 1735879, 203044, 2842341, 2691481, -2590150, 1265009, 4055324, 1247620, 2486353, 1595974, -3767016,
  1250494, 2635921, -3548272, -2994039, 1869119, 1903435, -1050970, -1333058, 1237275, -3318210, -1430225, -451100,
  1312455, 3306115, -1962642, -1279661, 1917081, -2546312, -1374803, 1500165, 777191, 2235880, 3406031, -542412,
  -2831860, -1671176, -1846953, -2584293, -3724270, 594136, -3776993, -2013608, 2432395, 2454455, -164721, 1957272,
  3369112, 185531, -1207385, -3183426, 162844, 1616392, 3014001, 810149, 1652634, -3694233, -1799107, -3038916, 3523897,
  3866901, 269760, 2213111, -975884, 1717735, 472078, -426683, 1723600, -1803090, 1910376, -1667432, -1104333, -260646,
  -3833893, -2939036, -2235985, -420899, -2286327, 183443, -976891, 1612842, -3545687, -554416, 3919660, -48306,
  -1362209, 3937738, 1400424, -846154, 1976782,
];

/**
 * FIPS 202 SHAKE functions using @noble/hashes
 * Provides streaming XOF (extendable output function) interface
 */


/**
 * Keccak state wrapper for @noble/hashes
 * Maintains hasher instance for streaming operations
 */
class KeccakState {
  constructor() {
    this.hasher = null;
  }
}

// SHAKE-128 functions

function shake128Init(state) {
  state.hasher = shake128.create({});
}

function shake128Absorb(state, input) {
  state.hasher.update(input);
}

function shake128SqueezeBlocks(out, outputOffset, nBlocks, state) {
  const len = nBlocks * Shake128Rate;
  const output = out.subarray(outputOffset, outputOffset + len);
  state.hasher.xofInto(output);
}

// SHAKE-256 functions

function shake256Init(state) {
  state.hasher = shake256.create({});
}

function shake256Absorb(state, input) {
  state.hasher.update(input);
}

function shake256SqueezeBlocks(out, outputOffset, nBlocks, state) {
  const len = nBlocks * Shake256Rate;
  const output = out.subarray(outputOffset, outputOffset + len);
  state.hasher.xofInto(output);
}

function mldsaShake128StreamInit(state, seed, nonce) {
  if (seed.length !== SeedBytes) {
    throw new Error(`invalid seed length ${seed.length} | expected ${SeedBytes}`);
  }
  const t = new Uint8Array(2);
  t[0] = nonce & 0xff;
  t[1] = nonce >> 8;

  shake128Init(state);
  shake128Absorb(state, seed);
  shake128Absorb(state, t);
}

function mldsaShake256StreamInit(state, seed, nonce) {
  if (seed.length !== CRHBytes) {
    throw new Error(`invalid seed length ${seed.length} | expected ${CRHBytes}`);
  }
  const t = new Uint8Array(2);
  t[0] = nonce & 0xff;
  t[1] = nonce >> 8;

  shake256Init(state);
  shake256Absorb(state, seed);
  shake256Absorb(state, t);
}

function montgomeryReduce(a) {
  let t = BigInt.asIntN(32, BigInt.asIntN(64, BigInt.asIntN(32, a)) * BigInt(QInv));
  t = BigInt.asIntN(32, (a - t * BigInt(Q)) >> 32n);
  return t;
}

// Partial reduction modulo Q. Input must satisfy |a| < 2^31 - 2^22.
// Output is in (-Q, Q). Mirrors the reference C implementation.
function reduce32(a) {
  let t = (a + (1 << 22)) >> 23;
  t = a - t * Q;
  return t;
}

// Conditional add Q: if a is negative, add Q. Input must satisfy -Q < a < 2^31.
// Output is in [0, Q). Mirrors the reference C implementation.
function cAddQ(a) {
  let ar = a;
  ar += (ar >> 31) & Q;
  return ar;
}

function ntt(a) {
  let k = 0;
  let j;

  for (let len = 128; len > 0; len >>= 1) {
    for (let start = 0; start < N; start = j + len) {
      const zeta = zetas[++k];
      for (j = start; j < start + len; ++j) {
        const t = Number(montgomeryReduce(BigInt.asIntN(64, BigInt(zeta) * BigInt(a[j + len]))));
        a[j + len] = a[j] - t;
        a[j] += t;
      }
    }
  }
}

function invNTTToMont(a) {
  const f = 41978n; // mont^2/256
  let j;
  let k = 256;

  for (let len = 1; len < N; len <<= 1) {
    for (let start = 0; start < N; start = j + len) {
      const zeta = BigInt.asIntN(32, BigInt(-zetas[--k]));
      for (j = start; j < start + len; ++j) {
        const t = a[j];
        a[j] = t + a[j + len];
        a[j + len] = t - a[j + len];
        a[j + len] = Number(montgomeryReduce(BigInt.asIntN(64, zeta * BigInt(a[j + len]))));
      }
    }
  }
  for (let j = 0; j < N; ++j) {
    a[j] = Number(montgomeryReduce(BigInt.asIntN(64, f * BigInt(a[j]))));
  }
}

function power2round(a0p, i, a) {
  const a0 = a0p;
  const a1 = (a + (1 << (D - 1)) - 1) >> D;
  a0[i] = a - (a1 << D);
  return a1;
}

function decompose(a0p, i, a) {
  const a0 = a0p;
  let a1 = (a + 127) >> 7;
  a1 = (a1 * 1025 + (1 << 21)) >> 22;
  a1 &= 15;

  a0[i] = a - a1 * 2 * GAMMA2;
  a0[i] -= (((Q - 1) / 2 - a0[i]) >> 31) & Q;
  return a1;
}

function makeHint(a0, a1) {
  if (a0 > GAMMA2 || a0 < -GAMMA2 || (a0 === -GAMMA2 && a1 !== 0)) return 1;

  return 0;
}

function useHint(a, hint) {
  const a0 = new Int32Array(1);
  const a1 = decompose(a0, 0, a);

  if (hint === 0) return a1;

  if (a0[0] > 0) return (a1 + 1) & 15;
  return (a1 - 1) & 15;
}

class Poly {
  constructor() {
    this.coeffs = new Int32Array(N);
  }

  copy(poly) {
    for (let i = N - 1; i >= 0; i--) {
      this.coeffs[i] = poly.coeffs[i];
    }
  }
}

function polyReduce(aP) {
  const a = aP;
  for (let i = 0; i < N; ++i) a.coeffs[i] = reduce32(a.coeffs[i]);
}

function polyCAddQ(aP) {
  const a = aP;
  for (let i = 0; i < N; ++i) a.coeffs[i] = cAddQ(a.coeffs[i]);
}

function polyAdd(cP, a, b) {
  const c = cP;
  for (let i = 0; i < N; ++i) c.coeffs[i] = a.coeffs[i] + b.coeffs[i];
}

function polySub(cP, a, b) {
  const c = cP;
  for (let i = 0; i < N; ++i) c.coeffs[i] = a.coeffs[i] - b.coeffs[i];
}

function polyShiftL(aP) {
  const a = aP;
  for (let i = 0; i < N; ++i) a.coeffs[i] <<= D;
}

function polyNTT(a) {
  ntt(a.coeffs);
}

function polyInvNTTToMont(a) {
  invNTTToMont(a.coeffs);
}

function polyPointWiseMontgomery(cP, a, b) {
  const c = cP;
  for (let i = 0; i < N; ++i) c.coeffs[i] = Number(montgomeryReduce(BigInt(a.coeffs[i]) * BigInt(b.coeffs[i])));
}

function polyPower2round(a1p, a0, a) {
  const a1 = a1p;
  for (let i = 0; i < N; ++i) a1.coeffs[i] = power2round(a0.coeffs, i, a.coeffs[i]);
}

function polyDecompose(a1p, a0, a) {
  const a1 = a1p;
  for (let i = 0; i < N; ++i) a1.coeffs[i] = decompose(a0.coeffs, i, a.coeffs[i]);
}

function polyMakeHint(hp, a0, a1) {
  let s = 0;
  const h = hp;
  for (let i = 0; i < N; ++i) {
    h.coeffs[i] = makeHint(a0.coeffs[i], a1.coeffs[i]);
    s += h.coeffs[i];
  }

  return s;
}

function polyUseHint(bp, a, h) {
  const b = bp;
  for (let i = 0; i < N; ++i) {
    b.coeffs[i] = useHint(a.coeffs[i], h.coeffs[i]);
  }
}

function polyChkNorm(a, b) {
  if (b > Math.floor((Q - 1) / 8)) {
    return 1;
  }

  for (let i = 0; i < N; i++) {
    if (Math.abs(a.coeffs[i]) >= b) {
      return 1;
    }
  }

  return 0;
}

function rejUniform(ap, aOffset, len, buf, bufLen) {
  let ctr = 0;
  let pos = 0;
  const a = ap;
  while (ctr < len && pos + 3 <= bufLen) {
    let t = buf[pos++];
    t |= buf[pos++] << 8;
    t |= buf[pos++] << 16;
    t &= 0x7fffff;

    if (t < Q) {
      a[aOffset + ctr++] = t;
    }
  }

  return ctr;
}

function polyUniform(a, seed, nonce) {
  let off = 0;
  let bufLen = PolyUniformNBlocks * Stream128BlockBytes;
  const buf = new Uint8Array(PolyUniformNBlocks * Stream128BlockBytes + 2);

  const state = new KeccakState();
  mldsaShake128StreamInit(state, seed, nonce);
  shake128SqueezeBlocks(buf, off, PolyUniformNBlocks, state);

  let ctr = rejUniform(a.coeffs, 0, N, buf, bufLen);

  // Note: With current parameters, needing extra blocks is vanishingly unlikely.
  /* c8 ignore start */
  while (ctr < N) {
    off = bufLen % 3;
    for (let i = 0; i < off; ++i) buf[i] = buf[bufLen - off + i];

    shake128SqueezeBlocks(buf, off, 1, state);
    bufLen = Stream128BlockBytes + off;
    ctr += rejUniform(a.coeffs, ctr, N - ctr, buf, bufLen);
  }
  /* c8 ignore stop */
}

function rejEta(aP, aOffset, len, buf, bufLen) {
  let ctr;
  let pos;
  let t0;
  let t1;
  const a = aP;
  ctr = 0;
  pos = 0;
  while (ctr < len && pos < bufLen) {
    t0 = buf[pos] & 0x0f;
    t1 = buf[pos++] >> 4;

    if (t0 < 15) {
      t0 -= ((205 * t0) >> 10) * 5;
      a[aOffset + ctr++] = 2 - t0;
    }
    if (t1 < 15 && ctr < len) {
      t1 -= ((205 * t1) >> 10) * 5;
      a[aOffset + ctr++] = 2 - t1;
    }
  }

  return ctr;
}

function polyUniformEta(a, seed, nonce) {
  let ctr;
  const bufLen = PolyUniformETANBlocks * Stream256BlockBytes;
  const buf = new Uint8Array(bufLen);

  const state = new KeccakState();
  mldsaShake256StreamInit(state, seed, nonce);
  shake256SqueezeBlocks(buf, 0, PolyUniformETANBlocks, state);

  ctr = rejEta(a.coeffs, 0, N, buf, bufLen);
  while (ctr < N) {
    shake256SqueezeBlocks(buf, 0, 1, state);
    ctr += rejEta(a.coeffs, ctr, N - ctr, buf, Stream256BlockBytes);
  }
}

function polyZUnpack(rP, a, aOffset) {
  const r = rP;
  for (let i = 0; i < N / 2; ++i) {
    r.coeffs[2 * i] = a[aOffset + 5 * i];
    r.coeffs[2 * i] |= a[aOffset + 5 * i + 1] << 8;
    r.coeffs[2 * i] |= a[aOffset + 5 * i + 2] << 16;
    r.coeffs[2 * i] &= 0xfffff;

    r.coeffs[2 * i + 1] = a[aOffset + 5 * i + 2] >> 4;
    r.coeffs[2 * i + 1] |= a[aOffset + 5 * i + 3] << 4;
    r.coeffs[2 * i + 1] |= a[aOffset + 5 * i + 4] << 12;
    r.coeffs[2 * i + 1] &= 0xfffff;

    r.coeffs[2 * i] = GAMMA1 - r.coeffs[2 * i];
    r.coeffs[2 * i + 1] = GAMMA1 - r.coeffs[2 * i + 1];
  }
}

function polyUniformGamma1(a, seed, nonce) {
  const buf = new Uint8Array(PolyUniformGamma1NBlocks * Stream256BlockBytes);

  const state = new KeccakState();
  mldsaShake256StreamInit(state, seed, nonce);
  shake256SqueezeBlocks(buf, 0, PolyUniformGamma1NBlocks, state);
  polyZUnpack(a, buf, 0);
}

function polyChallenge(cP, seed) {
  // Invariant tripwire: internal callers always pass a CTILDEBytes-long
  // challenge hash; anything else indicates a regression in sign/verify.
  if (seed.length !== CTILDEBytes) throw new Error('invalid ctilde length');

  let b;
  let pos;
  const c = cP;
  const buf = new Uint8Array(Shake256Rate);

  const state = new KeccakState();
  shake256Init(state);
  shake256Absorb(state, seed);
  shake256SqueezeBlocks(buf, 0, 1, state);

  let signs = 0n;
  for (let i = 0; i < 8; ++i) {
    signs = BigInt.asUintN(64, signs | (BigInt(buf[i]) << BigInt(8 * i)));
  }
  pos = 8;

  for (let i = 0; i < N; ++i) {
    c.coeffs[i] = 0;
  }
  for (let i = N - TAU; i < N; ++i) {
    do {
      // Note: Re-squeezing here is extremely unlikely with TAU=60.
      /* c8 ignore start */
      if (pos >= Shake256Rate) {
        shake256SqueezeBlocks(buf, 0, 1, state);
        pos = 0;
      }
      /* c8 ignore stop */

      b = buf[pos++];
    } while (b > i);

    c.coeffs[i] = c.coeffs[b];
    c.coeffs[b] = Number(1n - 2n * (signs & 1n));
    signs >>= 1n;
  }
}

function polyEtaPack(rP, rOffset, a) {
  const t = new Uint8Array(8);
  const r = rP;
  for (let i = 0; i < N / 8; ++i) {
    t[0] = ETA - a.coeffs[8 * i];
    t[1] = ETA - a.coeffs[8 * i + 1];
    t[2] = ETA - a.coeffs[8 * i + 2];
    t[3] = ETA - a.coeffs[8 * i + 3];
    t[4] = ETA - a.coeffs[8 * i + 4];
    t[5] = ETA - a.coeffs[8 * i + 5];
    t[6] = ETA - a.coeffs[8 * i + 6];
    t[7] = ETA - a.coeffs[8 * i + 7];

    r[rOffset + 3 * i] = (t[0] >> 0) | (t[1] << 3) | (t[2] << 6);
    r[rOffset + 3 * i + 1] = (t[2] >> 2) | (t[3] << 1) | (t[4] << 4) | (t[5] << 7);
    r[rOffset + 3 * i + 2] = (t[5] >> 1) | (t[6] << 2) | (t[7] << 5);
  }
}

function polyEtaUnpack(rP, a, aOffset) {
  const r = rP;
  for (let i = 0; i < N / 8; ++i) {
    r.coeffs[8 * i] = (a[aOffset + 3 * i] >> 0) & 7;
    r.coeffs[8 * i + 1] = (a[aOffset + 3 * i] >> 3) & 7;
    r.coeffs[8 * i + 2] = ((a[aOffset + 3 * i] >> 6) | (a[aOffset + 3 * i + 1] << 2)) & 7;
    r.coeffs[8 * i + 3] = (a[aOffset + 3 * i + 1] >> 1) & 7;
    r.coeffs[8 * i + 4] = (a[aOffset + 3 * i + 1] >> 4) & 7;
    r.coeffs[8 * i + 5] = ((a[aOffset + 3 * i + 1] >> 7) | (a[aOffset + 3 * i + 2] << 1)) & 7;
    r.coeffs[8 * i + 6] = (a[aOffset + 3 * i + 2] >> 2) & 7;
    r.coeffs[8 * i + 7] = (a[aOffset + 3 * i + 2] >> 5) & 7;

    r.coeffs[8 * i] = ETA - r.coeffs[8 * i];
    r.coeffs[8 * i + 1] = ETA - r.coeffs[8 * i + 1];
    r.coeffs[8 * i + 2] = ETA - r.coeffs[8 * i + 2];
    r.coeffs[8 * i + 3] = ETA - r.coeffs[8 * i + 3];
    r.coeffs[8 * i + 4] = ETA - r.coeffs[8 * i + 4];
    r.coeffs[8 * i + 5] = ETA - r.coeffs[8 * i + 5];
    r.coeffs[8 * i + 6] = ETA - r.coeffs[8 * i + 6];
    r.coeffs[8 * i + 7] = ETA - r.coeffs[8 * i + 7];
  }
}

function polyT1Pack(rP, rOffset, a) {
  const r = rP;
  for (let i = 0; i < N / 4; ++i) {
    r[rOffset + 5 * i] = a.coeffs[4 * i] >> 0;
    r[rOffset + 5 * i + 1] = (a.coeffs[4 * i] >> 8) | (a.coeffs[4 * i + 1] << 2);
    r[rOffset + 5 * i + 2] = (a.coeffs[4 * i + 1] >> 6) | (a.coeffs[4 * i + 2] << 4);
    r[rOffset + 5 * i + 3] = (a.coeffs[4 * i + 2] >> 4) | (a.coeffs[4 * i + 3] << 6);
    r[rOffset + 5 * i + 4] = a.coeffs[4 * i + 3] >> 2;
  }
}

function polyT1Unpack(rP, a, aOffset) {
  const r = rP;
  for (let i = 0; i < N / 4; ++i) {
    r.coeffs[4 * i] = ((a[aOffset + 5 * i] >> 0) | (a[aOffset + 5 * i + 1] << 8)) & 0x3ff;
    r.coeffs[4 * i + 1] = ((a[aOffset + 5 * i + 1] >> 2) | (a[aOffset + 5 * i + 2] << 6)) & 0x3ff;
    r.coeffs[4 * i + 2] = ((a[aOffset + 5 * i + 2] >> 4) | (a[aOffset + 5 * i + 3] << 4)) & 0x3ff;
    r.coeffs[4 * i + 3] = ((a[aOffset + 5 * i + 3] >> 6) | (a[aOffset + 5 * i + 4] << 2)) & 0x3ff;
  }
}

function polyT0Pack(rP, rOffset, a) {
  const t = new Uint32Array(8);
  const r = rP;
  for (let i = 0; i < N / 8; ++i) {
    t[0] = (1 << (D - 1)) - a.coeffs[8 * i];
    t[1] = (1 << (D - 1)) - a.coeffs[8 * i + 1];
    t[2] = (1 << (D - 1)) - a.coeffs[8 * i + 2];
    t[3] = (1 << (D - 1)) - a.coeffs[8 * i + 3];
    t[4] = (1 << (D - 1)) - a.coeffs[8 * i + 4];
    t[5] = (1 << (D - 1)) - a.coeffs[8 * i + 5];
    t[6] = (1 << (D - 1)) - a.coeffs[8 * i + 6];
    t[7] = (1 << (D - 1)) - a.coeffs[8 * i + 7];

    r[rOffset + 13 * i] = t[0];
    r[rOffset + 13 * i + 1] = t[0] >> 8;
    r[rOffset + 13 * i + 1] |= t[1] << 5;
    r[rOffset + 13 * i + 2] = t[1] >> 3;
    r[rOffset + 13 * i + 3] = t[1] >> 11;
    r[rOffset + 13 * i + 3] |= t[2] << 2;
    r[rOffset + 13 * i + 4] = t[2] >> 6;
    r[rOffset + 13 * i + 4] |= t[3] << 7;
    r[rOffset + 13 * i + 5] = t[3] >> 1;
    r[rOffset + 13 * i + 6] = t[3] >> 9;
    r[rOffset + 13 * i + 6] |= t[4] << 4;
    r[rOffset + 13 * i + 7] = t[4] >> 4;
    r[rOffset + 13 * i + 8] = t[4] >> 12;
    r[rOffset + 13 * i + 8] |= t[5] << 1;
    r[rOffset + 13 * i + 9] = t[5] >> 7;
    r[rOffset + 13 * i + 9] |= t[6] << 6;
    r[rOffset + 13 * i + 10] = t[6] >> 2;
    r[rOffset + 13 * i + 11] = t[6] >> 10;
    r[rOffset + 13 * i + 11] |= t[7] << 3;
    r[rOffset + 13 * i + 12] = t[7] >> 5;
  }
}

function polyT0Unpack(rP, a, aOffset) {
  const r = rP;
  for (let i = 0; i < N / 8; ++i) {
    r.coeffs[8 * i] = a[aOffset + 13 * i];
    r.coeffs[8 * i] |= a[aOffset + 13 * i + 1] << 8;
    r.coeffs[8 * i] &= 0x1fff;

    r.coeffs[8 * i + 1] = a[aOffset + 13 * i + 1] >> 5;
    r.coeffs[8 * i + 1] |= a[aOffset + 13 * i + 2] << 3;
    r.coeffs[8 * i + 1] |= a[aOffset + 13 * i + 3] << 11;
    r.coeffs[8 * i + 1] &= 0x1fff;

    r.coeffs[8 * i + 2] = a[aOffset + 13 * i + 3] >> 2;
    r.coeffs[8 * i + 2] |= a[aOffset + 13 * i + 4] << 6;
    r.coeffs[8 * i + 2] &= 0x1fff;

    r.coeffs[8 * i + 3] = a[aOffset + 13 * i + 4] >> 7;
    r.coeffs[8 * i + 3] |= a[aOffset + 13 * i + 5] << 1;
    r.coeffs[8 * i + 3] |= a[aOffset + 13 * i + 6] << 9;
    r.coeffs[8 * i + 3] &= 0x1fff;

    r.coeffs[8 * i + 4] = a[aOffset + 13 * i + 6] >> 4;
    r.coeffs[8 * i + 4] |= a[aOffset + 13 * i + 7] << 4;
    r.coeffs[8 * i + 4] |= a[aOffset + 13 * i + 8] << 12;
    r.coeffs[8 * i + 4] &= 0x1fff;

    r.coeffs[8 * i + 5] = a[aOffset + 13 * i + 8] >> 1;
    r.coeffs[8 * i + 5] |= a[aOffset + 13 * i + 9] << 7;
    r.coeffs[8 * i + 5] &= 0x1fff;

    r.coeffs[8 * i + 6] = a[aOffset + 13 * i + 9] >> 6;
    r.coeffs[8 * i + 6] |= a[aOffset + 13 * i + 10] << 2;
    r.coeffs[8 * i + 6] |= a[aOffset + 13 * i + 11] << 10;
    r.coeffs[8 * i + 6] &= 0x1fff;

    r.coeffs[8 * i + 7] = a[aOffset + 13 * i + 11] >> 3;
    r.coeffs[8 * i + 7] |= a[aOffset + 13 * i + 12] << 5;
    r.coeffs[8 * i + 7] &= 0x1fff;

    r.coeffs[8 * i] = (1 << (D - 1)) - r.coeffs[8 * i];
    r.coeffs[8 * i + 1] = (1 << (D - 1)) - r.coeffs[8 * i + 1];
    r.coeffs[8 * i + 2] = (1 << (D - 1)) - r.coeffs[8 * i + 2];
    r.coeffs[8 * i + 3] = (1 << (D - 1)) - r.coeffs[8 * i + 3];
    r.coeffs[8 * i + 4] = (1 << (D - 1)) - r.coeffs[8 * i + 4];
    r.coeffs[8 * i + 5] = (1 << (D - 1)) - r.coeffs[8 * i + 5];
    r.coeffs[8 * i + 6] = (1 << (D - 1)) - r.coeffs[8 * i + 6];
    r.coeffs[8 * i + 7] = (1 << (D - 1)) - r.coeffs[8 * i + 7];
  }
}

function polyZPack(rP, rOffset, a) {
  const t = new Uint32Array(4);
  const r = rP;
  for (let i = 0; i < N / 2; ++i) {
    t[0] = GAMMA1 - a.coeffs[2 * i];
    t[1] = GAMMA1 - a.coeffs[2 * i + 1];

    r[rOffset + 5 * i] = t[0];
    r[rOffset + 5 * i + 1] = t[0] >> 8;
    r[rOffset + 5 * i + 2] = t[0] >> 16;
    r[rOffset + 5 * i + 2] |= t[1] << 4;
    r[rOffset + 5 * i + 3] = t[1] >> 4;
    r[rOffset + 5 * i + 4] = t[1] >> 12;
  }
}

function polyW1Pack(rP, rOffset, a) {
  const r = rP;
  for (let i = 0; i < N / 2; ++i) {
    r[rOffset + i] = a.coeffs[2 * i] | (a.coeffs[2 * i + 1] << 4);
  }
}

class PolyVecK {
  constructor() {
    this.vec = new Array(K).fill().map(() => new Poly());
  }
}

class PolyVecL {
  constructor() {
    this.vec = new Array(L).fill().map(() => new Poly());
  }

  copy(polyVecL) {
    for (let i = L - 1; i >= 0; i--) {
      this.vec[i].copy(polyVecL.vec[i]);
    }
  }
}

function polyVecMatrixExpand(mat, rho) {
  if (rho.length !== SeedBytes) {
    throw new Error(`invalid rho length ${rho.length} | Expected length ${SeedBytes}`);
  }
  for (let i = 0; i < K; ++i) {
    for (let j = 0; j < L; ++j) {
      polyUniform(mat[i].vec[j], rho, (i << 8) + j);
    }
  }
}

function polyVecMatrixPointWiseMontgomery(t, mat, v) {
  for (let i = 0; i < K; ++i) {
    polyVecLPointWiseAccMontgomery(t.vec[i], mat[i], v);
  }
}

function polyVecLUniformEta(v, seed, nonceP) {
  let nonce = nonceP;
  if (seed.length !== CRHBytes) {
    throw new Error(`invalid seed length ${seed.length} | Expected length ${CRHBytes}`);
  }
  for (let i = 0; i < L; i++) {
    polyUniformEta(v.vec[i], seed, nonce++);
  }
}

function polyVecLUniformGamma1(v, seed, nonce) {
  if (seed.length !== CRHBytes) {
    throw new Error(`invalid seed length ${seed.length} | Expected length ${CRHBytes}`);
  }
  for (let i = 0; i < L; i++) {
    polyUniformGamma1(v.vec[i], seed, L * nonce + i);
  }
}

function polyVecLReduce(v) {
  for (let i = 0; i < L; i++) {
    polyReduce(v.vec[i]);
  }
}

function polyVecLAdd(w, u, v) {
  for (let i = 0; i < L; ++i) {
    polyAdd(w.vec[i], u.vec[i], v.vec[i]);
  }
}

function polyVecLNTT(v) {
  for (let i = 0; i < L; ++i) {
    polyNTT(v.vec[i]);
  }
}

function polyVecLInvNTTToMont(v) {
  for (let i = 0; i < L; ++i) {
    polyInvNTTToMont(v.vec[i]);
  }
}

function polyVecLPointWisePolyMontgomery(r, a, v) {
  for (let i = 0; i < L; ++i) {
    polyPointWiseMontgomery(r.vec[i], a, v.vec[i]);
  }
}

function polyVecLPointWiseAccMontgomery(w, u, v) {
  const t = new Poly();
  polyPointWiseMontgomery(w, u.vec[0], v.vec[0]);
  for (let i = 1; i < L; i++) {
    polyPointWiseMontgomery(t, u.vec[i], v.vec[i]);
    polyAdd(w, w, t);
  }
}

function polyVecLChkNorm(v, bound) {
  for (let i = 0; i < L; i++) {
    if (polyChkNorm(v.vec[i], bound) !== 0) {
      return 1;
    }
  }
  return 0;
}

function polyVecKUniformEta(v, seed, nonceP) {
  let nonce = nonceP;
  if (seed.length !== CRHBytes) {
    throw new Error(`invalid seed length ${seed.length} | Expected length ${CRHBytes}`);
  }
  for (let i = 0; i < K; ++i) {
    polyUniformEta(v.vec[i], seed, nonce++);
  }
}

function polyVecKReduce(v) {
  for (let i = 0; i < K; ++i) {
    polyReduce(v.vec[i]);
  }
}

function polyVecKCAddQ(v) {
  for (let i = 0; i < K; ++i) {
    polyCAddQ(v.vec[i]);
  }
}

function polyVecKAdd(w, u, v) {
  for (let i = 0; i < K; ++i) {
    polyAdd(w.vec[i], u.vec[i], v.vec[i]);
  }
}

function polyVecKSub(w, u, v) {
  for (let i = 0; i < K; ++i) {
    polySub(w.vec[i], u.vec[i], v.vec[i]);
  }
}

function polyVecKShiftL(v) {
  for (let i = 0; i < K; ++i) {
    polyShiftL(v.vec[i]);
  }
}

function polyVecKNTT(v) {
  for (let i = 0; i < K; i++) {
    polyNTT(v.vec[i]);
  }
}

function polyVecKInvNTTToMont(v) {
  for (let i = 0; i < K; i++) {
    polyInvNTTToMont(v.vec[i]);
  }
}

function polyVecKPointWisePolyMontgomery(r, a, v) {
  for (let i = 0; i < K; i++) {
    polyPointWiseMontgomery(r.vec[i], a, v.vec[i]);
  }
}

function polyVecKChkNorm(v, bound) {
  for (let i = 0; i < K; i++) {
    if (polyChkNorm(v.vec[i], bound) !== 0) {
      return 1;
    }
  }
  return 0;
}

function polyVecKPower2round(v1, v0, v) {
  for (let i = 0; i < K; i++) {
    polyPower2round(v1.vec[i], v0.vec[i], v.vec[i]);
  }
}

function polyVecKDecompose(v1, v0, v) {
  for (let i = 0; i < K; i++) {
    polyDecompose(v1.vec[i], v0.vec[i], v.vec[i]);
  }
}

function polyVecKMakeHint(h, v0, v1) {
  let s = 0;
  for (let i = 0; i < K; i++) {
    s += polyMakeHint(h.vec[i], v0.vec[i], v1.vec[i]);
  }
  return s;
}

function polyVecKUseHint(w, u, h) {
  for (let i = 0; i < K; ++i) {
    polyUseHint(w.vec[i], u.vec[i], h.vec[i]);
  }
}

function polyVecKPackW1(r, w1) {
  for (let i = 0; i < K; ++i) {
    polyW1Pack(r, i * PolyW1PackedBytes, w1.vec[i]);
  }
}

function packPk(pkp, rho, t1) {
  const pk = pkp;
  for (let i = 0; i < SeedBytes; ++i) {
    pk[i] = rho[i];
  }
  for (let i = 0; i < K; ++i) {
    polyT1Pack(pk, SeedBytes + i * PolyT1PackedBytes, t1.vec[i]);
  }
}

function unpackPk(rhop, t1, pk) {
  if (!(pk instanceof Uint8Array) || pk.length !== CryptoPublicKeyBytes) {
    throw new Error(`pk must be a Uint8Array of ${CryptoPublicKeyBytes} bytes`);
  }
  const rho = rhop;
  for (let i = 0; i < SeedBytes; ++i) {
    rho[i] = pk[i];
  }

  for (let i = 0; i < K; ++i) {
    polyT1Unpack(t1.vec[i], pk, SeedBytes + i * PolyT1PackedBytes);
  }
}

function packSk(skp, rho, tr, key, t0, s1, s2) {
  let skOffset = 0;
  const sk = skp;
  for (let i = 0; i < SeedBytes; ++i) {
    sk[i] = rho[i];
  }
  skOffset += SeedBytes;

  for (let i = 0; i < SeedBytes; ++i) {
    sk[skOffset + i] = key[i];
  }
  skOffset += SeedBytes;

  for (let i = 0; i < TRBytes; ++i) {
    sk[skOffset + i] = tr[i];
  }
  skOffset += TRBytes;

  for (let i = 0; i < L; ++i) {
    polyEtaPack(sk, skOffset + i * PolyETAPackedBytes, s1.vec[i]);
  }
  skOffset += L * PolyETAPackedBytes;

  for (let i = 0; i < K; ++i) {
    polyEtaPack(sk, skOffset + i * PolyETAPackedBytes, s2.vec[i]);
  }
  skOffset += K * PolyETAPackedBytes;

  for (let i = 0; i < K; ++i) {
    polyT0Pack(sk, skOffset + i * PolyT0PackedBytes, t0.vec[i]);
  }
}

function unpackSk(rhoP, trP, keyP, t0, s1, s2, sk) {
  if (!(sk instanceof Uint8Array) || sk.length !== CryptoSecretKeyBytes) {
    throw new Error(`sk must be a Uint8Array of ${CryptoSecretKeyBytes} bytes`);
  }
  let skOffset = 0;
  const rho = rhoP;
  const tr = trP;
  const key = keyP;
  for (let i = 0; i < SeedBytes; ++i) {
    rho[i] = sk[i];
  }
  skOffset += SeedBytes;

  for (let i = 0; i < SeedBytes; ++i) {
    key[i] = sk[skOffset + i];
  }
  skOffset += SeedBytes;

  for (let i = 0; i < TRBytes; ++i) {
    tr[i] = sk[skOffset + i];
  }
  skOffset += TRBytes;

  for (let i = 0; i < L; ++i) {
    polyEtaUnpack(s1.vec[i], sk, skOffset + i * PolyETAPackedBytes);
  }
  skOffset += L * PolyETAPackedBytes;

  for (let i = 0; i < K; ++i) {
    polyEtaUnpack(s2.vec[i], sk, skOffset + i * PolyETAPackedBytes);
  }
  skOffset += K * PolyETAPackedBytes;

  for (let i = 0; i < K; ++i) {
    polyT0Unpack(t0.vec[i], sk, skOffset + i * PolyT0PackedBytes);
  }
}

function packSig(sigP, ctilde, z, h) {
  let sigOffset = 0;
  const sig = sigP;
  for (let i = 0; i < CTILDEBytes; ++i) {
    sig[i] = ctilde[i];
  }
  sigOffset += CTILDEBytes;

  for (let i = 0; i < L; ++i) {
    polyZPack(sig, sigOffset + i * PolyZPackedBytes, z.vec[i]);
  }
  sigOffset += L * PolyZPackedBytes;

  for (let i = 0; i < OMEGA + K; ++i) {
    sig[sigOffset + i] = 0;
  }

  // Invariant tripwires: h produced by polyVecKMakeHint is always binary
  // with at most OMEGA set coefficients (the sign loop re-samples
  // otherwise). A violation here means an internal regression upstream —
  // fail loudly rather than emit a malformed signature.
  let k = 0;
  for (let i = 0; i < K; ++i) {
    for (let j = 0; j < N; ++j) {
      if (h.vec[i].coeffs[j] !== 0) {
        if (h.vec[i].coeffs[j] !== 1) {
          throw new Error('hint coefficients must be binary (0 or 1)');
        }
        if (k >= OMEGA) {
          throw new Error(`hint count exceeds OMEGA (${OMEGA})`);
        }
        sig[sigOffset + k++] = j;
      }
    }

    sig[sigOffset + OMEGA + i] = k;
  }
}

// Returns 0 on success, 1 on failure. On failure, output buffers (c, z, h)
// may contain partial data and must not be used.
function unpackSig(cP, z, hP, sig) {
  if (!(sig instanceof Uint8Array) || sig.length !== CryptoBytes) {
    throw new Error(`sig must be a Uint8Array of ${CryptoBytes} bytes`);
  }
  let sigOffset = 0;
  const c = cP; // ctilde
  const h = hP;
  for (let i = 0; i < CTILDEBytes; ++i) {
    c[i] = sig[i];
  }
  sigOffset += CTILDEBytes;

  for (let i = 0; i < L; ++i) {
    polyZUnpack(z.vec[i], sig, sigOffset + i * PolyZPackedBytes);
  }
  sigOffset += L * PolyZPackedBytes;

  /* Decode h */
  let k = 0;
  for (let i = 0; i < K; ++i) {
    for (let j = 0; j < N; ++j) {
      h.vec[i].coeffs[j] = 0;
    }

    if (sig[sigOffset + OMEGA + i] < k || sig[sigOffset + OMEGA + i] > OMEGA) {
      return 1;
    }

    for (let j = k; j < sig[sigOffset + OMEGA + i]; ++j) {
      /* Coefficients are ordered for strong unforgeability */
      if (j > k && sig[sigOffset + j] <= sig[sigOffset + j - 1]) {
        return 1;
      }
      h.vec[i].coeffs[sig[sigOffset + j]] = 1;
    }

    k = sig[sigOffset + OMEGA + i];
  }

  /* Extra indices are zero for strong unforgeability */
  for (let j = k; j < OMEGA; ++j) {
    if (sig[sigOffset + j]) {
      return 1;
    }
  }

  return 0;
}

const MAX_BYTES$1 = 65536;

function getWebCrypto$1() {
  if (typeof globalThis === 'object' && globalThis.crypto) return globalThis.crypto;
  return null;
}

function randomBytes$1(size) {
  if (!Number.isSafeInteger(size) || size < 0) {
    throw new RangeError('size must be a non-negative integer');
  }

  const cryptoObj = getWebCrypto$1();
  if (cryptoObj && typeof cryptoObj.getRandomValues === 'function') {
    const out = new Uint8Array(size);
    for (let i = 0; i < size; i += MAX_BYTES$1) {
      cryptoObj.getRandomValues(out.subarray(i, Math.min(size, i + MAX_BYTES$1)));
    }
    {
      // Invariant tripwire: a healthy CSPRNG never returns 16 leading zero
      // bytes (p = 2^-128). All-zero output means the platform RNG is
      // catastrophically broken — refuse to hand it to key generation.
      let acc = 0;
      for (let i = 0; i < 16; i++) acc |= out[i];
      if (acc === 0) throw new Error('getRandomValues returned all zeros');
    }
    return out;
  }

  throw new Error('Secure random number generation is not supported by this environment');
}

/**
 * Security utilities for post-quantum signature schemes
 *
 * IMPORTANT: JavaScript cannot guarantee secure memory zeroization.
 * See SECURITY.md for details on limitations.
 */

/**
 * Attempts to zero out a Uint8Array buffer.
 *
 * WARNING: This is a BEST-EFFORT operation. Due to JavaScript/JIT limitations:
 * - The write may be optimized away if the buffer is unused afterward
 * - Copies may exist in garbage collector memory
 * - Data may have been swapped to disk
 *
 * For high-security applications, consider native implementations (go-qrllib)
 * or hardware security modules.
 *
 * @param {Uint8Array} buffer - The buffer to zero
 * @returns {void}
 * @throws {TypeError} If buffer is not a Uint8Array
 * @throws {Error} If zeroization verification fails
 */
function zeroize(buffer) {
  if (!(buffer instanceof Uint8Array)) {
    throw new TypeError('zeroize requires a Uint8Array');
  }
  // Use fill(0) for zeroing - best effort
  buffer.fill(0);
  // Accumulator-OR over all bytes to discourage dead-store elimination
  // (Reading every byte makes it harder for JIT to prove fill is dead)
  let check = 0;
  for (let i = 0; i < buffer.length; i++) check |= buffer[i];
  if (check !== 0) {
    throw new Error('zeroize failed');
  }
}

/**
 * Attempts to zero the coefficient arrays of a polynomial vector
 * (PolyVecL/PolyVecK). Centralizes the secret-wiping pattern used by the
 * signing paths so every sensitive PolyVec is cleared the same way.
 *
 * Same BEST-EFFORT caveats as zeroize() — see SECURITY.md.
 *
 * @param {{vec: {coeffs: Int32Array}[]}} polyVec - The polynomial vector to zero
 * @returns {void}
 */
function zeroizePolyVec(polyVec) {
  for (let i = 0; i < polyVec.vec.length; i++) {
    polyVec.vec[i].coeffs.fill(0);
  }
}

/**
 * Convert hex string to Uint8Array with strict validation.
 *
 * Accepts an optional 0x/0X prefix. Leading/trailing whitespace is rejected.
 * Empty strings and whitespace-only strings are rejected.
 *
 * @param {string} hex - Hex string (optional 0x prefix, even length, no whitespace).
 * @returns {Uint8Array} Decoded bytes.
 * @throws {Error} If input is not a valid hex string
 * @private
 */
function hexToBytes(hex) {
  // Unreachable via the public API: messageToBytes routes only strings here.
  // Kept as defense-in-depth for any future direct internal caller.
  /* c8 ignore start */
  if (typeof hex !== 'string') {
    throw new Error('message must be a hex string');
  }
  /* c8 ignore stop */
  if (hex !== hex.trim()) {
    throw new Error('hex string must not have leading or trailing whitespace');
  }
  let clean = hex;
  if (clean.startsWith('0x') || clean.startsWith('0X')) {
    clean = clean.slice(2);
  }
  if (clean.length === 0) {
    throw new Error('hex string must not be empty');
  }
  if (clean.length % 2 !== 0) {
    throw new Error('hex string must have an even length');
  }
  if (!/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error('hex string contains non-hex characters');
  }
  return hexToBytes$1(clean);
}

/**
 * Convert a message to Uint8Array.
 *
 * @param {string|Uint8Array} message - Message as hex string (optional 0x prefix) or Uint8Array.
 * @returns {Uint8Array} Message bytes.
 * @throws {Error} If message is not a Uint8Array or valid hex string
 * @private
 */
function messageToBytes(message) {
  if (typeof message === 'string') {
    return hexToBytes(message);
  }
  if (message instanceof Uint8Array) {
    return message;
  }
  throw new Error('message must be Uint8Array or hex string');
}

/**
 * Generate an ML-DSA-87 key pair.
 *
 * Key generation follows FIPS 204, using domain separator [K, L] during
 * seed expansion to ensure algorithm binding.
 *
 * @param {Uint8Array|null} [passedSeed=null] - Optional 32-byte seed for deterministic key generation.
 *   Pass null or undefined for random key generation.
 * @param {Uint8Array} pk - Output buffer for public key (must be CryptoPublicKeyBytes = 2592 bytes)
 * @param {Uint8Array} sk - Output buffer for secret key (must be CryptoSecretKeyBytes = 4896 bytes)
 * @returns {Uint8Array} The seed used for key generation (useful when passedSeed is null).
 *   **The returned seed is secret-key-equivalent**: anyone holding it can
 *   regenerate the full keypair. Store it with the same care as `sk` and
 *   `zeroize()` it as soon as it is no longer needed.
 * @throws {Error} If pk/sk buffers are null or wrong size, or if seed is wrong size
 *
 * @example
 * const pk = new Uint8Array(CryptoPublicKeyBytes);
 * const sk = new Uint8Array(CryptoSecretKeyBytes);
 * const seed = cryptoSignKeypair(null, pk, sk);
 * // ... persist or use seed (it can regenerate sk!) ...
 * zeroize(seed);
 */
function cryptoSignKeypair(passedSeed, pk, sk) {
  try {
    if (pk.length !== CryptoPublicKeyBytes) {
      throw new Error(`invalid pk length ${pk.length} | Expected length ${CryptoPublicKeyBytes}`);
    }
    if (sk.length !== CryptoSecretKeyBytes) {
      throw new Error(`invalid sk length ${sk.length} | Expected length ${CryptoSecretKeyBytes}`);
    }
  } catch (e) {
    if (e instanceof TypeError) {
      throw new Error(`pk/sk cannot be null`, { cause: e });
    } else {
      throw new Error(`${e.message}`, { cause: e });
    }
  }

  // Validate seed length if provided
  if (passedSeed !== null && passedSeed !== undefined) {
    if (passedSeed.length !== SeedBytes) {
      throw new Error(`invalid seed length ${passedSeed.length} | Expected length ${SeedBytes}`);
    }
  }

  const mat = new Array(K).fill().map(() => new PolyVecL());
  const s1 = new PolyVecL();
  const s2 = new PolyVecK();
  const t1 = new PolyVecK();
  const t0 = new PolyVecK();

  // Expand seed -> rho(32), rhoPrime(64), key(32) with domain sep [K, L]
  const seed = passedSeed || randomBytes$1(SeedBytes);

  const outputLength = 2 * SeedBytes + CRHBytes;
  const domainSep = new Uint8Array([K, L]);
  const seedBuf = shake256.create({}).update(seed).update(domainSep).xof(outputLength);
  const rho = seedBuf.slice(0, SeedBytes);
  const rhoPrime = seedBuf.slice(SeedBytes, SeedBytes + CRHBytes);
  const key = seedBuf.slice(SeedBytes + CRHBytes);

  let s1hat;
  try {
    // Expand matrix
    polyVecMatrixExpand(mat, rho);

    // Sample short vectors s1 and s2
    polyVecLUniformEta(s1, rhoPrime, 0);
    polyVecKUniformEta(s2, rhoPrime, L);

    // Matrix-vector multiplication
    s1hat = new PolyVecL();
    s1hat.copy(s1);
    polyVecLNTT(s1hat);
    polyVecMatrixPointWiseMontgomery(t1, mat, s1hat);
    polyVecKReduce(t1);
    polyVecKInvNTTToMont(t1);

    // Add error vector s2
    polyVecKAdd(t1, t1, s2);

    // Extract t1 and write public key
    polyVecKCAddQ(t1);
    polyVecKPower2round(t1, t0, t1);
    packPk(pk, rho, t1);

    // Compute tr = SHAKE256(pk) (64 bytes) and write secret key
    const tr = shake256.create({}).update(pk).xof(TRBytes);
    packSk(sk, rho, tr, key, t0, s1, s2);

    return seed;
  } finally {
    zeroize(seedBuf);
    zeroize(rhoPrime);
    zeroize(key);
    zeroizePolyVec(s1);
    zeroizePolyVec(s2);
    if (s1hat) zeroizePolyVec(s1hat);
    zeroizePolyVec(t0);
  }
}

// Bound on the FIPS 204 Algorithm 7 rejection loop. Each attempt is accepted
// with probability about 0.26 (3.85 expected attempts, FIPS 204 Table 2), and
// that probability does not depend on the key as long as s1 and s2 are in
// range, which secretKeyVecsInRange guarantees. The chance that a valid key
// needs more than 1024 attempts is below 0.74^1024 < 2^-440, so the bound
// is not expected to fire in honest use. It exists so that a secret key whose other
// fields are adversarial (a t0 chosen so that most attempts need more than
// OMEGA hints) throws instead of spinning. go-qrllib and rust-qrllib use
// the same bound.
const SIGN_MAX_ATTEMPTS = 1024;

/**
 * Create a detached signature for a message with context.
 *
 * Uses the ML-DSA-87 (FIPS 204) signing algorithm with rejection sampling.
 * The context parameter provides domain separation as required by FIPS 204.
 *
 * # Signing-mode recommendation (TOB-QRLLIB-6)
 *
 * **Hedged signing (`randomizedSigning = true`) is the recommended mode**
 * per FIPS 204 §3.4: the per-signature nonce mixes fresh `crypto.getRandomValues`
 * randomness, which frustrates the fault-injection attack class against
 * deterministic signing where an adversary who can flip a single bit during
 * the `z` computation can differentiate two same-message signatures and
 * recover `s1`/`s2` by lattice differential analysis. Verification is
 * unchanged — hedged and deterministic signatures verify under the same
 * public key.
 *
 * **Use deterministic signing (`randomizedSigning = false`) only when the
 * deterministic property is itself a security or protocol requirement** —
 * e.g. RANDAO-style verifiable beacon contributions where each validator
 * must produce the same signature for the same input, or test-vector
 * reproduction. Consider the [cryptoSignDeterministic] convenience wrapper
 * for those cases.
 *
 * @param {Uint8Array} sig - Output buffer for signature (must be at least CryptoBytes = 4627 bytes)
 * @param {string|Uint8Array} m - Message to sign (hex string, optional 0x prefix, or Uint8Array)
 * @param {Uint8Array} sk - Secret key (must be CryptoSecretKeyBytes = 4896 bytes)
 * @param {boolean} randomizedSigning - **Recommended: `true` (hedged, FIPS 204 §3.4).**
 *   If true, mix fresh `crypto.getRandomValues` randomness into the
 *   per-signature nonce. If false, use a deterministic nonce derived from
 *   message and key (FIPS 204 §3.5).
 * @param {Uint8Array} ctx - Context string for domain separation (required, max 255 bytes).
 *   Pass an empty Uint8Array for no context.
 * @returns {number} 0 on success
 * @throws {TypeError} If sig is not a Uint8Array or is smaller than CryptoBytes
 * @throws {TypeError} If sk is not a Uint8Array
 * @throws {TypeError} If ctx is not a Uint8Array
 * @throws {TypeError} If randomizedSigning is not a boolean
 * @throws {Error} If ctx exceeds 255 bytes
 * @throws {Error} If sk length does not equal CryptoSecretKeyBytes
 * @throws {Error} If an s1 or s2 coefficient of sk is outside [-ETA, ETA] (see [validateSecretKey])
 * @throws {Error} If no signature is accepted within 1024 attempts (a below-2^-440 event for a key from [cryptoSignKeypair])
 * @throws {Error} If message is not a Uint8Array or valid hex string
 *
 * @example
 * const sig = new Uint8Array(CryptoBytes);
 * const ctx = new Uint8Array([0x01, 0x02]);
 * cryptoSignSignature(sig, message, sk, false, ctx);
 */
function cryptoSignSignature(sig, m, sk, randomizedSigning, ctx) {
  if (!(sig instanceof Uint8Array) || sig.length < CryptoBytes) {
    throw new TypeError(`sig must be at least ${CryptoBytes} bytes and a Uint8Array`);
  }
  if (!(sk instanceof Uint8Array)) {
    throw new TypeError('sk must be a Uint8Array');
  }
  if (!(ctx instanceof Uint8Array)) {
    throw new TypeError('ctx is required and must be a Uint8Array');
  }
  if (ctx.length > 255) throw new Error(`invalid context length: ${ctx.length} (max 255)`);
  if (typeof randomizedSigning !== 'boolean') {
    throw new TypeError('randomizedSigning must be a boolean');
  }
  if (sk.length !== CryptoSecretKeyBytes) {
    throw new Error(`invalid sk length ${sk.length} | Expected length ${CryptoSecretKeyBytes}`);
  }

  const rho = new Uint8Array(SeedBytes);
  const tr = new Uint8Array(TRBytes);
  const key = new Uint8Array(SeedBytes);
  let rhoPrime = new Uint8Array(CRHBytes);
  let nonce = 0;
  const mat = Array(K)
    .fill()
    .map(() => new PolyVecL());
  const s1 = new PolyVecL();
  const y = new PolyVecL();
  const z = new PolyVecL();
  const t0 = new PolyVecK();
  const s2 = new PolyVecK();
  const w1 = new PolyVecK();
  const w0 = new PolyVecK();
  const h = new PolyVecK();
  const cp = new Poly();

  try {
    unpackSk(rho, tr, key, t0, s1, s2, sk);
    if (!secretKeyVecsInRange(s1, s2)) {
      throw new Error('invalid sk: an s1 or s2 coefficient is outside [-ETA, ETA] (invalid-sk-encoding)');
    }

    // pre = 0x00 || len(ctx) || ctx
    const pre = new Uint8Array(2 + ctx.length);
    pre[0] = 0;
    pre[1] = ctx.length;
    pre.set(ctx, 2);

    const mBytes = messageToBytes(m);

    // mu = SHAKE256(tr || pre || m)
    const mu = shake256.create({}).update(tr).update(pre).update(mBytes).xof(CRHBytes);

    // rhoPrime = SHAKE256(key || rnd || mu)
    const rnd = randomizedSigning ? randomBytes$1(RNDBytes) : new Uint8Array(RNDBytes);
    rhoPrime = shake256.create({}).update(key).update(rnd).update(mu).xof(CRHBytes);
    zeroize(rnd);

    polyVecMatrixExpand(mat, rho);
    polyVecLNTT(s1);
    polyVecKNTT(s2);
    polyVecKNTT(t0);

    for (let attempt = 0; attempt < SIGN_MAX_ATTEMPTS; ++attempt) {
      polyVecLUniformGamma1(y, rhoPrime, nonce++);
      // Matrix-vector multiplication
      z.copy(y);
      polyVecLNTT(z);
      polyVecMatrixPointWiseMontgomery(w1, mat, z);
      polyVecKReduce(w1);
      polyVecKInvNTTToMont(w1);

      // Decompose w and call the random oracle
      polyVecKCAddQ(w1);
      polyVecKDecompose(w1, w0, w1);
      polyVecKPackW1(sig, w1);

      // ctilde = SHAKE256(mu || w1_packed) (64 bytes)
      const ctilde = shake256
        .create({})
        .update(mu)
        .update(sig.subarray(0, K * PolyW1PackedBytes))
        .xof(CTILDEBytes);

      polyChallenge(cp, ctilde);
      polyNTT(cp);

      // Compute z, reject if it reveals secret
      polyVecLPointWisePolyMontgomery(z, cp, s1);
      polyVecLInvNTTToMont(z);
      polyVecLAdd(z, z, y);
      polyVecLReduce(z);
      if (polyVecLChkNorm(z, GAMMA1 - BETA) !== 0) {
        continue;
      }

      polyVecKPointWisePolyMontgomery(h, cp, s2);
      polyVecKInvNTTToMont(h);
      polyVecKSub(w0, w0, h);
      polyVecKReduce(w0);
      if (polyVecKChkNorm(w0, GAMMA2 - BETA) !== 0) {
        continue;
      }

      polyVecKPointWisePolyMontgomery(h, cp, t0);
      polyVecKInvNTTToMont(h);
      polyVecKReduce(h);
      // Unreachable for any decodable t0: each coefficient of c*t0 is a sum
      // of TAU terms of magnitude at most 2^(D-1), so its norm is at most
      // TAU*2^(D-1) = 245760 < GAMMA2 = 261888. Kept as written in FIPS 204
      // Algorithm 7.
      /* c8 ignore start */
      if (polyVecKChkNorm(h, GAMMA2) !== 0) {
        continue;
      }
      /* c8 ignore stop */

      polyVecKAdd(w0, w0, h);
      const n = polyVecKMakeHint(h, w0, w1);
      if (n > OMEGA) {
        continue;
      }

      packSig(sig, ctilde, z, h);
      return 0;
    }
    /* c8 ignore start */
    // Every attempt was rejected. Not reachable by test: for a generated key
    // this is a below-2^-440 event, and the one field a caller can shape,
    // t0, only raises the hint count to about 100 per attempt against
    // OMEGA = 75, so even then about 1 attempt in 100 is accepted and 1024
    // attempts fail with probability below 2^-10. The bound keeps signing
    // time finite for such a key instead of open-ended.
    throw new Error(`signing failed: no signature accepted within ${SIGN_MAX_ATTEMPTS} attempts`);
    /* c8 ignore stop */
  } finally {
    zeroize(key);
    zeroize(rhoPrime);
    zeroizePolyVec(s1);
    zeroizePolyVec(s2);
    zeroizePolyVec(t0);
    zeroizePolyVec(y);
  }
}

/**
 * Sign a message, returning signature concatenated with message.
 *
 * This is the combined sign operation that produces a "signed message" containing
 * both the signature and the original message (signature || message).
 *
 * @param {string|Uint8Array} msg - Message to sign (hex string, optional 0x prefix, or Uint8Array)
 * @param {Uint8Array} sk - Secret key (must be CryptoSecretKeyBytes = 4896 bytes)
 * @param {boolean} randomizedSigning - If true, use random nonce; if false, deterministic
 * @param {Uint8Array} ctx - Context string for domain separation (required, max 255 bytes).
 * @returns {Uint8Array} Signed message (CryptoBytes + msg.length bytes)
 * @throws {TypeError} If ctx is not a Uint8Array
 * @throws {TypeError} If sk or randomizedSigning fail type validation (see cryptoSignSignature)
 * @throws {Error} If signing fails or message/sk/ctx are invalid
 *
 * @example
 * const signedMsg = cryptoSign(message, sk, false, ctx);
 * // signedMsg contains: signature (4627 bytes) || message
 */
function cryptoSign(msg, sk, randomizedSigning, ctx) {
  if (!(ctx instanceof Uint8Array)) {
    throw new TypeError('ctx is required and must be a Uint8Array');
  }
  const msgBytes = messageToBytes(msg);

  // Place the message after the signature area. (The C reference uses a
  // backwards copy because its sm/m buffers may alias; here they never do.)
  const sm = new Uint8Array(CryptoBytes + msgBytes.length);
  sm.set(msgBytes, CryptoBytes);
  const result = cryptoSignSignature(sm, msgBytes, sk, randomizedSigning, ctx);

  // Unreachable: cryptoSignSignature returns 0 or throws — defensive
  // tripwire in case a future change introduces a non-zero failure return.
  /* c8 ignore start */
  if (result !== 0) {
    throw new Error('failed to sign');
  }
  /* c8 ignore stop */
  return sm;
}

/**
 * Verify a detached signature with context.
 *
 * Performs constant-time verification to prevent timing side-channel attacks.
 * The context must match the one used during signing.
 *
 * @param {Uint8Array} sig - Signature to verify (must be CryptoBytes = 4627 bytes)
 * @param {string|Uint8Array} m - Message that was signed (hex string, optional 0x prefix, or Uint8Array)
 * @param {Uint8Array} pk - Public key (must be CryptoPublicKeyBytes = 2592 bytes)
 * @param {Uint8Array} ctx - Context string used during signing (required, max 255 bytes).
 * @returns {boolean} true if signature is valid, false otherwise
 * @throws {TypeError} If ctx is not a Uint8Array
 *
 * @example
 * const isValid = cryptoSignVerify(signature, message, pk, ctx);
 * if (!isValid) {
 *   throw new Error('Invalid signature');
 * }
 */
function cryptoSignVerify(sig, m, pk, ctx) {
  if (!(ctx instanceof Uint8Array)) {
    throw new TypeError('ctx is required and must be a Uint8Array');
  }
  if (ctx.length > 255) return false;
  let i;
  const buf = new Uint8Array(K * PolyW1PackedBytes);
  const rho = new Uint8Array(SeedBytes);
  const mu = new Uint8Array(CRHBytes);
  const c = new Uint8Array(CTILDEBytes);
  const c2 = new Uint8Array(CTILDEBytes);
  const cp = new Poly();
  const mat = new Array(K).fill().map(() => new PolyVecL());
  const z = new PolyVecL();
  const t1 = new PolyVecK();
  const w1 = new PolyVecK();
  const h = new PolyVecK();

  if (!(sig instanceof Uint8Array) || sig.length !== CryptoBytes) {
    return false;
  }
  if (!(pk instanceof Uint8Array) || pk.length !== CryptoPublicKeyBytes) {
    return false;
  }

  unpackPk(rho, t1, pk);
  if (unpackSig(c, z, h, sig)) {
    return false;
  }
  if (polyVecLChkNorm(z, GAMMA1 - BETA)) {
    return false;
  }

  /* Compute mu = SHAKE256(tr || pre || m) with tr = SHAKE256(pk) */
  const tr = shake256.create({}).update(pk).xof(TRBytes);

  const pre = new Uint8Array(2 + ctx.length);
  pre[0] = 0;
  pre[1] = ctx.length;
  pre.set(ctx, 2);

  let mBytes;
  try {
    mBytes = messageToBytes(m);
  } catch {
    return false;
  }
  const muFull = shake256.create({}).update(tr).update(pre).update(mBytes).xof(CRHBytes);
  mu.set(muFull);

  /* Matrix-vector multiplication; compute Az - c2^dt1 */
  polyChallenge(cp, c);
  polyVecMatrixExpand(mat, rho);

  polyVecLNTT(z);
  polyVecMatrixPointWiseMontgomery(w1, mat, z);

  polyNTT(cp);
  polyVecKShiftL(t1);
  polyVecKNTT(t1);
  polyVecKPointWisePolyMontgomery(t1, cp, t1);

  polyVecKSub(w1, w1, t1);
  polyVecKReduce(w1);
  polyVecKInvNTTToMont(w1);

  /* Reconstruct w1 */
  polyVecKCAddQ(w1);
  polyVecKUseHint(w1, w1, h);
  polyVecKPackW1(buf, w1);

  /* Call random oracle and verify challenge */
  const c2Hash = shake256.create({}).update(mu).update(buf).xof(CTILDEBytes);
  c2.set(c2Hash);

  // Constant-time comparison to prevent timing attacks
  let diff = 0;
  for (i = 0; i < CTILDEBytes; ++i) {
    diff |= c[i] ^ c2[i];
  }
  return diff === 0;
}

// Public-key validation bounds, derived from the parameter set.
//
// A t1 coefficient v (10 bits, 0..1023) is "large" when each challenge tap
// moves c*2^D*t1 by more than 3*GAMMA2 under both readings available to an
// attacker: as 2^D*v centered modulo Q, which is small for v near 0 and for
// v near 1023 (2^D*1023 = Q - 1); and as (2^(D+1)*v centered modulo Q)/2,
// which is small for v near 512 because 2^(D+1)*512 = 2^D - 1 (mod Q) and
// c*(1 + x + ... + x^255) always has even coefficients (60 taps of +-1 sum
// to an even number), so the halving is real. 3*GAMMA2 is two HighBits bands
// from zero, beyond what a hint corrects, and the verifier accepts at most
// OMEGA hints, so OMEGA + 1 large coefficients is more than it can repair.
// go-qrllib, rust-qrllib and wallet.js apply the same rule and are tested
// against the same vector file (test/vectors/weak_public_key_vectors.json).
const T1_LARGE_LOW = Math.floor((3 * GAMMA2) / (1 << D)) + 1; // 96
const T1_LARGE_HIGH_BELOW_HALF = Math.floor((Q - 6 * GAMMA2) / (1 << (D + 1))); // 415
const T1_LARGE_LOW_ABOVE_HALF = Math.ceil((Q + 6 * GAMMA2) / (1 << (D + 1))); // 608
const T1_LARGE_HIGH = Math.ceil((Q - 3 * GAMMA2) / (1 << D)) - 1; // 927
const T1_MIN_LARGE = OMEGA + 1; // 76

/**
 * Check a packed ML-DSA-87 public key before verifying with it.
 *
 * A weak key is one under which the verifier accepts a signature anyone can
 * compute from the key alone. Key generation never produces one, and FIPS
 * 204 requires [cryptoSignVerify] and [cryptoSignOpen] to accept it, so the
 * check is separate; call it on keys you receive. The rule (at least 76 of
 * the 2048 t1 coefficients in [96, 415] or [608, 927]) and its derivation
 * are in the package README under "Public Key Validation".
 *
 * Never throws. Type and length problems come back as reasons, and the
 * coefficient scan reads every coefficient regardless of content.
 *
 * @param {unknown} pk - Packed public key candidate (rho || t1)
 * @returns {{ok: true} | {ok: false, reason: 'invalid-pk-type'|'invalid-pk-length'|'weak-public-key'}}
 *
 * @example
 * const check = validatePublicKey(pk);
 * if (!check.ok) {
 *   throw new Error(`rejected public key: ${check.reason}`);
 * }
 * const isValid = cryptoSignVerify(signature, message, pk, ctx);
 */
function validatePublicKey(pk) {
  if (!(pk instanceof Uint8Array)) {
    return { ok: false, reason: 'invalid-pk-type' };
  }
  if (pk.length !== CryptoPublicKeyBytes) {
    return { ok: false, reason: 'invalid-pk-length' };
  }
  // Only t1 (pk[SeedBytes..]) matters; rho is a matrix seed and any value is
  // fine. Count the large coefficients with a branch-free accumulator: every
  // coefficient is unpacked and tested against both bands, no early exit.
  const t1 = new Poly();
  let large = 0;
  for (let i = 0; i < K; ++i) {
    polyT1Unpack(t1, pk, SeedBytes + i * PolyT1PackedBytes);
    for (let j = 0; j < N; ++j) {
      const v = t1.coeffs[j];
      // (a - b) >>> 31 is 1 exactly when a < b (all operands fit in 31 bits).
      const below = ((T1_LARGE_LOW - 1 - v) >>> 31) & ((v - T1_LARGE_HIGH_BELOW_HALF - 1) >>> 31);
      const above = ((T1_LARGE_LOW_ABOVE_HALF - 1 - v) >>> 31) & ((v - T1_LARGE_HIGH - 1) >>> 31);
      large += below | above;
    }
  }
  if (large < T1_MIN_LARGE) {
    return { ok: false, reason: 'weak-public-key' };
  }
  return { ok: true };
}

// s1 and s2 travel in the packed secret key (rho || K || tr || s1 || s2 || t0)
// as 3-bit fields holding ETA - v, so 0..2*ETA are the only encodings key
// generation writes; 5, 6 and 7 decode to -3, -4 and -5. t0 has no invalid
// encoding (every 13-bit field decodes into the Power2Round range) and rho,
// K and tr are opaque bytes, so this is the whole of what can be checked
// without recomputing the public key. An out-of-range s1 or s2 breaks the
// ||z|| < GAMMA1 - BETA bound the rejection loop relies on, and with it the
// zero-knowledge property of the signature. go-qrllib and rust-qrllib apply
// the same check.
const SECRET_KEY_VECS_OFFSET = 2 * SeedBytes + TRBytes;

/**
 * Report whether every coefficient of s1 and s2 lies in [-ETA, ETA].
 * Branch-free: (v + ETA) | (ETA - v) is negative exactly when v is out of
 * range, and the sign bits are OR-ed so the scan never stops early.
 *
 * @param {PolyVecL} s1
 * @param {PolyVecK} s2
 * @returns {boolean}
 */
function secretKeyVecsInRange(s1, s2) {
  let bad = 0;
  for (let i = 0; i < L; ++i) {
    const { coeffs } = s1.vec[i];
    for (let j = 0; j < N; ++j) {
      const v = coeffs[j];
      bad |= (v + ETA) | (ETA - v);
    }
  }
  for (let i = 0; i < K; ++i) {
    const { coeffs } = s2.vec[i];
    for (let j = 0; j < N; ++j) {
      const v = coeffs[j];
      bad |= (v + ETA) | (ETA - v);
    }
  }
  return bad >= 0;
}

/**
 * Check a packed ML-DSA-87 secret key before signing with it.
 *
 * The check is the one every signing function applies: every coefficient of
 * s1 and s2 must lie in [-ETA, ETA]. Keys from [cryptoSignKeypair] always
 * pass; the 3-bit encodings 5, 6 and 7 never come from key generation and
 * make signing throw. rho, K, tr and t0 are not examined, as they have no
 * invalid encoding. See the package README under "Secret Key Validation".
 *
 * Never throws. Type and length problems come back as reasons, the scan
 * reads every coefficient regardless of content, and the unpacked
 * coefficients are zeroed before returning.
 *
 * @param {unknown} sk - Packed secret key candidate
 * @returns {{ok: true} | {ok: false, reason: 'invalid-sk-type'|'invalid-sk-length'|'invalid-sk-encoding'}}
 *
 * @example
 * const check = validateSecretKey(sk);
 * if (!check.ok) {
 *   throw new Error(`rejected secret key: ${check.reason}`);
 * }
 */
function validateSecretKey(sk) {
  if (!(sk instanceof Uint8Array)) {
    return { ok: false, reason: 'invalid-sk-type' };
  }
  if (sk.length !== CryptoSecretKeyBytes) {
    return { ok: false, reason: 'invalid-sk-length' };
  }
  const s1 = new PolyVecL();
  const s2 = new PolyVecK();
  try {
    for (let i = 0; i < L; ++i) {
      polyEtaUnpack(s1.vec[i], sk, SECRET_KEY_VECS_OFFSET + i * PolyETAPackedBytes);
    }
    for (let i = 0; i < K; ++i) {
      polyEtaUnpack(s2.vec[i], sk, SECRET_KEY_VECS_OFFSET + (L + i) * PolyETAPackedBytes);
    }
    if (!secretKeyVecsInRange(s1, s2)) {
      return { ok: false, reason: 'invalid-sk-encoding' };
    }
    return { ok: true };
  } finally {
    zeroizePolyVec(s1);
    zeroizePolyVec(s2);
  }
}

/**
 * Address helpers.
 * @module wallet/common/address
 *
 * Address Format:
 *   - Byte form: `ADDRESS_SIZE`-byte SHAKE-256 hash of (descriptor || public key).
 *   - String form: "Q" prefix followed by `2 × ADDRESS_SIZE` hex
 *     characters. At the canonical 64-byte size this is a 129-character string.
 *   - `addressToString` emits lowercase hex; `toChecksumAddress` emits the
 *     EIP-55-style mixed-case checksummed form. The `Q` prefix is always
 *     uppercase on output; input parsing accepts `Q` or `q`.
 *
 * EIP-55 Checksum (QRL variant):
 *   - Hash: SHAKE-256 of the UTF-8 bytes of the 128-character lowercase hex
 *     (no `Q` prefix), with dkLen = `ADDRESS_SIZE`, giving exactly one nibble
 *     per hex character.
 *   - For each hex character: if it is a letter (`a`-`f`) and the
 *     corresponding nibble of the hash is ≥ 8, uppercase it; otherwise leave
 *     it lowercase.
 *   - `stringToAddress` / `isValidAddress` accept all-lowercase and
 *     all-uppercase hex unchanged (legacy / case-uniform forms). Mixed-case
 *     hex must match the checksum exactly, otherwise the address is
 *     rejected. This mirrors EIP-55 semantics.
 *
 * All helpers operate at the single canonical {@link ADDRESS_SIZE}; addresses
 * of other sizes are rejected. This matches go-qrllib (`AddressSize`) and
 * rust-qrllib (`ADDRESS_SIZE`).
 */


const HEX_LEN = ADDRESS_SIZE * 2;
const HEX_REGEX = /^[0-9a-fA-F]+$/;

/**
 * @param {Uint8Array} bytes
 * @returns {string} lowercase hex, two characters per byte.
 */
function bytesToLowerHex(bytes) {
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

/**
 * Compute the EIP-55-style mixed-case form of a lowercase hex string.
 * Internal helper; assumes `lowerHex` is exactly `HEX_LEN` lowercase hex
 * characters.
 * @param {string} lowerHex
 * @returns {string}
 */
function checksummedHex(lowerHex) {
  const input = new Uint8Array(lowerHex.length);
  for (let i = 0; i < lowerHex.length; i += 1) {
    input[i] = lowerHex.charCodeAt(i);
  }
  const hash = shake256.create({ dkLen: ADDRESS_SIZE }).update(input).digest();
  let out = '';
  for (let i = 0; i < lowerHex.length; i += 1) {
    const ch = lowerHex.charCodeAt(i);
    // letters a..f are 0x61..0x66; digits 0..9 are 0x30..0x39
    if (ch >= 0x61 && ch <= 0x66) {
      const nibble = (i & 1) === 0 ? hash[i >> 1] >> 4 : hash[i >> 1] & 0x0f;
      if (nibble >= 8) {
        out += lowerHex[i].toUpperCase();
        continue;
      }
    }
    out += lowerHex[i];
  }
  return out;
}

/**
 * Convert address bytes to string form (lowercase hex).
 * @param {Uint8Array} addrBytes - Exactly {@link ADDRESS_SIZE} bytes.
 * @returns {string}
 * @throws {Error} If input is not a Uint8Array of exactly ADDRESS_SIZE bytes.
 */
function addressToString(addrBytes) {
  if (!(addrBytes instanceof Uint8Array)) {
    throw new Error('address must be a Uint8Array');
  }
  if (addrBytes.length !== ADDRESS_SIZE) {
    throw new Error(`address must be exactly ${ADDRESS_SIZE} bytes, got ${addrBytes.length}`);
  }
  return `Q${bytesToLowerHex(addrBytes)}`;
}

/**
 * Convert an address (bytes or string) to its EIP-55-style mixed-case
 * checksummed string form. The returned string always uses uppercase `Q`.
 *
 * - Uint8Array input: must be exactly {@link ADDRESS_SIZE} bytes.
 * - String input: parsed via {@link stringToAddress} first, so mixed-case
 *   inputs must already carry a valid checksum (otherwise the call throws).
 *   All-lowercase, all-uppercase, and correctly-checksummed inputs are all
 *   accepted and re-emitted in canonical checksummed form.
 *
 * @param {Uint8Array|string} addr
 * @returns {string} Checksummed address: `Q` + 128 mixed-case hex chars.
 * @throws {Error} If the input is the wrong type, wrong length, contains
 *   invalid hex, or is a mixed-case string with a bad checksum.
 */
function toChecksumAddress(addr) {
  let bytes;
  if (addr instanceof Uint8Array) {
    if (addr.length !== ADDRESS_SIZE) {
      throw new Error(`address must be exactly ${ADDRESS_SIZE} bytes, got ${addr.length}`);
    }
    bytes = addr;
  } else if (typeof addr === 'string') {
    bytes = stringToAddress(addr);
  } else {
    throw new Error('address must be a Uint8Array or string');
  }
  return `Q${checksummedHex(bytesToLowerHex(bytes))}`;
}

/**
 * Convert address string to bytes.
 *
 * The `Q` prefix is case-insensitive. The hex body must be one of:
 *   - all lowercase (case-uniform), OR
 *   - all uppercase (case-uniform), OR
 *   - mixed-case matching the EIP-55-style checksum (see module docs).
 *
 * Mixed-case strings that do not match the checksum are rejected, mirroring
 * Ethereum tooling behavior for EIP-55 addresses.
 *
 * @param {string} addrStr - Address string: 'Q'/'q' followed by exactly
 *   `2 × ADDRESS_SIZE` (= 128) hex characters.
 * @returns {Uint8Array} Decoded ADDRESS_SIZE-byte address.
 * @throws {Error} If address format or checksum is invalid.
 */
function stringToAddress(addrStr) {
  if (typeof addrStr !== 'string') {
    throw new Error('address must be a string');
  }
  const trimmed = addrStr.trim();
  if (!trimmed.startsWith('Q') && !trimmed.startsWith('q')) {
    throw new Error('address must start with Q');
  }
  const hex = trimmed.slice(1);
  if (hex.length !== HEX_LEN) {
    throw new Error(`address must be Q + exactly ${HEX_LEN} hex characters, got ${hex.length}`);
  }
  if (!HEX_REGEX.test(hex)) {
    throw new Error('address contains invalid characters');
  }
  const hexLower = hex.toLowerCase();
  const hexUpper = hex.toUpperCase();
  if (hex !== hexLower && hex !== hexUpper) {
    // Mixed case — must satisfy the EIP-55-style checksum.
    if (hex !== checksummedHex(hexLower)) {
      throw new Error('address has invalid EIP-55 checksum');
    }
  }
  const bytes = new Uint8Array(ADDRESS_SIZE);
  for (let i = 0; i < bytes.length; i += 1) {
    bytes[i] = parseInt(hexLower.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

/**
 * Check if a string is a valid QRL address. Requires exactly `Q`/`q` + `2 ×
 * ADDRESS_SIZE` hex characters. Mixed-case hex must satisfy the EIP-55-style
 * checksum; all-lowercase and all-uppercase forms are accepted unconditionally.
 *
 * This is a permissive check: it accepts un-checksummed (case-uniform) inputs.
 * Use {@link isValidChecksumAddress} to require a properly-checksummed string.
 *
 * @param {string} addrStr - Address string to validate.
 * @returns {boolean} True if the address parses successfully.
 */
function isValidAddress(addrStr) {
  try {
    stringToAddress(addrStr);
    return true;
  } catch {
    return false;
  }
}

/**
 * Strict check: returns true only when `addrStr` exactly matches the
 * canonical checksummed form produced by {@link toChecksumAddress}. This
 * means:
 *   - The `Q` prefix must be uppercase.
 *   - The hex body must match the EIP-55-style mixed-case checksum
 *     character-for-character.
 *
 * All-lowercase or all-uppercase addresses that contain letters return
 * `false` even though they are otherwise valid (use {@link isValidAddress}
 * for the permissive check). Digit-only hex bodies have no checksum
 * information and return `true` when the rest of the format is valid.
 *
 * @param {string} addrStr - Address string to validate.
 * @returns {boolean}
 */
function isValidChecksumAddress(addrStr) {
  if (typeof addrStr !== 'string') return false;
  const trimmed = addrStr.trim();
  if (!trimmed.startsWith('Q')) return false;
  const hex = trimmed.slice(1);
  if (hex.length !== HEX_LEN) return false;
  if (!HEX_REGEX.test(hex)) return false;
  return hex === checksummedHex(hex.toLowerCase());
}

/**
 * Derive an address from a public key and descriptor.
 *
 * A weak ML-DSA-87 public key (too few large t1 coefficients) is rejected
 * here too, as go-qrllib's `GetAddressFromPKAndDescriptor` does via
 * `BytesToPK`. No key made by this library is affected; see SECURITY.md
 * "Public Key Validation".
 *
 * @param {Uint8Array} pk - Public key for the wallet type encoded in the descriptor.
 * @param {Descriptor} descriptor
 * @returns {Uint8Array} {@link ADDRESS_SIZE}-byte address.
 * @throws {Error} If pk is not a Uint8Array of the expected length, or is
 *   a weak key.
 */
function getAddressFromPKAndDescriptor(pk, descriptor) {
  if (!(pk instanceof Uint8Array)) throw new Error('pk must be Uint8Array');

  const walletType = descriptor.type();
  let expectedPKLen;
  switch (walletType) {
    default:
      expectedPKLen = CryptoPublicKeyBytes;
  }
  if (pk.length !== expectedPKLen) {
    throw new Error(`pk must be ${expectedPKLen} bytes for wallet type ${walletType}`);
  }
  // Snapshot so the weak-key check and the hash see the same bytes; a
  // caller's buffer can change between the two (a SharedArrayBuffer view
  // written by another thread).
  const pkBytes = Uint8Array.from(pk);
  // Type and length were checked above, so the only verdict reachable here
  // is 'weak-public-key'.
  const pkCheck = validatePublicKey(pkBytes);
  if (pkCheck.ok === false) {
    throw new Error(`pk is a weak ML-DSA-87 public key (${pkCheck.reason})`);
  }

  const descBytes = descriptor.toBytes();
  const input = new Uint8Array(descBytes.length + pkBytes.length);
  input.set(descBytes, 0);
  input.set(pkBytes, descBytes.length);
  return shake256.create({ dkLen: ADDRESS_SIZE }).update(input).digest();
}

/**
 * Internal helpers for u64.
 * BigUint64Array is too slow as per 2026, so we implement it using
 * Uint32Array.
 * @privateRemarks TODO: re-check {@link https://issues.chromium.org/issues/42212588}
 * @module
 */
// Split a JS number into u32 halves without a BigInt allocation. Exact only for integers
// `0 <= n < 2**53`; callers use it on byte / bit counters, which JS length math caps far below
// that (an ArrayBuffer cannot exceed 2**53 - 1 bytes).
const fromNumH = (n) => (n / 2 ** 32) | 0;
const fromNumL = (n) => n >>> 0;
// Drop-in replacement for `view.setBigUint64(byteOffset, BigInt(n), isLE)` without the per-call
// BigInt allocation. Same `n < 2**53` precondition as `fromNumH`/`fromNumL`.
function setU64FromNum(view, byteOffset, n, isLE) {
    const h = fromNumH(n);
    const l = fromNumL(n);
    view.setUint32(byteOffset, isLE ? l : h, isLE);
    view.setUint32(byteOffset + 4, isLE ? h : l, isLE);
}

/**
 * Internal Merkle-Damgard hash utils.
 * @module
 */
/**
 * Merkle-Damgard hash construction base class.
 * Could be used to create MD5, RIPEMD, SHA1, SHA2.
 * Accepts only byte-aligned `Uint8Array` input, even when the underlying spec describes bit
 * strings with partial-byte tails.
 * @param blockLen - internal block size in bytes
 * @param outputLen - digest size in bytes
 * @param padOffset - trailing length field size in bytes
 * @param isLE - whether length and state words are encoded in little-endian
 * @example
 * Use a concrete subclass to get the shared Merkle-Damgard update/digest flow.
 * ```ts
 * import { _SHA1 } from '@noble/hashes/legacy.js';
 * const hash = new _SHA1();
 * hash.update(new Uint8Array([97, 98, 99]));
 * hash.digest();
 * ```
 */
class HashMD {
    blockLen;
    outputLen;
    canXOF = false;
    padOffset;
    isLE;
    // For partial updates less than block size
    buffer;
    view;
    finished = false;
    length = 0;
    pos = 0;
    destroyed = false;
    constructor(blockLen, outputLen, padOffset, isLE) {
        anumber(blockLen, 'blockLen');
        anumber(outputLen, 'outputLen');
        anumber(padOffset, 'padOffset');
        abool(isLE, 'isLE');
        this.blockLen = blockLen;
        this.outputLen = outputLen;
        this.padOffset = padOffset;
        this.isLE = isLE;
        this.buffer = new Uint8Array(blockLen);
        this.view = createView(this.buffer);
    }
    update(data) {
        aexists(this);
        abytes(data);
        const { view, buffer, blockLen } = this;
        const len = data.length;
        let processed = false;
        for (let pos = 0; pos < len;) {
            const take = Math.min(blockLen - this.pos, len - pos);
            // Fast path only when there is no buffered partial block: `take === blockLen` implies
            // `this.pos === 0`, so we can process full blocks directly from the input view.
            if (take === blockLen) {
                // A lone full block (e.g. HMAC's key pad) is cheaper to copy through the internal buffer
                // than to wrap in a fresh DataView. Wipe the copy: it may be key material. The byteLength
                // check keeps the DataView RangeError for inputs whose `length` overstates their bytes.
                if (len - pos < 2 * blockLen && data.byteLength - pos >= blockLen) {
                    buffer.set(len === blockLen ? data : data.subarray(pos, pos + blockLen));
                    this.process(view, 0);
                    buffer.fill(0);
                    pos += blockLen;
                    processed = true;
                    continue;
                }
                const dataView = createView(data);
                for (; blockLen <= len - pos; pos += blockLen)
                    this.process(dataView, pos);
                processed = true;
                continue;
            }
            // When the whole input is buffered in one go (common for short messages), passing `data`
            // directly avoids allocating a subarray view.
            buffer.set(pos === 0 && take === len ? data : data.subarray(pos, pos + take), this.pos);
            this.pos += take;
            pos += take;
            if (this.pos === blockLen) {
                this.process(view, 0);
                this.pos = 0;
                processed = true;
            }
        }
        this.length += data.length;
        // Shared schedule buffers only pick up input-derived words inside process(); if everything
        // was buffered without processing, there is nothing to zero.
        if (processed)
            this.roundClean();
        return this;
    }
    digestInto(out) {
        aexists(this);
        aoutput(out, this);
        this.finished = true;
        // Padding
        // We can avoid allocation of buffer for padding completely if it
        // was previously not allocated here. But it won't change performance.
        const { buffer, view, blockLen, isLE } = this;
        let { pos } = this;
        // append the bit '1' to the message, then zero-pad the rest of the block
        buffer[pos++] = 0b10000000;
        buffer.fill(0, pos);
        // we have less than padOffset left in buffer, so we cannot put length in
        // current block, need process it and pad again
        if (this.padOffset > blockLen - pos) {
            this.process(view, 0);
            buffer.fill(0);
        }
        // `padOffset` reserves the whole length field. For SHA-384/512 the high 64 bits stay zero from
        // the padding fill above, and JS will overflow before user input can make that half non-zero.
        // So we only need to write the low 64 bits here (`length * 8` only scales the exponent of an
        // integer below 2**53, so the split inside the helper stays exact).
        setU64FromNum(view, blockLen - 8, this.length * 8, isLE);
        this.process(view, 0);
        // The final block above is processed outside update(), so the shared message-schedule
        // buffers (e.g. SHA256_W) would otherwise retain input-derived words after digest().
        this.roundClean();
        const len = this.outputLen;
        // NOTE: we do division by 4 later, which must be fused in single op with modulo by JIT
        const outLen = len / 4;
        const state = this.get();
        // Subclass-misconfiguration invariant: outputLen must be 32-bit aligned and fit the state.
        if (len % 4 || outLen > state.length)
            throw new Error('invalid outputLen');
        // Plain byte stores: a DataView over `out` would be a fresh allocation on every digest.
        for (let i = 0, p = 0; i < outLen; i++, p += 4) {
            const w = state[i];
            if (isLE) {
                out[p] = w;
                out[p + 1] = w >>> 8;
                out[p + 2] = w >>> 16;
                out[p + 3] = w >>> 24;
            }
            else {
                out[p] = w >>> 24;
                out[p + 1] = w >>> 16;
                out[p + 2] = w >>> 8;
                out[p + 3] = w;
            }
        }
    }
    digest() {
        const { buffer, outputLen } = this;
        this.digestInto(buffer);
        // Copy before destroy(): subclasses wipe `buffer` during cleanup, but `digest()` must return
        // fresh bytes to the caller.
        const res = buffer.slice(0, outputLen);
        this.destroy();
        return res;
    }
    _cloneIntoMeta(to) {
        const { buffer, length, finished, destroyed, pos } = this;
        to.destroyed = destroyed;
        to.finished = finished;
        to.length = length;
        to.pos = pos;
        // Only partial-block bytes need copying: when `length % blockLen === 0`, `pos === 0` and
        // later `update()` / `digestInto()` overwrite `to.buffer` from the start before reading it.
        if (pos)
            to.buffer.set(buffer); // Avoid a hot modulo guard.
        return to;
    }
    clone() {
        return this._cloneInto();
    }
}
/**
 * Initial SHA-2 state: fractional parts of square roots of first 16 primes 2..53.
 * Check out `test/misc/sha2-gen-iv.js` for recomputation guide.
 */
/**
 * Derives the first 32 fractional bits of `fn(p)` for the first `out.length` primes `p`, verified
 * against a 32-bit rolling checksum (`31 * h + w`) so a broken root implementation fails fast.
 * @param out - destination typed array to fill
 * @param fn - root function (`Math.sqrt` or `Math.cbrt`)
 * @param check - expected 32-bit signed polynomial checksum over the derived words
 * @returns The filled `out` array.
 * @throws If the derived words fail the integrity checksum. {@link Error}
 * @example
 * ```ts
 * import { _primeRoots } from '@noble/hashes/_md.js';
 * const iv = _primeRoots(new Uint32Array(8), Math.sqrt, -1516613119);
 * ```
 * @internal
 */
function _primeRoots(out, fn, check) {
    let h = 0;
    for (let p = 2, i = 0; i < out.length; p++) {
        let d = 2;
        while (p % d)
            d++;
        if (d === p) {
            const w = ((fn(p) % 1) * 2 ** 32) | 0;
            out[i++] = w;
            h = ((h << 5) - h + w) | 0;
        }
    }
    if (h !== check)
        throw new Error('invalid SHA2 constants');
    return out;
}
/** Initial SHA256 state from RFC 6234 §6.1: the first 32 bits of the fractional parts of the
 * square roots of the first eight prime numbers. Exported as a shared table; callers must treat
 * it as read-only because constructors copy words from it by index. */
const SHA256_IV = /* @__PURE__ */ _primeRoots(
/* @__PURE__ */ new Uint32Array(8), Math.sqrt, -1516613119);

/**
 * SHA2 hash function. A.k.a. sha256, sha384, sha512, sha512_224, sha512_256.
 * SHA256 is the fastest hash implementable in JS, even faster than Blake3.
 * Check out {@link https://www.rfc-editor.org/rfc/rfc4634 | RFC 4634} and
 * {@link https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf | FIPS 180-4}.
 * @module
 */
/**
 * SHA-224 / SHA-256 round constants from RFC 6234 §5.1: the first 32 bits
 * of the cube roots of the first 64 primes (2..311).
 * Derived at import time with a 32-bit integrity checksum (~6,483-ULP margin to nearest boundary).
 */
const SHA256_K = /* @__PURE__ */ _primeRoots(
/* @__PURE__ */ new Int32Array(64), Math.cbrt, -366505483);
/**
 * Reusable 16-word rolling SHA-224 / SHA-256 message schedule (off-heap Int32Array avoids
 * V8 on-heap pointer arithmetic and JSC bit-31 deopts). Shared with the short one-shot path.
 */
const SHA256_W = /* @__PURE__ */ new Int32Array(/* @__PURE__ */ new ArrayBuffer(64));
// Reuse the rolling schedule and chaining state for short one-shot calls. Reentrant calls get
// private scratch; both are wiped after every call, including exceptional exits.
let sha256OneShotBusy = false;
function setBig32(out, pos, word) {
    out[pos] = word >>> 24;
    out[pos + 1] = word >>> 16;
    out[pos + 2] = word >>> 8;
    out[pos + 3] = word;
}
/** Reusable SHA-224 / SHA-256 chaining state for short one-shot calls. */
const SHA256_S = /* @__PURE__ */ new Int32Array(8);
// Shared two-round ring compressor used by both SHA2_32B.process() and the short one-shot path.
// S is the chaining value (updated in place); W is the loaded block and is clobbered. S and W are
// Int32Arrays: JSC deoptimizes Uint32Array loads with bit 31 set.
// This stays outside the lease's try/finally: wrapping the hot loop in a finally region prevents
// V8 from optimizing it.
// BEGIN generated SHA-256 compression
// Generated by test/misc/unrolled-sha2.js from FIPS 180-4. Do not edit by hand.
// prettier-ignore
function sha256Compress(S, W) {
    let A = S[0], B = S[1], C = S[2], D = S[3], E = S[4], F = S[5], G = S[6], H = S[7];
    let T1 = 0, T2 = 0;
    for (let i = 0; i < 64; i += 2) {
        const j = i & 15;
        let w0 = W[j];
        if (i >= 16) {
            const W15 = W[(j + 1) & 15], W2 = W[(j + 14) & 15];
            w0 = (((w0 + (((W15 >>> 7) | (W15 << 25)) ^ ((W15 >>> 18) | (W15 << 14)) ^ (W15 >>> 3))) | 0) + ((W[(j + 9) & 15] + (((W2 >>> 17) | (W2 << 15)) ^ ((W2 >>> 19) | (W2 << 13)) ^ (W2 >>> 10))) | 0)) | 0;
            W[j] = w0;
        }
        T1 = (((((H + SHA256_K[i]) | 0) + w0) | 0) + (G ^ (E & (F ^ G)))) | 0;
        T1 = (T1 + (((E >>> 6) | (E << 26)) ^ ((E >>> 11) | (E << 21)) ^ ((E >>> 25) | (E << 7)))) | 0;
        T2 = ((((A >>> 2) | (A << 30)) ^ ((A >>> 13) | (A << 19)) ^ ((A >>> 22) | (A << 10))) + ((A & B) ^ (C & (A ^ B)))) | 0;
        H = G;
        G = F;
        F = E;
        E = (D + T1) | 0;
        D = C;
        C = B;
        B = A;
        A = (T1 + T2) | 0;
        const j1 = (i + 1) & 15;
        let w1 = W[j1];
        if (i >= 16) {
            const W15 = W[(j1 + 1) & 15], W2 = W[(j1 + 14) & 15];
            w1 = (((w1 + (((W15 >>> 7) | (W15 << 25)) ^ ((W15 >>> 18) | (W15 << 14)) ^ (W15 >>> 3))) | 0) + ((W[(j1 + 9) & 15] + (((W2 >>> 17) | (W2 << 15)) ^ ((W2 >>> 19) | (W2 << 13)) ^ (W2 >>> 10))) | 0)) | 0;
            W[j1] = w1;
        }
        T1 = (((((H + SHA256_K[i + 1]) | 0) + w1) | 0) + (G ^ (E & (F ^ G)))) | 0;
        T1 = (T1 + (((E >>> 6) | (E << 26)) ^ ((E >>> 11) | (E << 21)) ^ ((E >>> 25) | (E << 7)))) | 0;
        T2 = ((((A >>> 2) | (A << 30)) ^ ((A >>> 13) | (A << 19)) ^ ((A >>> 22) | (A << 10))) + ((A & B) ^ (C & (A ^ B)))) | 0;
        H = G;
        G = F;
        F = E;
        E = (D + T1) | 0;
        D = C;
        C = B;
        B = A;
        A = (T1 + T2) | 0;
    }
    S[0] = (A + S[0]) | 0;
    S[1] = (B + S[1]) | 0;
    S[2] = (C + S[2]) | 0;
    S[3] = (D + S[3]) | 0;
    S[4] = (E + S[4]) | 0;
    S[5] = (F + S[5]) | 0;
    S[6] = (G + S[6]) | 0;
    S[7] = (H + S[7]) | 0;
}
// END generated SHA-256 compression
// Messages of 0..55 bytes pad to one block and 56..119 bytes to exactly two. Both geometries go
// through one loop and one compressor: separately spelled-out one- and two-block cores would
// each carry another textual copy of the round function into every sha256 bundle.
// The caller owns and wipes W and S.
function sha256OneShotCore(input, len, IV, outputLen, W, S) {
    // The exported IV tables are mutable for backwards compatibility; read them on every call.
    // Native conversion avoids JSC int32-overflow OSR exits on bit-31 IV words.
    S.set(IV);
    for (let start = 0;; start += 64) {
        // Message bytes inside this block: 0 when the second block holds only padding.
        const blockLen = Math.min(64, Math.max(0, len - start));
        let pos = 0;
        for (; pos + 4 <= blockLen; pos += 4) {
            const offset = start + pos;
            W[pos >>> 2] =
                (input[offset] << 24) |
                    (input[offset + 1] << 16) |
                    (input[offset + 2] << 8) |
                    input[offset + 3];
        }
        // Initialize every remaining padding word, even if a stateful call used W earlier.
        for (let i = pos >>> 2; i < 16; i++)
            W[i] = 0;
        let word = 0;
        let shift = 24;
        for (; pos < blockLen; pos++, shift -= 8)
            word |= input[start + pos] << shift;
        // The 0x80 terminator follows the last message byte: it lands in the block where the message
        // ends, which is the second one only if the message fills the first block completely.
        if (len >= start && blockLen < 64)
            W[pos >>> 2] = word | (0x80 << shift);
        // The 64-bit length needs 8 bytes after the terminator; len <= 119 keeps the high word zero.
        const last = len - start < 56;
        if (last)
            W[15] = len * 8;
        sha256Compress(S, W);
        if (last)
            break;
    }
    const out = new Uint8Array(outputLen);
    for (let pos = 0; pos < outputLen; pos += 4)
        setBig32(out, pos, S[pos >>> 2]);
    return out;
}
function sha256HashOneShot(input, len, IV, outputLen) {
    const shared = !sha256OneShotBusy;
    const W = shared ? SHA256_W : new Int32Array(16);
    const S = shared ? SHA256_S : new Int32Array(8);
    if (shared)
        sha256OneShotBusy = true;
    try {
        return sha256OneShotCore(input, len, IV, outputLen, W, S);
    }
    finally {
        for (let i = 0; i < 16; i++)
            W[i] = 0;
        for (let i = 0; i < 8; i++)
            S[i] = 0;
        if (shared)
            sha256OneShotBusy = false;
    }
}
function sha256Wrap(stateful, IV) {
    const outputLen = stateful.outputLen;
    return _wrapShortHash(stateful, 119, (input, len) => sha256HashOneShot(input, len, IV, outputLen));
}
/** Internal SHA-224 / SHA-256 compression engine from RFC 6234 §6.2. */
class SHA2_32B extends HashMD {
    // Chaining value in one Int32Array(8), updated in place by the shared sha256Compress().
    S;
    constructor(outputLen, IV) {
        super(64, outputLen, 8, false);
        const S = new Int32Array(8);
        S.set(IV);
        this.S = S;
    }
    get() {
        // Live view, not a copy: `digestInto()` only reads `outputLen / 4` words from it, and a copy
        // would leave an unwipeable duplicate of the state behind.
        return this.S;
    }
    _cloneInto(to) {
        (to ||= new this.constructor()).S.set(this.S);
        return this._cloneIntoMeta(to);
    }
    process(view, offset) {
        for (let i = 0; i < 16; i++, offset += 4)
            SHA256_W[i] = view.getInt32(offset, false);
        sha256Compress(this.S, SHA256_W);
    }
    roundClean() {
        for (let i = 0; i < 16; i++)
            SHA256_W[i] = 0;
    }
    destroy() {
        // HashMD callers route post-destroy usability through `destroyed`; zeroizing alone still leaves
        // update()/digest() callable on reused instances.
        this.destroyed = true;
        this.buffer.fill(0);
        for (let i = 0; i < 8; i++)
            this.S[i] = 0;
    }
}
/** Internal SHA-256 hash class grounded in RFC 6234 §6.2. */
class _SHA256 extends SHA2_32B {
    constructor() {
        super(32, SHA256_IV);
    }
}
/**
 * SHA2-256 hash function from RFC 4634. In JS it's the fastest: even faster than Blake3. Some info:
 *
 * - Trying 2^128 hashes would get 50% chance of collision, using birthday attack.
 * - BTC network is doing 2^70 hashes/sec (2^95 hashes/year) as per 2025.
 * - Each sha256 hash is executing 2^18 bit operations.
 * - Good 2024 ASICs can do 200Th/sec with 3500 watts of power, corresponding to 2^36 hashes/joule.
 * @param msg - message bytes to hash
 * @param opts - Reserved hash options.
 * @returns Digest bytes.
 * @example
 * Hash a message with SHA2-256.
 * ```ts
 * sha256(new Uint8Array([97, 98, 99]));
 * ```
 */
const sha256 = /* @__PURE__ */ sha256Wrap(
/* @__PURE__ */ _createHasher(() => new _SHA256(), /* @__PURE__ */ oidNist(0x01)), SHA256_IV);

/**
 * Shared byte/hex utils used across modules.
 * @module utils/bytes
 */


/**
 * Type guard: true when `input` is a Uint8Array (including Buffer).
 * @param {unknown} input
 * @returns {input is Uint8Array}
 */
function isUint8(input) {
  return input instanceof Uint8Array;
}

/**
 * Type guard: true when `input` is a hex-like string.
 * Accepts strings with optional 0x/0X prefix and separators(space, :, _, -).
 * @param {unknown} input
 * @returns {input is string}
 */
function isHexLike(input) {
  if (typeof input !== 'string') return false;
  const s = input.trim().replace(/^0x/i, '');
  return /[0-9a-fA-F]/.test(s) && /^[0-9a-fA-F\s:_-]+$/.test(s);
}

/**
 * Remove surrounding whitespace, an optional 0x/0X prefix, and any grouping
 * separators, leaving hex characters only.
 *
 * The trim must happen before the prefix strip, and mirrors {@link isHexLike}:
 * `/^0x/` is anchored to the start of the string, so on untrimmed input like
 * `'  0x0100...'` it does not fire, the separator pass then deletes only the
 * `x`, and a stray leading `0` is left at the head of the hex body — shifting
 * every following nibble. Accepting a value in `isHexLike` and mangling it in
 * `cleanHex` is the failure this ordering prevents.
 *
 * Only separators are removed. Nothing that carries a nibble value is dropped,
 * so cleaning cannot change the decoded byte sequence.
 *
 * @param {string} hex
 * @returns {string}
 */
function cleanHex(hex) {
  return hex
    .trim()
    .replace(/^0x/i, '')
    .replace(/[^0-9a-fA-F]/g, '');
}

/**
 * Convert various inputs to a fixed-length byte array.
 * Supports hex string(with/without 0x), Uint8Array, Buffer, number[].
 *
 * The `number[]` path requires every element to be an integer in
 * [0, 255]; out-of-range or non-integer elements throw instead of being
 * silently coerced modulo 256 by `Uint8Array.from` (e.g. 256→0, -1→255,
 * 1.5→1 would all corrupt key/descriptor material undetected).
 *
 * @param {string|Uint8Array|Buffer|number[]} input
 * @param {number} expectedLen
 * @param {string} [label='bytes']
 * @returns {Uint8Array}
 */
function toFixedU8(input, expectedLen, label = 'bytes') {
  let bytes;
  if (isUint8(input)) {
    bytes = new Uint8Array(input);
  } else if (isHexLike(input)) {
    bytes = hexToBytes$1(cleanHex(input));
  } else if (Array.isArray(input)) {
    for (let i = 0; i < input.length; i += 1) {
      const v = input[i];
      if (typeof v !== 'number' || !Number.isInteger(v) || v < 0 || v > 255) {
        throw new Error(`${label}: array element at index ${i} must be an integer in [0, 255], got ${String(v)}`);
      }
    }
    bytes = Uint8Array.from(input);
  } else {
    throw new Error(`${label}: unsupported input type; pass hex string or Uint8Array/Buffer`);
  }
  if (bytes.length !== expectedLen) {
    throw new Error(`${label}: expected ${expectedLen} bytes, got ${bytes.length}`);
  }
  return bytes;
}

/**
 * Wallet type enumeration.
 * @module wallet/common/wallettype
 */

/**
 * @readonly
 * @enum {number}
 */
const WalletType = Object.freeze({
  SPHINCSPLUS_256S: 0,
  ML_DSA_87: 1,
});

/**
 * @param {number} t
 * @return {boolean}
 */
function isValidWalletType(t) {
  return t === WalletType.ML_DSA_87;
}

/**
 * 3-byte descriptor for a wallet:
 *  - byte 0: wallet type (e.g. ML_DSA_87)
 *  - bytes 1..2: 2 bytes metadata — **reserved, must be zero**
 *
 * Non-zero metadata is rejected everywhere a descriptor enters the API,
 * matching go-qrllib's `Descriptor.IsValid` (bytes 1–2 must be 0).
 * Without this, one keypair could enroll under many sibling addresses,
 * and a non-zero-metadata wallet would be invalid to go-qrllib/rust-qrllib
 * nodes — i.e. potentially unspendable.
 * @module wallet/common/descriptor
 */


class Descriptor {
  /**
   * @param {Uint8Array|number[]} bytes Must be exactly 3 bytes.
   * @throws {Error} If size is not 3, wallet type is invalid, or the
   *   reserved metadata bytes (1–2) are non-zero.
   */
  constructor(bytes) {
    if (!bytes || bytes.length !== DESCRIPTOR_SIZE) {
      throw new Error(`Descriptor must be ${DESCRIPTOR_SIZE} bytes`);
    }
    /** @private @type {Uint8Array} */
    this.bytes = Uint8Array.from(bytes);
    if (!isValidWalletType(this.bytes[0])) {
      throw new Error('Invalid wallet type in descriptor');
    }
    if (this.bytes[1] !== 0 || this.bytes[2] !== 0) {
      throw new Error('Descriptor metadata bytes are reserved and must be zero');
    }
  }

  /**
   * @returns {number}
   */
  type() {
    return this.bytes[0] >>> 0;
  }

  /**
   * Copy of internal bytes.
   * @returns {Uint8Array}
   */
  toBytes() {
    return this.bytes.slice();
  }

  /**
   * Constructor: accepts hex string / Uint8Array / Buffer / number[].
   * @param {string|Uint8Array|Buffer|number[]} input
   * @returns {Descriptor}
   */
  static from(input) {
    return new Descriptor(toFixedU8(input, DESCRIPTOR_SIZE, 'Descriptor'));
  }
}

/**
 * Build descriptor bytes from parts.
 * @param {number} walletType byte.
 * @param {[number, number]} [metadata=[0,0]] Two metadata bytes — reserved,
 *   must both be zero (the parameter is kept for API compatibility).
 * @returns {Uint8Array} 3 bytes.
 * @throws {Error} If the wallet type is invalid or metadata is non-zero.
 */
function getDescriptorBytes(walletType, metadata = [0, 0]) {
  if (!isValidWalletType(walletType)) {
    throw new Error('Invalid wallet type in descriptor');
  }
  const m0 = metadata?.[0] ?? 0;
  const m1 = metadata?.[1] ?? 0;
  if (m0 !== 0 || m1 !== 0) {
    throw new Error('Descriptor metadata bytes are reserved and must be zero');
  }
  const out = new Uint8Array(DESCRIPTOR_SIZE);
  out[0] = walletType >>> 0;
  out[1] = 0;
  out[2] = 0;
  return out;
}

/**
 * Seed(48 bytes) and ExtendedSeed(51 bytes) with constructors.
 * @module wallet/common/seed
 */


class Seed {
  /**
   * @param {Uint8Array} bytes Exactly 48 bytes.
   * @throws {Error} If size mismatch.
   */
  constructor(bytes) {
    if (!bytes || bytes.length !== SEED_SIZE) {
      throw new Error(`Seed must be ${SEED_SIZE} bytes`);
    }
    this.bytes = Uint8Array.from(bytes);
    // Hide raw seed bytes from Object.keys / JSON.stringify / spread /
    // default util.inspect — defense-in-depth against accidental leakage.
    Object.defineProperty(this, 'bytes', { enumerable: false });
  }

  /** @returns {Uint8Array} */
  hashSHA256() {
    return Uint8Array.from(sha256(this.bytes));
  }

  /**
   * Copy of internal seed bytes.
   * @returns {Uint8Array}
   */
  toBytes() {
    return this.bytes.slice();
  }

  /**
   * Best-effort zeroize internal seed bytes.
   */
  zeroize() {
    this.bytes.fill(0);
  }

  /**
   * Redacted JSON shape used by `JSON.stringify`. Raw seed bytes are
   * never serialized; callers must explicitly call `toBytes()`.
   * @returns {{type: string, redacted: true}}
   */
  toJSON() {
    return { type: 'Seed', redacted: true };
  }

  /** @returns {string} */
  [Symbol.for('nodejs.util.inspect.custom')]() {
    return 'Seed { <redacted> }';
  }

  /**
   * Constructor: accepts hex string / Uint8Array / Buffer / number[].
   * @param {string|Uint8Array|Buffer|number[]} input
   * @returns {Seed}
   */
  static from(input) {
    return new Seed(toFixedU8(input, SEED_SIZE, 'Seed'));
  }
}

class ExtendedSeed {
  /**
   * Layout: [3 bytes descriptor] || [48 bytes seed].
   * @param {Uint8Array} bytes Exactly 51 bytes.
   * @throws {Error} If size mismatch, invalid wallet type, or non-zero
   *   reserved descriptor metadata bytes (1–2) — matching go-qrllib
   *   descriptor validation.
   */
  constructor(bytes) {
    if (!bytes || bytes.length !== EXTENDED_SEED_SIZE) {
      throw new Error(`ExtendedSeed must be ${EXTENDED_SEED_SIZE} bytes`);
    }
    /** @private @type {Uint8Array} */
    this.bytes = Uint8Array.from(bytes);
    if (!isValidWalletType(this.bytes[0])) {
      throw new Error('Invalid wallet type in descriptor');
    }
    if (this.bytes[1] !== 0 || this.bytes[2] !== 0) {
      throw new Error('Descriptor metadata bytes are reserved and must be zero');
    }
    // Hide raw extended-seed bytes from Object.keys / JSON.stringify /
    // spread / default util.inspect.
    Object.defineProperty(this, 'bytes', { enumerable: false });
  }

  /**
   * @returns {Descriptor}
   */
  getDescriptor() {
    return new Descriptor(this.getDescriptorBytes());
  }

  /**
   * @returns {Uint8Array} Descriptor(3 bytes).
   */
  getDescriptorBytes() {
    return this.bytes.slice(0, DESCRIPTOR_SIZE);
  }

  /**
   * @returns {Uint8Array} Seed bytes(48 bytes).
   */
  getSeedBytes() {
    return this.bytes.slice(DESCRIPTOR_SIZE);
  }

  /**
   * @returns {Seed}
   */
  getSeed() {
    return new Seed(this.getSeedBytes());
  }

  /**
   * Copy of internal seed bytes.
   * @returns {Uint8Array}
   */
  toBytes() {
    return this.bytes.slice();
  }

  /**
   * Build from components.
   * @param {Descriptor} desc
   * @param {Seed} seed
   * @returns {ExtendedSeed}
   */
  static newExtendedSeed(desc, seed) {
    const out = new Uint8Array(EXTENDED_SEED_SIZE);
    out.set(desc.toBytes(), 0);
    out.set(seed.toBytes(), DESCRIPTOR_SIZE);
    try {
      return new ExtendedSeed(out);
    } finally {
      out.fill(0);
    }
  }

  /**
   * Constructor: accepts hex string / Uint8Array / Buffer / number[].
   * @param {string|Uint8Array|Buffer|number[]} input
   * @returns {ExtendedSeed}
   */
  static from(input) {
    return new ExtendedSeed(toFixedU8(input, EXTENDED_SEED_SIZE, 'ExtendedSeed'));
  }

  /**
   * Best-effort zeroize internal extended seed bytes.
   */
  zeroize() {
    this.bytes.fill(0);
  }

  /**
   * Redacted JSON shape used by `JSON.stringify`. Raw bytes are never
   * serialized; callers must explicitly call `toBytes()`.
   * @returns {{type: string, redacted: true}}
   */
  toJSON() {
    return { type: 'ExtendedSeed', redacted: true };
  }

  /** @returns {string} */
  [Symbol.for('nodejs.util.inspect.custom')]() {
    return 'ExtendedSeed { <redacted> }';
  }
}

/**
 * Domain-separated signing-context construction.
 *
 * Wallet-level sign/verify bind every signature to its descriptor via a
 * fixed 8-byte context:
 *
 *   "ZOND" || SIGNING_CONTEXT_VERSION || descriptor  (4 + 1 + 3 = 8 bytes)
 *
 * ML-DSA-87 passes this as the FIPS 204 ctx parameter; SPHINCS+-256s
 * (if added later) prepends it to the message. Callers do not usually
 * need to construct the context themselves — wallet helpers do it
 * internally — but the helper is exported for parity with go-qrllib
 * and rust-qrllib and for advanced callers who sign outside the Wallet
 * class.
 *
 * Bumping SIGNING_CONTEXT_VERSION is a hard break of the signature wire
 * format: all signatures produced under a new version will fail to
 * verify under the old one. A version bump must coincide with a
 * coordinated consensus / library activation.
 *
 * @module wallet/common/context
 */


/** @type {number} Current signing-context format version. */
const SIGNING_CONTEXT_VERSION = 0x01;

/** @type {Uint8Array} Application-domain tag embedded in every context. */
const SIGNING_CONTEXT_PREFIX = new Uint8Array([0x5a, 0x4f, 0x4e, 0x44]); // "ZOND"

/** @type {number} Fixed on-wire length of a signing context (8 bytes). */
const SIGNING_CONTEXT_SIZE = SIGNING_CONTEXT_PREFIX.length + 1 + DESCRIPTOR_SIZE;

/**
 * Build the domain-separated bytes that bind a signature to its
 * descriptor: `"ZOND" || SIGNING_CONTEXT_VERSION || descriptor` (8 bytes).
 *
 * @param {Descriptor} descriptor
 * @returns {Uint8Array} exactly {@link SIGNING_CONTEXT_SIZE} bytes.
 * @throws {Error} if descriptor is not a Descriptor instance.
 */
function signingContext(descriptor) {
  if (!(descriptor instanceof Descriptor)) {
    throw new Error('descriptor must be a Descriptor instance');
  }
  const out = new Uint8Array(SIGNING_CONTEXT_SIZE);
  out.set(SIGNING_CONTEXT_PREFIX, 0);
  out[SIGNING_CONTEXT_PREFIX.length] = SIGNING_CONTEXT_VERSION;
  out.set(descriptor.toBytes(), SIGNING_CONTEXT_PREFIX.length + 1);
  return out;
}

/**
 * ML-DSA-87-specific descriptor helpers.
 * @module /wallet/ml_dsa_87/descriptor
 */


/**
 * New ML-DSA-87 descriptor with optional 2-byte metadata.
 * @param {[number, number]} [metadata=[0,0]]
 * @returns {Descriptor}
 */
function newMLDSA87Descriptor(metadata = [0, 0]) {
  return new Descriptor(getDescriptorBytes(WalletType.ML_DSA_87, metadata));
}

/**
 * Secure random number generation for browser and Node.js environments.
 * Requires Web Crypto API (globalThis.crypto.getRandomValues).
 * @module utils/random
 */

const MAX_BYTES = 65536;

function getWebCrypto() {
  if (typeof globalThis === 'object' && globalThis.crypto) return globalThis.crypto;
  return null;
}

/**
 * Generate cryptographically secure random bytes.
 *
 * Uses Web Crypto API (getRandomValues) exclusively.
 * Throws if Web Crypto API is unavailable.
 *
 * @param {number} size - Number of random bytes to generate
 * @returns {Uint8Array} Random bytes
 * @throws {RangeError} If size is invalid or too large
 * @throws {Error} If no secure random source is available or RNG output is suspect
 */
function randomBytes(size) {
  if (!Number.isSafeInteger(size) || size < 0) {
    throw new RangeError('size must be a non-negative integer');
  }

  const cryptoObj = getWebCrypto();
  if (cryptoObj && typeof cryptoObj.getRandomValues === 'function') {
    const out = new Uint8Array(size);
    for (let i = 0; i < size; i += MAX_BYTES) {
      cryptoObj.getRandomValues(out.subarray(i, Math.min(size, i + MAX_BYTES)));
    }
    {
      let acc = 0;
      for (let i = 0; i < size; i++) acc |= out[i];
      if (acc === 0) throw new Error('getRandomValues returned all zeros');
    }
    return out;
  }

  throw new Error('Secure random number generation is not supported by this environment');
}

/**
 * Mnemonic word list used by encoding/decoding utilities.
 * @module qrl/wordlist
 */

/**
 * Ordered list of mnemonic words.
 * @readonly
 * @type {string[]}
 */
const WordList = [
  'aback',
  'abbey',
  'abbot',
  'abide',
  'ablaze',
  'able',
  'aboard',
  'abode',
  'abort',
  'abound',
  'about',
  'above',
  'abra',
  'abroad',
  'abrupt',
  'absent',
  'absorb',
  'absurd',
  'accent',
  'accept',
  'access',
  'accord',
  'accuse',
  'ace',
  'ache',
  'aching',
  'acid',
  'acidic',
  'acorn',
  'acre',
  'across',
  'act',
  'action',
  'active',
  'actor',
  'actual',
  'acute',
  'adam',
  'adapt',
  'add',
  'added',
  'adept',
  'adhere',
  'adjust',
  'admire',
  'admit',
  'adobe',
  'adopt',
  'adrift',
  'adverb',
  'advert',
  'aedes',
  'aerial',
  'afar',
  'affair',
  'affect',
  'afford',
  'afghan',
  'afield',
  'afloat',
  'afraid',
  'afresh',
  'after',
  'again',
  'age',
  'agency',
  'agenda',
  'agent',
  'aghast',
  'agile',
  'ago',
  'agony',
  'agree',
  'agreed',
  'aha',
  'ahead',
  'aid',
  'aide',
  'aim',
  'air',
  'airman',
  'airy',
  'akin',
  'alarm',
  'alaska',
  'albeit',
  'album',
  'alert',
  'alibi',
  'alice',
  'alien',
  'alight',
  'align',
  'alike',
  'alive',
  'alkali',
  'all',
  'allars',
  'allay',
  'alley',
  'allied',
  'allot',
  'allow',
  'alloy',
  'ally',
  'almond',
  'almost',
  'aloft',
  'alone',
  'along',
  'aloof',
  'aloud',
  'alpha',
  'alpine',
  'also',
  'altar',
  'alter',
  'always',
  'amaze',
  'amazon',
  'amber',
  'ambush',
  'amen',
  'amend',
  'amid',
  'amidst',
  'amiss',
  'among',
  'amount',
  'ample',
  'amuse',
  'anchor',
  'and',
  'andrew',
  'anew',
  'angel',
  'anger',
  'angle',
  'anglo',
  'angola',
  'animal',
  'ankle',
  'annoy',
  'annual',
  'answer',
  'anthem',
  'anti',
  'antony',
  'anubis',
  'any',
  'anyhow',
  'anyway',
  'apart',
  'apathy',
  'apex',
  'apiece',
  'appeal',
  'appear',
  'apple',
  'apply',
  'april',
  'apron',
  'arcade',
  'arcane',
  'arch',
  'arctic',
  'ardent',
  'are',
  'area',
  'argue',
  'arid',
  'arise',
  'arm',
  'armful',
  'armpit',
  'army',
  'aroma',
  'around',
  'arouse',
  'array',
  'arrest',
  'arrive',
  'arrow',
  'arson',
  'art',
  'artery',
  'artful',
  'artist',
  'ascent',
  'ashen',
  'ashore',
  'aside',
  'ask',
  'asleep',
  'aspect',
  'assay',
  'assent',
  'assert',
  'assess',
  'asset',
  'assign',
  'assist',
  'assume',
  'assure',
  'asthma',
  'astute',
  'asylum',
  'ate',
  'athens',
  'atlas',
  'atom',
  'atomic',
  'atop',
  'attach',
  'attain',
  'attend',
  'attic',
  'auburn',
  'audio',
  'audit',
  'augite',
  'august',
  'aunt',
  'auntie',
  'aura',
  'austin',
  'auteur',
  'author',
  'auto',
  'autumn',
  'avail',
  'avenge',
  'avenue',
  'avert',
  'avid',
  'avoid',
  'await',
  'awake',
  'awaken',
  'award',
  'aware',
  'awash',
  'away',
  'awful',
  'awhile',
  'axes',
  'axiom',
  'axis',
  'axle',
  'aye',
  'baby',
  'bach',
  'back',
  'backup',
  'bacon',
  'bad',
  'badge',
  'badly',
  'bag',
  'baggy',
  'bail',
  'bait',
  'bake',
  'baker',
  'bakery',
  'bald',
  'ball',
  'ballad',
  'ballet',
  'ballot',
  'baltic',
  'bamboo',
  'ban',
  'banal',
  'banana',
  'band',
  'banjo',
  'bank',
  'bar',
  'barber',
  'bare',
  'barely',
  'barge',
  'baric',
  'bark',
  'barley',
  'barn',
  'baron',
  'barrel',
  'barren',
  'basalt',
  'base',
  'basic',
  'basil',
  'basin',
  'basis',
  'basket',
  'basque',
  'bass',
  'bat',
  'batch',
  'bath',
  'bathe',
  'baton',
  'battle',
  'bay',
  'beach',
  'beacon',
  'beak',
  'beam',
  'bean',
  'bear',
  'beard',
  'beat',
  'beauty',
  'become',
  'bed',
  'beech',
  'beef',
  'beefy',
  'beep',
  'beer',
  'beet',
  'beetle',
  'before',
  'beggar',
  'begin',
  'behalf',
  'behave',
  'behind',
  'beige',
  'being',
  'belfry',
  'belief',
  'bell',
  'belly',
  'belong',
  'below',
  'belt',
  'bench',
  'bend',
  'bended',
  'benign',
  'bent',
  'berlin',
  'berry',
  'berth',
  'beset',
  'beside',
  'best',
  'bestow',
  'bet',
  'beta',
  'betray',
  'better',
  'betty',
  'beware',
  'beyond',
  'bias',
  'biceps',
  'bicker',
  'bid',
  'big',
  'bike',
  'bile',
  'bill',
  'binary',
  'bind',
  'biopsy',
  'birch',
  'bird',
  'birdie',
  'birth',
  'bishop',
  'bit',
  'bite',
  'bitter',
  'blade',
  'blame',
  'bland',
  'blaser',
  'blast',
  'blaze',
  'bleak',
  'blend',
  'bless',
  'blew',
  'blink',
  'blip',
  'bliss',
  'blitz',
  'block',
  'blond',
  'blood',
  'bloom',
  'blot',
  'blouse',
  'blue',
  'bluff',
  'blunt',
  'blur',
  'blush',
  'boar',
  'board',
  'boast',
  'boat',
  'bocage',
  'bodily',
  'body',
  'bogus',
  'boil',
  'bold',
  'bolt',
  'bombay',
  'bond',
  'bone',
  'bonn',
  'bonnet',
  'bonus',
  'bony',
  'book',
  'boost',
  'boot',
  'booth',
  'booze',
  'bop',
  'border',
  'bore',
  'borrow',
  'bosom',
  'boss',
  'boston',
  'both',
  'bother',
  'bottle',
  'bottom',
  'bought',
  'bounce',
  'bound',
  'bounty',
  'bout',
  'bovine',
  'bow',
  'bowel',
  'bowl',
  'box',
  'boy',
  'boyish',
  'brace',
  'brain',
  'brainy',
  'brake',
  'bran',
  'branch',
  'brand',
  'brandy',
  'brass',
  'brave',
  'bravo',
  'brazil',
  'breach',
  'bread',
  'break',
  'breath',
  'bred',
  'breed',
  'breeze',
  'brew',
  'brick',
  'bride',
  'bridge',
  'brief',
  'bright',
  'brim',
  'brine',
  'bring',
  'brink',
  'brisk',
  'briton',
  'broad',
  'broke',
  'broken',
  'bronze',
  'brook',
  'broom',
  'brown',
  'bruise',
  'brush',
  'brutal',
  'brute',
  'bubble',
  'buck',
  'bucket',
  'buckle',
  'buddha',
  'budget',
  'buen',
  'buffet',
  'buggy',
  'build',
  'bulb',
  'bulge',
  'bulk',
  'bulky',
  'bull',
  'bullet',
  'bully',
  'bump',
  'bumpy',
  'bunch',
  'bundle',
  'bunk',
  'bunny',
  'burden',
  'bureau',
  'burial',
  'burly',
  'burma',
  'burned',
  'burnt',
  'burrow',
  'burst',
  'bury',
  'bus',
  'bush',
  'bust',
  'bustle',
  'busy',
  'but',
  'butler',
  'butter',
  'button',
  'buy',
  'buyer',
  'buzz',
  'bye',
  'byte',
  'byways',
  'cab',
  'cabin',
  'cable',
  'cache',
  'cactus',
  'caesar',
  'cage',
  'cagey',
  'cahot',
  'cain',
  'cairo',
  'cake',
  'cakile',
  'calf',
  'call',
  'caller',
  'calm',
  'calmly',
  'came',
  'camel',
  'camera',
  'camp',
  'campus',
  'can',
  'canada',
  'canary',
  'cancel',
  'candid',
  'candle',
  'candy',
  'cane',
  'canine',
  'canna',
  'canoe',
  'canopy',
  'canvas',
  'canyon',
  'cap',
  'cape',
  'car',
  'carbon',
  'card',
  'care',
  'career',
  'caress',
  'cargo',
  'carl',
  'carnal',
  'carol',
  'carp',
  'carpet',
  'carrot',
  'carry',
  'cart',
  'cartel',
  'case',
  'cash',
  'cask',
  'cast',
  'castle',
  'casual',
  'cat',
  'catch',
  'cater',
  'cattle',
  'caught',
  'causal',
  'cause',
  'cave',
  'cease',
  'celery',
  'cell',
  'cellar',
  'celtic',
  'cement',
  'censor',
  'census',
  'cereal',
  'cervix',
  'chain',
  'chair',
  'chalet',
  'chalk',
  'chalky',
  'champ',
  'chance',
  'change',
  'chant',
  'chaos',
  'chap',
  'chapel',
  'charge',
  'charm',
  'chart',
  'chase',
  'chat',
  'cheap',
  'cheat',
  'check',
  'cheek',
  'cheeky',
  'cheer',
  'cheery',
  'cheese',
  'chef',
  'cherry',
  'chess',
  'chest',
  'chew',
  'chic',
  'chick',
  'chief',
  'child',
  'chile',
  'chill',
  'chilly',
  'china',
  'chip',
  'choice',
  'choir',
  'choose',
  'chop',
  'choppy',
  'chord',
  'chorus',
  'chose',
  'chosen',
  'choux',
  'chrome',
  'chunk',
  'chunky',
  'cider',
  'cigar',
  'cinema',
  'circa',
  'circle',
  'circus',
  'cite',
  'city',
  'civic',
  'civil',
  'clad',
  'claim',
  'clammy',
  'clan',
  'clap',
  'clash',
  'clasp',
  'class',
  'clause',
  'claw',
  'clay',
  'clean',
  'clear',
  'clergy',
  'clerk',
  'clever',
  'click',
  'client',
  'cliff',
  'climax',
  'climb',
  'clinch',
  'cling',
  'clinic',
  'clip',
  'cloak',
  'clock',
  'clone',
  'close',
  'closer',
  'closet',
  'cloth',
  'cloud',
  'cloudy',
  'clout',
  'clown',
  'club',
  'clue',
  'clumsy',
  'clung',
  'clutch',
  'coach',
  'coal',
  'coast',
  'coat',
  'coax',
  'cobalt',
  'cobble',
  'cobra',
  'coca',
  'cocoa',
  'code',
  'coffee',
  'coffin',
  'cohort',
  'coil',
  'coin',
  'coke',
  'cold',
  'collar',
  'colon',
  'colony',
  'colt',
  'column',
  'comb',
  'combat',
  'come',
  'comedy',
  'comes',
  'comic',
  'commit',
  'common',
  'compel',
  'comply',
  'concur',
  'cone',
  'confer',
  'congo',
  'consul',
  'convex',
  'convey',
  'convoy',
  'cook',
  'cool',
  'cope',
  'copper',
  'copy',
  'coral',
  'cord',
  'core',
  'cork',
  'corn',
  'corner',
  'corps',
  'corpse',
  'corpus',
  'cortex',
  'cosmic',
  'cosmos',
  'cost',
  'costia',
  'costly',
  'cosy',
  'cotton',
  'couch',
  'cough',
  'could',
  'count',
  'county',
  'coup',
  'couple',
  'coupon',
  'course',
  'court',
  'cousin',
  'cove',
  'cover',
  'covert',
  'cow',
  'coward',
  'cowboy',
  'crab',
  'cradle',
  'craft',
  'crafty',
  'crag',
  'crane',
  'crate',
  'crater',
  'crawl',
  'crazy',
  'creak',
  'cream',
  'create',
  'credit',
  'creed',
  'creek',
  'creep',
  'creepy',
  'creole',
  'crept',
  'crest',
  'crew',
  'cried',
  'crisis',
  'crisp',
  'critic',
  'croft',
  'crook',
  'crop',
  'cross',
  'crow',
  'crowd',
  'crown',
  'crude',
  'cruel',
  'cruise',
  'crunch',
  'crush',
  'crust',
  'crux',
  'cry',
  'crypt',
  'cuba',
  'cube',
  'cubic',
  'cuckoo',
  'cuff',
  'cult',
  'cup',
  'curb',
  'cure',
  'curfew',
  'curl',
  'curlew',
  'curry',
  'curse',
  'cursor',
  'curve',
  'custom',
  'cut',
  'cute',
  'cycle',
  'cyclic',
  'cynic',
  'cyprus',
  'czech',
  'dad',
  'daddy',
  'dagger',
  'daily',
  'dairy',
  'daisy',
  'dale',
  'dallas',
  'damage',
  'damp',
  'dampen',
  'dance',
  'danger',
  'daniel',
  'danish',
  'dare',
  'dark',
  'darken',
  'darwin',
  'dash',
  'data',
  'date',
  'david',
  'dawn',
  'day',
  'deadly',
  'deaf',
  'deal',
  'dealer',
  'dean',
  'dear',
  'debar',
  'debate',
  'debit',
  'debris',
  'debt',
  'debtor',
  'decade',
  'decay',
  'decent',
  'decide',
  'deck',
  'decor',
  'decree',
  'deduce',
  'deed',
  'deep',
  'deeply',
  'deer',
  'defeat',
  'defect',
  'defend',
  'defer',
  'define',
  'defy',
  'degree',
  'deity',
  'delay',
  'delete',
  'delhi',
  'delphi',
  'delta',
  'demand',
  'demise',
  'demo',
  'demure',
  'denial',
  'denote',
  'dense',
  'dental',
  'deny',
  'depart',
  'depend',
  'depict',
  'deploy',
  'depot',
  'depth',
  'deputy',
  'derby',
  'derive',
  'desert',
  'design',
  'desist',
  'desk',
  'detail',
  'detect',
  'deter',
  'detest',
  'detour',
  'device',
  'devise',
  'devoid',
  'devote',
  'devour',
  'dial',
  'diana',
  'diary',
  'dice',
  'dictum',
  'did',
  'diesel',
  'diet',
  'differ',
  'digest',
  'digit',
  'dine',
  'dinghy',
  'dingus',
  'dinner',
  'diode',
  'dire',
  'direct',
  'dirt',
  'disc',
  'disco',
  'dish',
  'disk',
  'dismal',
  'dispel',
  'ditch',
  'divert',
  'divide',
  'divine',
  'dizzy',
  'docile',
  'dock',
  'doctor',
  'dog',
  'dogger',
  'dogma',
  'dole',
  'doll',
  'dollar',
  'dolly',
  'domain',
  'dome',
  'domino',
  'donate',
  'done',
  'donkey',
  'donor',
  'door',
  'dorsal',
  'dose',
  'dote',
  'double',
  'doubt',
  'dough',
  'dour',
  'dove',
  'dower',
  'down',
  'dozen',
  'draft',
  'drag',
  'dragon',
  'drain',
  'drama',
  'drank',
  'draper',
  'draw',
  'drawer',
  'dread',
  'dream',
  'dreamy',
  'dreary',
  'dress',
  'drew',
  'dried',
  'drift',
  'drill',
  'drink',
  'drip',
  'drive',
  'driver',
  'drool',
  'drop',
  'drove',
  'drown',
  'drum',
  'dry',
  'dual',
  'dublin',
  'duck',
  'duct',
  'due',
  'duel',
  'duet',
  'duke',
  'dull',
  'duly',
  'dummy',
  'dump',
  'dune',
  'dung',
  'duress',
  'during',
  'dusk',
  'dust',
  'dusty',
  'dutch',
  'duty',
  'dwarf',
  'dwell',
  'dyer',
  'dying',
  'dynamo',
  'each',
  'eager',
  'eagle',
  'ear',
  'earl',
  'early',
  'earn',
  'earth',
  'ease',
  'easel',
  'easily',
  'east',
  'easter',
  'easy',
  'eat',
  'eaten',
  'eater',
  'echo',
  'eddy',
  'eden',
  'edge',
  'edible',
  'edict',
  'edit',
  'editor',
  'edward',
  'eerie',
  'eerily',
  'effect',
  'effort',
  'egg',
  'ego',
  'egypt',
  'eight',
  'eighth',
  'eighty',
  'either',
  'elbow',
  'elder',
  'eldest',
  'elect',
  'eleven',
  'elicit',
  'elite',
  'eloge',
  'else',
  'elude',
  'elves',
  'embark',
  'emblem',
  'embryo',
  'emerge',
  'emit',
  'empire',
  'employ',
  'empty',
  'enable',
  'enamel',
  'end',
  'endure',
  'energy',
  'engage',
  'engine',
  'enjoy',
  'enlist',
  'enough',
  'ensure',
  'entail',
  'enter',
  'entire',
  'entre',
  'entry',
  'envoy',
  'envy',
  'enzyme',
  'epic',
  'epoch',
  'equal',
  'equate',
  'equip',
  'equity',
  'era',
  'erase',
  'eric',
  'erode',
  'erotic',
  'errant',
  'error',
  'escape',
  'essay',
  'essex',
  'estate',
  'esteem',
  'ethic',
  'etoile',
  'eundo',
  'europe',
  'evade',
  'eve',
  'even',
  'event',
  'ever',
  'every',
  'evict',
  'evil',
  'evoke',
  'evolve',
  'exact',
  'exam',
  'exceed',
  'excel',
  'except',
  'excess',
  'excise',
  'excite',
  'excuse',
  'exempt',
  'exert',
  'exile',
  'exist',
  'exit',
  'exodus',
  'exotic',
  'expand',
  'expect',
  'expert',
  'expire',
  'export',
  'expose',
  'extend',
  'extra',
  'exulat',
  'eye',
  'eyed',
  'fabric',
  'face',
  'facer',
  'facial',
  'fact',
  'factor',
  'fade',
  'fail',
  'faint',
  'fair',
  'fairly',
  'fake',
  'falcon',
  'fall',
  'false',
  'falter',
  'fame',
  'family',
  'famine',
  'famous',
  'fan',
  'fancy',
  'far',
  'farce',
  'fare',
  'farm',
  'farmer',
  'fast',
  'fasten',
  'faster',
  'fatal',
  'fate',
  'father',
  'fatty',
  'fault',
  'faulty',
  'fauna',
  'feast',
  'feat',
  'fed',
  'fee',
  'feeble',
  'feed',
  'feel',
  'feels',
  'feet',
  'fell',
  'fellow',
  'felt',
  'female',
  'femur',
  'fence',
  'fend',
  'ferry',
  'fetal',
  'fetch',
  'feudal',
  'fever',
  'few',
  'fewer',
  'fiance',
  'fiasco',
  'fiddle',
  'field',
  'fiend',
  'fierce',
  'fiery',
  'fifth',
  'fifty',
  'fig',
  'figure',
  'file',
  'fill',
  'filled',
  'filler',
  'film',
  'filter',
  'filth',
  'filthy',
  'final',
  'finale',
  'find',
  'fine',
  'finish',
  'finite',
  'firm',
  'firmly',
  'first',
  'fiscal',
  'fish',
  'fisher',
  'fit',
  'fitful',
  'five',
  'fix',
  'flag',
  'flair',
  'flak',
  'flame',
  'flank',
  'flare',
  'flash',
  'flask',
  'flat',
  'flaw',
  'fled',
  'flee',
  'fleece',
  'fleet',
  'flesh',
  'fleshy',
  'flew',
  'flick',
  'flight',
  'flimsy',
  'flint',
  'flirt',
  'float',
  'flock',
  'floe',
  'flood',
  'floor',
  'floppy',
  'flora',
  'floral',
  'flour',
  'flow',
  'flower',
  'fluent',
  'fluffy',
  'fluid',
  'flung',
  'flurry',
  'flush',
  'flute',
  'flux',
  'fly',
  'flyer',
  'foal',
  'foam',
  'foamy',
  'focal',
  'focus',
  'fog',
  'foil',
  'foin',
  'fold',
  'folk',
  'follow',
  'folly',
  'fond',
  'fondly',
  'font',
  'food',
  'fool',
  'foot',
  'for',
  'forbid',
  'force',
  'ford',
  'forest',
  'forge',
  'forget',
  'fork',
  'form',
  'formal',
  'format',
  'former',
  'fort',
  'forth',
  'forty',
  'forum',
  'fossil',
  'foster',
  'foul',
  'found',
  'four',
  'fourth',
  'fox',
  'foyer',
  'frail',
  'frame',
  'franc',
  'france',
  'frank',
  'free',
  'freed',
  'freely',
  'freer',
  'freeze',
  'french',
  'frenzy',
  'fresh',
  'friar',
  'friday',
  'fridge',
  'fried',
  'friend',
  'fright',
  'fringe',
  'frock',
  'frog',
  'from',
  'front',
  'frost',
  'frosty',
  'frown',
  'frozen',
  'frugal',
  'fruit',
  'fruity',
  'fudge',
  'fuel',
  'fulfil',
  'full',
  'fully',
  'fun',
  'fund',
  'funny',
  'fur',
  'furry',
  'fury',
  'fuse',
  'fusion',
  'fuss',
  'fussy',
  'futile',
  'future',
  'fuzzy',
  'gadget',
  'gag',
  'gain',
  'gala',
  'galaxy',
  'gale',
  'gall',
  'galley',
  'gallon',
  'gallop',
  'gamble',
  'game',
  'gamma',
  'gandhi',
  'gap',
  'garage',
  'garden',
  'garlic',
  'gas',
  'gasp',
  'gate',
  'gather',
  'gaucho',
  'gauge',
  'gaul',
  'gaunt',
  'gave',
  'gaze',
  'gear',
  'geese',
  'gemini',
  'gender',
  'gene',
  'geneva',
  'genial',
  'genius',
  'genre',
  'gentle',
  'gently',
  'gentry',
  'genus',
  'george',
  'get',
  'ghetto',
  'ghost',
  'giant',
  'gift',
  'giggle',
  'gill',
  'gilt',
  'ginger',
  'girl',
  'give',
  'given',
  'glad',
  'glade',
  'glance',
  'gland',
  'glare',
  'glass',
  'glassy',
  'gleam',
  'glee',
  'glib',
  'glide',
  'global',
  'globe',
  'gloom',
  'gloomy',
  'gloria',
  'glory',
  'gloss',
  'glossy',
  'glove',
  'glow',
  'glue',
  'goal',
  'goat',
  'gold',
  'golden',
  'golf',
  'gone',
  'gong',
  'good',
  'goose',
  'gorge',
  'gory',
  'gosh',
  'gospel',
  'gossip',
  'got',
  'gothic',
  'govern',
  'gown',
  'grab',
  'grace',
  'grade',
  'grain',
  'grand',
  'grant',
  'grape',
  'graph',
  'grasp',
  'grass',
  'grassy',
  'grate',
  'grave',
  'gravel',
  'gravy',
  'gray',
  'grease',
  'greasy',
  'great',
  'greece',
  'greed',
  'greedy',
  'greek',
  'green',
  'greet',
  'grew',
  'grey',
  'grid',
  'grief',
  'grill',
  'grim',
  'grin',
  'grind',
  'grip',
  'grit',
  'gritty',
  'groan',
  'groin',
  'groom',
  'groove',
  'ground',
  'group',
  'grove',
  'grow',
  'grown',
  'growth',
  'grudge',
  'grunt',
  'guard',
  'guess',
  'guest',
  'guide',
  'guild',
  'guilt',
  'guilty',
  'guise',
  'guitar',
  'gulf',
  'gully',
  'gunman',
  'guru',
  'gut',
  'guy',
  'gypsy',
  'habit',
  'hack',
  'had',
  'hague',
  'hail',
  'hair',
  'hairy',
  'haiti',
  'hale',
  'half',
  'hall',
  'halt',
  'hamlet',
  'hammer',
  'hand',
  'handle',
  'handy',
  'hang',
  'hangar',
  'hanoi',
  'happen',
  'happy',
  'hard',
  'hardly',
  'hare',
  'harm',
  'harp',
  'harry',
  'harsh',
  'has',
  'hash',
  'hassle',
  'hasta',
  'haste',
  'hasten',
  'hasty',
  'hat',
  'hatch',
  'hate',
  'haul',
  'haunt',
  'havana',
  'have',
  'haven',
  'havoc',
  'hawaii',
  'hawk',
  'hawse',
  'hazard',
  'haze',
  'hazel',
  'hazy',
  'heal',
  'health',
  'heap',
  'hear',
  'heard',
  'heart',
  'hearth',
  'hearty',
  'heat',
  'heater',
  'heaven',
  'heavy',
  'hebrew',
  'heck',
  'hectic',
  'hedge',
  'heel',
  'hefty',
  'height',
  'heil',
  'heir',
  'held',
  'helium',
  'helix',
  'hello',
  'helm',
  'helmet',
  'help',
  'hemp',
  'hence',
  'henry',
  'her',
  'herald',
  'herb',
  'herd',
  'here',
  'hereby',
  'hermes',
  'hernia',
  'hero',
  'heroic',
  'hest',
  'hey',
  'heyday',
  'hick',
  'hidden',
  'hide',
  'high',
  'higher',
  'highly',
  'hill',
  'him',
  'hind',
  'hindu',
  'hint',
  'hippy',
  'hire',
  'his',
  'hiss',
  'hit',
  'hive',
  'hoard',
  'hoarse',
  'hobby',
  'hockey',
  'hold',
  'holder',
  'hollow',
  'holly',
  'holy',
  'home',
  'honest',
  'honey',
  'hood',
  'hope',
  'hopple',
  'horrid',
  'horror',
  'horse',
  'hose',
  'host',
  'hotbox',
  'hotel',
  'hound',
  'hour',
  'house',
  'hover',
  'how',
  'huck',
  'huge',
  'hull',
  'human',
  'humane',
  'humble',
  'humid',
  'hung',
  'hunger',
  'hungry',
  'hunt',
  'hurdle',
  'hurl',
  'hurry',
  'hurt',
  'hush',
  'hut',
  'hybrid',
  'hymn',
  'hyphen',
  'ice',
  'icing',
  'icon',
  'idaho',
  'idea',
  'ideal',
  'idiom',
  'idle',
  'idly',
  'idol',
  'ignite',
  'ignore',
  'ill',
  'image',
  'immune',
  'impact',
  'imply',
  'import',
  'impose',
  'inca',
  'inch',
  'income',
  'incur',
  'indeed',
  'index',
  'india',
  'indian',
  'indoor',
  'induce',
  'inept',
  'inert',
  'infant',
  'infect',
  'infer',
  'influx',
  'inform',
  'inhere',
  'inject',
  'injure',
  'injury',
  'ink',
  'inlaid',
  'inland',
  'inlet',
  'inmate',
  'inn',
  'innate',
  'inner',
  'input',
  'insane',
  'insect',
  'insert',
  'inset',
  'inside',
  'insist',
  'insult',
  'insure',
  'intact',
  'intake',
  'intend',
  'inter',
  'into',
  'invade',
  'invent',
  'invest',
  'invite',
  'invoke',
  'inward',
  'iowa',
  'iran',
  'iraq',
  'irish',
  'iron',
  'ironic',
  'irony',
  'isaac',
  'isabel',
  'islam',
  'island',
  'isle',
  'issue',
  'italy',
  'item',
  'itself',
  'ivan',
  'ivory',
  'ivy',
  'jacket',
  'jacob',
  'jaguar',
  'jail',
  'james',
  'japan',
  'jargon',
  'java',
  'jaw',
  'jazz',
  'jeep',
  'jelly',
  'jerky',
  'jersey',
  'jest',
  'jet',
  'jewel',
  'jim',
  'jive',
  'job',
  'jock',
  'jockey',
  'john',
  'join',
  'joke',
  'jolly',
  'jolt',
  'jordan',
  'joseph',
  'joy',
  'joyful',
  'joyous',
  'judas',
  'judge',
  'judy',
  'juice',
  'juicy',
  'july',
  'jumble',
  'jumbo',
  'jump',
  'june',
  'jungle',
  'junior',
  'junk',
  'junta',
  'jury',
  'just',
  'kami',
  'kansas',
  'karate',
  'karl',
  'karma',
  'kedge',
  'keel',
  'keen',
  'keep',
  'keeper',
  'kenya',
  'kept',
  'kernel',
  'kettle',
  'key',
  'khaki',
  'khaya',
  'khowar',
  'kick',
  'kidnap',
  'kidney',
  'kin',
  'kind',
  'kindly',
  'king',
  'kiss',
  'kite',
  'kitten',
  'knack',
  'knaggy',
  'knee',
  'knew',
  'knight',
  'knit',
  'knock',
  'knot',
  'know',
  'known',
  'koran',
  'korea',
  'kusan',
  'kuwait',
  'label',
  'lace',
  'lack',
  'lad',
  'ladder',
  'laden',
  'lady',
  'lagoon',
  'laity',
  'lake',
  'lamb',
  'lame',
  'lamp',
  'lance',
  'land',
  'lane',
  'laos',
  'lap',
  'lapse',
  'large',
  'larval',
  'laser',
  'last',
  'latch',
  'late',
  'lately',
  'latent',
  'later',
  'latest',
  'latter',
  'laugh',
  'launch',
  'lava',
  'lavish',
  'law',
  'lawful',
  'lawn',
  'laws',
  'lawyer',
  'lay',
  'layer',
  'layman',
  'lazy',
  'lead',
  'leader',
  'leaf',
  'leafy',
  'league',
  'leak',
  'leaky',
  'lean',
  'leap',
  'learn',
  'lease',
  'leash',
  'least',
  'leave',
  'led',
  'ledge',
  'left',
  'leg',
  'legacy',
  'legal',
  'legend',
  'legion',
  'lemon',
  'lend',
  'length',
  'lens',
  'lent',
  'leo',
  'leper',
  'lese',
  'lesion',
  'less',
  'lessen',
  'lesser',
  'lesson',
  'lest',
  'let',
  'lethal',
  'letter',
  'letup',
  'level',
  'lever',
  'levy',
  'lewis',
  'liable',
  'liar',
  'libel',
  'libya',
  'lice',
  'lick',
  'lid',
  'lie',
  'lied',
  'life',
  'lift',
  'light',
  'like',
  'likely',
  'lima',
  'limb',
  'lime',
  'limit',
  'limp',
  'line',
  'linear',
  'linen',
  'lineup',
  'linger',
  'link',
  'lion',
  'lip',
  'liquid',
  'lisbon',
  'list',
  'listen',
  'lit',
  'live',
  'lively',
  'liver',
  'livy',
  'liz',
  'lizard',
  'load',
  'loaf',
  'loan',
  'lobby',
  'lobe',
  'local',
  'locate',
  'lock',
  'locus',
  'lodge',
  'loft',
  'lofty',
  'log',
  'logic',
  'logo',
  'london',
  'lone',
  'lonely',
  'long',
  'longer',
  'look',
  'loop',
  'loose',
  'loosen',
  'loot',
  'lord',
  'lorry',
  'lose',
  'loss',
  'lost',
  'lot',
  'lotus',
  'loud',
  'loudly',
  'lounge',
  'lousy',
  'louvre',
  'love',
  'lovely',
  'lover',
  'low',
  'lower',
  'lowest',
  'loyal',
  'lucid',
  'luck',
  'lucky',
  'lucy',
  'lukes',
  'lull',
  'lump',
  'lumpy',
  'lunacy',
  'lunar',
  'lunch',
  'lung',
  'lure',
  'lurid',
  'lush',
  'lusory',
  'lute',
  'luther',
  'luxury',
  'lying',
  'lymph',
  'lyric',
  'macho',
  'macro',
  'macte',
  'madam',
  'madame',
  'made',
  'madrid',
  'magic',
  'magma',
  'magnet',
  'magnum',
  'maid',
  'maiden',
  'mail',
  'main',
  'mainly',
  'major',
  'make',
  'maker',
  'male',
  'malice',
  'mall',
  'malt',
  'malta',
  'mammal',
  'manage',
  'mane',
  'mania',
  'manic',
  'manila',
  'manner',
  'manor',
  'mantle',
  'manual',
  'manure',
  'many',
  'map',
  'maple',
  'marble',
  'march',
  'mare',
  'margin',
  'maria',
  'marina',
  'mark',
  'market',
  'marry',
  'mars',
  'marsh',
  'martin',
  'martyr',
  'mary',
  'mask',
  'mason',
  'mass',
  'mast',
  'match',
  'mate',
  'matrix',
  'matter',
  'mature',
  'maxim',
  'may',
  'maya',
  'maybe',
  'mayor',
  'maze',
  'mead',
  'meadow',
  'meal',
  'mean',
  'meant',
  'meat',
  'mecca',
  'medal',
  'media',
  'median',
  'medic',
  'medium',
  'meet',
  'mellow',
  'melody',
  'melon',
  'melt',
  'member',
  'memo',
  'memory',
  'menace',
  'mend',
  'mental',
  'mentor',
  'menu',
  'mercy',
  'mere',
  'merely',
  'merge',
  'merger',
  'merit',
  'merry',
  'mesh',
  'mess',
  'messy',
  'met',
  'metal',
  'meter',
  'method',
  'methyl',
  'metric',
  'metro',
  'mexico',
  'miami',
  'mickey',
  'mid',
  'midas',
  'midday',
  'middle',
  'midst',
  'midway',
  'might',
  'mighty',
  'milan',
  'mild',
  'mildew',
  'mile',
  'milk',
  'milky',
  'mill',
  'mimic',
  'mince',
  'mind',
  'mine',
  'mini',
  'mink',
  'minor',
  'mint',
  'minus',
  'minute',
  'mirror',
  'mirth',
  'misery',
  'miss',
  'mist',
  'misty',
  'mite',
  'mix',
  'mizzle',
  'moan',
  'moat',
  'mobile',
  'mock',
  'mode',
  'model',
  'modem',
  'modern',
  'modest',
  'modify',
  'module',
  'moist',
  'molar',
  'mole',
  'molten',
  'moment',
  'monaco',
  'monday',
  'money',
  'monies',
  'monk',
  'monkey',
  'month',
  'mood',
  'moody',
  'moon',
  'moor',
  'moral',
  'morale',
  'morbid',
  'more',
  'morgue',
  'mortal',
  'mortar',
  'mosaic',
  'moscow',
  'moses',
  'mosque',
  'moss',
  'most',
  'mostly',
  'moth',
  'mother',
  'motion',
  'motive',
  'motor',
  'mould',
  'mount',
  'mourn',
  'mouse',
  'mouth',
  'move',
  'movie',
  'mrs',
  'much',
  'muck',
  'mucky',
  'mucus',
  'mud',
  'muddle',
  'muddy',
  'mule',
  'mummy',
  'munich',
  'murky',
  'murmur',
  'muscle',
  'museum',
  'music',
  'mussel',
  'must',
  'mutant',
  'mute',
  'mutiny',
  'mutter',
  'mutton',
  'mutual',
  'muzzle',
  'myopic',
  'myriad',
  'myself',
  'mystic',
  'myth',
  'nadir',
  'nail',
  'name',
  'namely',
  'nape',
  'napkin',
  'naples',
  'narrow',
  'nasal',
  'nation',
  'native',
  'nature',
  'nausea',
  'naval',
  'nave',
  'navy',
  'near',
  'nearer',
  'nearly',
  'neat',
  'neatly',
  'neck',
  'need',
  'needle',
  'needy',
  'negate',
  'nemo',
  'neon',
  'nepal',
  'nephew',
  'nerve',
  'nest',
  'neural',
  'never',
  'newark',
  'newly',
  'next',
  'nice',
  'nicely',
  'niche',
  'nickel',
  'nidor',
  'niece',
  'night',
  'nile',
  'nimble',
  'nine',
  'ninety',
  'ninth',
  'nobel',
  'noble',
  'nobody',
  'node',
  'noise',
  'noisy',
  'non',
  'none',
  'noon',
  'nor',
  'norm',
  'normal',
  'north',
  'norway',
  'nose',
  'nostoc',
  'nosy',
  'not',
  'note',
  'notice',
  'notify',
  'notion',
  'nought',
  'noun',
  'novel',
  'novice',
  'now',
  'nozzle',
  'nubere',
  'null',
  'numb',
  'number',
  'nurse',
  'nylon',
  'oak',
  'oasis',
  'oath',
  'obese',
  'obey',
  'object',
  'oblige',
  'oboe',
  'obtain',
  'occult',
  'occupy',
  'occur',
  'ocean',
  'octave',
  'odd',
  'off',
  'offend',
  'offer',
  'office',
  'offset',
  'often',
  'ohio',
  'oil',
  'oily',
  'okay',
  'old',
  'older',
  'oldest',
  'olive',
  'omega',
  'omen',
  'omit',
  'once',
  'one',
  'onion',
  'only',
  'onset',
  'onto',
  'onus',
  'onward',
  'opaque',
  'open',
  'openly',
  'opera',
  'opium',
  'oppose',
  'optic',
  'option',
  'oracle',
  'orange',
  'orbit',
  'orchid',
  'orchil',
  'ordeal',
  'order',
  'organ',
  'orient',
  'origin',
  'ornate',
  'orphan',
  'oscar',
  'oslo',
  'other',
  'otter',
  'ought',
  'ounce',
  'our',
  'out',
  'outer',
  'output',
  'outset',
  'oval',
  'oven',
  'over',
  'overt',
  'owe',
  'owing',
  'owl',
  'own',
  'owner',
  'oxford',
  'oxide',
  'oxygen',
  'oyster',
  'ozone',
  'pace',
  'pack',
  'packet',
  'pact',
  'paddle',
  'paddy',
  'pagan',
  'page',
  'paid',
  'pain',
  'paint',
  'pair',
  'palace',
  'pale',
  'palm',
  'panama',
  'panel',
  'panic',
  'papa',
  'papal',
  'paper',
  'parade',
  'parcel',
  'pardon',
  'parent',
  'paris',
  'parish',
  'park',
  'parody',
  'parrot',
  'part',
  'partly',
  'party',
  'pascal',
  'pass',
  'past',
  'paste',
  'pastel',
  'pastor',
  'pastry',
  'pat',
  'patch',
  'patent',
  'path',
  'patio',
  'patrol',
  'patron',
  'paul',
  'pause',
  'pave',
  'pay',
  'peace',
  'peach',
  'peak',
  'pear',
  'pearl',
  'pedal',
  'peel',
  'peer',
  'peking',
  'pelvic',
  'pelvis',
  'pen',
  'penal',
  'pence',
  'pencil',
  'pennon',
  'penny',
  'people',
  'pepper',
  'per',
  'perch',
  'peril',
  'perish',
  'permit',
  'person',
  'peru',
  'pest',
  'peter',
  'petrol',
  'petty',
  'phage',
  'phase',
  'philip',
  'phone',
  'photo',
  'phrase',
  'piano',
  'pick',
  'picket',
  'picnic',
  'pie',
  'piece',
  'pier',
  'pierce',
  'piety',
  'pig',
  'pigeon',
  'piggy',
  'pigsty',
  'pike',
  'pile',
  'pill',
  'pillar',
  'pillow',
  'pilot',
  'pin',
  'pinch',
  'pine',
  'pink',
  'pint',
  'pious',
  'pipe',
  'pirate',
  'piston',
  'pit',
  'pitch',
  'pity',
  'pivot',
  'pixel',
  'pizza',
  'place',
  'placid',
  'plague',
  'plaguy',
  'plain',
  'plan',
  'plane',
  'planet',
  'plank',
  'plant',
  'plasma',
  'plate',
  'play',
  'playa',
  'player',
  'plea',
  'plead',
  'please',
  'pledge',
  'plenty',
  'plenum',
  'plight',
  'plot',
  'ploy',
  'plum',
  'plump',
  'plunge',
  'plural',
  'plus',
  'plush',
  'pocket',
  'pod',
  'poem',
  'poet',
  'poetic',
  'poetry',
  'point',
  'poison',
  'poland',
  'polar',
  'pole',
  'police',
  'policy',
  'polish',
  'polite',
  'poll',
  'pollen',
  'polo',
  'pond',
  'ponder',
  'pony',
  'pool',
  'poor',
  'poorly',
  'pop',
  'pope',
  'popery',
  'poppy',
  'pore',
  'pork',
  'port',
  'portal',
  'pose',
  'posh',
  'post',
  'postal',
  'potato',
  'potent',
  'pouch',
  'pound',
  'pour',
  'powder',
  'power',
  'prague',
  'praise',
  'prate',
  'pray',
  'prayer',
  'preach',
  'prefer',
  'prefix',
  'press',
  'pretty',
  'price',
  'pride',
  'priest',
  'primal',
  'prime',
  'prince',
  'print',
  'prior',
  'prism',
  'prison',
  'privy',
  'prize',
  'probe',
  'profit',
  'prompt',
  'prone',
  'proof',
  'propel',
  'proper',
  'prose',
  'proton',
  'proud',
  'prove',
  'proven',
  'proxy',
  'prune',
  'psalm',
  'pseudo',
  'psyche',
  'pub',
  'public',
  'puff',
  'pull',
  'pulp',
  'pulpit',
  'pulsar',
  'pulse',
  'pump',
  'punch',
  'pung',
  'punish',
  'punk',
  'pupil',
  'puppet',
  'puppy',
  'pure',
  'purely',
  'purge',
  'purify',
  'purple',
  'purse',
  'pursue',
  'push',
  'pushy',
  'put',
  'putt',
  'puzzle',
  'quaint',
  'quake',
  'quarry',
  'quartz',
  'quay',
  'quebec',
  'queen',
  'query',
  'quest',
  'queue',
  'quick',
  'quid',
  'quiet',
  'quilt',
  'quirk',
  'quit',
  'quite',
  'quiver',
  'quiz',
  'quota',
  'quote',
  'rabato',
  'rabbit',
  'race',
  'racism',
  'rack',
  'racket',
  'radar',
  'radio',
  'radish',
  'radius',
  'raffle',
  'raft',
  'rage',
  'raid',
  'rail',
  'rain',
  'rainy',
  'raise',
  'rally',
  'ramp',
  'random',
  'range',
  'rank',
  'ransom',
  'rapid',
  'rare',
  'rarely',
  'rarity',
  'rash',
  'rat',
  'rate',
  'rather',
  'ratify',
  'ratio',
  'rattle',
  'rave',
  'raven',
  'raw',
  'ray',
  'razor',
  'reach',
  'react',
  'read',
  'reader',
  'ready',
  'real',
  'really',
  'realm',
  'reap',
  'rear',
  'reason',
  'rebel',
  'recall',
  'recent',
  'recess',
  'recipe',
  'reckon',
  'record',
  'recoup',
  'rector',
  'red',
  'redeem',
  'reduce',
  'reed',
  'reef',
  'reefy',
  'refer',
  'reform',
  'refuge',
  'refuse',
  'regal',
  'regard',
  'regent',
  'regime',
  'region',
  'regret',
  'reign',
  'relate',
  'relax',
  'relay',
  'relic',
  'relief',
  'relish',
  'rely',
  'remain',
  'remark',
  'remedy',
  'remind',
  'remit',
  'remote',
  'remove',
  'renal',
  'render',
  'rent',
  'rental',
  'repair',
  'repeal',
  'repeat',
  'repent',
  'repine',
  'reply',
  'report',
  'rescue',
  'resent',
  'reside',
  'resign',
  'resin',
  'resist',
  'resort',
  'rest',
  'result',
  'resume',
  'retail',
  'retain',
  'retina',
  'retire',
  'return',
  'reveal',
  'revest',
  'review',
  'revise',
  'revive',
  'revolt',
  'reward',
  'rex',
  'rhexia',
  'rhine',
  'rhino',
  'rho',
  'rhyme',
  'rhythm',
  'ribbon',
  'rice',
  'rich',
  'rick',
  'rid',
  'ride',
  'rider',
  'ridge',
  'rife',
  'rifle',
  'rift',
  'right',
  'rigid',
  'ring',
  'rinse',
  'riot',
  'ripe',
  'ripen',
  'ripple',
  'rise',
  'risk',
  'risky',
  'rite',
  'ritual',
  'ritz',
  'rival',
  'river',
  'road',
  'roar',
  'roast',
  'rob',
  'robe',
  'robert',
  'robin',
  'robot',
  'robust',
  'rock',
  'rocket',
  'rocks',
  'rocky',
  'rod',
  'rode',
  'rodent',
  'rogue',
  'role',
  'roll',
  'roman',
  'rome',
  'roof',
  'room',
  'root',
  'rope',
  'rosa',
  'rose',
  'roseau',
  'rosy',
  'rotate',
  'rotor',
  'rotten',
  'rouge',
  'rough',
  'round',
  'route',
  'rover',
  'row',
  'royal',
  'rubble',
  'ruby',
  'rudder',
  'rude',
  'rugby',
  'ruin',
  'rule',
  'ruler',
  'rumble',
  'run',
  'rune',
  'rung',
  'runway',
  'rural',
  'rush',
  'russia',
  'rust',
  'rustic',
  'rusty',
  'ruta',
  'sabe',
  'saber',
  'sack',
  'sacred',
  'sad',
  'saddle',
  'sadism',
  'sadly',
  'safari',
  'safe',
  'safely',
  'safer',
  'safety',
  'saga',
  'sage',
  'sahara',
  'said',
  'sail',
  'sailor',
  'saint',
  'sake',
  'salad',
  'salary',
  'sale',
  'saline',
  'saliva',
  'salmon',
  'saloon',
  'salt',
  'salty',
  'salute',
  'sam',
  'same',
  'sample',
  'sand',
  'sandy',
  'sane',
  'sarong',
  'sash',
  'satin',
  'satire',
  'saturn',
  'sauce',
  'saudi',
  'sauna',
  'savage',
  'save',
  'saxon',
  'say',
  'scale',
  'scalp',
  'scan',
  'scant',
  'scar',
  'scarce',
  'scare',
  'scarf',
  'scary',
  'scene',
  'scenic',
  'scent',
  'school',
  'scope',
  'score',
  'scorn',
  'scot',
  'scotch',
  'scout',
  'scrap',
  'scream',
  'screen',
  'script',
  'scroll',
  'scrub',
  'scute',
  'sea',
  'seal',
  'seam',
  'seaman',
  'search',
  'season',
  'seat',
  'second',
  'secret',
  'sect',
  'sector',
  'secure',
  'see',
  'seed',
  'seeing',
  'seek',
  'seem',
  'seize',
  'seldom',
  'select',
  'self',
  'sell',
  'seller',
  'semi',
  'senate',
  'send',
  'senile',
  'senior',
  'sense',
  'sensor',
  'sent',
  'sentry',
  'seoul',
  'sequel',
  'serene',
  'serial',
  'series',
  'sermon',
  'serum',
  'serve',
  'server',
  'set',
  'settle',
  'seven',
  'severe',
  'sewage',
  'shabby',
  'shade',
  'shadow',
  'shady',
  'shaft',
  'shaggy',
  'shah',
  'shake',
  'shaky',
  'shall',
  'sham',
  'shame',
  'shanks',
  'shape',
  'share',
  'shark',
  'sharp',
  'shawl',
  'she',
  'shear',
  'sheen',
  'sheep',
  'sheer',
  'sheet',
  'shelf',
  'shell',
  'sherry',
  'shield',
  'shift',
  'shine',
  'shiny',
  'ship',
  'shire',
  'shirt',
  'shiver',
  'shock',
  'shoe',
  'shook',
  'shop',
  'shore',
  'short',
  'shot',
  'should',
  'shout',
  'show',
  'shower',
  'shrank',
  'shrewd',
  'shrill',
  'shrimp',
  'shrine',
  'shrink',
  'shrub',
  'shrug',
  'shuha',
  'shut',
  'shy',
  'shyly',
  'side',
  'sided',
  'siege',
  'sigh',
  'sight',
  'sigma',
  'sign',
  'signal',
  'silent',
  'silk',
  'silken',
  'silky',
  'sill',
  'silly',
  'silver',
  'simian',
  'simple',
  'simply',
  'since',
  'sinful',
  'sing',
  'singer',
  'single',
  'sink',
  'sir',
  'siren',
  'sirius',
  'sister',
  'sit',
  'site',
  'six',
  'sixth',
  'sixty',
  'size',
  'sketch',
  'skill',
  'skin',
  'skinny',
  'skip',
  'skirt',
  'skull',
  'sky',
  'slab',
  'slabby',
  'slack',
  'slain',
  'slam',
  'slang',
  'slap',
  'slate',
  'slater',
  'sleek',
  'sleep',
  'sleepy',
  'sleeve',
  'slice',
  'slick',
  'slid',
  'slide',
  'slight',
  'slim',
  'slimy',
  'sling',
  'slip',
  'slit',
  'slogan',
  'slope',
  'sloppy',
  'slot',
  'slow',
  'slowly',
  'slug',
  'slum',
  'slump',
  'small',
  'smart',
  'smash',
  'smear',
  'smell',
  'smelly',
  'smelt',
  'smile',
  'smite',
  'smoke',
  'smoky',
  'smooth',
  'smug',
  'snack',
  'snail',
  'snake',
  'snap',
  'sneak',
  'snow',
  'snowy',
  'snug',
  'soak',
  'soap',
  'sober',
  'soccer',
  'social',
  'sock',
  'socket',
  'soda',
  'sodden',
  'sodium',
  'sofa',
  'soft',
  'soften',
  'softly',
  'soggy',
  'soil',
  'solar',
  'sold',
  'sole',
  'solely',
  'solemn',
  'solid',
  'solo',
  'solve',
  'somali',
  'some',
  'son',
  'sonar',
  'sonata',
  'song',
  'sonic',
  'sony',
  'soon',
  'sooner',
  'soot',
  'soothe',
  'sordid',
  'sore',
  'sorrow',
  'sorry',
  'sort',
  'soul',
  'sound',
  'soup',
  'sour',
  'source',
  'space',
  'spade',
  'spain',
  'span',
  'spare',
  'spark',
  'sparse',
  'spasm',
  'spat',
  'spate',
  'speak',
  'spear',
  'speech',
  'speed',
  'speedy',
  'spell',
  'spend',
  'sphere',
  'spice',
  'spicy',
  'spider',
  'spiky',
  'spill',
  'spin',
  'spinal',
  'spine',
  'spinus',
  'spiral',
  'spirit',
  'spite',
  'splash',
  'split',
  'spoil',
  'spoke',
  'sponge',
  'spoon',
  'sport',
  'spot',
  'spouse',
  'spout',
  'spray',
  'spread',
  'spree',
  'spring',
  'sprint',
  'spur',
  'squad',
  'square',
  'squash',
  'squat',
  'squid',
  'stab',
  'stable',
  'stack',
  'staff',
  'stage',
  'stain',
  'stair',
  'stake',
  'stale',
  'stalin',
  'stall',
  'stamp',
  'stance',
  'stand',
  'staple',
  'star',
  'starch',
  'stare',
  'stark',
  'start',
  'starve',
  'state',
  'static',
  'statue',
  'status',
  'stay',
  'stead',
  'steady',
  'steak',
  'steal',
  'steam',
  'steel',
  'steep',
  'steer',
  'stem',
  'stench',
  'step',
  'steppe',
  'stereo',
  'stern',
  'stew',
  'stick',
  'sticky',
  'stiff',
  'stifle',
  'stigma',
  'still',
  'sting',
  'stint',
  'stir',
  'stitch',
  'stock',
  'stocky',
  'stone',
  'stony',
  'stool',
  'stop',
  'store',
  'storm',
  'stormy',
  'story',
  'stot',
  'stout',
  'stove',
  'strain',
  'strait',
  'strand',
  'strap',
  'strata',
  'straw',
  'stray',
  'streak',
  'stream',
  'street',
  'stress',
  'strict',
  'stride',
  'strife',
  'strike',
  'string',
  'strip',
  'strive',
  'stroll',
  'strong',
  'stud',
  'studio',
  'study',
  'stuff',
  'stuffy',
  'stunt',
  'sturdy',
  'style',
  'submit',
  'subset',
  'subtle',
  'subtly',
  'suburb',
  'such',
  'sudan',
  'sudden',
  'sue',
  'suez',
  'suffer',
  'sugar',
  'suit',
  'suite',
  'suitor',
  'sullen',
  'sultan',
  'sum',
  'summer',
  'summit',
  'summon',
  'sun',
  'sunday',
  'sunny',
  'sunset',
  'super',
  'superb',
  'supper',
  'supple',
  'supply',
  'sure',
  'surely',
  'surf',
  'surge',
  'survey',
  'suture',
  'swamp',
  'swan',
  'swap',
  'swarm',
  'sway',
  'swear',
  'sweat',
  'sweaty',
  'sweden',
  'sweep',
  'sweet',
  'swell',
  'swift',
  'swim',
  'swine',
  'swing',
  'swirl',
  'swiss',
  'switch',
  'sword',
  'swore',
  'sydney',
  'symbol',
  'synod',
  'syntax',
  'syria',
  'syrup',
  'system',
  'table',
  'tablet',
  'tace',
  'tacit',
  'tackle',
  'tact',
  'tactic',
  'tail',
  'tailor',
  'taiwan',
  'take',
  'tale',
  'talent',
  'talk',
  'tall',
  'tally',
  'tame',
  'tandem',
  'tangle',
  'tank',
  'tap',
  'tape',
  'target',
  'tariff',
  'tart',
  'tarzan',
  'task',
  'tasset',
  'taste',
  'tasty',
  'tattoo',
  'taurus',
  'taut',
  'tavern',
  'tax',
  'taxi',
  'tea',
  'teach',
  'teak',
  'team',
  'tear',
  'tease',
  'tech',
  'tecum',
  'teeth',
  'tehran',
  'tel',
  'tell',
  'temper',
  'temple',
  'tempo',
  'tempt',
  'ten',
  'tenant',
  'tend',
  'tender',
  'tendon',
  'tenet',
  'tennis',
  'tenor',
  'tense',
  'tensor',
  'tent',
  'tenth',
  'tenure',
  'tera',
  'teresa',
  'term',
  'test',
  'texas',
  'text',
  'than',
  'thank',
  'that',
  'the',
  'their',
  'them',
  'theme',
  'then',
  'thence',
  'theory',
  'there',
  'these',
  'thesis',
  'they',
  'thick',
  'thief',
  'thigh',
  'thin',
  'thing',
  'think',
  'third',
  'thirst',
  'thirty',
  'this',
  'thomas',
  'thorn',
  'those',
  'though',
  'thread',
  'threat',
  'three',
  'thrill',
  'thrive',
  'throat',
  'throne',
  'throng',
  'throw',
  'thrust',
  'thud',
  'thug',
  'thumb',
  'thump',
  'thus',
  'thyme',
  'tibet',
  'tick',
  'ticket',
  'tidal',
  'tide',
  'tidy',
  'tie',
  'tier',
  'tiger',
  'tight',
  'tile',
  'tiling',
  'till',
  'tilt',
  'timber',
  'time',
  'timid',
  'tin',
  'tiny',
  'tip',
  'tissue',
  'title',
  'toad',
  'toast',
  'today',
  'token',
  'tokyo',
  'told',
  'toll',
  'tom',
  'tomato',
  'tomb',
  'tonal',
  'tone',
  'tonic',
  'too',
  'took',
  'tool',
  'tooth',
  'top',
  'topaz',
  'tophet',
  'topic',
  'torch',
  'torque',
  'torso',
  'tort',
  'toss',
  'total',
  'totem',
  'touch',
  'tough',
  'tour',
  'toward',
  'towel',
  'tower',
  'town',
  'toxic',
  'toxin',
  'trace',
  'track',
  'tract',
  'trade',
  'tragic',
  'trail',
  'train',
  'trait',
  'tram',
  'trance',
  'trap',
  'trauma',
  'travel',
  'tray',
  'tread',
  'treat',
  'treaty',
  'treble',
  'tree',
  'trek',
  'tremor',
  'trench',
  'trend',
  'trendy',
  'trial',
  'tribal',
  'tribe',
  'trick',
  'tricky',
  'tried',
  'trifle',
  'trim',
  'trio',
  'trip',
  'triple',
  'troop',
  'trophy',
  'trot',
  'trough',
  'trout',
  'truce',
  'truck',
  'true',
  'truly',
  'trunk',
  'trust',
  'truth',
  'try',
  'tsar',
  'tube',
  'tulle',
  'tumble',
  'tuna',
  'tundra',
  'tune',
  'tung',
  'tunic',
  'tunis',
  'tunnel',
  'turban',
  'turf',
  'turk',
  'turkey',
  'turn',
  'turtle',
  'tutor',
  'tweed',
  'twelve',
  'twenty',
  'twice',
  'twin',
  'twist',
  'two',
  'tycoon',
  'tying',
  'type',
  'tyrant',
  'uganda',
  'ugly',
  'ulcer',
  'ultra',
  'umpire',
  'unable',
  'uncle',
  'under',
  'uneasy',
  'unfair',
  'unify',
  'union',
  'unique',
  'unit',
  'unite',
  'unity',
  'unkind',
  'unlike',
  'unrest',
  'unruly',
  'unship',
  'until',
  'unwary',
  'update',
  'upheld',
  'uphill',
  'uphold',
  'upon',
  'uproar',
  'upset',
  'upshot',
  'uptake',
  'upturn',
  'upward',
  'urban',
  'urge',
  'urgent',
  'urging',
  'usable',
  'usage',
  'use',
  'useful',
  'user',
  'usual',
  'utmost',
  'utter',
  'vacant',
  'vacuum',
  'vague',
  'vain',
  'valet',
  'valid',
  'valley',
  'value',
  'valve',
  'van',
  'vanish',
  'vanity',
  'vary',
  'vase',
  'vast',
  'vat',
  'vault',
  'vector',
  'vedic',
  'veil',
  'vein',
  'velvet',
  'vendor',
  'veneer',
  'venice',
  'venom',
  'vent',
  'venue',
  'venus',
  'verb',
  'verbal',
  'verge',
  'verify',
  'verity',
  'verse',
  'versus',
  'very',
  'vessel',
  'vest',
  'veto',
  'vex',
  'via',
  'viable',
  'vicar',
  'vice',
  'victim',
  'victor',
  'video',
  'vienna',
  'view',
  'vigil',
  'vigor',
  'viking',
  'vile',
  'villa',
  'vine',
  'vinyl',
  'viola',
  'violet',
  'violin',
  'viral',
  'virgo',
  'virtue',
  'virus',
  'visa',
  'vision',
  'visit',
  'visual',
  'vitae',
  'vital',
  'vivid',
  'vocal',
  'vodka',
  'vogue',
  'voice',
  'void',
  'volley',
  'volume',
  'vote',
  'vowel',
  'voyage',
  'vulgar',
  'wade',
  'wage',
  'waist',
  'wait',
  'waiter',
  'wake',
  'walk',
  'walker',
  'wall',
  'wallet',
  'walnut',
  'wander',
  'want',
  'war',
  'warden',
  'warm',
  'warmth',
  'warn',
  'warp',
  'warsaw',
  'wary',
  'was',
  'wash',
  'wasp',
  'waste',
  'watch',
  'water',
  'watery',
  'wave',
  'way',
  'weak',
  'weaken',
  'wealth',
  'wear',
  'weary',
  'wedge',
  'wee',
  'weed',
  'week',
  'weekly',
  'weep',
  'weight',
  'weird',
  'well',
  'were',
  'west',
  'wet',
  'whale',
  'wharf',
  'what',
  'wheat',
  'wheel',
  'wheeze',
  'wheezy',
  'when',
  'whence',
  'where',
  'which',
  'whiff',
  'whig',
  'while',
  'whim',
  'whip',
  'whisky',
  'white',
  'who',
  'whole',
  'wholly',
  'whom',
  'whose',
  'why',
  'wide',
  'widely',
  'widen',
  'wider',
  'widow',
  'width',
  'wife',
  'wild',
  'wildly',
  'wilful',
  'will',
  'willow',
  'win',
  'wind',
  'window',
  'windy',
  'wine',
  'winery',
  'wing',
  'wink',
  'winner',
  'winter',
  'wipe',
  'wire',
  'wisdom',
  'wise',
  'wish',
  'wit',
  'witch',
  'with',
  'within',
  'witty',
  'wizard',
  'woke',
  'wolf',
  'wolves',
  'woman',
  'womb',
  'won',
  'wonder',
  'wood',
  'wooden',
  'woods',
  'woody',
  'wool',
  'word',
  'work',
  'worker',
  'world',
  'worm',
  'worry',
  'worse',
  'worst',
  'worth',
  'worthy',
  'would',
  'wound',
  'wrap',
  'wrath',
  'wreath',
  'wreck',
  'wren',
  'wright',
  'wrist',
  'writ',
  'write',
  'writer',
  'wrong',
  'xerox',
  'yacht',
  'yager',
  'yale',
  'yard',
  'yarn',
  'yeah',
  'year',
  'yeast',
  'yellow',
  'yemen',
  'yet',
  'yield',
  'yogurt',
  'yokel',
  'yolk',
  'york',
  'you',
  'young',
  'your',
  'youth',
  'zaire',
  'zeal',
  'zebra',
  'zenith',
  'zero',
  'zigzag',
  'zinc',
  'zing',
  'zipper',
  'zombie',
  'zone',
  'zurich',
];

/**
 * Minimal mnemonic adapters.
 * @module wallet/misc/mnemonic
 */


const WORD_LOOKUP = WordList.reduce((acc, word, i) => {
  acc[word] = i;
  return acc;
}, Object.create(null));

/**
 * Encode bytes to a spaced hex mnemonic string.
 * @param {Uint8Array} input
 * @returns {string}
 */
function binToMnemonic(input) {
  if (!(input instanceof Uint8Array)) {
    // Without this check a string (or array) input whose length happens to
    // be a multiple of 3 would silently encode to a garbage mnemonic —
    // character indexing coerces to NaN, which maps every word to index 0.
    throw new Error('input must be a Uint8Array');
  }
  if (input.length % 3 !== 0) {
    throw new Error('byte count needs to be a multiple of 3');
  }

  const words = [];
  for (let nibble = 0; nibble < input.length * 2; nibble += 3) {
    const p = nibble >> 1;
    const b1 = input[p];
    /* c8 ignore next -- fallback unreachable for valid (multiple of 3) input */
    const b2 = p + 1 < input.length ? input[p + 1] : 0;
    const idx = nibble % 2 === 0 ? (b1 << 4) + (b2 >> 4) : ((b1 & 0x0f) << 8) + b2;

    words.push(WordList[idx]);
  }

  return words.join(' ');
}

/**
 * Decode spaced hex mnemonic to bytes.
 * @param {string} mnemonic
 * @returns {Uint8Array}
 *
 * Note: Mnemonic words are normalized to lowercase for user convenience.
 * This is by design to reduce errors from capitalization differences.
 */
function mnemonicToBin(mnemonic) {
  // Normalize to lowercase for user-friendly input (case-insensitive matching)
  const mnemonicWords = mnemonic.trim().toLowerCase().split(/\s+/);
  if (mnemonicWords.length % 2 !== 0) throw new Error('word count must be even');

  const result = new Uint8Array((mnemonicWords.length * 15) / 10);
  let current = 0;
  let buffering = 0;
  let resultIndex = 0;

  for (let i = 0; i < mnemonicWords.length; i += 1) {
    const w = mnemonicWords[i];
    const value = WORD_LOOKUP[w];
    if (value === undefined) throw new Error('invalid word in mnemonic');

    buffering += 3;
    current = (current << 12) + value;
    for (; buffering > 2;) {
      const shift = 4 * (buffering - 2);
      const mask = (1 << shift) - 1;
      const tmp = current >> shift;
      buffering -= 2;
      current &= mask;
      result[resultIndex++] = tmp;
    }
  }

  if (buffering > 0) {
    result[resultIndex] = current & 0xff;
  }

  return result;
}

/**
 * @module wallet/ml_dsa_87/crypto
 */


/** @typedef {import('../common/seed.js').Seed} Seed */

/**
 * Generate a keypair.
 *
 * Note: ML-DSA-87 (FIPS 204) requires a 32-byte seed for key generation.
 * QRL uses a 48-byte seed for mnemonic compatibility across wallet types.
 * SHA-256 hashing reduces the 48-byte seed to the required 32 bytes per spec.
 * This matches go-qrllib behavior for cross-implementation compatibility.
 *
 * @param {Seed} seed - 48-byte QRL seed (hashed to 32 bytes internally)
 * @returns {{ pk: Uint8Array, sk: Uint8Array }}
 */
function keygen(seed) {
  const pk = new Uint8Array(CryptoPublicKeyBytes);
  const sk = new Uint8Array(CryptoSecretKeyBytes);
  // FIPS 204 requires 32-byte seed; hash 48-byte QRL seed to derive it
  const seedBytes = new Uint8Array(seed.hashSHA256());
  try {
    cryptoSignKeypair(seedBytes, pk, sk);
    return { pk, sk };
  } finally {
    seedBytes.fill(0);
  }
}

/**
 * Check if input is a valid byte array (Uint8Array or Buffer).
 * @param {unknown} input
 * @returns {input is Uint8Array}
 */
function isBytes(input) {
  return input instanceof Uint8Array;
}

/**
 * Build a validation Error carrying a stable, machine-readable `code`.
 * Callers (e.g. `Wallet.verifyWithReason`) classify failures by `code`;
 * the human-readable message text is informational and may evolve.
 *
 * Codes: `ERR_SK_TYPE`, `ERR_SK_LENGTH`, `ERR_MESSAGE_TYPE`,
 * `ERR_CTX_TYPE`, `ERR_RANDOMIZED_TYPE`, `ERR_SIGNATURE_TYPE`,
 * `ERR_SIGNATURE_LENGTH`, `ERR_PK_TYPE`, `ERR_PK_LENGTH`.
 *
 * @param {string} code
 * @param {string} message
 * @returns {Error & {code: string}}
 */
function typedError(code, message) {
  const err = /** @type {Error & {code: string}} */ (new Error(message));
  err.code = code;
  return err;
}

/**
 * Sign a message.
 *
 * Signing mode (TOB-QRLLIB-6 — port from the `go-qrllib` Trail of Bits
 * engagement). The `randomized` flag selects between FIPS 204 §3.4
 * (hedged) and §3.5 (deterministic) ML-DSA signing:
 *
 * - `randomized: true` — **hedged, recommended.** Per FIPS 204 §3.4 the
 *   per-signature nonce is mixed with fresh randomness from the system
 *   RNG on every call. Two signs over the same `(sk, ctx, message)`
 *   produce **distinct** signature bytes; both verify under the same
 *   public key. Hedged signing frustrates the fault-injection attack
 *   class against deterministic ML-DSA where an adversary who can flip
 *   a single bit during the `z` computation can differentiate two
 *   signatures of the same message and recover `s1`/`s2` by lattice
 *   differential analysis. This is the wallet's default.
 *
 * - `randomized: false` — **deterministic, opt-in.** Use only when the
 *   deterministic property is itself a security or protocol requirement
 *   — e.g. RANDAO-style verifiable beacon contributions where every
 *   validator must produce the same signature for the same input, or
 *   KAT / ACVP vector reproduction. Prefer the `signDeterministic`
 *   helper to signal intent at the call site rather than passing a
 *   positional boolean.
 *
 * @param {Uint8Array} sk - Secret key (must be CryptoSecretKeyBytes bytes)
 * @param {Uint8Array} message - Message to sign
 * @param {Uint8Array} ctx - FIPS 204 context bytes (wallet layer passes the
 *   domain-separated `"ZOND" || version || descriptor` context)
 * @param {boolean} [randomized=true] - `true` for hedged (recommended),
 *   `false` for deterministic.
 * @returns {Uint8Array} signature
 * @throws {Error} If sk, message, or ctx is invalid
 */
function sign(sk, message, ctx, randomized = true) {
  if (!isBytes(sk)) {
    throw typedError('ERR_SK_TYPE', 'sk must be Uint8Array or Buffer');
  }
  if (sk.length !== CryptoSecretKeyBytes) {
    throw typedError('ERR_SK_LENGTH', `sk must be ${CryptoSecretKeyBytes} bytes, got ${sk.length}`);
  }
  if (!isBytes(message)) {
    throw typedError('ERR_MESSAGE_TYPE', 'message must be Uint8Array or Buffer');
  }
  if (!isBytes(ctx)) {
    throw typedError('ERR_CTX_TYPE', 'ctx must be Uint8Array or Buffer');
  }
  if (typeof randomized !== 'boolean') {
    throw typedError('ERR_RANDOMIZED_TYPE', 'randomized must be a boolean');
  }

  const sm = cryptoSign(message, sk, randomized, ctx);
  const signature = sm.slice(0, CryptoBytes);
  return signature;
}

/**
 * Deterministic signing helper. Thin wrapper around {@link sign} with
 * `randomized: false` that signals caller intent at the API surface
 * rather than via a positional boolean. Use only when determinism is
 * itself a protocol requirement (see {@link sign} JSDoc). For all
 * other cases prefer {@link sign}, which defaults to hedged signing
 * per FIPS 204 §3.4 and TOB-QRLLIB-6.
 *
 * @param {Uint8Array} sk - Secret key
 * @param {Uint8Array} message - Message to sign
 * @param {Uint8Array} ctx - FIPS 204 context bytes
 * @returns {Uint8Array} signature
 */
function signDeterministic(sk, message, ctx) {
  return sign(sk, message, ctx, false);
}

/**
 * Verify a signature.
 * @param {Uint8Array} signature - Signature to verify (must be CryptoBytes bytes)
 * @param {Uint8Array} message - Original message
 * @param {Uint8Array} pk - Public key (must be CryptoPublicKeyBytes bytes)
 * @param {Uint8Array} ctx - FIPS 204 context bytes (wallet layer passes the
 *   domain-separated `"ZOND" || version || descriptor` context)
 * @returns {boolean}
 * @throws {Error} If signature, message, pk, or ctx is invalid
 */
function verify(signature, message, pk, ctx) {
  if (!isBytes(signature)) {
    throw typedError('ERR_SIGNATURE_TYPE', 'signature must be Uint8Array or Buffer');
  }
  if (signature.length !== CryptoBytes) {
    throw typedError('ERR_SIGNATURE_LENGTH', `signature must be ${CryptoBytes} bytes, got ${signature.length}`);
  }
  if (!isBytes(message)) {
    throw typedError('ERR_MESSAGE_TYPE', 'message must be Uint8Array or Buffer');
  }
  if (!isBytes(pk)) {
    throw typedError('ERR_PK_TYPE', 'pk must be Uint8Array or Buffer');
  }
  if (pk.length !== CryptoPublicKeyBytes) {
    throw typedError('ERR_PK_LENGTH', `pk must be ${CryptoPublicKeyBytes} bytes, got ${pk.length}`);
  }
  if (!isBytes(ctx)) {
    throw typedError('ERR_CTX_TYPE', 'ctx must be Uint8Array or Buffer');
  }

  const sigBytes = new Uint8Array(signature);
  const msgBytes = new Uint8Array(message);
  const pkBytes = new Uint8Array(pk);
  return cryptoSignVerify(sigBytes, msgBytes, pkBytes, ctx);
}

/**
 * ML-DSA-87 Wallet object encapsulating descriptor, seeds and keypair.
 * @module wallet/ml_dsa_87/wallet
 */


/**
 * Property names that carry secret material. Kept non-enumerable so that
 * `Object.keys`, `JSON.stringify`, `{...wallet}`, and default `util.inspect`
 * do not surface them — defense-in-depth against accidental leakage through
 * logs, crash reporters, serializers, etc. Direct access (e.g. `w.sk`)
 * still works for legitimate callers; see `toJSON()` for the redacted
 * public shape.
 */
const SECRET_FIELDS = ['seed', 'sk', 'extendedSeed', '_zeroized'];

/**
 * Failure reasons returned by {@link Wallet.verifyWithReason}. See that
 * method's JSDoc for the meaning of each value.
 *
 * @typedef {'invalid-descriptor'
 *   | 'invalid-signature-type'
 *   | 'invalid-signature-length'
 *   | 'invalid-message-type'
 *   | 'invalid-pk-type'
 *   | 'invalid-pk-length'
 *   | 'weak-public-key'
 *   | 'verification-failed'} VerifyFailureReason
 */

class Wallet {
  /**
   * @param {{descriptor: Descriptor, seed: Seed, pk: Uint8Array, sk: Uint8Array}} opts
   *
   * Ownership contract:
   *
   * - `descriptor` and `seed` are taken **by ownership**. Callers must not
   *   retain, mutate, or zeroize them after construction — `zeroize()`
   *   assumes the wallet is their sole owner. The static factories uphold
   *   this internally; `newWalletFromSeed` defensively copies the caller's
   *   Seed so external code never shares secret-bearing state with a Wallet.
   * - `pk` and `sk` are **defensively copied** into plain `Uint8Array`
   *   instances. Any `Uint8Array` subclass is accepted (notably Node's
   *   `Buffer`), but no subclass is ever retained: `Buffer.prototype.slice`
   *   returns a *shared view* rather than a copy, so storing a caller's
   *   Buffer would make `getPK()`/`getSK()` alias live key state — letting
   *   a holder of a supposedly-public pk copy rewrite the wallet's identity,
   *   and turning the documented `sk.fill(0)` hygiene step into destruction
   *   of the wallet's own secret key.
   *   Because the wallet holds its own copy, `zeroize()` cannot reach the
   *   caller's `pk`/`sk` buffers; callers stay responsible for zeroizing
   *   those themselves (the same division of duty as `newWalletFromSeed`).
   */
  constructor({ descriptor, seed, pk, sk }) {
    if (!(descriptor instanceof Descriptor)) {
      throw new Error('descriptor must be a Descriptor instance');
    }
    if (!(seed instanceof Seed)) {
      throw new Error('seed must be a Seed instance');
    }
    if (!(pk instanceof Uint8Array)) {
      throw new Error('pk must be a Uint8Array');
    }
    if (pk.length !== CryptoPublicKeyBytes) {
      throw new Error(`pk must be ${CryptoPublicKeyBytes} bytes, got ${pk.length}`);
    }
    // Snapshot before validating, and keep the snapshot: the check and the
    // key the wallet holds must see the same bytes, which a caller's buffer
    // (or a SharedArrayBuffer view another thread can write) does not
    // guarantee. The copy is also the normalisation to a plain Uint8Array
    // the ownership contract above requires.
    const pkBytes = Uint8Array.from(pk);
    // Under a weak public key (too few large t1 coefficients) the verifier
    // accepts a signature anyone can compute from the key alone, so no
    // wallet may be built under one. Type and length were checked above,
    // so the only verdict reachable here is 'weak-public-key'. See
    // SECURITY.md "Public Key Validation".
    const pkCheck = validatePublicKey(pkBytes);
    if (pkCheck.ok === false) {
      throw new Error(`pk is a weak ML-DSA-87 public key (${pkCheck.reason})`);
    }
    if (!(sk instanceof Uint8Array)) {
      throw new Error('sk must be a Uint8Array');
    }
    if (sk.length !== CryptoSecretKeyBytes) {
      throw new Error(`sk must be ${CryptoSecretKeyBytes} bytes, got ${sk.length}`);
    }
    const skBytes = Uint8Array.from(sk);
    // Type and length were checked above, so the only verdict reachable
    // here is 'invalid-sk-encoding': an s1 or s2 field of 5, 6 or 7, which
    // key generation never writes and which @theqrl/mldsa87 refuses to sign
    // with. Reject it at construction rather than at the first sign().
    const skCheck = validateSecretKey(skBytes);
    if (skCheck.ok === false) {
      skBytes.fill(0);
      throw new Error(`sk is not a valid ML-DSA-87 secret key (${skCheck.reason})`);
    }
    this.descriptor = descriptor;
    this.seed = seed;
    this.pk = pkBytes;
    this.sk = skBytes;
    this.extendedSeed = ExtendedSeed.newExtendedSeed(descriptor, seed);
    /** @private */
    this._zeroized = false;
    for (const name of SECRET_FIELDS) {
      Object.defineProperty(this, name, { enumerable: false });
    }
  }

  /**
   * Create a new random wallet (non-deterministic).
   * @param {[number, number]} [metadata=[0,0]]
   * @returns {Wallet}
   */
  static newWallet(metadata = [0, 0]) {
    const descriptor = newMLDSA87Descriptor(metadata);
    const seedBytes = randomBytes(48);
    let sk;
    try {
      const seed = new Seed(seedBytes);
      const keypair = keygen(seed);
      sk = keypair.sk;
      return new Wallet({ descriptor, seed, pk: keypair.pk, sk });
    } finally {
      seedBytes.fill(0);
      if (sk) sk.fill(0);
    }
  }

  /**
   * Create a wallet deterministically from an existing seed.
   *
   * The caller's `Seed` instance is **defensively copied**: the wallet and
   * the caller's object have independent lifecycles. Zeroizing the input
   * Seed afterwards does not affect the wallet, and `wallet.zeroize()`
   * does not reach the caller's instance — the caller stays responsible
   * for zeroizing their own copy.
   *
   * @param {Seed} seed
   * @param {[number, number]} [metadata=[0,0]]
   * @returns {Wallet}
   */
  static newWalletFromSeed(seed, metadata = [0, 0]) {
    const descriptor = newMLDSA87Descriptor(metadata);
    let sk;
    let seedBytes;
    try {
      const keypair = keygen(seed);
      sk = keypair.sk;
      // Copy the caller's Seed so no secret-bearing state is shared across
      // the API boundary; zeroize the transient byte buffer once wrapped.
      seedBytes = seed.toBytes();
      return new Wallet({ descriptor, seed: new Seed(seedBytes), pk: keypair.pk, sk });
    } finally {
      if (seedBytes) seedBytes.fill(0);
      if (sk) sk.fill(0);
    }
  }

  /**
   * @param {ExtendedSeed} extendedSeed
   * @returns {Wallet}
   */
  static newWalletFromExtendedSeed(extendedSeed) {
    const descriptor = extendedSeed.getDescriptor();
    const seed = extendedSeed.getSeed();
    let sk;
    try {
      const keypair = keygen(seed);
      sk = keypair.sk;
      return new Wallet({ descriptor, seed, pk: keypair.pk, sk });
    } finally {
      if (sk) sk.fill(0);
    }
  }

  /**
   * @param {string} mnemonic
   * @returns {Wallet}
   */
  static newWalletFromMnemonic(mnemonic) {
    const bin = mnemonicToBin(mnemonic);
    try {
      const extendedSeed = new ExtendedSeed(bin);
      return this.newWalletFromExtendedSeed(extendedSeed);
    } finally {
      bin.fill(0);
    }
  }

  /** @returns {Uint8Array} */
  getAddress() {
    return getAddressFromPKAndDescriptor(this.pk, this.descriptor);
  }

  /**
   * @returns {string} Address with `Q` prefix and lowercase hex body. Pass
   *   through `toChecksumAddress` to obtain the EIP-55-style mixed-case
   *   checksummed form.
   */
  getAddressStr() {
    return addressToString(this.getAddress());
  }

  /** @returns {Descriptor} */
  getDescriptor() {
    return new Descriptor(this.descriptor.toBytes());
  }

  /**
   * @private
   * @throws {Error} If the wallet has been zeroized.
   */
  _requireLive() {
    if (this._zeroized) {
      throw new Error('Wallet has been zeroized');
    }
  }

  /** @returns {ExtendedSeed} */
  getExtendedSeed() {
    this._requireLive();
    return ExtendedSeed.from(this.extendedSeed.toBytes());
  }

  /** @returns {Seed} */
  getSeed() {
    this._requireLive();
    return new Seed(this.seed.toBytes());
  }

  /** @returns {string} hex(ExtendedSeed) */
  getHexExtendedSeed() {
    this._requireLive();
    return `0x${bytesToHex(this.getExtendedSeed().toBytes())}`;
  }

  /** @returns {string} */
  getMnemonic() {
    this._requireLive();
    return binToMnemonic(this.getExtendedSeed().toBytes());
  }

  /**
   * Returns an independent copy of the public key.
   *
   * Always a plain `Uint8Array`, never a `Uint8Array` subclass, regardless
   * of what the wallet was constructed with. Mutating the result can never
   * reach the wallet's internal key or the address derived from it.
   *
   * @returns {Uint8Array}
   */
  getPK() {
    return Uint8Array.from(this.pk);
  }

  /**
   * Returns a copy of the secret key.
   *
   * Always a plain `Uint8Array`, never a `Uint8Array` subclass, so the
   * returned buffer is genuinely independent of the wallet's internal state.
   *
   * @returns {Uint8Array}
   * @warning Caller is responsible for zeroing the returned buffer when done
   * (e.g. `sk.fill(0)`). The Wallet's `zeroize()` method cannot reach copies
   * returned by this method.
   */
  getSK() {
    this._requireLive();
    return Uint8Array.from(this.sk);
  }

  /**
   * Sign a message. The wallet binds the signature to its descriptor via
   * the domain-separated signing context; callers do not need to pass it
   * explicitly.
   *
   * Signing is **hedged** by default (FIPS 204 §3.4, recommended per
   * TOB-QRLLIB-6) — two signs over the same `(wallet, message)` pair
   * produce distinct signature bytes that both verify under the same
   * public key. For protocols that require deterministic signatures
   * (RANDAO-style verifiable beacon contributions, KAT / ACVP vector
   * reproduction), use {@link Wallet#signDeterministic} instead.
   *
   * @param {Uint8Array} message
   * @returns {Uint8Array} Signature bytes.
   */
  sign(message) {
    this._requireLive();
    return sign(this.sk, message, signingContext(this.descriptor));
  }

  /**
   * Sign a message deterministically (FIPS 204 §3.5). The same
   * `(wallet, message)` pair always yields byte-identical signatures.
   * Use only when determinism is itself a protocol requirement (see
   * {@link Wallet#sign} for the recommended hedged default and the
   * TOB-QRLLIB-6 rationale).
   *
   * @param {Uint8Array} message
   * @returns {Uint8Array} Signature bytes.
   */
  signDeterministic(message) {
    this._requireLive();
    return signDeterministic(this.sk, message, signingContext(this.descriptor));
  }

  /**
   * Verify a signature. The descriptor is required so verification uses
   * the same domain-separated context that signing did.
   *
   * **Total over malformed inputs**: wrong-typed or wrong-length
   * signature/message/pk and a non-Descriptor descriptor all return
   * `false` — this boundary never throws. A weak public key
   * (see {@link Wallet.verifyWithReason}) also returns
   * `false`, whatever the signature. Use
   * {@link Wallet.verifyWithReason} when you need to distinguish *why*
   * verification failed.
   *
   * @param {Uint8Array} signature
   * @param {Uint8Array} message
   * @param {Uint8Array} pk
   * @param {Descriptor} descriptor
   * @returns {boolean}
   */
  static verify(signature, message, pk, descriptor) {
    return Wallet.verifyWithReason(signature, message, pk, descriptor).ok;
  }

  /**
   * Verify a signature with a discriminated failure reason (TOB-QRLLIB-14
   * — port from the `go-qrllib` Trail of Bits engagement). Returns
   * `{ ok: true }` on success, or `{ ok: false, reason }` with a typed
   * reason on failure. This is a non-destructive companion to
   * {@link Wallet.verify} — the boolean form is unchanged.
   *
   * Failure-reason taxonomy:
   *  - `'invalid-descriptor'` — `descriptor` is not a `Descriptor` instance
   *  - `'invalid-signature-type'` — `signature` is not a `Uint8Array`
   *  - `'invalid-signature-length'` — `signature` is the wrong byte length
   *  - `'invalid-message-type'` — `message` is not a `Uint8Array`
   *  - `'invalid-pk-type'` — `pk` is not a `Uint8Array`
   *  - `'invalid-pk-length'` — `pk` is the wrong byte length
   *  - `'weak-public-key'` — `pk` is well-formed but has too few large t1
   *    coefficients, so the verifier would accept a signature anyone can
   *    compute from the key alone; rejected before the primitive runs
   *    (see below)
   *  - `'verification-failed'` — well-formed inputs, signature does not verify
   *
   * The boolean {@link Wallet.verify} collapses all of these into `false`
   * to preserve constant-time semantics at the verification boundary;
   * `verifyWithReason` exposes them only for diagnostic / error-reporting
   * use cases (e.g. wallet UI telling the user the descriptor is wrong vs.
   * the signature is forged). Do not branch program logic on the reason
   * in security-sensitive paths.
   *
   * The weak-key check is not part of FIPS 204. A key is weak unless at
   * least 76 of its 2048 t1 coefficients lie in [96, 415] or [608, 927];
   * under a weak key the verifier accepts a signature anyone can compute
   * from the key alone, and the standard requires it to (Wycheproof tcId
   * 66, 174 and 240), so `@theqrl/mldsa87` accepts it and this method
   * rejects it first. go-qrllib, rust-qrllib and qrypto.js apply the same
   * rule and share its test vectors. Key generation never produces a weak
   * key. SECURITY.md "Public Key Validation" has the derivation.
   *
   * @param {Uint8Array} signature
   * @param {Uint8Array} message
   * @param {Uint8Array} pk
   * @param {Descriptor} descriptor
   * @returns {{ok: true} | {ok: false, reason: VerifyFailureReason}}
   */
  static verifyWithReason(signature, message, pk, descriptor) {
    if (!(descriptor instanceof Descriptor)) {
      return { ok: false, reason: 'invalid-descriptor' };
    }
    if (!(signature instanceof Uint8Array)) {
      return { ok: false, reason: 'invalid-signature-type' };
    }
    if (!(message instanceof Uint8Array)) {
      return { ok: false, reason: 'invalid-message-type' };
    }
    if (!(pk instanceof Uint8Array)) {
      return { ok: false, reason: 'invalid-pk-type' };
    }
    // Snapshot so the weak-key check and the verifier see the same bytes;
    // a caller's buffer can change between the two (a SharedArrayBuffer
    // view written by another thread), and the check must gate exactly the
    // key that is verified against.
    const pkBytes = Uint8Array.from(pk);
    // The primitive accepts signatures under a weak key, so the rejection
    // happens here, before it runs. Only the weak-key verdict is used:
    // validatePublicKey also reports a wrong length, but that is left to
    // the lower layer so the existing order of 'invalid-signature-length'
    // and 'invalid-pk-length' is unchanged.
    const pkCheck = validatePublicKey(pkBytes);
    if (pkCheck.ok === false && pkCheck.reason === 'weak-public-key') {
      return { ok: false, reason: 'weak-public-key' };
    }
    // Length checks delegate to the lower layer, whose validation errors
    // carry stable machine-readable `code`s (see crypto.js `typedError`);
    // we classify by code, never by message text. The final `throw e` in
    // the catch block below is a defensive safety net — given the type
    // pre-checks above, the only lower-layer failures reachable here are
    // the two length codes. If a future lower-layer change introduces an
    // unclassified error, we want the surprise to propagate rather than
    // be silently collapsed into 'verification-failed'. The re-raise is
    // therefore unreachable from any current public-API call site;
    // covered by inspection rather than by a test that would have to
    // monkey-patch the lower layer.
    try {
      const ok = verify(signature, message, pkBytes, signingContext(descriptor));
      return ok ? { ok: true } : { ok: false, reason: 'verification-failed' };
    } catch (e) {
      const { code } = /** @type {Error & {code?: string}} */ (e);
      if (code === 'ERR_SIGNATURE_LENGTH') {
        return { ok: false, reason: 'invalid-signature-length' };
      }
      if (code === 'ERR_PK_LENGTH') {
        return { ok: false, reason: 'invalid-pk-length' };
      }
      /* c8 ignore next 2 */
      throw e;
    }
  }

  /**
   * Redacted JSON shape used by `JSON.stringify`. Returns only public
   * information — address and public key. Secret material (sk, seed,
   * extendedSeed) is intentionally excluded so that accidental
   * serialization through logs, crash reporters, telemetry, structured
   * clone, or object spreading cannot leak secrets.
   *
   * Callers who need the raw material must ask for it explicitly via
   * `getSK()`, `getSeed()`, `getExtendedSeed()`, or `getMnemonic()`.
   *
   * @returns {{address: string, pk: string}}
   */
  toJSON() {
    return {
      address: this.getAddressStr(),
      pk: `0x${bytesToHex(this.pk)}`,
    };
  }

  /**
   * Safe representation for Node's `util.inspect` / `console.log`.
   * Never includes secret material.
   * @returns {string}
   */
  [Symbol.for('nodejs.util.inspect.custom')]() {
    const state = this._zeroized ? 'zeroized' : 'live';
    const addr = this._zeroized ? '<zeroized>' : this.getAddressStr();
    return `Wallet { address: '${addr}', state: '${state}', <secret material redacted> }`;
  }

  /**
   * Securely zeroize sensitive key material.
   * Call this when the wallet is no longer needed to minimize
   * the window where secrets exist in memory.
   *
   * Note: JavaScript garbage collection may retain copies;
   * this provides best-effort zeroization.
   */
  zeroize() {
    if (this.sk) {
      this.sk.fill(0);
      this.sk = null;
    }
    if (this.seed) {
      this.seed.zeroize();
      this.seed = null;
    }
    if (this.extendedSeed) {
      this.extendedSeed.zeroize();
      this.extendedSeed = null;
    }
    this._zeroized = true;
  }
}

/**
 * Auto-select wallet implementation based on the ExtendedSeed descriptor.
 * @module wallet/factory
 */


/**
 * Construct a wallet from an ExtendedSeed by auto-selecting the correct implementation.
 *
 * @param {ExtendedSeed|Uint8Array|string} extendedSeed - ExtendedSeed instance, 51 bytes or hex string.
 * @returns {MLDSA87} Wallet instance
 * @throws {Error} If wallet type is unsupported
 */
function newWalletFromExtendedSeed(extendedSeed) {
  let ext;
  if (extendedSeed instanceof Uint8Array || isHexLike(extendedSeed)) {
    ext = ExtendedSeed.from(extendedSeed);
  } else if (extendedSeed instanceof ExtendedSeed) {
    ext = extendedSeed;
  } else {
    throw new Error('Unsupported extendedSeed input');
  }

  const desc = ext.getDescriptor();
  switch (desc.type()) {
    case WalletType.ML_DSA_87:
      return Wallet.newWalletFromExtendedSeed(ext);
    // case WalletType.SPHINCSPLUS_256S:
    //   Not yet implemented - reserved for future use
    /* c8 ignore next 2 */
    default:
      throw new Error(`Unsupported wallet type: ${desc.type()}`);
  }
}

exports.ADDRESS_SIZE = ADDRESS_SIZE;
exports.DESCRIPTOR_SIZE = DESCRIPTOR_SIZE;
exports.Descriptor = Descriptor;
exports.EXTENDED_SEED_SIZE = EXTENDED_SEED_SIZE;
exports.ExtendedSeed = ExtendedSeed;
exports.MLDSA87 = Wallet;
exports.SEED_SIZE = SEED_SIZE;
exports.SIGNING_CONTEXT_PREFIX = SIGNING_CONTEXT_PREFIX;
exports.SIGNING_CONTEXT_SIZE = SIGNING_CONTEXT_SIZE;
exports.SIGNING_CONTEXT_VERSION = SIGNING_CONTEXT_VERSION;
exports.Seed = Seed;
exports.WalletType = WalletType;
exports.addressToString = addressToString;
exports.getAddressFromPKAndDescriptor = getAddressFromPKAndDescriptor;
exports.isValidAddress = isValidAddress;
exports.isValidChecksumAddress = isValidChecksumAddress;
exports.newMLDSA87Descriptor = newMLDSA87Descriptor;
exports.newWalletFromExtendedSeed = newWalletFromExtendedSeed;
exports.signingContext = signingContext;
exports.stringToAddress = stringToAddress;
exports.toChecksumAddress = toChecksumAddress;
