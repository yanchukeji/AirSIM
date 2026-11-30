import Foundation

/// IETF ChaCha20-Poly1305 (RFC 8439). Noise uses a 96-bit nonce laid out as
/// four zero bytes followed by a little-endian 64-bit counter.
enum ChaChaPoly {
    static func seal(key: [UInt8], nonce: UInt64, ad: [UInt8], plaintext: [UInt8]) -> [UInt8]? {
        guard key.count == 32 else { return nil }
        let nonceBytes = nonceBytes(nonce)
        let oneTime = Array(keystream(key: key, nonce: nonceBytes, counter: 0, length: 32).prefix(32))
        let ciphertext = xorKeystream(key: key, nonce: nonceBytes, counter: 1, input: plaintext)
        let tag = poly1305(key: oneTime, data: aeadInput(ad: ad, ciphertext: ciphertext))
        return ciphertext + tag
    }

    static func open(key: [UInt8], nonce: UInt64, ad: [UInt8], ciphertext: [UInt8]) -> [UInt8]? {
        guard key.count == 32, ciphertext.count >= 16 else { return nil }
        let nonceBytes = nonceBytes(nonce)
        let oneTime = Array(keystream(key: key, nonce: nonceBytes, counter: 0, length: 32).prefix(32))
        let body = Array(ciphertext.dropLast(16))
        let tag = Array(ciphertext.suffix(16))
        let expected = poly1305(key: oneTime, data: aeadInput(ad: ad, ciphertext: body))
        guard FixedTime.equal(expected, tag) else { return nil }
        return xorKeystream(key: key, nonce: nonceBytes, counter: 1, input: body)
    }

    static func block(key: [UInt8], counter: UInt32, nonce: [UInt8]) -> [UInt8] {
        var state = [UInt32](repeating: 0, count: 16)
        state[0] = 0x61707865
        state[1] = 0x3320646E
        state[2] = 0x79622D32
        state[3] = 0x6B206574
        for index in 0..<8 { state[4 + index] = load32(key, index * 4) }
        state[12] = counter
        state[13] = load32(nonce, 0)
        state[14] = load32(nonce, 4)
        state[15] = load32(nonce, 8)
        var working = state
        for _ in 0..<10 {
            quarter(&working, 0, 4, 8, 12)
            quarter(&working, 1, 5, 9, 13)
            quarter(&working, 2, 6, 10, 14)
            quarter(&working, 3, 7, 11, 15)
            quarter(&working, 0, 5, 10, 15)
            quarter(&working, 1, 6, 11, 12)
            quarter(&working, 2, 7, 8, 13)
            quarter(&working, 3, 4, 9, 14)
        }
        var out = [UInt8]()
        out.reserveCapacity(64)
        for index in 0..<16 { store32(working[index] &+ state[index], into: &out) }
        return out
    }

    static func poly1305(key: [UInt8], data: [UInt8]) -> [UInt8] {
        var r = Array(key.prefix(16))
        let s = Array(key.dropFirst(16).prefix(16))
        r[3] &= 15
        r[7] &= 15
        r[11] &= 15
        r[15] &= 15
        r[4] &= 252
        r[8] &= 252
        r[12] &= 252
        let rInt = LEInt(r)
        var h = LEInt.zero
        var offset = 0
        while offset < data.count {
            let n = min(16, data.count - offset)
            var block = Array(data[offset..<(offset + n)])
            block.append(1)
            h = ((h + LEInt(block)) * rInt).mod2p130m5()
            offset += n
        }
        return (h + LEInt(s)).lowBytes(16)
    }

    private static func nonceBytes(_ n: UInt64) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 12)
        var value = n
        for index in 0..<8 {
            out[4 + index] = UInt8(value & 0xFF)
            value >>= 8
        }
        return out
    }

    private static func aeadInput(ad: [UInt8], ciphertext: [UInt8]) -> [UInt8] {
        var data = ad
        data.append(contentsOf: [UInt8](repeating: 0, count: (16 - ad.count % 16) % 16))
        data.append(contentsOf: ciphertext)
        data.append(contentsOf: [UInt8](repeating: 0, count: (16 - ciphertext.count % 16) % 16))
        data.append(contentsOf: le64(ad.count))
        data.append(contentsOf: le64(ciphertext.count))
        return data
    }

    private static func le64(_ value: Int) -> [UInt8] {
        var n = UInt64(value)
        var out = [UInt8](repeating: 0, count: 8)
        for index in 0..<8 {
            out[index] = UInt8(n & 0xFF)
            n >>= 8
        }
        return out
    }

    private static func keystream(key: [UInt8], nonce: [UInt8], counter: UInt32, length: Int) -> [UInt8] {
        var out = [UInt8]()
        out.reserveCapacity(length)
        var blockCounter = counter
        while out.count < length {
            out.append(contentsOf: block(key: key, counter: blockCounter, nonce: nonce))
            blockCounter &+= 1
        }
        return Array(out.prefix(length))
    }

    private static func xorKeystream(key: [UInt8], nonce: [UInt8], counter: UInt32, input: [UInt8]) -> [UInt8] {
        if input.isEmpty { return [] }
        let stream = keystream(key: key, nonce: nonce, counter: counter, length: input.count)
        return zip(input, stream).map { $0 ^ $1 }
    }

    private static func quarter(_ s: inout [UInt32], _ a: Int, _ b: Int, _ c: Int, _ d: Int) {
        s[a] = s[a] &+ s[b]
        s[d] ^= s[a]
        s[d] = rotl(s[d], 16)
        s[c] = s[c] &+ s[d]
        s[b] ^= s[c]
        s[b] = rotl(s[b], 12)
        s[a] = s[a] &+ s[b]
        s[d] ^= s[a]
        s[d] = rotl(s[d], 8)
        s[c] = s[c] &+ s[d]
        s[b] ^= s[c]
        s[b] = rotl(s[b], 7)
    }

    private static func rotl(_ x: UInt32, _ n: UInt32) -> UInt32 {
        (x << n) | (x >> (32 - n))
    }

    private static func load32(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
        UInt32(bytes[offset])
            | (UInt32(bytes[offset + 1]) << 8)
            | (UInt32(bytes[offset + 2]) << 16)
            | (UInt32(bytes[offset + 3]) << 24)
    }

    private static func store32(_ value: UInt32, into out: inout [UInt8]) {
        out.append(UInt8(value & 0xFF))
        out.append(UInt8((value >> 8) & 0xFF))
        out.append(UInt8((value >> 16) & 0xFF))
        out.append(UInt8((value >> 24) & 0xFF))
    }
}

/// Little-endian integer used only to reduce Poly1305 modulo 2^130-5.
struct LEInt: Equatable {
    private var limbs: [UInt8]

    static let zero = LEInt(limbs: [0])

    init(_ bytes: [UInt8]) {
        limbs = bytes.isEmpty ? [0] : bytes
        trim()
    }

    private init(limbs: [UInt8]) {
        self.limbs = limbs.isEmpty ? [0] : limbs
        trim()
    }

    static func + (lhs: LEInt, rhs: LEInt) -> LEInt {
        let count = max(lhs.limbs.count, rhs.limbs.count)
        var out = [UInt8](repeating: 0, count: count + 1)
        var carry = 0
        for index in 0..<out.count {
            let sum = carry
                + (index < lhs.limbs.count ? Int(lhs.limbs[index]) : 0)
                + (index < rhs.limbs.count ? Int(rhs.limbs[index]) : 0)
            out[index] = UInt8(sum & 0xFF)
            carry = sum >> 8
        }
        return LEInt(limbs: out)
    }

    static func - (lhs: LEInt, rhs: LEInt) -> LEInt {
        var out = lhs.limbs
        var borrow = 0
        for index in 0..<max(out.count, rhs.limbs.count) {
            if index == out.count { out.append(0) }
            let sub = Int(out[index]) - borrow - (index < rhs.limbs.count ? Int(rhs.limbs[index]) : 0)
            if sub < 0 {
                out[index] = UInt8(sub + 256)
                borrow = 1
            } else {
                out[index] = UInt8(sub)
                borrow = 0
            }
        }
        return LEInt(limbs: out)
    }

    static func * (lhs: LEInt, rhs: LEInt) -> LEInt {
        var out = [UInt8](repeating: 0, count: lhs.limbs.count + rhs.limbs.count + 1)
        for i in lhs.limbs.indices {
            var carry = 0
            for j in rhs.limbs.indices {
                let index = i + j
                let product = Int(out[index]) + Int(lhs.limbs[i]) * Int(rhs.limbs[j]) + carry
                out[index] = UInt8(product & 0xFF)
                carry = product >> 8
            }
            var index = i + rhs.limbs.count
            while carry > 0 {
                let product = Int(out[index]) + carry
                out[index] = UInt8(product & 0xFF)
                carry = product >> 8
                index += 1
            }
        }
        return LEInt(limbs: out)
    }

    static func < (lhs: LEInt, rhs: LEInt) -> Bool {
        let count = max(lhs.limbs.count, rhs.limbs.count)
        for index in stride(from: count - 1, through: 0, by: -1) {
            let l = index < lhs.limbs.count ? lhs.limbs[index] : 0
            let r = index < rhs.limbs.count ? rhs.limbs[index] : 0
            if l != r { return l < r }
        }
        return false
    }

    func mod2p130m5() -> LEInt {
        var value = self
        for _ in 0..<6 {
            let high = value.shiftRight(130)
            if high == .zero { break }
            value = value.mask(bits: 130) + (high * LEInt([5]))
        }
        let modulus = LEInt.pow2(130) - LEInt([5])
        var guardrail = 0
        while !(value < modulus) && guardrail < 4 {
            value = value - modulus
            guardrail += 1
        }
        return value
    }

    func lowBytes(_ count: Int) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: count)
        for index in 0..<min(count, limbs.count) { out[index] = limbs[index] }
        return out
    }

    private func shiftRight(_ bits: Int) -> LEInt {
        let byteShift = bits / 8
        let bitShift = bits % 8
        guard byteShift < limbs.count else { return .zero }
        var out = Array(limbs.dropFirst(byteShift))
        if bitShift == 0 { return LEInt(limbs: out) }
        var carry: UInt8 = 0
        for index in stride(from: out.count - 1, through: 0, by: -1) {
            let current = out[index]
            out[index] = (current >> bitShift) | carry
            carry = current << (8 - bitShift)
        }
        return LEInt(limbs: out)
    }

    private func mask(bits: Int) -> LEInt {
        let byteCount = (bits + 7) / 8
        var out = [UInt8](repeating: 0, count: byteCount)
        for index in 0..<min(byteCount, limbs.count) { out[index] = limbs[index] }
        let remainder = bits % 8
        if remainder != 0, byteCount > 0 {
            out[byteCount - 1] &= (1 << remainder) - 1
        }
        return LEInt(limbs: out)
    }

    private static func pow2(_ bits: Int) -> LEInt {
        var bytes = [UInt8](repeating: 0, count: bits / 8 + 1)
        bytes[bits / 8] = 1 << (bits % 8)
        return LEInt(limbs: bytes)
    }

    private mutating func trim() {
        while limbs.count > 1 && limbs.last == 0 { limbs.removeLast() }
    }
}
