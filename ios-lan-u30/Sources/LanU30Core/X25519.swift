import Foundation

/// Curve25519 Montgomery ladder. Field arithmetic follows the public-domain
/// TweetNaCl scalarmult, which matches the X25519 used by the plugin's Noise stack.
enum X25519 {
    static let scalarBytes = 32

    static func publicKey(scalar: [UInt8]) -> [UInt8]? {
        guard scalar.count == scalarBytes else { return nil }
        var base = [UInt8](repeating: 0, count: 32)
        base[0] = 9
        return sharedSecret(scalar: scalar, point: base)
    }

    static func sharedSecret(scalar: [UInt8], point: [UInt8]) -> [UInt8]? {
        guard scalar.count == scalarBytes, point.count == scalarBytes else { return nil }
        let out = scalarmult(scalar, point)
        if out.allSatisfy({ $0 == 0 }) { return nil }
        return out
    }

    private static func scalarmult(_ scalar: [UInt8], _ point: [UInt8]) -> [UInt8] {
        var z = scalar
        z[31] = (scalar[31] & 127) | 64
        z[0] &= 248
        let x = unpack(point)
        var a = [Int64](repeating: 0, count: 16)
        var b = x
        var c = [Int64](repeating: 0, count: 16)
        var d = [Int64](repeating: 0, count: 16)
        a[0] = 1
        d[0] = 1
        let ladder = stride(from: 254, through: 0, by: -1)
        for i in ladder {
            let r = Int64((z[i >> 3] >> (i & 7)) & 1)
            sel(&a, &b, r)
            sel(&c, &d, r)
            let e = add(a, c)
            let aa = sub(a, c)
            let cc = add(b, d)
            let bb = sub(b, d)
            d = square(e)
            let f = square(aa)
            a = mul(cc, aa)
            c = mul(bb, e)
            let e2 = add(a, c)
            let aa2 = sub(a, c)
            b = square(aa2)
            c = sub(d, f)
            a = mul(c, clamped121665)
            a = add(a, d)
            c = mul(c, a)
            a = mul(d, f)
            d = mul(b, x)
            b = square(e2)
            sel(&a, &b, r)
            sel(&c, &d, r)
        }
        c = invert(c)
        a = mul(a, c)
        return pack(a)
    }

    private static let clamped121665: [Int64] = {
        var limb = [Int64](repeating: 0, count: 16)
        limb[0] = 0xDB41
        limb[1] = 1
        return limb
    }()

    private static func carry(_ o: inout [Int64]) {
        for i in 0..<16 {
            o[i] = o[i] &+ (Int64(1) << 16)
            let c = o[i] >> 16
            let next = (i + 1) * (i < 15 ? 1 : 0)
            let flag: Int64 = i == 15 ? 1 : 0
            let extra = 37 &* (c &- 1) &* flag
            o[next] = o[next] &+ c &- 1 &+ extra
            o[i] = o[i] &- shl(c, 16)
        }
    }

    private static func sel(_ p: inout [Int64], _ q: inout [Int64], _ bit: Int64) {
        let mask = ~(bit &- 1)
        for i in 0..<16 {
            let t = mask & (p[i] ^ q[i])
            p[i] ^= t
            q[i] ^= t
        }
    }

    private static func pack(_ n: [Int64]) -> [UInt8] {
        var t = n
        carry(&t)
        carry(&t)
        carry(&t)
        for _ in 0..<2 {
            var m = [Int64](repeating: 0, count: 16)
            m[0] = t[0] &- 0xFFED
            for i in 1..<15 {
                m[i] = t[i] &- 0xFFFF &- ((m[i - 1] >> 16) & 1)
                m[i - 1] &= 0xFFFF
            }
            m[15] = t[15] &- 0x7FFF &- ((m[14] >> 16) & 1)
            let borrow = (m[15] >> 16) & 1
            m[14] &= 0xFFFF
            sel(&t, &m, 1 &- borrow)
            _ = m
        }
        var out = [UInt8](repeating: 0, count: 32)
        for i in 0..<16 {
            out[2 * i] = UInt8(truncatingIfNeeded: t[i])
            out[2 * i + 1] = UInt8(truncatingIfNeeded: t[i] >> 8)
        }
        return out
    }

    private static func unpack(_ n: [UInt8]) -> [Int64] {
        var o = [Int64](repeating: 0, count: 16)
        for i in 0..<16 {
            o[i] = Int64(n[2 * i]) + (Int64(n[2 * i + 1]) << 8)
        }
        o[15] &= 0x7FFF
        return o
    }

    private static func add(_ a: [Int64], _ b: [Int64]) -> [Int64] {
        var o = [Int64](repeating: 0, count: 16)
        for i in 0..<16 { o[i] = a[i] &+ b[i] }
        return o
    }

    private static func sub(_ a: [Int64], _ b: [Int64]) -> [Int64] {
        var o = [Int64](repeating: 0, count: 16)
        for i in 0..<16 { o[i] = a[i] &- b[i] }
        return o
    }

    private static func mul(_ a: [Int64], _ b: [Int64]) -> [Int64] {
        var t = [Int64](repeating: 0, count: 31)
        for i in 0..<16 {
            for j in 0..<16 {
                t[i + j] = t[i + j] &+ (a[i] &* b[j])
            }
        }
        for i in 0..<15 {
            t[i] = t[i] &+ (38 &* t[i + 16])
        }
        var o = Array(t[0..<16])
        carry(&o)
        carry(&o)
        return o
    }

    private static func square(_ a: [Int64]) -> [Int64] { mul(a, a) }

    private static func invert(_ input: [Int64]) -> [Int64] {
        var c = input
        for a in stride(from: 253, through: 0, by: -1) {
            c = square(c)
            if a != 2 && a != 4 { c = mul(c, input) }
        }
        return c
    }

    private static func shl(_ value: Int64, _ bits: Int) -> Int64 {
        Int64(bitPattern: UInt64(bitPattern: value) << bits)
    }
}
