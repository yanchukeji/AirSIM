import Foundation

enum LanPattern: UInt8 {
    case nnpsk0 = 1
    case xx = 2

    var protocolName: String {
        switch self {
        case .nnpsk0: return "Noise_NNpsk0_25519_ChaChaPoly_SHA256"
        case .xx: return "Noise_XX_25519_ChaChaPoly_SHA256"
        }
    }
}

enum LanSecError: Error, Equatable {
    case handshake
    case frame
    case secret
    case pattern
}

protocol ByteSource: AnyObject {
    func read(_ count: Int) -> [UInt8]
}

final class CountingBytes: ByteSource {
    var next: UInt8
    init(next: UInt8) { self.next = next }
    func read(_ count: Int) -> [UInt8] {
        var out = [UInt8]()
        out.reserveCapacity(count)
        for _ in 0..<count {
            out.append(next)
            next = next &+ 1
        }
        return out
    }
}

final class SystemBytes: ByteSource {
    func read(_ count: Int) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: count)
        for index in out.indices {
            out[index] = UInt8.random(in: 0...255)
        }
        return out
    }
}

enum LanSec {
    static let magic = Array("ASL1".utf8)
    static let version: UInt8 = 1
    static let saltSize = 32
    static let maxPlaintext = 16_384
    static let pskInfo = Array("AirSIM-LAN1 psk v1".utf8)

    static func keyID(_ secret: [UInt8]) -> [UInt8] {
        Array(SHA256.digest(secret).prefix(8))
    }

    /// HKDF-SHA256 (RFC 5869). The 6-digit pairing code is not a valid input.
    static func derivePSK(secret: [UInt8], salt: [UInt8]) -> [UInt8]? {
        guard secret.count == 32, salt.count == saltSize else { return nil }
        let prk = HMACSHA256.authenticate(key: salt, message: secret)
        var material = pskInfo
        material.append(1)
        return HMACSHA256.authenticate(key: prk, message: material)
    }

    static func prologue(pattern: LanPattern, salt: [UInt8], keyID: [UInt8]) -> [UInt8] {
        var out = Array("AirSIM-LAN1".utf8)
        out.append(0)
        out.append(version)
        out.append(pattern.rawValue)
        out.append(contentsOf: salt)
        out.append(contentsOf: keyID)
        return out
    }
}

struct RecordCipher {
    var key: [UInt8]
    var n: UInt64 = 0

    mutating func seal(_ plaintext: [UInt8], ad: [UInt8] = []) -> [UInt8]? {
        guard n < UInt64.max - 1 else { return nil }
        guard let sealed = ChaChaPoly.seal(key: key, nonce: n, ad: ad, plaintext: plaintext) else { return nil }
        n += 1
        return sealed
    }

    mutating func open(_ ciphertext: [UInt8], ad: [UInt8] = []) -> [UInt8]? {
        guard n < UInt64.max - 1 else { return nil }
        guard let plain = ChaChaPoly.open(key: key, nonce: n, ad: ad, ciphertext: ciphertext) else { return nil }
        n += 1
        return plain
    }
}

final class LanInitiator {
    private let handshake: LanHandshake
    private var buffer = [UInt8]()
    private var send: RecordCipher?
    private var recv: RecordCipher?
    private var plain = [UInt8]()

    var isReady: Bool { send != nil && recv != nil }

    init(handshake: LanHandshake) {
        self.handshake = handshake
    }

    static func start(pattern: LanPattern, secret: [UInt8], rng: ByteSource) throws -> (LanInitiator, [UInt8]) {
        let salt = rng.read(LanSec.saltSize)
        let keyID: [UInt8]
        let psk: [UInt8]?
        switch pattern {
        case .nnpsk0:
            guard secret.count == 32, let derived = LanSec.derivePSK(secret: secret, salt: salt) else {
                throw LanSecError.secret
            }
            keyID = LanSec.keyID(secret)
            psk = derived
        case .xx:
            guard secret.isEmpty else { throw LanSecError.pattern }
            keyID = []
            psk = nil
        }
        let handshake = try LanHandshake(
            initiator: true,
            pattern: pattern,
            prologue: LanSec.prologue(pattern: pattern, salt: salt, keyID: keyID),
            psk: psk,
            rng: rng
        )
        let message = try handshake.write(payload: [])
        guard let hello = clientHello(pattern: pattern, salt: salt, keyID: keyID, message: message) else {
            throw LanSecError.frame
        }
        return (LanInitiator(handshake: handshake), hello)
    }

    func absorb(_ chunk: [UInt8]) throws -> [UInt8] {
        buffer.append(contentsOf: chunk)
        var reply = [UInt8]()
        if !isReady {
            guard let frame = try nextFrame(max: 256) else { return [] }
            try handshake.read(frame)
            if handshake.complete {
                send = handshake.send
                recv = handshake.recv
            } else {
                let message = try handshake.write(payload: [])
                guard handshake.complete, let framed = frameBytes(message) else { throw LanSecError.handshake }
                send = handshake.send
                recv = handshake.recv
                reply.append(contentsOf: framed)
            }
        }
        try drainApplication()
        return reply
    }

    func seal(_ plaintext: [UInt8]) throws -> [UInt8] {
        guard var cipher = send else { throw LanSecError.handshake }
        defer { send = cipher }
        if plaintext.isEmpty { return [] }
        var pending = plaintext
        var out = [UInt8]()
        while !pending.isEmpty {
            let count = min(LanSec.maxPlaintext, pending.count)
            guard let sealed = cipher.seal(Array(pending.prefix(count))),
                  let framed = frameBytes(sealed) else { throw LanSecError.frame }
            out.append(contentsOf: framed)
            pending.removeFirst(count)
        }
        return out
    }

    func takePlaintext() -> [UInt8] {
        let out = plain
        plain.removeAll(keepingCapacity: false)
        return out
    }

    private func drainApplication() throws {
        while isReady {
            guard let frame = try nextFrame(max: LanSec.maxPlaintext + 16) else { return }
            guard frame.count >= 16, var cipher = recv else { throw LanSecError.frame }
            guard let opened = cipher.open(frame) else { throw LanSecError.handshake }
            recv = cipher
            plain.append(contentsOf: opened)
        }
    }

    private func nextFrame(max: Int) throws -> [UInt8]? {
        guard buffer.count >= 2 else { return nil }
        let size = (Int(buffer[0]) << 8) | Int(buffer[1])
        if size == 0 || size > max { throw LanSecError.frame }
        guard buffer.count >= 2 + size else { return nil }
        let frame = Array(buffer[2..<(2 + size)])
        buffer.removeFirst(2 + size)
        return frame
    }

    private static func clientHello(pattern: LanPattern, salt: [UInt8], keyID: [UInt8], message: [UInt8]) -> [UInt8]? {
        guard salt.count == LanSec.saltSize, !message.isEmpty, message.count <= 256, keyID.count <= 255,
              let framed = frameBytes(message) else { return nil }
        var out = LanSec.magic
        out.append(LanSec.version)
        out.append(pattern.rawValue)
        out.append(contentsOf: salt)
        out.append(UInt8(keyID.count))
        out.append(contentsOf: keyID)
        out.append(contentsOf: framed)
        return out
    }
}

final class LanResponder {
    private let handshake: LanHandshake
    private var buffer = [UInt8]()
    private var send: RecordCipher?
    private var recv: RecordCipher?
    private var plain = [UInt8]()
    private var ready: Bool

    var isReady: Bool { ready }

    init(handshake: LanHandshake, ready: Bool) {
        self.handshake = handshake
        self.ready = ready
    }

    static func accept(hello: [UInt8], pattern: LanPattern, secret: [UInt8], rng: ByteSource) throws -> (LanResponder, [UInt8]) {
        let parsed = try parseHello(hello)
        guard parsed.pattern == pattern else { throw LanSecError.handshake }
        let psk: [UInt8]?
        switch pattern {
        case .nnpsk0:
            guard secret.count == 32, parsed.keyID == LanSec.keyID(secret),
                  let derived = LanSec.derivePSK(secret: secret, salt: parsed.salt) else {
                throw LanSecError.handshake
            }
            psk = derived
        case .xx:
            guard secret.isEmpty, parsed.keyID.isEmpty else { throw LanSecError.handshake }
            psk = nil
        }
        let handshake = try LanHandshake(
            initiator: false,
            pattern: pattern,
            prologue: LanSec.prologue(pattern: pattern, salt: parsed.salt, keyID: parsed.keyID),
            psk: psk,
            rng: rng
        )
        try handshake.read(parsed.message)
        let reply = try handshake.write(payload: [])
        guard let framed = frameBytes(reply) else { throw LanSecError.frame }
        let responder = LanResponder(handshake: handshake, ready: handshake.complete)
        if handshake.complete {
            responder.send = handshake.send
            responder.recv = handshake.recv
        }
        return (responder, framed)
    }

    func absorb(_ chunk: [UInt8]) throws -> [UInt8] {
        buffer.append(contentsOf: chunk)
        if !ready {
            guard let frame = try nextFrame(max: 256) else { return [] }
            try handshake.read(frame)
            guard handshake.complete else { throw LanSecError.handshake }
            send = handshake.send
            recv = handshake.recv
            ready = true
        }
        while ready {
            guard let frame = try nextFrame(max: LanSec.maxPlaintext + 16) else { break }
            guard frame.count >= 16, var cipher = recv else { throw LanSecError.frame }
            guard let opened = cipher.open(frame) else { throw LanSecError.handshake }
            recv = cipher
            plain.append(contentsOf: opened)
        }
        return []
    }

    func takePlaintext() -> [UInt8] {
        let out = plain
        plain.removeAll(keepingCapacity: false)
        return out
    }

    private func nextFrame(max: Int) throws -> [UInt8]? {
        guard buffer.count >= 2 else { return nil }
        let size = (Int(buffer[0]) << 8) | Int(buffer[1])
        if size == 0 || size > max { throw LanSecError.frame }
        guard buffer.count >= 2 + size else { return nil }
        let frame = Array(buffer[2..<(2 + size)])
        buffer.removeFirst(2 + size)
        return frame
    }

    private static func parseHello(_ data: [UInt8]) throws -> (pattern: LanPattern, salt: [UInt8], keyID: [UInt8], message: [UInt8]) {
        guard data.count >= 39, Array(data.prefix(4)) == LanSec.magic, data[4] == LanSec.version,
              let pattern = LanPattern(rawValue: data[5]) else { throw LanSecError.handshake }
        let salt = Array(data[6..<38])
        let idLength = Int(data[38])
        if pattern == .nnpsk0 && idLength != 8 || pattern == .xx && idLength != 0 || idLength > 32 {
            throw LanSecError.handshake
        }
        let idEnd = 39 + idLength
        guard data.count >= idEnd + 2 else { throw LanSecError.handshake }
        let keyID = Array(data[39..<idEnd])
        let messageLength = (Int(data[idEnd]) << 8) | Int(data[idEnd + 1])
        guard (1...256).contains(messageLength), data.count == idEnd + 2 + messageLength else {
            throw LanSecError.handshake
        }
        let message = Array(data[(idEnd + 2)..<(idEnd + 2 + messageLength)])
        return (pattern, salt, keyID, message)
    }
}

private func frameBytes(_ payload: [UInt8]) -> [UInt8]? {
    guard (1...65535).contains(payload.count) else { return nil }
    return [UInt8((payload.count >> 8) & 0xFF), UInt8(payload.count & 0xFF)] + payload
}

private enum Token {
    case e, s, ee, es, se, psk
}

final class LanHandshake {
    private let initiator: Bool
    private let rng: ByteSource
    private let willPSK: Bool
    private var messages: [[Token]]
    private var shouldWrite: Bool
    private var index = 0
    private var staticPrivate = [UInt8]()
    private var staticPublic = [UInt8]()
    private var ephemeralPrivate = [UInt8]()
    private var ephemeralPublic = [UInt8]()
    private var remoteEphemeral = [UInt8]()
    private var remoteStatic = [UInt8]()
    private var chaining: [UInt8]
    private var hash: [UInt8]
    private var key = [UInt8]()
    private var nonce: UInt64 = 0
    private var hasKey = false
    private(set) var complete = false
    private(set) var send: RecordCipher?
    private(set) var recv: RecordCipher?

    init(initiator: Bool, pattern: LanPattern, prologue: [UInt8], psk: [UInt8]?, rng: ByteSource) throws {
        self.initiator = initiator
        self.rng = rng
        self.shouldWrite = initiator
        if let psk {
            guard psk.count == 32 else { throw LanSecError.secret }
            willPSK = true
        } else {
            guard pattern == .xx else { throw LanSecError.pattern }
            willPSK = false
        }
        switch pattern {
        case .nnpsk0:
            messages = [[.psk, .e], [.e, .ee]]
        case .xx:
            messages = [[.e], [.e, .ee, .s, .es], [.s, .se]]
            let scalar = rng.read(32)
            guard let pub = X25519.publicKey(scalar: scalar) else { throw LanSecError.handshake }
            staticPrivate = scalar
            staticPublic = pub
        }
        let name = Array(pattern.protocolName.utf8)
        if name.count <= 32 {
            hash = name + [UInt8](repeating: 0, count: 32 - name.count)
        } else {
            hash = SHA256.digest(name)
        }
        chaining = hash
        self.psk = psk ?? []
        mixHash(prologue)
    }

    private var psk: [UInt8]

    func write(payload: [UInt8]) throws -> [UInt8] {
        guard shouldWrite, index < messages.count else { throw LanSecError.handshake }
        var out = [UInt8]()
        for token in messages[index] {
            try writeToken(token, into: &out)
        }
        shouldWrite = false
        index += 1
        out.append(contentsOf: try encryptAndHash(payload))
        if index >= messages.count { try split() }
        return out
    }

    func read(_ message: [UInt8]) throws {
        guard !shouldWrite, index < messages.count else { throw LanSecError.handshake }
        var rest = message
        for token in messages[index] {
            try readToken(token, from: &rest)
        }
        _ = try decryptAndHash(rest)
        shouldWrite = true
        index += 1
        if index >= messages.count { try split() }
    }

    private func writeToken(_ token: Token, into out: inout [UInt8]) throws {
        switch token {
        case .psk:
            guard psk.count == 32 else { throw LanSecError.handshake }
            mixKeyAndHash(psk)
        case .e:
            let scalar = rng.read(32)
            guard let pub = X25519.publicKey(scalar: scalar) else { throw LanSecError.handshake }
            ephemeralPrivate = scalar
            ephemeralPublic = pub
            out.append(contentsOf: pub)
            mixHash(pub)
            if willPSK { try mixKey(pub) }
        case .s:
            guard !staticPublic.isEmpty else { throw LanSecError.handshake }
            out.append(contentsOf: try encryptAndHash(staticPublic))
        case .ee:
            guard let shared = X25519.sharedSecret(scalar: ephemeralPrivate, point: remoteEphemeral) else {
                throw LanSecError.handshake
            }
            try mixKey(shared)
        case .es:
            let shared: [UInt8]?
            if initiator {
                shared = X25519.sharedSecret(scalar: ephemeralPrivate, point: remoteStatic)
            } else {
                shared = X25519.sharedSecret(scalar: staticPrivate, point: remoteEphemeral)
            }
            guard let shared else { throw LanSecError.handshake }
            try mixKey(shared)
        case .se:
            let shared: [UInt8]?
            if initiator {
                shared = X25519.sharedSecret(scalar: staticPrivate, point: remoteEphemeral)
            } else {
                shared = X25519.sharedSecret(scalar: ephemeralPrivate, point: remoteStatic)
            }
            guard let shared else { throw LanSecError.handshake }
            try mixKey(shared)
        }
    }

    private func readToken(_ token: Token, from message: inout [UInt8]) throws {
        switch token {
        case .psk:
            mixKeyAndHash(psk)
        case .e:
            guard message.count >= 32 else { throw LanSecError.handshake }
            remoteEphemeral = Array(message.prefix(32))
            message.removeFirst(32)
            mixHash(remoteEphemeral)
            if willPSK { try mixKey(remoteEphemeral) }
        case .s:
            let length = 32 + (hasKey ? 16 : 0)
            guard message.count >= length else { throw LanSecError.handshake }
            let encoded = Array(message.prefix(length))
            message.removeFirst(length)
            remoteStatic = try decryptAndHash(encoded)
        case .ee:
            guard let shared = X25519.sharedSecret(scalar: ephemeralPrivate, point: remoteEphemeral) else {
                throw LanSecError.handshake
            }
            try mixKey(shared)
        case .es:
            let shared: [UInt8]?
            if initiator {
                shared = X25519.sharedSecret(scalar: ephemeralPrivate, point: remoteStatic)
            } else {
                shared = X25519.sharedSecret(scalar: staticPrivate, point: remoteEphemeral)
            }
            guard let shared else { throw LanSecError.handshake }
            try mixKey(shared)
        case .se:
            let shared: [UInt8]?
            if initiator {
                shared = X25519.sharedSecret(scalar: staticPrivate, point: remoteEphemeral)
            } else {
                shared = X25519.sharedSecret(scalar: ephemeralPrivate, point: remoteStatic)
            }
            guard let shared else { throw LanSecError.handshake }
            try mixKey(shared)
        }
    }

    private func mixHash(_ data: [UInt8]) {
        hash = SHA256.digest(hash + data)
    }

    private func mixKey(_ input: [UInt8]) throws {
        let parts = noiseHKDF(chaining, input, 2)
        chaining = parts[0]
        key = parts[1]
        nonce = 0
        hasKey = true
    }

    private func mixKeyAndHash(_ input: [UInt8]) {
        let parts = noiseHKDF(chaining, input, 3)
        chaining = parts[0]
        mixHash(parts[1])
        key = parts[2]
        nonce = 0
        hasKey = true
    }

    private func encryptAndHash(_ plaintext: [UInt8]) throws -> [UInt8] {
        if !hasKey {
            mixHash(plaintext)
            return plaintext
        }
        let ad = hash
        var cipher = RecordCipher(key: key, n: nonce)
        guard let sealed = cipher.seal(plaintext, ad: ad) else { throw LanSecError.handshake }
        nonce = cipher.n
        mixHash(sealed)
        return sealed
    }

    private func decryptAndHash(_ data: [UInt8]) throws -> [UInt8] {
        if !hasKey {
            mixHash(data)
            return data
        }
        let ad = hash
        var cipher = RecordCipher(key: key, n: nonce)
        guard let plain = cipher.open(data, ad: ad) else { throw LanSecError.handshake }
        nonce = cipher.n
        mixHash(data)
        return plain
    }

    private func split() throws {
        let parts = noiseHKDF(chaining, [], 2)
        let first = RecordCipher(key: parts[0])
        let second = RecordCipher(key: parts[1])
        if initiator {
            send = first
            recv = second
        } else {
            send = second
            recv = first
        }
        complete = true
    }
}

private func noiseHKDF(_ chainingKey: [UInt8], _ input: [UInt8], _ outputs: Int) -> [[UInt8]] {
    let prk = HMACSHA256.authenticate(key: chainingKey, message: input)
    var previous = [UInt8]()
    var result = [[UInt8]]()
    for counter in 1...outputs {
        var block = previous
        block.append(UInt8(counter))
        previous = HMACSHA256.authenticate(key: prk, message: block)
        result.append(previous)
    }
    return result
}
