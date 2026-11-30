import XCTest
@testable import LanU30Core

final class LanSecTests: XCTestCase {
    func testX25519RFCAndNoiseScalar() {
        let scalar = hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
        let point = hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
        XCTAssertEqual(
            X25519.sharedSecret(scalar: scalar, point: point).map(hex),
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
        XCTAssertEqual(
            X25519.publicKey(scalar: Array(UInt8(0x21)...UInt8(0x40))).map(hex),
            "5869aff450549732cbaaed5e5df9b30a6da31cb0e5742bad5ad4a1a768f1a67b")
    }

    func testChaChaBlockAndPoly1305() {
        let key = Array(0...31).map(UInt8.init)
        let nonce = hex("000000090000004a00000000")
        let block = Array(ChaChaPoly.block(key: key, counter: 1, nonce: nonce).prefix(16))
        XCTAssertEqual(hex(block), "10f1e7e4d13b5915500fdd1fa32071c4")
        let polyKey = hex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
        let tag = ChaChaPoly.poly1305(key: polyKey, data: Array("Cryptographic Forum Research Group".utf8))
        XCTAssertEqual(hex(tag), "a8061dc1305136c6c22b8baf0c0127a9")
    }

    func testSixDigitCodeIsNotAPSK() {
        XCTAssertNil(LanSec.derivePSK(secret: Array("123456".utf8), salt: [UInt8](repeating: 7, count: 32)))
        XCTAssertNil(LanSec.derivePSK(secret: [UInt8](repeating: 1, count: 31), salt: [UInt8](repeating: 7, count: 32)))
        let secret = [UInt8](repeating: 0x42, count: 32)
        let salt = Array(1...32).map(UInt8.init)
        XCTAssertEqual(hex(LanSec.keyID(secret)), "425ed4e4a36b30ea")
        XCTAssertEqual(
            LanSec.derivePSK(secret: secret, salt: salt).map(hex),
            "334d044c5f4d015fe45f9e01344de44ae858ec0258ce1504984bde91eedc9034")
    }

    func testPSKVectorKeepsPlaintextOffTheWire() throws {
        let secret = [UInt8](repeating: 0x42, count: 32)
        let plain = Array(#"{"phone_number":"15550001111","sms":"验证码 482193"}"#.utf8)
        let audio = Array(String(repeating: "AUD1O-SECRET-FRAME", count: 40).utf8)
        let clientRNG = CountingBytes(next: 1)
        let (client, hello) = try LanInitiator.start(pattern: .nnpsk0, secret: secret, rng: clientRNG)
        let serverRNG = CountingBytes(next: 0x50)
        let (server, reply) = try LanResponder.accept(hello: hello, pattern: .nnpsk0, secret: secret, rng: serverRNG)
        XCTAssertEqual(try client.absorb(reply), [])
        XCTAssertTrue(client.isReady)
        let sealedPlain = try client.seal(plain)
        let sealedAudio = try client.seal(audio)
        XCTAssertEqual(try server.absorb(sealedPlain + sealedAudio), [])
        XCTAssertEqual(server.takePlaintext(), plain + audio)
        let wire = hello + sealedPlain + sealedAudio + reply
        XCTAssertEqual(SHA256.hex(SHA256.digest(wire)),
                       "10c06aec6234a279f51c8f3380786715eb2ab6486a8ab130ca9535e937c24a04")
        XCTAssertFalse(contains(wire, plain))
        XCTAssertFalse(contains(wire, audio))
        XCTAssertFalse(contains(wire, Array("15550001111".utf8)))
        XCTAssertThrowsError(try server.absorb(sealedPlain))
    }

    func testWrongSecretAndPlaintextHTTPDoNotOpen() {
        let good = [UInt8](repeating: 3, count: 32)
        let bad = [UInt8](repeating: 4, count: 32)
        let clientRNG = CountingBytes(next: 1)
        let (client, hello) = try! LanInitiator.start(pattern: .nnpsk0, secret: good, rng: clientRNG)
        XCTAssertThrowsError(try LanResponder.accept(hello: hello, pattern: .nnpsk0, secret: bad, rng: CountingBytes(next: 9)))
        XCTAssertThrowsError(try client.absorb(Array("HTTP/1.1 200 OK\r\n\r\n{\"phone_number\":\"15550001111\"}".utf8)))
    }

    func testPairingXXHidesRegistration() throws {
        let registration = Array(#"{"device_secret":"super-secret-device","phone_number":"15550001111"}"#.utf8)
        let (client, hello) = try LanInitiator.start(pattern: .xx, secret: [], rng: CountingBytes(next: 1))
        let (server, reply) = try LanResponder.accept(hello: hello, pattern: .xx, secret: [], rng: CountingBytes(next: 0x50))
        let message3 = try client.absorb(reply)
        XCTAssertFalse(message3.isEmpty)
        XCTAssertEqual(try server.absorb(message3), [])
        XCTAssertTrue(client.isReady)
        XCTAssertTrue(server.isReady)
        let sealed = try client.seal(registration)
        XCTAssertEqual(try server.absorb(sealed), [])
        XCTAssertEqual(server.takePlaintext(), registration)
        let wire = hello + message3 + sealed + reply
        XCTAssertEqual(SHA256.hex(SHA256.digest(wire)),
                       "c3a87bda3aa63452bc8d8ac2d03f42726f2393d4901e53444b99a5889068ecb8")
        XCTAssertFalse(contains(wire, Array("15550001111".utf8)))
        XCTAssertFalse(contains(wire, Array("super-secret-device".utf8)))
        XCTAssertThrowsError(try LanInitiator.start(pattern: .xx, secret: [UInt8](repeating: 1, count: 32), rng: CountingBytes(next: 1)))
    }

    func testRelayPolicyMatchesPluginMatrix() {
        let maintainer = "https://\(RelayPolicy.maintainerRelayHost)"
        let cases: [(String, String, Bool, Bool, String, String, String)] = [
            ("local", "", true, false, "", "local", ""),
            ("", "", false, false, "", "local", ""),
            ("local", "", true, false, maintainer, "reject", "cloud_relay_rejected"),
            ("local", "", false, false, maintainer + "/", "reject", "cloud_relay_rejected"),
            ("local", "", false, true, "", "reject", "local_mode_cloud_conflict"),
            ("local", "", false, false, "https://192.168.1.9", "local", ""),
            ("local", "", false, false, "https://8.8.8.8", "reject", "cloud_relay_rejected"),
            ("cloud", "", false, true, maintainer, "reject", "relay_not_configured"),
            ("cloud", "", false, false, "https://relay.example.test", "reject", "relay_not_configured"),
            ("cloud", "https://relay.example.test", false, false, maintainer, "reject", "relay_pairing_required"),
            ("cloud", "https://relay.example.test", false, false, "https://relay.example.test/", "cloud", ""),
            ("cloud", "https://relay.example.test", true, false, "", "local", ""),
            ("cloud", maintainer, false, true, maintainer, "cloud", ""),
        ]
        for item in cases {
            let decision = RelayPolicy.decide(
                mode: item.0, adminRelay: item.1, clientLocal: item.2, cloudEnabled: item.3, clientRelay: item.4)
            XCTAssertEqual(decision.action, item.5, item.4)
            XCTAssertEqual(decision.code, item.6, item.4)
        }
        XCTAssertEqual(RelayPolicy.defaultMode, "local")
        XCTAssertFalse(RelayPolicy.enabledByDefault)
        let local = RelayPolicy.decide(mode: RelayPolicy.defaultMode, adminRelay: "", clientLocal: true, cloudEnabled: false, clientRelay: "")
        XCTAssertEqual(local.action, "local")
        XCTAssertNotEqual(local.action, "cloud")
    }

    func testPairingDocumentRequiresNoiseAndClearedRelay() throws {
        let secret = [UInt8](repeating: 9, count: 32)
        let session = "11111111-2222-4333-8444-555555555555"
        let clientKey = Base64URL.encode([UInt8](repeating: 3, count: 32))
        var info: [String: Any] = [
            "product": "airsim-pair", "version": 1, "session_id": session,
            "server_public_key": clientKey, "expires_at": Date().timeIntervalSince1970 * 1000 + 60_000,
            "transport": "AirSIM-LAN1", "noise": LanPattern.xx.protocolName, "future_field": "ignored",
        ]
        var data = try JSONSerialization.data(withJSONObject: info)
        XCTAssertNotNil(try PairingProtocol.parseInfo(data).get())
        info.removeValue(forKey: "transport")
        data = try JSONSerialization.data(withJSONObject: info)
        XCTAssertEqual(PairingProtocol.parseInfo(data).isFailure, true)

        let canonical = "AIRSIM-DIRECT1\n\(session)\n\(clientKey)\nagent-1\n8581\n8582"
        let proof = Base64URL.encode(HMACSHA256.authenticate(key: secret, message: Array(canonical.utf8)))
        let claim = try JSONSerialization.data(withJSONObject: [
            "configured": true, "relay_cleared": true, "agent_relay_cleared": false,
            "agent_id": "agent-1", "control_port": 8581, "pcm_port": 8582, "route_proof": proof,
            "optional_hint": 1,
        ])
        let route = try PairingProtocol.readClaim(
            status: 200, body: claim, secret: secret, sessionID: session, clientPublicKey: clientKey).get()
        XCTAssertEqual(route.controlPort, 8581)
        let rejected = #"{"error":"cloud_relay_rejected"}"#.data(using: .utf8)!
        XCTAssertEqual(
            PairingProtocol.readClaim(status: 400, body: rejected, secret: secret, sessionID: session, clientPublicKey: clientKey),
            .failure(.rejected("cloud_relay_rejected")))
        let registration = try PairingProtocol.localRegistration(secret: secret).get()
        let object = try JSONSerialization.jsonObject(with: registration) as! [String: Any]
        XCTAssertNil(object["relay_url"])
        XCTAssertFalse(String(decoding: registration, as: UTF8.self).contains(RelayPolicy.maintainerRelayHost))
    }

    func testAudioGreetingUsesTheSameTunnel() throws {
        let secret = [UInt8](repeating: 0x11, count: 32)
        let line = try XCTUnwrap(LanAudio.voiceLine(secret: secret, timestamp: 1_700_000_000, nonce: "nonce-1"))
        XCTAssertTrue(line.hasPrefix("AIRSIMVWL1 1700000000 nonce-1 "))
        let early = try XCTUnwrap(LanAudio.earlyMediaLine(
            secret: secret, timestamp: 1_700_000_000, nonce: "nonce-1",
            agentID: "agent", callID: "call", sessionID: "session", expiresAt: 99))
        XCTAssertTrue(early.hasPrefix("AIRSIMEM1 "))
        XCTAssertNil(LanAudio.voiceLine(secret: Array("123456".utf8), timestamp: 1, nonce: "nonce-1"))
        XCTAssertTrue(LanAudio.acceptsDiscovery([:]))
        XCTAssertTrue(LanAudio.acceptsDiscovery(["lansec": "1", "noise": "NNpsk0"]))
        XCTAssertFalse(LanAudio.acceptsDiscovery(["lansec": "0"]))
        XCTAssertFalse(LanAudio.acceptsDiscovery(["noise": "plaintext"]))
        XCTAssertFalse(LanAudio.acceptsDiscovery(["psk": "secret"]))
        let (client, hello) = try LanInitiator.start(pattern: .nnpsk0, secret: secret, rng: CountingBytes(next: 1))
        let (server, reply) = try LanResponder.accept(hello: hello, pattern: .nnpsk0, secret: secret, rng: CountingBytes(next: 2))
        _ = try client.absorb(reply)
        let sealed = try client.seal(Array(line.utf8))
        let wire = hello + sealed + reply
        XCTAssertFalse(contains(wire, Array("AIRSIMVWL1".utf8)))
        XCTAssertEqual(try server.absorb(sealed), [])
        XCTAssertEqual(server.takePlaintext(), Array(line.utf8))
    }

    func testHTTPCodecReadsContentLengthAndChunks() throws {
        let url = try XCTUnwrap(PairingProtocol.endpoint(hostText: "192.168.78.1", portText: "8580", path: "/pair/v1/info").get())
        let request = try XCTUnwrap(LanHTTP.encode(method: "GET", url: url, headers: ["accept": "application/json"], body: nil))
        let text = String(decoding: request, as: UTF8.self)
        XCTAssertTrue(text.hasPrefix("GET /pair/v1/info HTTP/1.1\r\n"))
        XCTAssertTrue(text.contains("host: 192.168.78.1:8580\r\n"))
        XCTAssertFalse(text.contains("http://"))
        let body = Array("{\"ok\":true}".utf8)
        var raw = Array("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: \(body.count)\r\n\r\n".utf8)
        XCTAssertEqual(LanHTTP.decode(raw, eof: false), .needMore)
        raw.append(contentsOf: body)
        guard case .complete(let message) = LanHTTP.decode(raw, eof: false) else { return XCTFail("length") }
        XCTAssertEqual(message.status, 200)
        XCTAssertEqual(message.body, body)
        let chunked = Array("HTTP/1.1 400 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n".utf8)
        guard case .complete(let chunk) = LanHTTP.decode(chunked, eof: true) else { return XCTFail("chunk") }
        XCTAssertEqual(chunk.status, 400)
        XCTAssertEqual(String(decoding: chunk.body, as: UTF8.self), "hello")
    }

    private func hex(_ bytes: [UInt8]) -> String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }

    private func hex(_ text: String) -> [UInt8] {
        var out = [UInt8]()
        var index = text.startIndex
        while index < text.endIndex {
            let next = text.index(index, offsetBy: 2)
            out.append(UInt8(text[index..<next], radix: 16)!)
            index = next
        }
        return out
    }

    private func contains(_ wire: [UInt8], _ needle: [UInt8]) -> Bool {
        guard !needle.isEmpty, wire.count >= needle.count else { return false }
        for index in 0...(wire.count - needle.count) {
            if Array(wire[index..<(index + needle.count)]) == needle { return true }
        }
        return false
    }
}

private extension Result {
    var isFailure: Bool {
        if case .failure = self { return true }
        return false
    }
}
