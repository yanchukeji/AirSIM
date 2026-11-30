import Foundation

/// PCM bytes travel inside the same NNpsk0 record layer as control HTTP.
/// This build does not open the microphone; it only builds the lines the plugin expects.
enum LanAudio {
    static let frameBytes = 320
    static let ready = "AIRSIMREADY"

    static func voiceLine(secret: [UInt8], timestamp: Int64, nonce: String) -> String? {
        guard secret.count == 32, acceptable(nonce) else { return nil }
        let canonical = HealthProtocol.canonicalRequest(
            method: "PCM", path: "/v1/pcm", body: [], timestamp: timestamp, nonce: nonce)
        let mac = Base64URL.encode(HMACSHA256.authenticate(key: secret, message: Array(canonical.utf8)))
        return "AIRSIMVWL1 \(timestamp) \(nonce) \(mac)\n"
    }

    /// Optional early-media greeting. It uses the same tunnel and is not a plaintext fallback.
    static func earlyMediaLine(
        secret: [UInt8],
        timestamp: Int64,
        nonce: String,
        agentID: String,
        callID: String,
        sessionID: String,
        expiresAt: Int64
    ) -> String? {
        guard secret.count == 32, acceptable(nonce),
              field(agentID), field(callID), field(sessionID) else { return nil }
        let binding = [agentID, callID, sessionID, String(expiresAt), "recvonly", "s16le-8000-mono"].joined(separator: "\n")
        let canonical = HealthProtocol.canonicalRequest(
            method: "PCM", path: "/v1/pcm/early-media", body: Array(binding.utf8),
            timestamp: timestamp, nonce: nonce)
        let mac = Base64URL.encode(HMACSHA256.authenticate(key: secret, message: Array(canonical.utf8)))
        let encoded = Data(binding.utf8).base64EncodedString()
        return "AIRSIMEM1 \(timestamp) \(nonce) \(mac) \(encoded)\n"
    }

    static func acceptsDiscovery(_ txt: [String: String]) -> Bool {
        if let lansec = txt["lansec"], lansec != "1" { return false }
        if let noise = txt["noise"], noise != "NNpsk0" { return false }
        return txt["vowlan_secret"] == nil && txt["psk"] == nil
    }

    private static func acceptable(_ nonce: String) -> Bool {
        let count = nonce.utf8.count
        return (7...128).contains(count) && !nonce.contains("\n") && !nonce.contains(" ")
    }

    private static func field(_ text: String) -> Bool {
        !text.isEmpty && text.count <= 128 && !text.contains("\n")
    }
}
