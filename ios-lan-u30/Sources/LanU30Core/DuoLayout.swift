import Foundation

enum RelayPolicy {
    /// LAN is the only mode this client opens. An empty relay is not a request to adopt another URL.
    static let enabledByDefault = false
    static let defaultMode = "local"
    static let maintainerRelayHost = "airsim-push.remotepilot.site"

    static func allowsUnsolicitedHost(_ host: String) -> Bool {
        if case .success = PrivateIPv4.parse(host) { return true }
        return false
    }

    static func decide(mode: String, adminRelay: String, clientLocal: Bool, cloudEnabled: Bool, clientRelay: String) -> (action: String, code: String) {
        let admin = trimSlash(adminRelay)
        let client = trimSlash(clientRelay)
        if mode != "cloud" {
            if relayIsCloud(client) { return ("reject", "cloud_relay_rejected") }
            if cloudEnabled { return ("reject", "local_mode_cloud_conflict") }
            return ("local", "")
        }
        if clientLocal {
            if cloudEnabled { return ("reject", "local_mode_cloud_conflict") }
            if relayIsCloud(client) { return ("reject", "cloud_relay_rejected") }
            return ("local", "")
        }
        if admin.isEmpty { return ("reject", "relay_not_configured") }
        if client.isEmpty || client != admin { return ("reject", "relay_pairing_required") }
        return ("cloud", "")
    }

    static func relayIsCloud(_ raw: String) -> Bool {
        let text = trimSlash(raw)
        if text.isEmpty { return false }
        guard let url = URL(string: text), url.scheme?.lowercased() == "https", url.user == nil,
              let host = url.host, !host.isEmpty else { return true }
        if host.lowercased() == maintainerRelayHost { return true }
        if let address = ipv4(host) { return !isKeptOnLAN(address) }
        return !isNonPublicIPv6(host)
    }

    private static func trimSlash(_ raw: String) -> String {
        var text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        while text.hasSuffix("/") { text.removeLast() }
        return text
    }

    private static func ipv4(_ host: String) -> (UInt8, UInt8, UInt8, UInt8)? {
        let parts = host.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var octets = [UInt8]()
        for part in parts {
            guard part.count <= 3, part.allSatisfy({ $0.isNumber }), let value = UInt8(part),
                  String(value) == part || (value == 0 && part == "0") else { return nil }
            if part.count > 1, part.first == "0" { return nil }
            octets.append(value)
        }
        return (octets[0], octets[1], octets[2], octets[3])
    }

    private static func isKeptOnLAN(_ address: (UInt8, UInt8, UInt8, UInt8)) -> Bool {
        let (a, b, _, _) = address
        if a == 127 { return true }
        if a == 10 { return true }
        if a == 192 && b == 168 { return true }
        if a == 172 && (16...31).contains(b) { return true }
        if a == 169 && b == 254 { return true }
        if a == 100 && (64...127).contains(b) { return true }
        return false
    }

    private static func isNonPublicIPv6(_ host: String) -> Bool {
        let text = host.lowercased()
        guard text.contains(":") else { return false }
        if text == "::1" || text == "0:0:0:0:0:0:0:1" { return true }
        if text.hasPrefix("fe80:") || text.hasPrefix("fc") || text.hasPrefix("fd") { return true }
        return false
    }
}

enum U30USBPreset {
    /// Shown in the form only. Nothing is contacted until the user taps a button.
    static let host = "192.168.78.1"
    static let pairingPort = "8580"
    static let controlPort = "8581"
    static let pcmPort = "8582"
}

enum PairingError: Error, Equatable {
    case address(PrivateIPv4Error)
    case notPairingDocument
    case expired
    case invalidCode
    case registrationWouldLeaveDevice
    case routeRejected
    case rejected(String)
}

struct PairingWindow: Equatable {
    let sessionID: String
    let serverPublicKey: String
    let expiresAtMilliseconds: Double
    let serverTimeMilliseconds: Double?
}

enum PairingProtocol {
    static let infoPath = "/pair/v1/info"
    static let claimPath = "/pair/v1/claim"

    static func endpoint(hostText: String, portText: String, path: String) -> Result<URL, PairingError> {
        guard path == infoPath || path == claimPath || path == HealthProtocol.path else {
            return .failure(.address(.notLiteralIPv4))
        }
        let host: (UInt8, UInt8, UInt8, UInt8)
        switch PrivateIPv4.parse(hostText) {
        case .success(let value): host = value
        case .failure(let error): return .failure(.address(error))
        }
        let port: UInt16
        switch PrivateIPv4.port(portText) {
        case .success(let value): port = value
        case .failure(let error): return .failure(.address(error))
        }
        var components = URLComponents()
        components.scheme = "http"
        components.host = "\(host.0).\(host.1).\(host.2).\(host.3)"
        components.port = Int(port)
        components.path = path
        guard let url = components.url, url.user == nil, url.query == nil else {
            return .failure(.address(.notLiteralIPv4))
        }
        return .success(url)
    }

    static func parseInfo(_ data: Data, now: Date = Date()) -> Result<PairingWindow, PairingError> {
        guard data.count <= 8_192,
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              object["product"] as? String == "airsim-pair",
              number(object["version"]) == 1,
              let sessionID = object["session_id"] as? String,
              !sessionID.isEmpty, sessionID.count <= 128, !sessionID.contains("\n"),
              let key = object["server_public_key"] as? String,
              let keyBytes = Base64URL.decode(key), keyBytes.count == 32,
              let expires = number(object["expires_at"]),
              object["transport"] as? String == "AirSIM-LAN1",
              object["noise"] as? String == LanPattern.xx.protocolName else {
            return .failure(.notPairingDocument)
        }
        if expires / 1_000 <= now.timeIntervalSince1970 { return .failure(.expired) }
        return .success(PairingWindow(
            sessionID: sessionID,
            serverPublicKey: key,
            expiresAtMilliseconds: expires,
            serverTimeMilliseconds: number(object["server_time"])
        ))
    }

    static func localRegistration(secret: [UInt8]) -> Result<Data, PairingError> {
        guard secret.count >= CredentialPolicy.minimumBytes else { return .failure(.invalidCode) }
        let object: [String: Any] = [
            "cloud_enabled": false,
            "local_mode": true,
            "vowlan_secret": Base64URL.encode(secret),
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: object),
              let parsed = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              parsed["local_mode"] as? Bool == true,
              parsed["cloud_enabled"] as? Bool == false,
              parsed["relay_url"] == nil,
              parsed["device_secret"] == nil,
              parsed["voip_token"] == nil else {
            return .failure(.registrationWouldLeaveDevice)
        }
        return .success(data)
    }

    static func claimBody(sessionID: String, clientPublicKey: String, sealedRegistration: String) -> Result<Data, PairingError> {
        guard !sessionID.isEmpty, !clientPublicKey.isEmpty, !sealedRegistration.isEmpty else {
            return .failure(.notPairingDocument)
        }
        let object: [String: Any] = [
            "version": 1,
            "session_id": sessionID,
            "client_public_key": clientPublicKey,
            "sealed_registration": sealedRegistration,
            "want_direct_route": true,
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: object) else {
            return .failure(.notPairingDocument)
        }
        return .success(data)
    }

    static func acceptCode(_ code: String) -> Bool {
        code.count == 6 && code.allSatisfy(\.isNumber)
    }

    static func verifyRoute(
        proof: String,
        secret: [UInt8],
        sessionID: String,
        clientPublicKey: String,
        agentID: String,
        controlPort: UInt16,
        pcmPort: UInt16
    ) -> Bool {
        guard let supplied = Base64URL.decode(proof), !agentID.isEmpty, !clientPublicKey.isEmpty else { return false }
        let canonical = "AIRSIM-DIRECT1\n\(sessionID)\n\(clientPublicKey)\n\(agentID)\n\(controlPort)\n\(pcmPort)"
        let expected = HMACSHA256.authenticate(key: secret, message: [UInt8](canonical.utf8))
        return FixedTime.equal(expected, supplied)
    }

    struct ClaimRoute: Equatable {
        let agentID: String
        let controlPort: UInt16
        let pcmPort: UInt16
    }

    static func parseClaim(_ data: Data, secret: [UInt8], sessionID: String, clientPublicKey: String) -> Result<ClaimRoute, PairingError> {
        guard data.count <= 8_192,
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              object["configured"] as? Bool == true,
              object["relay_cleared"] as? Bool == true,
              let agentID = object["agent_id"] as? String,
              let control = portValue(object["control_port"]),
              let pcm = portValue(object["pcm_port"]),
              let proof = object["route_proof"] as? String,
              verifyRoute(proof: proof, secret: secret, sessionID: sessionID, clientPublicKey: clientPublicKey,
                          agentID: agentID, controlPort: control, pcmPort: pcm) else {
            return .failure(.routeRejected)
        }
        return .success(ClaimRoute(agentID: agentID, controlPort: control, pcmPort: pcm))
    }

    static func readClaim(
        status: Int,
        body: Data,
        secret: [UInt8],
        sessionID: String,
        clientPublicKey: String
    ) -> Result<ClaimRoute, PairingError> {
        guard body.count <= 8_192,
              let object = try? JSONSerialization.jsonObject(with: body) as? [String: Any] else {
            return .failure(.routeRejected)
        }
        if let error = object["error"] as? String, !error.isEmpty {
            return .failure(.rejected(error))
        }
        guard status == 200 else { return .failure(.routeRejected) }
        if object["agent_relay_cleared"] != nil, !(object["agent_relay_cleared"] is Bool) {
            return .failure(.routeRejected)
        }
        guard object["relay_cleared"] as? Bool == true else { return .failure(.routeRejected) }
        return parseClaim(body, secret: secret, sessionID: sessionID, clientPublicKey: clientPublicKey)
    }

    private static func number(_ value: Any?) -> Double? {
        if let value = value as? Double { return value }
        if let value = value as? Int { return Double(value) }
        if let value = value as? NSNumber { return value.doubleValue }
        return nil
    }

    private static func portValue(_ value: Any?) -> UInt16? {
        if let value = value as? Int, (1...65535).contains(value) { return UInt16(value) }
        if let value = value as? NSNumber {
            let number = value.intValue
            if (1...65535).contains(number) { return UInt16(number) }
        }
        return nil
    }
}

enum DuoLayout {
    enum Mode: Equatable { case stacked, split }

    /// iPhone Duo in this repository means a variable-width window, not a theme.
    /// Wide windows use two columns. Accessibility text sizes stay one column.
    /// An alternative reading, selecting layout from the device name, is not used.
    static func mode(containerWidth: CGFloat, horizontalRegular: Bool, accessibilityText: Bool) -> Mode {
        if accessibilityText || containerWidth < 360 { return .stacked }
        if horizontalRegular || containerWidth >= 700 { return .split }
        return .stacked
    }
}
