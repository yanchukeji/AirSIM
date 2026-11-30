import Foundation

enum RelayPolicy {
    /// This fork never contacts a third-party relay unless a future build adds an explicit control.
    static let enabledByDefault = false

    static func allowsUnsolicitedHost(_ host: String) -> Bool {
        if case .success = PrivateIPv4.parse(host) { return true }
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
              let expires = number(object["expires_at"]) else {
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
