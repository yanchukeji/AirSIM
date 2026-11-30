import Foundation

/// Plaintext HTTP is not a LAN transport. Pairing, control, and audio use LanSecureClient.
enum PlaintextLAN {
    static let allowed = false
}
