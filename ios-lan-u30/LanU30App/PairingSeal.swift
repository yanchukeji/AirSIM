import CryptoKit
import Foundation

enum PairingSeal {
    static func seal(registration: Data, serverPublicKey: Data, sessionID: String, code: String) throws -> (clientPublicKey: String, sealed: String) {
        let privateKey = Curve25519.KeyAgreement.PrivateKey()
        let peer = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: serverPublicKey)
        let shared = try privateKey.sharedSecretFromKeyAgreement(with: peer)
        let key = shared.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: Data(sessionID.utf8),
            sharedInfo: Data("AirSIMPair/v1:\(code)".utf8),
            outputByteCount: 32
        )
        let box = try AES.GCM.seal(registration, using: key, authenticating: Data(sessionID.utf8))
        guard let combined = box.combined else { throw PairingError.notPairingDocument }
        return (
            Base64URL.encode([UInt8](privateKey.publicKey.rawRepresentation)),
            Base64URL.encode([UInt8](combined))
        )
    }
}
