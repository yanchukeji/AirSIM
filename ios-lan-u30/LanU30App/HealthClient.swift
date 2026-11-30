import Foundation

/// Health reads are HTTP inside a Noise_NNpsk0 tunnel. This file no longer opens a URLSession.
enum PlaintextHealth {
    static let allowed = false
}
