import Foundation

enum QlinqVPNError: Error, LocalizedError {
    case missingConfiguration
    case missingKey
    case nativeFailure(String)

    var errorDescription: String? {
        switch self {
        case .missingConfiguration:
            return "No qlinq-vpn server profile selected"
        case .missingKey:
            return "No 32-byte VPN key found in Keychain"
        case let .nativeFailure(detail):
            return detail.isEmpty ? "Tunnel startup failed" : detail
        }
    }
}
