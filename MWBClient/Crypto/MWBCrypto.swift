import CommonCrypto
import CryptoKit
import Foundation
import os.log
import Security

/// Key derivation shared by every MWB connection.
///
/// PowerToys >= 0.103 (PR #52944) dropped the AES-CBC `CryptoStream` in favor of
/// ``MWBAuthenticatedStream``: the same pairing key now feeds a per-connection
/// AES-GCM record layer. Both computers must run the same PowerToys version.
enum MWBCrypto {

    private static let _tsFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss.SSS"
        return f
    }()

    static func stamp() -> String {
        _tsFormatter.string(from: Date())
    }

    /// Derives the two directional session keys from the ordered hello transcript,
    /// mirroring `Rfc2898DeriveBytes.Pbkdf2(pairingKey, transcript, keys, 100000, SHA512)`
    /// in `AuthenticatedStream.Open`: the first 32 bytes key the client → server
    /// direction, the last 32 bytes the server → client direction.
    static func deriveSessionKeys(
        pairingKey: String,
        transcript: Data
    ) -> (clientToServer: SymmetricKey, serverToClient: SymmetricKey) {
        let outputLength = MWBConstants.derivedKeyLength * 2
        var derived = [UInt8](repeating: 0, count: outputLength)
        let keyBytes = Array(pairingKey.utf8)
        let kdfStatus = keyBytes.withUnsafeBufferPointer { keyBuffer in
            transcript.withUnsafeBytes { saltBuffer in
                CCKeyDerivationPBKDF(
                    CCPBKDFAlgorithm(kCCPBKDF2),
                    keyBuffer.baseAddress,
                    keyBuffer.count,
                    saltBuffer.bindMemory(to: UInt8.self).baseAddress,
                    saltBuffer.count,
                    CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA512),
                    UInt32(MWBConstants.pbkdf2Iterations),
                    &derived,
                    outputLength
                )
            }
        }
        assert(kdfStatus == kCCSuccess, "PBKDF2 key derivation failed with status \(kdfStatus)")
        return (
            clientToServer: SymmetricKey(data: Data(derived[..<MWBConstants.derivedKeyLength])),
            serverToClient: SymmetricKey(data: Data(derived[MWBConstants.derivedKeyLength...]))
        )
    }

    /// The 16-bit magic number embedded in every message frame
    /// (`Encryption.Get24BitHash(MyKey)`).
    ///
    /// The reference hashes the low byte of each of the first 32 UTF-16 code units
    /// of the key (`bytes[i] = (byte)st[i]`), zero padded.
    static func magicNumber(for securityKey: String) -> UInt32 {
        guard !securityKey.isEmpty else { return 0 }

        var input = Data(count: MWBConstants.smallPacketSize)
        for (index, unit) in securityKey.utf16.prefix(MWBConstants.smallPacketSize).enumerated() {
            input[index] = UInt8(truncatingIfNeeded: unit)
        }

        var hashValue = SHA512.hash(data: input)
        for _ in 0..<MWBConstants.magicHashRounds {
            hashValue = SHA512.hash(data: Data(hashValue))
        }

        let bytes = Data(hashValue)
        return (UInt32(bytes[0]) << 23)
             + (UInt32(bytes[1]) << 16)
             + (UInt32(bytes[63]) << 8)
             + UInt32(bytes[2])
    }
}
