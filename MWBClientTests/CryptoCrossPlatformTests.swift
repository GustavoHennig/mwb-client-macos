import Foundation
import CryptoKit
import XCTest
@testable import MWBClient

/// Key material and wire bytes produced on the .NET side by
/// `MWBClientTests/Fixtures/ProtocolExtractor.cs`: constants from the same
/// `Rfc2898DeriveBytes.Pbkdf2` call the reference makes, and a session recorded
/// from the reference `AuthenticatedStream.cs` itself.
final class CryptoCrossPlatformTests: XCTestCase {

    private static let pairingKey = "SYNTHETIC-STREAM-TEST"

    /// The extractor's fixed hellos: challenges 0x00-0x1F from the client, 0x20-0x3F from the server.
    private var fixedTranscript: Data {
        MWBAuthenticatedStream.makeHello(role: .client, channel: .message, challenge: Data((0..<32).map { UInt8($0) }))
            + MWBAuthenticatedStream.makeHello(role: .server, channel: .message, challenge: Data((0x20..<0x40).map { UInt8($0) }))
    }

    private func hex(_ key: SymmetricKey) -> String {
        Fixture.hex(key.withUnsafeBytes { Data($0) })
    }

    // MARK: Key derivation

    /// Mirrors the reference's `Rfc2898DeriveBytes.Pbkdf2(pairingKey, transcript, keys, 100000, SHA512)`:
    /// 64 bytes, the first 32 key the client → server direction.
    func testSessionKeysMatchTheDotNetReference() {
        let keys = MWBCrypto.deriveSessionKeys(pairingKey: Self.pairingKey, transcript: fixedTranscript)

        XCTAssertEqual(hex(keys.clientToServer), "cf8c399f645b7f2cbafe919c31a3c9e8228846d1c8e72cacf1f073d40891f3c2")
        XCTAssertEqual(hex(keys.serverToClient), "a7c3239e0ace135d2edd1b62b39f3434184f2271ae9e3b5d78c4f2e47bdcde52")
    }

    /// The string overload hashes the pairing key as UTF-8 (Python: pbkdf2_hmac("sha512", key.encode("utf-8"), ...)).
    func testPairingKeyIsHashedAsUTF8() {
        let keys = MWBCrypto.deriveSessionKeys(pairingKey: "短鍵", transcript: fixedTranscript)

        XCTAssertEqual(hex(keys.clientToServer), "ad37a14282f56e132b5d69e3fb1dc3fe0f37ad32e82d7a56a591fd24b7b818e5")
        XCTAssertEqual(hex(keys.serverToClient), "a62029cd1f8e7c2a88a327ce1d97b2c4e0c423f8746e0dff1d498514757a118e")
    }

    // MARK: Records

    /// Decrypts, with keys derived here from the very same hellos, what the
    /// reference stream put on the wire.
    func testReferenceStreamCaptureDecryptsWithLocallyDerivedKeys() throws {
        var reader = ByteReader(try Fixture.data("stream-capture", "bin"))

        XCTAssertEqual(reader.take(4), Data("MWBX".utf8))
        XCTAssertEqual(reader.take(1), Data([1]), "Capture format version")
        let keyLength = Int(reader.take(2).withUnsafeBytes { $0.loadUnaligned(as: UInt16.self).littleEndian })
        XCTAssertEqual(String(data: reader.take(keyLength), encoding: .utf8), Self.pairingKey)
        let clientHello = reader.take(MWBConstants.helloLength)
        let serverHello = reader.take(MWBConstants.helloLength)
        XCTAssertNoThrow(try MWBAuthenticatedStream.validate(remoteHello: clientHello, role: .server, channel: .message))
        XCTAssertNoThrow(try MWBAuthenticatedStream.validate(remoteHello: serverHello, role: .client, channel: .message))

        let chunkCount = Int(reader.take(2).withUnsafeBytes { $0.loadUnaligned(as: UInt16.self).littleEndian })
        var wire: [Int: Data] = [0: Data(), 1: Data()]
        var firstChunkSizes: [Int: Int] = [:]
        for _ in 0..<chunkCount {
            let direction = Int(reader.take(1)[0])
            let length = Int(reader.take(4).withUnsafeBytes { $0.loadUnaligned(as: UInt32.self).littleEndian })
            let chunk = reader.take(length)
            if firstChunkSizes[direction] == nil {
                firstChunkSizes[direction] = chunk.count
            }
            wire[direction, default: Data()].append(chunk)
        }
        XCTAssertEqual(reader.remaining, 0, "The whole capture is accounted for")
        XCTAssertEqual(firstChunkSizes, [0: MWBConstants.helloLength, 1: MWBConstants.helloLength], "Each endpoint opens with its hello")

        let handshakeFrame = try Fixture.data("handshake", "bin")
        let expectedPlaintexts: [Int: [Data]] = [
            // "", "abc", <handshake frame>, "" (end of stream)
            0: [Data(), Data("abc".utf8), handshakeFrame, Data()],
            1: [Data(), Data("reply".utf8), Data()],
        ]

        let keys = MWBCrypto.deriveSessionKeys(pairingKey: Self.pairingKey, transcript: clientHello + serverHello)
        for (direction, plaintexts) in expectedPlaintexts {
            let key = direction == 0 ? keys.clientToServer : keys.serverToClient
            let records = Data(wire[direction]!.dropFirst(MWBConstants.helloLength))
            XCTAssertEqual(try decryptRecords(records, key: key), plaintexts, "Direction \(direction)")
        }
    }

    /// `AuthenticatedStream.ReadRecord` with the nonce of `NextNonce`:
    /// 12 bytes, the record's sequence number big endian in the last four.
    private func decryptRecords(_ wire: Data, key: SymmetricKey) throws -> [Data] {
        var reader = ByteReader(wire)
        var plaintexts: [Data] = []
        var sequence: UInt32 = 0

        while reader.remaining > 0 {
            let header = reader.take(MWBConstants.recordHeaderLength)
            let length = Int(header.withUnsafeBytes { $0.loadUnaligned(as: UInt16.self).bigEndian })
            XCTAssertLessThanOrEqual(length, MWBConstants.maxRecordPayload)
            let ciphertext = reader.take(length)
            let tag = reader.take(MWBConstants.gcmTagLength)

            var nonce = Data(count: MWBConstants.gcmNonceLength)
            for i in 0..<4 {
                nonce[MWBConstants.gcmNonceLength - 1 - i] = UInt8(truncatingIfNeeded: sequence >> (8 * i))
            }
            sequence += 1

            let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce), ciphertext: ciphertext, tag: tag)
            plaintexts.append(try AES.GCM.open(box, using: key, authenticating: header))
        }
        return plaintexts
    }

    private struct ByteReader {
        private let data: Data
        private(set) var offset = 0

        init(_ data: Data) {
            // A plain zero-based copy: slices keep their parent's indices.
            self.data = Data(data)
        }

        var remaining: Int { data.count - offset }

        /// A zero-based copy: slices keep their parent's indices.
        mutating func take(_ count: Int) -> Data {
            precondition(offset + count <= data.count, "Capture is truncated")
            defer { offset += count }
            return Data(data[offset..<offset + count])
        }
    }
}
