import Foundation
import XCTest
@testable import MWBClient

final class MWBCryptoTests: XCTestCase {

    func testMagicHashMatchesGoldenFile() throws {
        let expectedData = try Fixture.data("magic", "bin")
        let expectedMagic = expectedData.withUnsafeBytes { $0.load(as: UInt32.self) }

        XCTAssertEqual(
            MWBCrypto.magicNumber(for: "opencode123!"), expectedMagic,
            "Magic Hash must match C# 50k SHA512 iterations exactly.")
    }

    func testMagicHashFollowsTheReferenceForKeysWithNonASCIICharacters() {
        // Encryption.Get24BitHash fills its 32-byte buffer with `(byte)st[i]`: the low
        // byte of each of the first 32 UTF-16 code units. Python reproduces both values
        // (sha512 over those low bytes, 50,000 rounds).
        XCTAssertEqual(MWBCrypto.magicNumber(for: "短鍵"), 0x7621_0CAA)
        XCTAssertEqual(MWBCrypto.magicNumber(for: "Chave-Com-Acentuação-éxemplo1"), 0x4E99_9075)
    }

    func testEmptyKeyHasNoMagicNumber() {
        // if (string.IsNullOrEmpty(st)) return 0;
        XCTAssertEqual(MWBCrypto.magicNumber(for: ""), 0)
    }

    func testOnlyTheFirst32CodeUnitsOfAKeyAreHashed() {
        let prefix = "opencode123!" + String(repeating: "x", count: 20) // exactly 32 code units
        XCTAssertEqual(MWBCrypto.magicNumber(for: prefix + "TRAILING"), MWBCrypto.magicNumber(for: prefix))
        XCTAssertNotEqual(MWBCrypto.magicNumber(for: prefix), MWBCrypto.magicNumber(for: "opencode123!"), "What fills the 32 bytes is hashed too")
    }

    /// The ordered pair of hellos is the salt: reversing it gives other keys,
    /// and the two directions never share one.
    func testSessionKeysDependOnBothHellosInOrder() {
        let clientHello = MWBAuthenticatedStream.makeHello(role: .client, channel: .message, challenge: Data((0..<32).map { UInt8($0) }))
        let serverHello = MWBAuthenticatedStream.makeHello(role: .server, channel: .message, challenge: Data((0x20..<0x40).map { UInt8($0) }))
        func keys(_ transcript: Data) -> (clientToServer: Data, serverToClient: Data) {
            let pair = MWBCrypto.deriveSessionKeys(pairingKey: "SYNTHETIC-STREAM-TEST", transcript: transcript)
            return (pair.clientToServer.withUnsafeBytes { Data($0) }, pair.serverToClient.withUnsafeBytes { Data($0) })
        }

        let (clientToServer, serverToClient) = keys(clientHello + serverHello)

        XCTAssertNotEqual(clientToServer, serverToClient, "One key per direction")
        XCTAssertEqual(keys(clientHello + serverHello).clientToServer, clientToServer, "Derivation is deterministic")
        XCTAssertNotEqual(keys(serverHello + clientHello).clientToServer, clientToServer, "The transcript is ordered: client hello first")
        XCTAssertNotEqual(keys(serverHello + clientHello).serverToClient, serverToClient)
    }
}
