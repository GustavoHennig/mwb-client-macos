import Foundation
import XCTest

/// Golden files under `MWBClientTests/Fixtures`, produced by
/// `Fixtures/generate_fixtures.sh` from the .NET primitives and the reference
/// `AuthenticatedStream.cs` (see the extractor for the file layouts).
enum Fixture {
    private final class Token {}

    /// Xcode (xcodegen) bundles fixtures in the test bundle; SPM puts them in Bundle.module.
    static func data(_ name: String, _ ext: String) throws -> Data {
        #if SWIFT_PACKAGE
        let url = try XCTUnwrap(Bundle.module.url(forResource: name, withExtension: ext))
        #else
        let url = try XCTUnwrap(Bundle(for: Token.self).url(forResource: name, withExtension: ext))
        #endif
        return try Data(contentsOf: url)
    }

    static func hex(_ bytes: Data) -> String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }

    static func bytes(_ hex: String) -> Data {
        var bytes = Data()
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            bytes.append(UInt8(hex[index..<next], radix: 16)!)
            index = next
        }
        return bytes
    }
}
