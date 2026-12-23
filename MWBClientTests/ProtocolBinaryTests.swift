import Foundation
import XCTest
@testable import MWBClient

final class ProtocolBinaryTests: XCTestCase {

    /// The frame both PCs exchange right after the stream is authenticated,
    /// next to the bytes the .NET extractor builds from the reference's `DATA` layout.
    func testHandshakeFrameMatchesGoldenFile() throws {
        let goldenData = try Fixture.data("handshake", "bin")

        let packet = HandshakeHandler.makeHelloPacket(machineName: "WIN-REF", machineID: MachineID(rawValue: 2))

        XCTAssertEqual([UInt8](packet.rawBytes), [UInt8](goldenData), "Packet serialization must match Windows reference exactly.")
    }

    /// PackageType.cs and the frame layout did not change with PR #52944: only
    /// the transport did.
    func testPackageTypeValuesMatchPowerToys() {
        XCTAssertEqual(PackageType.hi.rawValue, 2)
        XCTAssertEqual(PackageType.hello.rawValue, 3)
        XCTAssertEqual(PackageType.byeBye.rawValue, 4)
        XCTAssertEqual(PackageType.heartbeat.rawValue, 20)
        XCTAssertEqual(PackageType.awake.rawValue, 21)
        XCTAssertEqual(PackageType.hideMouse.rawValue, 50)
        XCTAssertEqual(PackageType.heartbeatEx.rawValue, 51)
        XCTAssertEqual(PackageType.heartbeatExL2.rawValue, 52)
        XCTAssertEqual(PackageType.heartbeatExL3.rawValue, 53)
        XCTAssertEqual(PackageType.clipboard.rawValue, 69)
        XCTAssertEqual(PackageType.clipboardDataEnd.rawValue, 76)
        XCTAssertEqual(PackageType.machineSwitched.rawValue, 77)
        XCTAssertEqual(PackageType.clipboardAsk.rawValue, 78)
        XCTAssertEqual(PackageType.clipboardPush.rawValue, 79)
        XCTAssertEqual(PackageType.nextMachine.rawValue, 121)
        XCTAssertEqual(PackageType.keyboard.rawValue, 122)
        XCTAssertEqual(PackageType.mouse.rawValue, 123)
        XCTAssertEqual(PackageType.clipboardText.rawValue, 124)
        XCTAssertEqual(PackageType.clipboardImage.rawValue, 125)
        XCTAssertEqual(PackageType.handshake.rawValue, 126)
        XCTAssertEqual(PackageType.handshakeAck.rawValue, 127)
        XCTAssertEqual(PackageType.matrix.rawValue, 128)
    }

    /// DATA.IsBigPackage: which packages carry the second half (the machine name).
    func testBigPackagesMatchTheReference() {
        let big: [PackageType] = [.hello, .awake, .heartbeat, .heartbeatEx, .handshake, .handshakeAck,
                                  .clipboardPush, .clipboard, .clipboardAsk, .clipboardImage, .clipboardText, .clipboardDataEnd]
        for type in big {
            XCTAssertTrue(type.isBig, "\(type) carries a machine name")
        }
        let small: [PackageType] = [.hi, .byeBye, .hideMouse, .machineSwitched, .nextMachine, .keyboard, .mouse]
        for type in small {
            XCTAssertFalse(type.isBig, "\(type) is a 32-byte package")
        }
        // Matrix packages: (Type & PackageType.Matrix) == PackageType.Matrix
        for flags: UInt8 in [128, 130, 132, 134] {
            let packet = MWBPacket(rawData: Data([flags]))
            XCTAssertEqual(packet.packageType, .matrix)
            XCTAssertTrue(packet.isBig)
        }
    }
}
