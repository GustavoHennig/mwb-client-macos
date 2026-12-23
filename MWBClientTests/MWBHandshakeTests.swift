import Foundation
import XCTest
@testable import MWBClient

final class MWBHandshakeTests: XCTestCase {

    // MARK: Machine name encoding

    func testEncodeMachineName() {
        // "Test"
        let data1 = HandshakeHandler.encodeMachineName("Test")
        XCTAssertEqual(data1.count, 32)
        XCTAssertEqual(String(data: data1.prefix(4), encoding: .ascii), "Test")
        XCTAssertEqual(data1[4], 0x20) // space padding
        XCTAssertEqual(data1[31], 0x20) // space padding

        // Unicode replacement
        let data2 = HandshakeHandler.encodeMachineName("Test🚀")
        XCTAssertEqual(data2.count, 32)
        XCTAssertEqual(String(data: data2.prefix(4), encoding: .ascii), "Test")
        XCTAssertEqual(data2[4], 0x3F) // '?' for non-ascii
        XCTAssertEqual(data2[5], 0x20) // space
    }

    // MARK: Identification frame

    /// `new DATA { Type = PackageType.Handshake, Src = localId, MachineName = localName }`:
    /// the type, the source ID and the name, and nothing else.
    func testHelloFrameMatchesTheReferenceLayout() throws {
        let packet = HandshakeHandler.makeHelloPacket(machineName: "WIN-REF", machineID: MachineID(rawValue: 2))
        XCTAssertEqual(packet.rawBytes, try Fixture.data("handshake", "bin"), "Frame serialization must match the Windows reference exactly.")
        XCTAssertEqual(packet.transmittedSize, MWBConstants.bigPacketSize, "Handshake is a big package (carries the name)")
    }

    func testIdentifyPeerAcceptsAValidHandshake() {
        let packet = HandshakeHandler.makeHelloPacket(machineName: "WIN-REF", machineID: MachineID(rawValue: 2))
        XCTAssertEqual(
            HandshakeHandler.identifyPeer(in: packet),
            HandshakeHandler.PeerIdentity(machineID: MachineID(rawValue: 2), machineName: "WIN-REF"))
    }

    func testIdentifyPeerRejectsAnythingElse() {
        func rejection(_ mutate: (inout MWBPacket) -> Void, _ because: String) {
            var packet = HandshakeHandler.makeHelloPacket(machineName: "WIN-REF", machineID: MachineID(rawValue: 2))
            mutate(&packet)
            XCTAssertNil(HandshakeHandler.identifyPeer(in: packet), because)
        }

        rejection({ $0.type = PackageType.handshakeAck.rawValue }, "HandshakeAck is not an identification")
        rejection({ $0.type = PackageType.heartbeat.rawValue }, "A heartbeat is not an identification")
        rejection({ $0.src = .none }, "ID.NONE is not a machine")
        rejection({ $0.src = .all }, "ID.ALL is not a machine")
        rejection({ $0.machineName = "" }, "A blank name")
        rejection({ $0.machineName = "   " }, "A whitespace name")
    }

    func testIdentifyPeerTrimsTheNameLikeTheReference() {
        // DATA.MachineName: ASCIIEncoding.GetString(...).Trim()
        let packet = HandshakeHandler.makeHelloPacket(machineName: "DESKTOP-7G2K1X7", machineID: MachineID(rawValue: 7))
        XCTAssertEqual(HandshakeHandler.identifyPeer(in: packet)?.machineName, "DESKTOP-7G2K1X7")
    }

    // MARK: Heartbeat identity payload

    func testIdentityPacketKeepsTheHeartbeatLayout() {
        let packet = HandshakeHandler.makeIdentityPacket(
            machineName: "TestMac",
            screenWidth: 1920,
            screenHeight: 1080,
            machineID: MachineID(rawValue: 1)
        )

        XCTAssertEqual(packet.type, PackageType.heartbeatEx.rawValue)
        XCTAssertEqual(packet.src, MachineID(rawValue: 1))
        XCTAssertEqual(packet.des, MachineID.all)
        XCTAssertEqual(packet.dataUInt16(at: 0), 1920)
        XCTAssertEqual(packet.dataUInt16(at: 2), 1080)

        let bytes = packet.rawBytes
        XCTAssertEqual(bytes[32], 0x54) // 'T'
        XCTAssertEqual(bytes[39], 0x20) // padded after "TestMac"
        XCTAssertEqual(bytes[63], 0x20) // last byte of machine name
    }
}
