import Foundation
import os.log

/// Identification exchange that follows stream authentication, PowerToys
/// `SocketStuff.OpenMessageConnection`: right after `AuthenticatedStream.Open`
/// both sides send one `Handshake` frame naming themselves, and each accepts
/// the peer only if the frame it gets is a valid identification. There is no
/// challenge/response round anymore (PR #52944): possession of the pairing key
/// was already proven by the record layer.
enum HandshakeHandler {

    /// Who the peer said it is.
    struct PeerIdentity: Equatable {
        let machineID: MachineID
        let machineName: String
    }

    /// Encodes a machine name to 32 bytes using ASCII-compatible encoding,
    /// matching Windows `ASCIIEncoding.ASCII.GetBytes()` behavior.
    /// Non-ASCII characters are replaced with `?` (0x3F).
    /// The result is space-padded (0x20) to exactly 32 bytes.
    static func encodeMachineName(_ name: String) -> Data {
        var bytes = Data(count: 32)
        for i in 0..<32 { bytes[i] = 0x20 }
        var idx = 0
        for scalar in name.unicodeScalars {
            guard idx < 32 else { break }
            bytes[idx] = scalar.value < 128 ? UInt8(scalar.value) : 0x3F
            idx += 1
        }
        return bytes
    }

    /// The frame identifying this machine:
    /// `new DATA { Type = PackageType.Handshake, Src = localId, MachineName = localName }`.
    /// Everything but the type, the source ID and the name is zero.
    static func makeHelloPacket(machineName: String, machineID: MachineID) -> MWBPacket {
        var packet = MWBPacket()
        packet.type = PackageType.handshake.rawValue
        packet.src = machineID
        packet.machineName = machineName

        if CachedSettings.debugLogging {
            mwbDebug(MWBLog.network, "Handshake hello: name=\"\(machineName)\" id=\(machineID)")
        }
        return packet
    }

    /// Checks the peer's frame the way `OpenMessageConnection` does: a
    /// `Handshake` package, a source that is neither `ID.NONE` nor `ID.ALL` and
    /// a machine name. Nil means the peer "did not provide a valid machine
    /// identification". (`readMessageFrame` already rejected a truncated frame.)
    static func identifyPeer(in packet: MWBPacket) -> PeerIdentity? {
        guard packet.packageType == .handshake,
              packet.src != .none, packet.src != .all
        else { return nil }

        let name = packet.machineName
        guard !name.trimmingCharacters(in: .whitespaces).isEmpty else { return nil }
        return PeerIdentity(machineID: packet.src, machineName: name)
    }

    /// The identity payload both heartbeat types carry (PowerToys
    /// `Common.SendHeartBeat` → `SendPackage(ID.ALL, PackageType.Heartbeat)`):
    /// the machine name, and the screen dimensions in `Machine1`.
    static func makeIdentityPacket(
        machineName: String,
        screenWidth: UInt16,
        screenHeight: UInt16,
        machineID: MachineID
    ) -> MWBPacket {
        var packet = MWBPacket()
        packet.type = PackageType.heartbeatEx.rawValue
        packet.des = MWBConstants.broadcastDestination
        packet.src = machineID

        packet.setDataUInt16(screenWidth, at: 0)
        packet.setDataUInt16(screenHeight, at: 2)

        let nameData = Self.encodeMachineName(machineName)
        if CachedSettings.debugLogging {
            let nameStr = String(data: nameData, encoding: .ascii) ?? "(non-ascii)"
            mwbDebug(MWBLog.network, "Identity packet: name=\"\(nameStr.trimmingCharacters(in: .whitespaces))\" id=\(machineID) screen=\(screenWidth)x\(screenHeight)")
        }
        var fullData = packet.data
        fullData.replaceSubrange(16..<48, with: nameData)
        packet.data = fullData

        return packet
    }
}
