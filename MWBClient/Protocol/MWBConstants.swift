import Foundation

enum MWBConstants {
    // Port layout (matching Windows MWB, TcpPort default = 15100):
    //   TcpPort     (15100) = Clipboard server  (AcceptConnectionAndSendClipboardData)
    //   TcpPort + 1 (15101) = Message/input server (TCPServerThread → MainTCPRoutine)
    //   Client connects to TcpPort + 1 for input, TcpPort for clipboard
    static let inputPort: UInt16 = 15101
    static let clipboardPort: UInt16 = 15100

    static let smallPacketSize = 32
    static let bigPacketSize = 64
    static let dataFieldSize = 48

    static let reconnectDelay: TimeInterval = 5.0
    static let heartbeatInterval: TimeInterval = 2.0
    static let heartbeatTimeout: TimeInterval = 1500.0 // 25 minutes (1,500,000 ms)
    static let heartbeatCheckInterval: UInt64 = 60_000_000_000 // 60 seconds in nanoseconds
    static let clipboardPollInterval: TimeInterval = 0.5

    // PowerToys >= 0.103 (PR #52944, App/Core/AuthenticatedStream.cs): every TCP connection
    // opens with a cleartext hello on each side ("MWB\x01" + channel + role + 32 random bytes)
    // and then carries AES-256-GCM records, keyed by PBKDF2-HMAC-SHA512(pairing key, both hellos).
    static let protocolVersion: [UInt8] = Array("MWB\u{01}".utf8)
    static let helloChallengeLength = 32
    static let helloLength = protocolVersion.count + 2 + helloChallengeLength
    static let pbkdf2Iterations = 100_000
    static let derivedKeyLength = 32 // per direction
    static let gcmNonceLength = 12
    static let gcmTagLength = 16
    static let recordHeaderLength = 2
    static let maxRecordPayload = 16 * 1024
    /// Deadline for the hello exchange, key derivation and confirmation record.
    static let streamSetupTimeout: TimeInterval = 10
    /// Receive timeout for the peer's identification frame (SocketStuff.CONNECT_TIMEOUT).
    static let identificationTimeout: TimeInterval = 60

    // Encryption.Get24BitHash: 50,000 SHA-512 rounds over the key.
    static let magicHashRounds = 50_000

    static let virtualDesktopMax: Int32 = 65535
    static let broadcastDestination = MachineID.all
}
