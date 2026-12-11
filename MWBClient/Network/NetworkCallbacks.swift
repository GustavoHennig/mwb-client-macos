import Foundation

typealias MouseCallback = @Sendable (MouseData) -> Void
typealias KeyboardCallback = @Sendable (KeyboardData) -> Void
typealias ClipboardCallback = @Sendable (MWBPacket) -> Void
typealias NextMachineCallback = @Sendable (MachineID, Int32, Int32) -> Void

/// Control hand-off notifications from the remote machine.
///
/// PowerToys sends `HideMouse` (type 50) to the machine it switches away from
/// and `MachineSwitched` (type 77) to the machine it switches onto
/// (Event.cs, `PrepareToSwitchToMachine`). They mark the exact moments where
/// in-flight key-ups get lost, which is why the reference client answers
/// `HideMouse` with `ReleaseAllKeys()`.
enum RemoteControlSignal: Sendable {
    /// HideMouse: the remote stopped controlling this machine.
    case remoteLeft
    /// MachineSwitched: the remote just switched onto this machine.
    case remoteTookOver
}

typealias ControlSignalCallback = @Sendable (RemoteControlSignal) -> Void
