import Foundation
import NetworkExtension
import Network

/// NetworkExtension packet tunnel provider for v2rayN Rust (iOS TUN mode).
///
/// This file is a reference implementation that is NOT part of the unsigned CI build:
/// enabling it requires a signed app extension target (Network Extension entitlement +
/// provisioning profile). See README.md in this folder for the integration steps.
///
/// Architecture: the extension process is separate from the Tauri app, so it reads the node
/// config written by the app into a shared App Group container, builds the outbound chain
/// (VLESS / Trojan / SS via the Rust core) and runs the same user-space TCP/IP stack
/// (netstack-smoltcp) as Windows/Android. The Swift side bridges `packetFlow` packets to a
/// datagram socketpair whose other end is passed to the Rust `tun` module.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var tunnelFd: Int32 = -1

    override func startTunnel(options: [String: NSObject]?) async throws {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "198.18.0.1")
        let ipv4 = NEIPv4Settings(addresses: ["198.18.0.1"], subnetMasks: ["255.255.255.252"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        ipv4.excludedRoutes = []
        settings.ipv4Settings = ipv4
        settings.mtu = 1500
        settings.dnsSettings = NEDNSSettings(servers: ["198.18.0.2"])
        try await setTunnelNetworkSettings(settings)

        // Create a datagram socketpair; pass one end to the Rust TUN stack (ios_start_tun)
        // and pump packets between the other end and packetFlow.
        var fds: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_DGRAM, 0, &fds) == 0 else {
            throw NSError(domain: "v2rayn", code: 1, userInfo: [NSLocalizedDescriptionKey: "socketpair failed"])
        }
        tunnelFd = fds[0]
        let flowFd = fds[1]

        // TODO(iOS): call the Rust export `v2rayn_ios_start_tun(tunnelFd, configJsonPath)` once the
        // extension links the Rust static library (v2rayn-core + tun stack). It builds the
        // outbound from the shared config and runs start_tun_stack over an fd-backed TunDevice.
        _ = flowFd
        // Pump: packetFlow.readPackets -> sendto(flowFd); recvfrom(flowFd) -> packetFlow.writePackets
        // (implemented with DispatchSourceRead on flowFd in a signed build).
    }

    override func stopTunnel(with reason: NEProviderStopReason) async {
        if tunnelFd >= 0 {
            close(tunnelFd)
            tunnelFd = -1
        }
    }
}
