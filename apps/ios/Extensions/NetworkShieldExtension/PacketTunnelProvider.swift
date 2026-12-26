import Darwin
import Foundation
import Network
import NetworkExtension
import UserNotifications
import VeriShieldKit

/// Passive 24/7 local on-device DNS & phishing filter (`com.apple.networkextension.packet-tunnel`).
///
/// Protects Chrome, Edge, Bing, Safari, Gmail, Apple Mail, Outlook, YouTube, Instagram, and ALL
/// installed iOS apps passively in the background without requiring any manual Screen Broadcast.
///
/// Every DNS query is evaluated 100% offline on device via `VeriShieldBridge.evaluateAdLink`.
/// Malicious phishing/scam hostnames receive an immediate local `NXDOMAIN` response and never
/// leave the device; visual + haptic alerts only (zero speech synthesis).
public final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {

    private static let tunnelInterfaceAddress = "198.18.0.1"
    private static let localFilterDNSAddress = "198.18.0.2"
    private static let fallbackUpstreamDNS = "1.1.1.1"
    private static let alertCooldownSeconds: TimeInterval = 8.0

    private let sharedStore = SharedProtectionStore()
    private let dnsQueue = DispatchQueue(label: "com.verishield.ios.network-shield.dns", qos: .userInitiated)
    private let stateLock = NSLock()
    private var isTunnelActive: Bool = false
    private var lastAlertByDomain: [String: Date] = [:]

    public override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")

        // Route ONLY the local virtual DNS endpoint (198.18.0.2/32) through the tunnel so all
        // normal HTTP/HTTPS/IMAP traffic bypasses the tunnel with near-zero battery impact.
        let ipv4Settings = NEIPv4Settings(
            addresses: [Self.tunnelInterfaceAddress],
            subnetMasks: ["255.255.255.0"]
        )
        ipv4Settings.includedRoutes = [
            NEIPv4Route(
                destinationAddress: Self.localFilterDNSAddress,
                subnetMask: "255.255.255.255"
            )
        ]
        settings.ipv4Settings = ipv4Settings

        let dnsSettings = NEDNSSettings(servers: [Self.localFilterDNSAddress])
        dnsSettings.matchDomains = [""]
        settings.dnsSettings = dnsSettings
        settings.mtu = NSNumber(value: 1500)

        setTunnelNetworkSettings(settings) { [weak self] error in
            if let error {
                completionHandler(error)
                return
            }
            guard let self else {
                completionHandler(nil)
                return
            }
            self.setTunnelActive(true)
            self.beginReadingPackets()
            completionHandler(nil)
        }
    }

    public override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        setTunnelActive(false)
        completionHandler()
    }

    /// Supports direct offline domain/URL inspection messages from the main VeriShield app.
    public override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        guard let completionHandler else { return }
        guard let request = try? JSONSerialization.jsonObject(with: messageData) as? [String: Any],
              let host = (request["domain"] as? String) ?? (request["url"] as? String) else {
            completionHandler(nil)
            return
        }
        let appName = request["appName"] as? String
        let decision = evaluateDomainOffline(host, appName: appName, recordIfBlocked: true)
        let encoded = try? JSONEncoder().encode(decision)
        completionHandler(encoded)
    }

    // MARK: - Passive 24/7 Local DNS Inspection Loop

    private func beginReadingPackets() {
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self, self.tunnelActive() else { return }
            let protoValues = protocols.map(\.int32Value)
            self.dnsQueue.async {
                for (index, packet) in packets.enumerated() {
                    let protoFamily = index < protoValues.count ? protoValues[index] : AF_INET
                    self.handleIncomingPacket(packet, protocolFamily: protoFamily)
                }
            }
            self.beginReadingPackets()
        }
    }

    private func handleIncomingPacket(_ packet: Data, protocolFamily: Int32) {
        guard let parsed = OfflineDNSFilterPacket.parseDNSQuery(from: packet) else {
            return
        }

        let decision = evaluateDomainOffline(parsed.domain, appName: nil, recordIfBlocked: true)
        if decision.shouldBlock {
            if let nxResponse = OfflineDNSFilterPacket.buildNXDomainResponse(for: packet) {
                packetFlow.writePackets([nxResponse], withProtocols: [NSNumber(value: protocolFamily)])
            }
            return
        }

        // Domain is verified safe offline — forward standard UDP DNS query cleanly.
        forwardSafeDNSQuery(
            originalPacket: packet,
            dnsPayload: parsed.dnsPayload,
            protocolFamily: protocolFamily
        )
    }

    /// Evaluates a domain or URL 100% offline via `VeriShieldBridge.evaluateAdLink`,
    /// recording blocked phishing/scam attempts into the shared App Group store.
    @discardableResult
    public func evaluateDomainOffline(
        _ domainOrURL: String,
        appName: String? = nil,
        recordIfBlocked: Bool = true
    ) -> LinkInterceptDecision {
        let trimmed = domainOrURL.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let urlString = (trimmed.hasPrefix("http://") || trimmed.hasPrefix("https://"))
            ? trimmed
            : "https://\(trimmed)/"

        let decision = VeriShieldBridge.evaluateAdLink(
            url: urlString,
            text: trimmed,
            isAdContainer: false,
            imageFlagged: false,
            customScamDomains: sharedStore.loadCustomScamDomains()
        )

        if decision.shouldBlock && recordIfBlocked {
            recordBlockedDomain(
                domain: trimmed,
                urlString: urlString,
                appName: appName,
                decision: decision
            )
        }

        return decision
    }

    private func recordBlockedDomain(
        domain: String,
        urlString: String,
        appName: String?,
        decision: LinkInterceptDecision
    ) {
        let isPhishing = decision.action == .blockPhishingWithModal
        var impact = sharedStore.loadImpactSnapshot()
        if isPhishing {
            impact.recordPhishingBlocked()
        } else {
            impact.recordLinkBlocked()
        }
        sharedStore.saveImpactSnapshot(impact)

        let localized = sharedStore.loadLocalizedModalStrings()
        let resolvedApp = appName ?? inferAppSourceLabel(for: domain)
        let title = isPhishing ? localized.phishingModalTitle : localized.modalTitle

        sharedStore.appendActivityRecord(ActivityRecord(
            source: .networkShield,
            appName: resolvedApp,
            title: title,
            summary: decision.plainReason,
            riskLevel: decision.riskLevel,
            action: decision.action,
            confidence: decision.confidence,
            signals: decision.signals,
            targetPreview: urlString,
            elapsedMS: decision.elapsedMS
        ))

        if shouldNotify(for: domain) {
            postOfflineBlockNotification(
                title: title,
                body: isPhishing ? localized.phishingModalBody : localized.modalBody,
                domain: domain
            )
        }
    }

    private func forwardSafeDNSQuery(
        originalPacket: Data,
        dnsPayload: Data,
        protocolFamily: Int32
    ) {
        guard let dnsPort = NWEndpoint.Port(rawValue: 53) else { return }
        let connection = NWConnection(
            host: NWEndpoint.Host(Self.fallbackUpstreamDNS),
            port: dnsPort,
            using: .udp
        )

        connection.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready:
                connection.send(content: dnsPayload, completion: .contentProcessed { sendError in
                    if sendError != nil {
                        connection.cancel()
                        return
                    }
                    connection.receiveMessage { content, _, _, _ in
                        if let self,
                           let responseDNS = content,
                           let replyPacket = OfflineDNSFilterPacket.buildIPv4UDPResponse(
                               for: originalPacket,
                               dnsResponsePayload: responseDNS
                           ) {
                            self.packetFlow.writePackets(
                                [replyPacket],
                                withProtocols: [NSNumber(value: protocolFamily)]
                            )
                        }
                        connection.cancel()
                    }
                })
            case .failed, .cancelled:
                connection.cancel()
            default:
                break
            }
        }
        connection.start(queue: dnsQueue)
    }

    // MARK: - Helpers

    private func inferAppSourceLabel(for domain: String) -> String {
        if domain.contains("gmail") || domain.contains("mail") || domain.contains("outlook") {
            return "Email & Apps"
        }
        if domain.contains("youtube") || domain.contains("youtu.be") {
            return "YouTube"
        }
        if domain.contains("instagram") {
            return "Instagram"
        }
        return "Web & Browsers"
    }

    private func setTunnelActive(_ active: Bool) {
        stateLock.lock()
        defer { stateLock.unlock() }
        isTunnelActive = active
    }

    private func tunnelActive() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return isTunnelActive
    }

    private func shouldNotify(for domain: String) -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        let now = Date()
        if let last = lastAlertByDomain[domain],
           now.timeIntervalSince(last) < Self.alertCooldownSeconds {
            return false
        }
        lastAlertByDomain[domain] = now
        if lastAlertByDomain.count > 256 {
            lastAlertByDomain.removeAll(keepingCapacity: true)
            lastAlertByDomain[domain] = now
        }
        return true
    }

    /// Visual + haptic local notification ONLY (zero spoken speech synthesis).
    private func postOfflineBlockNotification(title: String, body: String, domain: String) {
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = "\(body) (\(domain))"
        content.sound = .default
        content.interruptionLevel = .timeSensitive

        let request = UNNotificationRequest(
            identifier: "verishield.network.block.\(UUID().uuidString)",
            content: content,
            trigger: nil
        )
        UNUserNotificationCenter.current().add(request, withCompletionHandler: nil)
    }
}
