import Foundation

/// Pure-Swift RFC 1035 / IPv4 / UDP packet codec for VeriShield's passive 24/7
/// local on-device DNS phishing shield (`NEPacketTunnelProvider`).
///
/// Strictly bounds-checked with zero unsafe memory pointers and zero external dependencies.
public enum OfflineDNSFilterPacket {

    /// Parsed UDP/IPv4 DNS query metadata extracted from a raw packet flow buffer.
    public struct ParsedDNSQuery: Equatable, Sendable {
        public let domain: String
        public let ipHeaderLength: Int
        public let dnsOffset: Int
        public let questionEndOffset: Int
        public let dnsPayload: Data

        public init(
            domain: String,
            ipHeaderLength: Int,
            dnsOffset: Int,
            questionEndOffset: Int,
            dnsPayload: Data
        ) {
            self.domain = domain
            self.ipHeaderLength = ipHeaderLength
            self.dnsOffset = dnsOffset
            self.questionEndOffset = questionEndOffset
            self.dnsPayload = dnsPayload
        }
    }

    /// Parses an IPv4 UDP port-53 DNS query packet and extracts the lowercased queried hostname.
    /// Returns `nil` for non-IPv4, non-UDP, non-DNS, DNS response, or malformed/truncated packets.
    public static func parseDNSQuery(from packet: Data) -> ParsedDNSQuery? {
        let bytes = [UInt8](packet)
        guard bytes.count >= 40 else { return nil } // 20 IPv4 + 8 UDP + 12 DNS header

        // Verify IPv4 (version == 4) and valid IHL.
        let version = bytes[0] >> 4
        guard version == 4 else { return nil }
        let ihl = Int(bytes[0] & 0x0F) * 4
        guard ihl >= 20, ihl + 8 + 12 <= bytes.count else { return nil }

        // Protocol must be UDP (17).
        guard bytes[9] == 17 else { return nil }

        // Destination UDP port must be 53 (DNS).
        let dstPort = (UInt16(bytes[ihl + 2]) << 8) | UInt16(bytes[ihl + 3])
        guard dstPort == 53 else { return nil }

        let dnsOffset = ihl + 8
        // DNS header: QR bit (bit 7 of byte 2) must be 0 (query); QDCOUNT >= 1.
        let isResponse = (bytes[dnsOffset + 2] & 0x80) != 0
        guard !isResponse else { return nil }
        let qdCount = (UInt16(bytes[dnsOffset + 4]) << 8) | UInt16(bytes[dnsOffset + 5])
        guard qdCount >= 1 else { return nil }

        // Decode RFC 1035 QNAME labels starting at dnsOffset + 12.
        var cursor = dnsOffset + 12
        var labels: [String] = []
        var labelSteps = 0

        while cursor < bytes.count && labelSteps < 128 {
            labelSteps += 1
            let length = Int(bytes[cursor])
            cursor += 1
            if length == 0 {
                break
            }
            // Reject compression pointers or reserved label flags in raw queries.
            if (length & 0xC0) != 0 {
                return nil
            }
            guard cursor + length <= bytes.count else { return nil }
            let labelBytes = bytes[cursor..<(cursor + length)]
            guard let label = String(bytes: labelBytes, encoding: .ascii), !label.isEmpty else {
                return nil
            }
            labels.append(label.lowercased())
            cursor += length
        }

        // Expect QTYPE (2 bytes) + QCLASS (2 bytes) after terminating zero-length label.
        guard !labels.isEmpty, cursor + 4 <= bytes.count else { return nil }
        let questionEnd = cursor + 4
        let domain = labels.joined(separator: ".")
        let dnsPayload = Data(bytes[dnsOffset..<bytes.count])

        return ParsedDNSQuery(
            domain: domain,
            ipHeaderLength: ihl,
            dnsOffset: dnsOffset,
            questionEndOffset: questionEnd,
            dnsPayload: dnsPayload
        )
    }

    /// Convenience helper returning only the lowercased queried domain name if valid.
    public static func extractQueryDomain(from packet: Data) -> String? {
        parseDNSQuery(from: packet)?.domain
    }

    /// Synthesizes a complete IPv4/UDP RFC 1035 `NXDOMAIN` (`RCODE = 3`) response packet
    /// to immediately block a phishing or scam hostname 100% offline.
    public static func buildNXDomainResponse(for queryPacket: Data) -> Data? {
        guard let parsed = parseDNSQuery(from: queryPacket) else { return nil }
        let bytes = [UInt8](queryPacket)
        guard parsed.dnsOffset + 12 <= bytes.count,
              parsed.questionEndOffset <= bytes.count else { return nil }

        var dnsResp: [UInt8] = []
        dnsResp.reserveCapacity(12 + (parsed.questionEndOffset - (parsed.dnsOffset + 12)))

        // Transaction ID
        dnsResp.append(bytes[parsed.dnsOffset])
        dnsResp.append(bytes[parsed.dnsOffset + 1])

        // Flags: QR=1 (response), preserve RD bit, RA=1, RCODE=3 (NXDOMAIN)
        let rdBit = bytes[parsed.dnsOffset + 2] & 0x01
        dnsResp.append(0x80 | rdBit)
        dnsResp.append(0x83)

        // QDCOUNT = 1, ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
        dnsResp.append(contentsOf: [0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])

        // Echo the original Question section
        dnsResp.append(contentsOf: bytes[(parsed.dnsOffset + 12)..<parsed.questionEndOffset])

        return buildIPv4UDPResponse(for: queryPacket, dnsResponsePayload: Data(dnsResp))
    }

    /// Wraps an arbitrary DNS response payload in a valid IPv4 + UDP reply packet
    /// swapping source/destination IPs and ports from `queryPacket`.
    public static func buildIPv4UDPResponse(for queryPacket: Data, dnsResponsePayload: Data) -> Data? {
        let queryBytes = [UInt8](queryPacket)
        guard queryBytes.count >= 28 else { return nil }
        let ihl = Int(queryBytes[0] & 0x0F) * 4
        guard ihl >= 20, ihl + 8 <= queryBytes.count else { return nil }

        let udpLength = 8 + dnsResponsePayload.count
        let totalLength = 20 + udpLength
        guard totalLength <= 65_535 else { return nil }

        var ipHeader: [UInt8] = [
            0x45, 0x00,
            UInt8((totalLength >> 8) & 0xFF), UInt8(totalLength & 0xFF),
            0x00, 0x00,
            0x40, 0x00,
            64,
            17,
            0x00, 0x00,
            // Source IP = original Destination IP
            queryBytes[16], queryBytes[17], queryBytes[18], queryBytes[19],
            // Destination IP = original Source IP
            queryBytes[12], queryBytes[13], queryBytes[14], queryBytes[15]
        ]

        let checksum = ipv4HeaderChecksum(ipHeader)
        ipHeader[10] = UInt8((checksum >> 8) & 0xFF)
        ipHeader[11] = UInt8(checksum & 0xFF)

        let udpHeader: [UInt8] = [
            // Source Port = original Dest Port (53)
            queryBytes[ihl + 2], queryBytes[ihl + 3],
            // Dest Port = original Source Port
            queryBytes[ihl], queryBytes[ihl + 1],
            UInt8((udpLength >> 8) & 0xFF), UInt8(udpLength & 0xFF),
            0x00, 0x00
        ]

        var packet = Data(capacity: totalLength)
        packet.append(contentsOf: ipHeader)
        packet.append(contentsOf: udpHeader)
        packet.append(dnsResponsePayload)
        return packet
    }

    /// Builds a valid test IPv4/UDP DNS query packet for `domain` (useful for unit tests and local self-checks).
    public static func buildTestDNSQueryPacket(
        domain: String,
        transactionID: UInt16 = 0x1A2B,
        sourcePort: UInt16 = 54_321
    ) -> Data {
        var dns: [UInt8] = [
            UInt8((transactionID >> 8) & 0xFF), UInt8(transactionID & 0xFF),
            0x01, 0x00, // standard recursive query
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x00,
            0x00, 0x00,
            0x00, 0x00
        ]
        for label in domain.split(separator: ".") {
            let utf8 = Array(label.utf8)
            guard !utf8.isEmpty, utf8.count <= 63 else { continue }
            dns.append(UInt8(utf8.count))
            dns.append(contentsOf: utf8)
        }
        dns.append(0x00) // root terminator
        dns.append(contentsOf: [0x00, 0x01, 0x00, 0x01]) // QTYPE=A, QCLASS=IN

        let udpLength = 8 + dns.count
        let totalLength = 20 + udpLength

        var ipHeader: [UInt8] = [
            0x45, 0x00,
            UInt8((totalLength >> 8) & 0xFF), UInt8(totalLength & 0xFF),
            0x00, 0x01,
            0x40, 0x00,
            64,
            17,
            0x00, 0x00,
            198, 18, 0, 1,
            198, 18, 0, 2
        ]
        let checksum = ipv4HeaderChecksum(ipHeader)
        ipHeader[10] = UInt8((checksum >> 8) & 0xFF)
        ipHeader[11] = UInt8(checksum & 0xFF)

        let udpHeader: [UInt8] = [
            UInt8((sourcePort >> 8) & 0xFF), UInt8(sourcePort & 0xFF),
            0x00, 53,
            UInt8((udpLength >> 8) & 0xFF), UInt8(udpLength & 0xFF),
            0x00, 0x00
        ]

        var out = Data(capacity: totalLength)
        out.append(contentsOf: ipHeader)
        out.append(contentsOf: udpHeader)
        out.append(contentsOf: dns)
        return out
    }

    /// Standard RFC 1071 IPv4 header ones-complement checksum.
    public static func ipv4HeaderChecksum(_ header: [UInt8]) -> UInt16 {
        var sum: UInt32 = 0
        var idx = 0
        while idx + 1 < header.count {
            let word = (UInt32(header[idx]) << 8) | UInt32(header[idx + 1])
            sum &+= word
            idx += 2
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16)
        }
        return ~UInt16(sum & 0xFFFF)
    }
}
