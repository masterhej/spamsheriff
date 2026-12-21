#pragma once

#include "core/interfaces.h"
#include "core/types.h"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace spamsheriff::forensics {

inline constexpr int64_t kClockSkewBackwardThresholdSeconds = 15 * 60; // 15 minutes
inline constexpr std::size_t kMinCalibrationSamples = 5U;
inline constexpr int kCalibrationConsensusPercent = 95;

struct AuthResultMethod {
    std::string method;       // e.g. "spf", "dkim", "dmarc", "arc"
    core::AuthVerdict verdict = core::AuthVerdict::None;
    std::string detail;       // e.g. "smtp.mailfrom=..." or "header.d=..."
};

struct TrustedAuthResults {
    uint32_t header_index = 0;
    std::string authserv_id;
    std::vector<AuthResultMethod> methods;
    std::string raw_value_utf8;
};

struct ReceivedChainResult {
    std::vector<core::ReceivedHop> hops;
    bool has_trusted_boundary = false;
    bool inferred_boundary = false;
    int32_t injection_hop_index = -1;
    std::string injection_ip;
    std::string injection_helo;
    std::string injection_rdns;
    std::string injection_queue_id;
    std::string trusted_by_host;
    int64_t arrival_date_utc = 0;
    bool via_trusted_forwarder = false;
    bool has_clock_skew = false;
    bool forwarder_detected = false;
    std::vector<std::string> forwarder_markers;
    std::vector<std::string> anomalies;
    std::vector<TrustedAuthResults> trusted_auth_results;
};

struct MailhostCalibrationResult {
    bool ok = false;
    std::string error;
    core::MailhostRecord mailhost;
    std::size_t sample_count = 0;
    std::size_t matched_samples = 0;
    double consensus_ratio = 0.0;
};

// Returns true iff `ip` parses as IPv4 or IPv6 and is globally routable unicast
// (rejects RFC 1918, loopback, link-local, CGNAT 100.64/10, 0/8, multicast,
// reserved/broadcast, ::, ::1, fe80::/10, fc00::/7, ff00::/8, NAT64 64:ff9b::/96,
// 6to4 2002::/16, Teredo 2001::/32, discard 100::/64, IPv4-mapped ::ffff:0:0/96).
[[nodiscard]] bool isGlobalUnicastIp(std::string_view ip);

// Returns true iff `ip` parses as a valid IPv4/IPv6 address and is NOT globally routable unicast.
[[nodiscard]] bool isPrivateOrSpecialIp(std::string_view ip);

// Returns true iff `ip` lies within `cidr_text` (IPv4 or IPv6 CIDR).
[[nodiscard]] bool ipMatchesCidr(std::string_view ip, std::string_view cidr_text);

// Returns true iff `ip1` and `ip2` share the same /24 (IPv4) or /48 (IPv6) prefix.
[[nodiscard]] bool ipsInSameSubnet(std::string_view ip1, std::string_view ip2);

// Handwritten dialect scanner for a single Received: header value
// (Postfix, Exim, Sendmail, Exchange/M365, Gmail including 'by <ipv6>' without 'from',
// AWS SES, and IPv6 literals).
[[nodiscard]] core::ReceivedHop parseReceivedHeader(
    std::string_view value_utf8,
    uint32_t hop_index);

// Walks Received: headers top-down through configured mailhosts(DirectIngress),
// relaxing continuity and private-IP checks inside trusted mailhost boundaries,
// stopping strictly at the first untrusted external Injection IP (Class A),
// labeling all lower hops UntrustedBelowBoundary, scoping Authentication-Results
// by RFC 8601 trusted authserv-id, flagging backward clock skew (>15 min), and
// detecting non-ARC forwarder markers.
[[nodiscard]] ReceivedChainResult walkReceivedChain(
    const core::ParsedMessage& msg,
    const std::vector<core::MailhostRecord>& mailhosts);

// Zero-config fallback used ONLY when no DirectIngress mailhost is calibrated yet
// and the user explicitly submitted spam (UserConfirmed): walks past top internal/LMTP/
// private-IP delivery hops to infer the first globally routable external injection IP.
// Keeps Auto-Send strictly locked until the user trusts/calibrates their mailhost.
[[nodiscard]] ReceivedChainResult inferInboundBoundaryWhenUncalibrated(
    const core::ParsedMessage& msg);

// Parses an RFC 8601 Authentication-Results header value.
[[nodiscard]] std::optional<TrustedAuthResults> parseAuthenticationResultsHeader(
    std::string_view value_utf8,
    uint32_t header_index);

// Derives a DirectIngress MailhostRecord from >= 5 good sample emails at >= 95% consensus.
[[nodiscard]] MailhostCalibrationResult calibrateMailhostsFromSamples(
    const std::vector<core::ParsedMessage>& samples,
    const core::IPslLookup* psl = nullptr,
    int64_t calibrated_at_utc = 0,
    std::string label = "Calibrated Direct Ingress");

} // namespace spamsheriff::forensics
