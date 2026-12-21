#pragma once

#include "core/interfaces.h"
#include "core/types.h"
#include "net/reactor.h"
#include "store/db.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace spamsheriff::net {

struct DnsAresOptions {
    // c-ares CSV entries. Ports are supported in the c-ares 1.34 syntax
    // (for example "127.0.0.1:15353" or "[::1]:15353"). Empty means system resolver configuration.
    std::vector<std::string> servers;
    int timeout_ms = 1200;
    int tries = 2;
    size_t max_in_flight = 96; // default is inside the required 64..128 window
    int edns_payload_size = 1232; // never below the DNS flag-day safe UDP size
    bool tcp_fallback = true;
    store::Store* store = nullptr;
    const core::IPslLookup* psl = nullptr;
    std::vector<std::string> user_identities;
};

// c-ares resolver driven exclusively by NetReactor. No c-ares socket is ever
// registered on a UI event loop. Public methods are safe to call from other
// threads; DNS callbacks are delivered on the NetReactor thread.
class DnsAresClient final : public core::IDnsResolver {
public:
    DnsAresClient(NetReactor& reactor, DnsAresOptions options = {});
    ~DnsAresClient() override;

    DnsAresClient(const DnsAresClient&) = delete;
    DnsAresClient& operator=(const DnsAresClient&) = delete;

    void resolve(
        std::string name,
        core::DnsRecordType type,
        core::OpSecMode mode,
        core::DnsCallback cb) override;

    void queryDnsbl(
        std::string provider,
        std::string target,
        core::OpSecMode mode,
        core::DnsblCallback cb) override;

    void cancelAll() override;

    // Team Cymru BGP TXT helper (origin.asn.cymru.com / origin6.asn.cymru.com).
    // The callback receives the parsed origin ASN when available plus the raw DNS response.
    void queryBgpAsn(
        std::string ip,
        core::OpSecMode mode,
        std::function<void(std::optional<uint32_t>, core::DnsResponse)> cb);

    // Strict provider-specific DNSBL/URIBL return-code classification.
    // Spamhaus 127.255.255.x and URIBL 127.0.0.1 are always RefusedError,
    // never listings.
    [[nodiscard]] static core::DnsblStatus classifyDnsblAnswers(
        std::string_view provider,
        const std::vector<std::string>& ipv4_answers);

    [[nodiscard]] static std::optional<uint32_t> parseCymruAsnTxt(std::string_view txt) noexcept;
    [[nodiscard]] static bool isNullMx(const core::DnsResponse& response);
    [[nodiscard]] static std::string reverseIpv4ForDns(std::string_view ipv4);
    [[nodiscard]] static std::string reverseIpv6ForDns(std::string_view ipv6);
    [[nodiscard]] static std::string buildDnsblQueryName(std::string_view provider, std::string_view target);
    [[nodiscard]] static std::string buildCymruQueryName(std::string_view ip);

    [[nodiscard]] size_t inFlightCountForTest() const noexcept;
    [[nodiscard]] size_t queuedCountForTest() const noexcept;
    [[nodiscard]] int ednsPayloadSizeForTest() const noexcept;
    [[nodiscard]] bool tcpFallbackEnabledForTest() const noexcept;
    [[nodiscard]] bool noSearchEnabledForTest() const noexcept;
    [[nodiscard]] bool channelReadyForTest() const noexcept;

private:
    struct Impl;
    std::shared_ptr<Impl> impl_;
};

} // namespace spamsheriff::net
