#pragma once

#include "core/types.h"
#include "store/db.h"

#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace spamsheriff::net {

// Binary radix trie providing IPv4/IPv6 longest-prefix-match attribution.
// Entries are authoritative RIR/RDAP/RWhois cache entries only. Team Cymru BGP
// prefixes are intentionally not accepted by this API: Cymru is an ASN
// correlation source, never an authoritative abuse-contact cache source.
class CidrTrie final {
public:
    CidrTrie();
    explicit CidrTrie(store::Store* store);

    CidrTrie(const CidrTrie&) = delete;
    CidrTrie& operator=(const CidrTrie&) = delete;

    void setStore(store::Store* store) noexcept;

    [[nodiscard]] static bool parseIp(
        std::string_view ip,
        std::vector<uint8_t>& out_bytes,
        std::string* error = nullptr);

    [[nodiscard]] static bool parseCidr(
        std::string_view cidr,
        std::vector<uint8_t>& out_prefix_bytes,
        uint8_t& out_prefix_len,
        std::string* error = nullptr);

    [[nodiscard]] static std::vector<uint8_t> maskHostBits(
        const std::vector<uint8_t>& bytes,
        uint8_t prefix_len);

    [[nodiscard]] static std::string formatIp(const std::vector<uint8_t>& bytes);
    [[nodiscard]] static std::string formatPrefix(
        const std::vector<uint8_t>& prefix_bytes,
        uint8_t prefix_len);

    // Maps registry/RIR network-type text onto the strict cache taxonomy.
    [[nodiscard]] static core::CidrBlockType blockTypeFromNetworkType(std::string_view network_type) noexcept;

    // Inserts an already normalized authoritative cache entry. Host bits are
    // masked before insertion and before optional write-through to cidr_cache.
    [[nodiscard]] bool insertExact(
        const core::CidrCacheEntry& entry,
        std::string* error = nullptr);

    // Inserts an authoritative RIR block. ASSIGNED blocks retain their exact
    // prefix. ALLOCATED/LIR/RWHOIS-referred parent aggregates are narrowed to
    // at most /24 (IPv4) or /48 (IPv6). When target_ip is supplied and lies in
    // the parent aggregate, the clamped child prefix containing that target is
    // inserted, which is the required snowshoe-coalescing behavior.
    [[nodiscard]] bool insertAuthoritativeBlock(
        std::string_view cidr_text,
        core::CidrBlockType block_type,
        uint32_t asn,
        std::string rir,
        std::string org_name,
        std::vector<std::string> abuse_emails,
        int64_t fetched_at,
        int64_t ttl_s,
        std::string_view target_ip = {},
        std::string* error = nullptr);

    // Convenience ingestion of a normalized Whodis registration result.
    [[nodiscard]] bool insertWhodisResult(
        const core::WhodisResult& result,
        std::string_view target_ip,
        std::string* error = nullptr);

    [[nodiscard]] std::optional<core::CidrCacheEntry> lookup(std::string_view ip) const;
    [[nodiscard]] std::optional<core::CidrCacheEntry> lookup(const std::vector<uint8_t>& ip_bytes) const;

    // Hydrates the trie with the authoritative entries already present in
    // cache.db. No network or BGP-derived source is consulted here.
    [[nodiscard]] bool loadFromStore(store::Store& store, std::string* error = nullptr);

    [[nodiscard]] size_t size() const noexcept;
    [[nodiscard]] size_t nodeCountForTest() const noexcept;

private:
    struct Impl;
    std::shared_ptr<Impl> impl_;
};

} // namespace spamsheriff::net
