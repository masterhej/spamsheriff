#include "net/cidr_trie.h"

#include "core/sanitize.h"

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <cctype>
#include <cstring>
#include <string>
#include <utility>

namespace spamsheriff::net {
namespace {

std::string_view trimAscii(std::string_view value) noexcept {
    while (!value.empty() && std::isspace(static_cast<unsigned char>(value.front())) != 0) {
        value.remove_prefix(1);
    }
    while (!value.empty() && std::isspace(static_cast<unsigned char>(value.back())) != 0) {
        value.remove_suffix(1);
    }
    return value;
}

bool bitAt(const std::vector<uint8_t>& bytes, uint8_t bit_index) {
    const size_t byte_index = static_cast<size_t>(bit_index) / 8U;
    const uint8_t bit_in_byte = static_cast<uint8_t>(7U - (bit_index % 8U));
    return ((bytes.at(byte_index) >> bit_in_byte) & 1U) != 0U;
}

bool containsAddress(
    const std::vector<uint8_t>& prefix,
    uint8_t prefix_len,
    const std::vector<uint8_t>& address) {
    if (prefix.size() != address.size()) {
        return false;
    }
    for (uint8_t bit = 0; bit < prefix_len; ++bit) {
        if (bitAt(prefix, bit) != bitAt(address, bit)) {
            return false;
        }
    }
    return true;
}

std::string normalizedTypeText(std::string_view input) {
    std::string out = core::toLowerAscii(input);
    std::replace(out.begin(), out.end(), '_', ' ');
    std::replace(out.begin(), out.end(), '-', ' ');
    return out;
}

bool hasTokenish(std::string_view haystack, std::string_view needle) {
    return haystack.find(needle) != std::string_view::npos;
}

} // namespace

struct CidrTrie::Impl {
    struct Node {
        int child[2] = {-1, -1};
        std::optional<core::CidrCacheEntry> value;
    };

    mutable std::mutex mu;
    std::vector<Node> nodes;
    int root4 = -1;
    int root6 = -1;
    size_t entry_count = 0;
    store::Store* store = nullptr;

    Impl() {
        nodes.reserve(256U);
        root4 = newNode();
        root6 = newNode();
    }

    int newNode() {
        nodes.emplace_back();
        return static_cast<int>(nodes.size() - 1U);
    }

    void insertMemory(const core::CidrCacheEntry& input) {
        core::CidrCacheEntry entry = input;
        entry.prefix_bytes = CidrTrie::maskHostBits(entry.prefix_bytes, entry.prefix_len);
        int node_index = entry.prefix_bytes.size() == 4U ? root4 : root6;
        for (uint8_t bit = 0; bit < entry.prefix_len; ++bit) {
            const int branch = bitAt(entry.prefix_bytes, bit) ? 1 : 0;
            int next = nodes[static_cast<size_t>(node_index)].child[branch];
            if (next < 0) {
                next = newNode();
                nodes[static_cast<size_t>(node_index)].child[branch] = next;
            }
            node_index = next;
        }
        if (!nodes[static_cast<size_t>(node_index)].value.has_value()) {
            ++entry_count;
        }
        nodes[static_cast<size_t>(node_index)].value = std::move(entry);
    }

    [[nodiscard]] std::optional<core::CidrCacheEntry> lookupMemory(const std::vector<uint8_t>& ip_bytes) const {
        if (ip_bytes.size() != 4U && ip_bytes.size() != 16U) {
            return std::nullopt;
        }
        int node_index = ip_bytes.size() == 4U ? root4 : root6;
        std::optional<core::CidrCacheEntry> best;
        if (nodes[static_cast<size_t>(node_index)].value.has_value()) {
            best = nodes[static_cast<size_t>(node_index)].value;
        }
        const uint8_t total_bits = static_cast<uint8_t>(ip_bytes.size() * 8U);
        for (uint8_t bit = 0; bit < total_bits; ++bit) {
            const int branch = bitAt(ip_bytes, bit) ? 1 : 0;
            node_index = nodes[static_cast<size_t>(node_index)].child[branch];
            if (node_index < 0) {
                break;
            }
            const auto& candidate = nodes[static_cast<size_t>(node_index)].value;
            if (candidate.has_value()) {
                best = candidate;
            }
        }
        return best;
    }
};

CidrTrie::CidrTrie()
    : impl_(std::make_shared<Impl>()) {}

CidrTrie::CidrTrie(store::Store* store)
    : impl_(std::make_shared<Impl>()) {
    impl_->store = store;
}

void CidrTrie::setStore(store::Store* store) noexcept {
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->store = store;
}

bool CidrTrie::parseIp(std::string_view ip, std::vector<uint8_t>& out_bytes, std::string* error) {
    const std::string text(trimAscii(ip));
    if (text.empty()) {
        if (error != nullptr) {
            *error = "empty IP address";
        }
        return false;
    }

    in_addr addr4{};
    if (::inet_pton(AF_INET, text.c_str(), &addr4) == 1) {
        out_bytes.resize(4U);
        std::memcpy(out_bytes.data(), &addr4, 4U);
        return true;
    }

    in6_addr addr6{};
    if (::inet_pton(AF_INET6, text.c_str(), &addr6) == 1) {
        out_bytes.resize(16U);
        std::memcpy(out_bytes.data(), &addr6, 16U);
        return true;
    }

    if (error != nullptr) {
        *error = "invalid IPv4/IPv6 address: " + text;
    }
    return false;
}

bool CidrTrie::parseCidr(
    std::string_view cidr,
    std::vector<uint8_t>& out_prefix_bytes,
    uint8_t& out_prefix_len,
    std::string* error) {
    const std::string_view text = trimAscii(cidr);
    const size_t slash = text.find('/');
    if (slash == std::string_view::npos || slash == 0U || slash + 1U >= text.size()) {
        if (error != nullptr) {
            *error = "CIDR must have <address>/<prefix-length> form";
        }
        return false;
    }

    const std::string addr_text(text.substr(0, slash));
    const std::string len_text(text.substr(slash + 1U));
    if (len_text.empty() || !std::all_of(len_text.begin(), len_text.end(), [](unsigned char c) {
            return std::isdigit(c) != 0;
        })) {
        if (error != nullptr) {
            *error = "CIDR prefix length is not numeric";
        }
        return false;
    }

    int parsed_len = 0;
    try {
        parsed_len = std::stoi(len_text);
    } catch (...) {
        if (error != nullptr) {
            *error = "CIDR prefix length is out of range";
        }
        return false;
    }

    std::vector<uint8_t> bytes;
    std::string ip_error;
    if (!parseIp(addr_text, bytes, &ip_error)) {
        if (error != nullptr) {
            *error = ip_error;
        }
        return false;
    }
    const int max_len = bytes.size() == 4U ? 32 : 128;
    if (parsed_len < 0 || parsed_len > max_len) {
        if (error != nullptr) {
            *error = "CIDR prefix length exceeds address family width";
        }
        return false;
    }

    out_prefix_len = static_cast<uint8_t>(parsed_len);
    out_prefix_bytes = maskHostBits(bytes, out_prefix_len);
    return true;
}

std::vector<uint8_t> CidrTrie::maskHostBits(const std::vector<uint8_t>& bytes, uint8_t prefix_len) {
    std::vector<uint8_t> masked = bytes;
    const size_t full_bytes = static_cast<size_t>(prefix_len) / 8U;
    const uint8_t remainder = static_cast<uint8_t>(prefix_len % 8U);
    if (full_bytes >= masked.size()) {
        return masked;
    }
    if (remainder != 0U) {
        const uint8_t mask = static_cast<uint8_t>(0xFFU << (8U - remainder));
        masked[full_bytes] = static_cast<uint8_t>(masked[full_bytes] & mask);
        for (size_t i = full_bytes + 1U; i < masked.size(); ++i) {
            masked[i] = 0U;
        }
    } else {
        for (size_t i = full_bytes; i < masked.size(); ++i) {
            masked[i] = 0U;
        }
    }
    return masked;
}

std::string CidrTrie::formatIp(const std::vector<uint8_t>& bytes) {
    char buf[INET6_ADDRSTRLEN] = {};
    if (bytes.size() == 4U) {
        if (::inet_ntop(AF_INET, bytes.data(), buf, sizeof(buf)) == nullptr) {
            return {};
        }
        return buf;
    }
    if (bytes.size() == 16U) {
        if (::inet_ntop(AF_INET6, bytes.data(), buf, sizeof(buf)) == nullptr) {
            return {};
        }
        return buf;
    }
    return {};
}

std::string CidrTrie::formatPrefix(const std::vector<uint8_t>& prefix_bytes, uint8_t prefix_len) {
    const std::string ip = formatIp(prefix_bytes);
    if (ip.empty()) {
        return {};
    }
    return ip + "/" + std::to_string(static_cast<unsigned int>(prefix_len));
}

core::CidrBlockType CidrTrie::blockTypeFromNetworkType(std::string_view network_type) noexcept {
    const std::string type = normalizedTypeText(network_type);
    if (type.empty()) {
        return core::CidrBlockType::Unknown;
    }
    if (hasTokenish(type, "rwhois") || hasTokenish(type, "referr")) {
        return core::CidrBlockType::RwhoisReferred;
    }
    if (hasTokenish(type, "lir") || hasTokenish(type, "local internet registry")) {
        return core::CidrBlockType::Lir;
    }
    if (hasTokenish(type, "reallocat") || hasTokenish(type, "allocat") ||
        hasTokenish(type, "direct allocation")) {
        return core::CidrBlockType::Allocated;
    }
    if (hasTokenish(type, "reassign") || hasTokenish(type, "assign") ||
        hasTokenish(type, "direct assignment") || hasTokenish(type, "end user")) {
        return core::CidrBlockType::Assigned;
    }
    return core::CidrBlockType::Unknown;
}

bool CidrTrie::insertExact(const core::CidrCacheEntry& entry, std::string* error) {
    if ((entry.prefix_bytes.size() != 4U && entry.prefix_bytes.size() != 16U) ||
        (entry.prefix_bytes.size() == 4U && entry.prefix_len > 32U) ||
        (entry.prefix_bytes.size() == 16U && entry.prefix_len > 128U)) {
        if (error != nullptr) {
            *error = "invalid CIDR cache entry shape";
        }
        return false;
    }

    core::CidrCacheEntry normalized = entry;
    normalized.prefix_bytes = maskHostBits(entry.prefix_bytes, entry.prefix_len);
    store::Store* write_through = nullptr;
    {
        std::lock_guard<std::mutex> lock(impl_->mu);
        impl_->insertMemory(normalized);
        write_through = impl_->store;
    }
    if (write_through != nullptr && write_through->isOpen()) {
        return write_through->putCidrCache(normalized, error);
    }
    return true;
}

bool CidrTrie::insertAuthoritativeBlock(
    std::string_view cidr_text,
    core::CidrBlockType block_type,
    uint32_t asn,
    std::string rir,
    std::string org_name,
    std::vector<std::string> abuse_emails,
    int64_t fetched_at,
    int64_t ttl_s,
    std::string_view target_ip,
    std::string* error) {
    if (block_type == core::CidrBlockType::Unknown) {
        if (error != nullptr) {
            *error = "refusing non-authoritative or unknown CIDR block type";
        }
        return false;
    }

    std::vector<uint8_t> network;
    uint8_t original_len = 0;
    if (!parseCidr(cidr_text, network, original_len, error)) {
        return false;
    }

    const uint8_t clamp_len = network.size() == 4U ? 24U : 48U;
    uint8_t effective_len = original_len;
    if (block_type != core::CidrBlockType::Assigned && original_len < clamp_len) {
        effective_len = clamp_len;
    }

    std::vector<uint8_t> insertion_bytes = network;
    const std::string_view target_text = trimAscii(target_ip);
    if (!target_text.empty()) {
        std::vector<uint8_t> target_bytes;
        std::string target_error;
        if (!parseIp(target_text, target_bytes, &target_error)) {
            if (error != nullptr) {
                *error = target_error;
            }
            return false;
        }
        if (target_bytes.size() != network.size() || !containsAddress(network, original_len, target_bytes)) {
            if (error != nullptr) {
                *error = "target IP is outside the authoritative parent block";
            }
            return false;
        }
        insertion_bytes = target_bytes;
    }

    core::CidrCacheEntry entry;
    entry.prefix_bytes = maskHostBits(insertion_bytes, effective_len);
    entry.prefix_len = effective_len;
    entry.asn = asn;
    entry.rir = std::move(rir);
    entry.block_type = block_type;
    entry.org_name = std::move(org_name);
    entry.abuse_emails = std::move(abuse_emails);
    entry.fetched_at = fetched_at;
    entry.ttl_s = ttl_s;
    return insertExact(entry, error);
}

bool CidrTrie::insertWhodisResult(
    const core::WhodisResult& result,
    std::string_view target_ip,
    std::string* error) {
    if (!result.ok || result.cidr.empty()) {
        if (error != nullptr) {
            *error = "Whodis result has no authoritative CIDR";
        }
        return false;
    }
    const int64_t now = result.fetched_at != 0 ? result.fetched_at : 0;
    constexpr int64_t ttl = 7 * 24 * 60 * 60;
    return insertAuthoritativeBlock(
        result.cidr,
        result.block_type,
        result.asn,
        result.rir,
        result.org_name,
        result.abuse_emails,
        now,
        ttl,
        target_ip,
        error);
}

std::optional<core::CidrCacheEntry> CidrTrie::lookup(std::string_view ip) const {
    std::vector<uint8_t> bytes;
    if (!parseIp(ip, bytes, nullptr)) {
        return std::nullopt;
    }
    return lookup(bytes);
}

std::optional<core::CidrCacheEntry> CidrTrie::lookup(const std::vector<uint8_t>& ip_bytes) const {
    std::lock_guard<std::mutex> lock(impl_->mu);
    return impl_->lookupMemory(ip_bytes);
}

bool CidrTrie::loadFromStore(store::Store& store, std::string* error) {
    if (!store.isOpen()) {
        if (error != nullptr) {
            *error = "store is not open";
        }
        return false;
    }
    const auto entries = store.listCidrCache();
    std::lock_guard<std::mutex> lock(impl_->mu);
    for (const auto& entry : entries) {
        if ((entry.prefix_bytes.size() == 4U && entry.prefix_len <= 32U) ||
            (entry.prefix_bytes.size() == 16U && entry.prefix_len <= 128U)) {
            impl_->insertMemory(entry);
        }
    }
    impl_->store = &store;
    return true;
}

size_t CidrTrie::size() const noexcept {
    std::lock_guard<std::mutex> lock(impl_->mu);
    return impl_->entry_count;
}

size_t CidrTrie::nodeCountForTest() const noexcept {
    std::lock_guard<std::mutex> lock(impl_->mu);
    return impl_->nodes.size();
}

} // namespace spamsheriff::net
