#pragma once

#include "core/types.h"

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace spamsheriff::parser {

// Computes a 64-bit Charikar SimHash over normalized 5-token shingles (stripping HTML tags if present).
[[nodiscard]] uint64_t computeSimHash64(std::string_view text);

// Splits a 64-bit SimHash into 4 x 16-bit LSH bands (0 false negatives for Hamming <= 3).
[[nodiscard]] std::array<uint16_t, 4> simHashBands(uint64_t simhash) noexcept;

// Hamming distance between two 64-bit hashes.
[[nodiscard]] uint32_t hammingDistance64(uint64_t a, uint64_t b) noexcept;

// Computes a 64-bit structural HTML DOM tag-skeleton hash (ignoring text, attributes, comments, scripts/styles).
// Returns 0 when no meaningful HTML structure (< 2 tags) is present.
[[nodiscard]] uint64_t computeDomHash64(std::string_view html);

struct ClusterInput {
    std::string message_key;
    int64_t timestamp_utc = 0;
    uint64_t simhash64 = 0;
    uint64_t dom_hash64 = 0;

    // Strong keys (exact match merges directly, subject to anti-poisoning filter)
    std::vector<std::string> esp_tenant_keys;       // e.g. "sendgrid:tenant_12345"
    std::vector<std::string> verified_dkim_domains; // cryptographically verified d= domains
    std::string feedback_id;
    std::vector<std::string> landing_etld_plus_one;
    std::vector<std::string> url_path_templates;    // e.g. "evil.tld/verify/{id}/{token}"

    // Weak corroborating key (requires >= 1 additional corroborating key + centroid check)
    std::string ns_set_key;                         // sorted authoritative NS hostnames

    // Non-merging metadata (anti-poisoning: NEVER merges clusters alone)
    std::string esp_provider_id;
    std::string cdn_provider;
    std::vector<std::string> shortener_domains;
    std::string injection_ip_slash24;
    uint32_t origin_asn = 0;
};

struct ClusterAssignResult {
    std::string cluster_id;
    std::string canonical_cluster_id;
    bool created_new = false;
    std::vector<std::string> merged_from_ids;
    std::vector<std::string> matched_keys;
};

struct AsnSnowshoeEntry {
    uint32_t asn = 0;
    std::size_t distinct_slash24_count = 0;
    std::vector<std::string> slash24_prefixes;
    std::vector<std::string> canonical_cluster_ids;
};

// Union-Find campaign clusterer over strong keys and corroborated weak keys
// (4x16-bit SimHash LSH + DOM tag-skeleton + NS set) with centroid verification,
// anti-poisoning guards, and canonical_cluster_id merge forwarding.
class CampaignClusterer {
public:
    static constexpr uint32_t kMaxSimHashHamming = 3U;
    static constexpr uint32_t kCentroidGuardMaxHamming = 12U;

    CampaignClusterer() = default;

    // Helper building ClusterInput from a ParsedMessage plus optional Phase B/C signals.
    [[nodiscard]] static ClusterInput buildInput(
        const core::ParsedMessage& msg,
        const std::vector<std::string>& verified_dkim_domains = {},
        const std::vector<std::string>& ns_hosts = {},
        std::string_view injection_ip = {},
        uint32_t origin_asn = 0);

    // Returns true if domain/provider is shared multi-tenant infrastructure that
    // must NEVER merge unrelated clusters alone (SendGrid, Cloudflare, shorteners, etc.).
    [[nodiscard]] static bool isSharedInfrastructureDomain(std::string_view domain_lower) noexcept;

    // Seeds an existing persisted cluster (e.g. from state.db 30-day rolling index).
    void loadExistingCluster(
        const core::CampaignSummary& summary,
        const std::vector<std::pair<std::string, std::string>>& keys = {});

    // Assigns a message to an existing or new campaign cluster, executing Union-Find
    // merges and updating canonical_cluster_id forwarding pointers.
    [[nodiscard]] ClusterAssignResult addMessage(const ClusterInput& input);

    // Follows canonical_cluster_id merge-forwarding pointers to the active root ID.
    [[nodiscard]] std::string resolveCanonicalClusterId(std::string_view cluster_id) const;

    [[nodiscard]] std::optional<core::CampaignSummary> getSummary(std::string_view cluster_id) const;

    // Lists all active (canonical root) campaign clusters.
    [[nodiscard]] std::vector<core::CampaignSummary> listCanonicalClusters() const;

    // Returns ASNs observed across >= 2 distinct /24 prefixes (snowshoe escalation summary).
    [[nodiscard]] std::vector<AsnSnowshoeEntry> asnSnowshoeSummary() const;

private:
    struct ClusterNode {
        core::CampaignSummary summary;
        std::array<int64_t, 64> simhash_votes{};
        uint64_t simhash_samples = 0;
        std::unordered_set<uint64_t> dom_hashes;
        std::unordered_set<std::string> ns_sets;
        std::unordered_set<std::string> strong_keys;
        std::unordered_set<std::string> member_keys;
    };

    struct AsnTracker {
        std::unordered_set<std::string> slash24s;
        std::unordered_set<std::string> cluster_ids;
    };

    std::string resolveRootMutable(std::string_view cluster_id);
    std::string mergeClusters(const std::vector<std::string>& root_ids);
    void indexClusterSimHash(const std::string& root_id, uint64_t simhash64);
    void updateCentroidSimHash(ClusterNode& node, uint64_t simhash64, int32_t weight = 1);

    uint64_t next_cluster_seq_ = 1;
    std::unordered_map<std::string, ClusterNode> clusters_;

    // Strong key index: "kind:val" -> set of cluster IDs
    std::unordered_map<std::string, std::unordered_set<std::string>> strong_key_index_;

    // 4 x 16-bit LSH band tables for O(1) candidate lookup with 0 FN at Hamming <= 3
    std::array<std::unordered_map<uint16_t, std::unordered_set<std::string>>, 4> lsh_bands_;

    // Weak key indices
    std::unordered_map<uint64_t, std::unordered_set<std::string>> dom_index_;
    std::unordered_map<std::string, std::unordered_set<std::string>> ns_index_;

    // ASN snowshoe tracker (observation only, never merges unrelated clusters)
    std::unordered_map<uint32_t, AsnTracker> asn_trackers_;
};

} // namespace spamsheriff::parser
