#pragma once

#include "core/interfaces.h"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace spamsheriff::core {

// Fast reverse-label trie implementing the Mozilla Public Suffix List specification
// (normal, wildcard *.x, and exception !y.x rules across ICANN and Private sections).
class PslLookup final : public IPslLookup {
public:
    PslLookup();

    [[nodiscard]] bool loadFromFile(
        const std::filesystem::path& path,
        std::string* error = nullptr);

    [[nodiscard]] bool loadFromString(
        std::string_view content,
        std::string* error = nullptr);

    [[nodiscard]] std::size_t ruleCount() const noexcept { return rule_count_; }

    [[nodiscard]] PslResult lookup(
        std::string_view domain_ascii,
        bool include_private = true) const override;

    [[nodiscard]] std::string registrableDomain(
        std::string_view domain_ascii,
        bool include_private = true) const override;

    [[nodiscard]] bool isPublicSuffix(
        std::string_view domain_ascii,
        bool include_private = true) const override;

private:
    struct Node {
        std::unordered_map<std::string, uint32_t> children;
        int32_t wildcard_child = -1;
        bool is_icann_rule = false;
        bool is_icann_exception = false;
        bool is_private_rule = false;
        bool is_private_exception = false;
    };

    struct MatchCandidate {
        std::size_t depth = 0;
        bool is_exception = false;
        bool is_icann = false;
        bool is_private = false;
    };

    void insertRule(const std::vector<std::string>& labels, bool is_exception, bool is_private);
    void searchRecursive(
        uint32_t node_idx,
        const std::vector<std::string>& labels,
        std::size_t depth,
        bool include_private,
        MatchCandidate& best) const;

    std::vector<Node> nodes_;
    std::size_t rule_count_ = 0;
};

} // namespace spamsheriff::core
