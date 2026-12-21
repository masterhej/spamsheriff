#include "core/psl.h"

#include "core/paths.h"
#include "core/sanitize.h"

#include <idn2.h>

#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace spamsheriff::core {

namespace {

bool hasNonAscii(std::string_view s) noexcept {
    for (unsigned char c : s) {
        if (c >= 0x80U) {
            return true;
        }
    }
    return false;
}

std::string normalizePslLabel(std::string_view label) {
    if (label == "*") {
        return "*";
    }
    if (!hasNonAscii(label)) {
        return toLowerAscii(label);
    }
    std::string utf8_label(label);
    char* ascii_out = nullptr;
    const int rc = idn2_to_ascii_8z(
        utf8_label.c_str(), &ascii_out, IDN2_NONTRANSITIONAL | IDN2_NFC_INPUT);
    if (rc == IDN2_OK && ascii_out != nullptr) {
        std::string res = toLowerAscii(ascii_out);
        idn2_free(ascii_out);
        return res;
    }
    if (ascii_out != nullptr) {
        idn2_free(ascii_out);
    }
    return toLowerAscii(label);
}

std::vector<std::string> splitLabels(std::string_view domain, bool normalize_idn) {
    std::vector<std::string> labels;
    std::size_t pos = 0;
    while (pos <= domain.size()) {
        const std::size_t dot = domain.find('.', pos);
        const std::string_view part = (dot == std::string_view::npos)
            ? domain.substr(pos)
            : domain.substr(pos, dot - pos);
        if (!part.empty()) {
            labels.push_back(normalize_idn ? normalizePslLabel(part) : toLowerAscii(part));
        }
        if (dot == std::string_view::npos) {
            break;
        }
        pos = dot + 1;
    }
    return labels;
}

std::string joinLabels(
    const std::vector<std::string>& labels,
    std::size_t begin_idx,
    std::size_t end_idx) {
    std::string out;
    for (std::size_t i = begin_idx; i < end_idx; ++i) {
        if (i > begin_idx) {
            out.push_back('.');
        }
        out.append(labels[i]);
    }
    return out;
}

bool isBetterMatch(const auto& candidate, const auto& current) noexcept {
    if (candidate.depth == 0) {
        return false;
    }
    if (current.depth == 0) {
        return true;
    }
    // Exception rules always take priority over normal/wildcard rules per PSL spec
    if (candidate.is_exception != current.is_exception) {
        return candidate.is_exception;
    }
    return candidate.depth > current.depth;
}

} // namespace

PslLookup::PslLookup() {
    nodes_.emplace_back(); // root node 0
}

bool PslLookup::loadFromFile(const std::filesystem::path& path, std::string* error) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) {
        if (error != nullptr) {
            *error = "failed to open PSL file: " + core::pathToUtf8(path);
        }
        return false;
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return loadFromString(oss.str(), error);
}

bool PslLookup::loadFromString(std::string_view content, std::string* error) {
    nodes_.clear();
    nodes_.emplace_back(); // root node 0
    rule_count_ = 0;

    bool in_private = false;
    std::size_t pos = 0;
    while (pos < content.size()) {
        const std::size_t nl = content.find('\n', pos);
        std::string_view line = (nl == std::string_view::npos)
            ? content.substr(pos)
            : content.substr(pos, nl - pos);
        pos = (nl == std::string_view::npos) ? content.size() : nl + 1;

        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1);
        }

        // Trim leading whitespace
        while (!line.empty() && (line.front() == ' ' || line.front() == '\t')) {
            line.remove_prefix(1);
        }
        if (line.empty()) {
            continue;
        }

        if (line.size() >= 2 && line[0] == '/' && line[1] == '/') {
            if (line.find("===BEGIN PRIVATE DOMAINS===") != std::string_view::npos) {
                in_private = true;
            } else if (line.find("===BEGIN ICANN DOMAINS===") != std::string_view::npos) {
                in_private = false;
            }
            continue;
        }

        // Per PSL spec, read up to first whitespace
        const std::size_t ws = line.find_first_of(" \t");
        if (ws != std::string_view::npos) {
            line = line.substr(0, ws);
        }
        if (line.empty()) {
            continue;
        }

        bool is_exception = false;
        if (line.front() == '!') {
            is_exception = true;
            line.remove_prefix(1);
        }
        if (!line.empty() && line.back() == '.') {
            line.remove_suffix(1);
        }
        if (line.empty()) {
            continue;
        }

        auto labels = splitLabels(line, true);
        if (labels.empty()) {
            continue;
        }

        insertRule(labels, is_exception, in_private);
        ++rule_count_;
    }

    if (rule_count_ == 0) {
        if (error != nullptr) {
            *error = "no PSL rules parsed";
        }
        return false;
    }
    return true;
}

void PslLookup::insertRule(
    const std::vector<std::string>& labels,
    bool is_exception,
    bool is_private) {
    uint32_t cur = 0;
    for (auto it = labels.rbegin(); it != labels.rend(); ++it) {
        const std::string& lbl = *it;
        if (lbl == "*") {
            if (nodes_[cur].wildcard_child < 0) {
                const uint32_t next_idx = static_cast<uint32_t>(nodes_.size());
                nodes_.emplace_back();
                nodes_[cur].wildcard_child = static_cast<int32_t>(next_idx);
            }
            cur = static_cast<uint32_t>(nodes_[cur].wildcard_child);
        } else {
            auto found = nodes_[cur].children.find(lbl);
            if (found == nodes_[cur].children.end()) {
                const uint32_t next_idx = static_cast<uint32_t>(nodes_.size());
                nodes_.emplace_back();
                nodes_[cur].children.emplace(lbl, next_idx);
                cur = next_idx;
            } else {
                cur = found->second;
            }
        }
    }

    if (is_private) {
        if (is_exception) {
            nodes_[cur].is_private_exception = true;
        } else {
            nodes_[cur].is_private_rule = true;
        }
    } else {
        if (is_exception) {
            nodes_[cur].is_icann_exception = true;
        } else {
            nodes_[cur].is_icann_rule = true;
        }
    }
}

void PslLookup::searchRecursive(
    uint32_t node_idx,
    const std::vector<std::string>& labels,
    std::size_t depth,
    bool include_private,
    MatchCandidate& best) const {
    const Node& node = nodes_[node_idx];

    if (depth > 0) {
        if (node.is_icann_exception) {
            MatchCandidate c{depth, true, true, false};
            if (isBetterMatch(c, best)) {
                best = c;
            }
        }
        if (include_private && node.is_private_exception) {
            MatchCandidate c{depth, true, false, true};
            if (isBetterMatch(c, best)) {
                best = c;
            }
        }
        if (node.is_icann_rule) {
            MatchCandidate c{depth, false, true, false};
            if (isBetterMatch(c, best)) {
                best = c;
            }
        }
        if (include_private && node.is_private_rule) {
            MatchCandidate c{depth, false, false, true};
            if (isBetterMatch(c, best)) {
                best = c;
            }
        }
    }

    if (depth >= labels.size()) {
        return;
    }

    const std::string& next_label = labels[labels.size() - 1 - depth];

    if (auto it = node.children.find(next_label); it != node.children.end()) {
        searchRecursive(it->second, labels, depth + 1, include_private, best);
    }
    if (node.wildcard_child >= 0) {
        searchRecursive(
            static_cast<uint32_t>(node.wildcard_child),
            labels,
            depth + 1,
            include_private,
            best);
    }
}

PslResult PslLookup::lookup(std::string_view domain_ascii, bool include_private) const {
    PslResult result;
    if (domain_ascii.empty()) {
        return result;
    }

    std::string normalized;
    if (hasNonAscii(domain_ascii)) {
        auto canon = canonicalizeDomain(domain_ascii);
        if (!canon.valid) {
            return result;
        }
        normalized = std::move(canon.ascii_domain);
    } else {
        normalized = toLowerAscii(domain_ascii);
        if (!normalized.empty() && normalized.back() == '.') {
            normalized.pop_back();
        }
    }

    if (normalized.empty() || normalized.front() == '.') {
        return result;
    }
    // Reject empty interior labels ("a..b")
    if (normalized.find("..") != std::string::npos) {
        return result;
    }

    const auto labels = splitLabels(normalized, false);
    if (labels.empty()) {
        return result;
    }

    MatchCandidate best;
    if (!nodes_.empty()) {
        searchRecursive(0, labels, 0, include_private, best);
    }

    std::size_t suffix_label_count = 1;
    if (best.depth > 0) {
        result.matched_rule = true;
        result.is_icann = best.is_icann;
        result.is_private = best.is_private;
        suffix_label_count = best.is_exception ? (best.depth > 1 ? best.depth - 1 : 1) : best.depth;
    } else {
        // Implicit wildcard '*' prevailing rule
        result.matched_rule = false;
        suffix_label_count = 1;
    }

    if (suffix_label_count > labels.size()) {
        suffix_label_count = labels.size();
    }

    const std::size_t suffix_start = labels.size() - suffix_label_count;
    result.public_suffix = joinLabels(labels, suffix_start, labels.size());

    if (labels.size() > suffix_label_count) {
        const std::size_t reg_start = suffix_start - 1;
        result.registrable_domain = joinLabels(labels, reg_start, labels.size());
        if (reg_start > 0) {
            result.subdomain_prefix = joinLabels(labels, 0, reg_start);
        }
    }

    return result;
}

std::string PslLookup::registrableDomain(
    std::string_view domain_ascii,
    bool include_private) const {
    return lookup(domain_ascii, include_private).registrable_domain;
}

bool PslLookup::isPublicSuffix(
    std::string_view domain_ascii,
    bool include_private) const {
    const PslResult res = lookup(domain_ascii, include_private);
    return !res.public_suffix.empty() && res.registrable_domain.empty();
}

} // namespace spamsheriff::core
