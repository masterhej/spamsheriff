#pragma once

#include "core/types.h"

#include <cstddef>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace spamsheriff::parser {

// Declarative ESP / compromised-host / SaaS attribution rule engine backed by
// data/esp_signatures.json and data/saas_patterns.json via nuski::core::JsonValue.
class EspRuleEngine {
public:
    EspRuleEngine() = default;

    [[nodiscard]] bool loadDefaults(std::string* error = nullptr);

    [[nodiscard]] bool loadEspSignaturesFile(
        const std::filesystem::path& path,
        std::string* error = nullptr);

    [[nodiscard]] bool loadEspSignaturesJson(
        std::string_view json_text,
        std::string* error = nullptr);

    [[nodiscard]] bool loadSaasPatternsFile(
        const std::filesystem::path& path,
        std::string* error = nullptr);

    [[nodiscard]] bool loadSaasPatternsJson(
        std::string_view json_text,
        std::string* error = nullptr);

    [[nodiscard]] std::size_t espProviderCount() const noexcept { return esp_providers_.size(); }
    [[nodiscard]] std::size_t compromisedMarkerCount() const noexcept { return compromised_markers_.size(); }
    [[nodiscard]] std::size_t saasPatternCount() const noexcept { return saas_patterns_.size(); }

    [[nodiscard]] std::vector<core::EspMatch> matchEsp(const core::ParsedMessage& msg) const;

    [[nodiscard]] std::vector<core::SaasMatch> matchSaas(
        const std::vector<core::ExtractedUrl>& urls) const;

private:
    struct TenantExtractRule {
        std::string header;
        std::string delimiter;
        std::size_t field_index = 0;
    };

    struct EspProviderRule {
        std::string id;
        std::string name;
        std::vector<std::string> headers;
        std::string feedback_id_suffix;
        std::vector<std::string> return_path_domains;
        std::vector<std::string> dkim_domains;
        std::vector<std::string> message_id_domains;
        std::string abuse_email;
        std::string webform_url;
        TenantExtractRule tenant_extract;
    };

    struct CompromisedMarkerRule {
        std::string id;
        std::string header;
        std::string substring;
        std::string description;
    };

    struct SaasPatternRule {
        std::string id;
        std::string operator_name;
        std::string kind;
        std::vector<std::string> host_exact;
        std::vector<std::string> host_suffixes;
        bool tenant_subdomain_only = false;
        std::string host_contains;
        std::vector<std::string> path_prefixes;
        std::string abuse_email;
        std::string webform_url;
    };

    void ensureBuiltInSaasExtensions();

    std::vector<EspProviderRule> esp_providers_;
    std::vector<CompromisedMarkerRule> compromised_markers_;
    std::vector<SaasPatternRule> saas_patterns_;
};

} // namespace spamsheriff::parser
