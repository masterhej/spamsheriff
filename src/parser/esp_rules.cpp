#include "parser/esp_rules.h"

#include "core/paths.h"
#include "core/sanitize.h"

#include <nuski/core/json.h>

#include <algorithm>
#include <charconv>
#include <fstream>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace spamsheriff::parser {

namespace {

bool readFileToString(const std::filesystem::path& path, std::string& out, std::string* error) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) {
        if (error != nullptr) {
            *error = "failed to open file: " + core::pathToUtf8(path);
        }
        return false;
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    out = oss.str();
    return true;
}

std::string_view trimAscii(std::string_view s) noexcept {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n')) {
        s.remove_prefix(1);
    }
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
        s.remove_suffix(1);
    }
    return s;
}

std::string getStringField(const nuski::core::JsonValue::Object& obj, const std::string& key) {
    const auto it = obj.find(key);
    if (it == obj.end()) {
        return {};
    }
    if (const auto* s = it->second.getIf<std::string>(); s != nullptr) {
        return *s;
    }
    return {};
}

std::vector<std::string> getLowerStringArrayField(
    const nuski::core::JsonValue::Object& obj,
    const std::string& key) {
    std::vector<std::string> out;
    const auto it = obj.find(key);
    if (it == obj.end()) {
        return out;
    }
    const auto* arr = it->second.getIf<nuski::core::JsonValue::Array>();
    if (arr == nullptr) {
        return out;
    }
    out.reserve(arr->size());
    for (const auto& elem : *arr) {
        if (const auto* s = elem.getIf<std::string>(); s != nullptr && !s->empty()) {
            out.push_back(core::toLowerAscii(*s));
        }
    }
    return out;
}

std::size_t getIndexField(const nuski::core::JsonValue::Object& obj, const std::string& key) {
    const auto it = obj.find(key);
    if (it == obj.end()) {
        return 0U;
    }
    // Type-agnostic JSON integer extraction via serialize()
    const std::string serialized = it->second.serialize();
    std::size_t val = 0;
    const auto res = std::from_chars(serialized.data(), serialized.data() + serialized.size(), val);
    if (res.ec == std::errc{}) {
        return val;
    }
    return 0U;
}

bool domainMatchesSuffix(std::string_view domain_lower, std::string_view suffix_lower) noexcept {
    if (domain_lower.empty() || suffix_lower.empty()) {
        return false;
    }
    if (domain_lower == suffix_lower) {
        return true;
    }
    if (domain_lower.size() > suffix_lower.size()) {
        const std::size_t diff = domain_lower.size() - suffix_lower.size();
        if (domain_lower[diff - 1U] == '.' &&
            domain_lower.substr(diff) == suffix_lower) {
            return true;
        }
    }
    return false;
}

std::vector<std::string> extractDkimDomains(const core::ParsedMessage& msg) {
    std::vector<std::string> domains;
    for (const auto& h : msg.headers) {
        if (h.name_lower != "dkim-signature") {
            continue;
        }
        const std::string_view val = h.value_utf8;
        std::size_t pos = 0;
        while (pos < val.size()) {
            const std::size_t semi = val.find(';', pos);
            const std::string_view tag = (semi == std::string_view::npos)
                ? val.substr(pos)
                : val.substr(pos, semi - pos);
            const std::size_t eq = tag.find('=');
            if (eq != std::string_view::npos) {
                const std::string_view k = trimAscii(tag.substr(0, eq));
                if (k == "d" || k == "D") {
                    std::string d = core::toLowerAscii(trimAscii(tag.substr(eq + 1U)));
                    if (!d.empty()) {
                        domains.push_back(std::move(d));
                    }
                }
            }
            if (semi == std::string_view::npos) {
                break;
            }
            pos = semi + 1U;
        }
    }
    return domains;
}

std::string extractDomainFromMessageId(std::string_view msg_id) {
    const std::size_t at = msg_id.rfind('@');
    if (at == std::string_view::npos || at + 1U >= msg_id.size()) {
        return {};
    }
    std::string_view tail = msg_id.substr(at + 1U);
    while (!tail.empty() && (tail.back() == '>' || tail.back() == ' ' || tail.back() == '\t')) {
        tail.remove_suffix(1);
    }
    return core::toLowerAscii(trimAscii(tail));
}

std::string findFirstHeaderValue(const core::ParsedMessage& msg, std::string_view header_lower) {
    for (const auto& h : msg.headers) {
        if (h.name_lower == header_lower) {
            return std::string(trimAscii(h.value_utf8));
        }
    }
    return {};
}

std::string extractJsonScalarString(
    const nuski::core::JsonValue::Object& obj,
    const std::string& key) {
    const auto it = obj.find(key);
    if (it == obj.end()) {
        return {};
    }
    if (const auto* s = it->second.getIf<std::string>(); s != nullptr) {
        return std::string(trimAscii(*s));
    }
    const std::string serialized = it->second.serialize();
    if (!serialized.empty() && serialized != "null" && serialized != "true" &&
        serialized != "false" && serialized.front() != '{' && serialized.front() != '[' &&
        serialized.front() != '"') {
        return serialized;
    }
    return {};
}

std::optional<std::string> decodeSparkPostMsfblTenant(std::string_view raw_val) {
    const std::size_t pipe = raw_val.find('|');
    if (pipe == std::string_view::npos || pipe + 1U >= raw_val.size()) {
        return std::nullopt;
    }

    const std::string_view encoded = raw_val.substr(pipe + 1U);
    std::string cleaned_b64;
    cleaned_b64.reserve(encoded.size() + 3U);
    for (char c : encoded) {
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            continue;
        }
        if (c == '-') {
            cleaned_b64.push_back('+');
        } else if (c == '_') {
            cleaned_b64.push_back('/');
        } else {
            cleaned_b64.push_back(c);
        }
    }
    if (cleaned_b64.empty() || (cleaned_b64.size() % 4U) == 1U) {
        return std::nullopt;
    }
    while ((cleaned_b64.size() % 4U) != 0U) {
        cleaned_b64.push_back('=');
    }

    const auto decoded = core::base64Decode(cleaned_b64);
    if (!decoded.has_value() || decoded->empty()) {
        return std::nullopt;
    }

    const std::string_view json_sv(
        reinterpret_cast<const char*>(decoded->data()), decoded->size());
    const auto parsed = nuski::core::JsonValue::parse(json_sv);
    if (!parsed.has_value()) {
        return std::nullopt;
    }
    const auto* obj = parsed->getIf<nuski::core::JsonValue::Object>();
    if (obj == nullptr) {
        return std::nullopt;
    }

    const std::string customer_id = extractJsonScalarString(*obj, "customer_id");
    if (customer_id.empty()) {
        return std::nullopt;
    }
    const std::string subaccount_id = extractJsonScalarString(*obj, "subaccount_id");
    if (!subaccount_id.empty() && subaccount_id != "0") {
        return customer_id + "/sub:" + subaccount_id;
    }
    return customer_id;
}

std::string splitAndPick(std::string_view value, std::string_view delimiter, std::size_t idx) {
    value = trimAscii(value);
    if (value.empty()) {
        return {};
    }
    if (delimiter.empty()) {
        return std::string(value);
    }
    std::size_t pos = 0;
    std::size_t current = 0;
    while (pos <= value.size()) {
        const std::size_t hit = value.find(delimiter, pos);
        const std::string_view field = (hit == std::string_view::npos)
            ? value.substr(pos)
            : value.substr(pos, hit - pos);
        if (current == idx) {
            return std::string(trimAscii(field));
        }
        if (hit == std::string_view::npos) {
            break;
        }
        pos = hit + delimiter.size();
        ++current;
    }
    return {};
}

std::string extractPathFromCanonicalUrl(std::string_view url) {
    const std::size_t scheme_end = url.find("://");
    const std::size_t after_scheme = (scheme_end == std::string_view::npos) ? 0U : (scheme_end + 3U);
    const std::size_t slash = url.find('/', after_scheme);
    if (slash == std::string_view::npos) {
        return "/";
    }
    std::size_t end = url.find_first_of("?#", slash);
    if (end == std::string_view::npos) {
        end = url.size();
    }
    return std::string(url.substr(slash, end - slash));
}

std::vector<std::string> splitPathSegments(std::string_view path) {
    std::vector<std::string> segs;
    std::size_t pos = 0;
    while (pos < path.size()) {
        while (pos < path.size() && path[pos] == '/') {
            ++pos;
        }
        if (pos >= path.size()) {
            break;
        }
        const std::size_t next = path.find('/', pos);
        const std::size_t end = (next == std::string_view::npos) ? path.size() : next;
        segs.emplace_back(path.substr(pos, end - pos));
        pos = end;
    }
    return segs;
}

std::string extractSaasResourceId(
    std::string_view pattern_id,
    std::string_view host_lower,
    std::string_view path) {
    const auto segs = splitPathSegments(path);

    if (pattern_id == "aws_s3") {
        // Virtual-hosted: <bucket>.s3[.<region>].amazonaws.com
        const std::size_t dot_s3 = host_lower.find(".s3.");
        if (dot_s3 != std::string_view::npos && dot_s3 > 0U) {
            return std::string(host_lower.substr(0, dot_s3));
        }
        const std::size_t dot_s3_dash = host_lower.find(".s3-");
        if (dot_s3_dash != std::string_view::npos && dot_s3_dash > 0U) {
            return std::string(host_lower.substr(0, dot_s3_dash));
        }
        // Path-style: s3[.<region>].amazonaws.com/<bucket>/...
        if (!segs.empty()) {
            return segs[0];
        }
        return std::string(host_lower);
    }

    if (pattern_id == "gcs") {
        if (!segs.empty()) {
            return segs[0];
        }
        return std::string(host_lower);
    }

    if (pattern_id == "google_forms") {
        if (host_lower == "forms.gle" && !segs.empty()) {
            return segs[0];
        }
        // /forms/d/e/<form_id>/viewform or /forms/d/<form_id>/viewform
        for (std::size_t i = 0; i + 1U < segs.size(); ++i) {
            if (segs[i] == "e" && i >= 2U && segs[i - 1U] == "d") {
                return segs[i + 1U];
            }
        }
        for (std::size_t i = 0; i + 1U < segs.size(); ++i) {
            if (segs[i] == "d" && segs[i + 1U] != "e") {
                return segs[i + 1U];
            }
        }
        return segs.empty() ? std::string(host_lower) : segs.back();
    }

    if (pattern_id == "azure_blob") {
        const std::size_t dot = host_lower.find('.');
        std::string acct = (dot != std::string_view::npos)
            ? std::string(host_lower.substr(0, dot))
            : std::string(host_lower);
        if (!segs.empty()) {
            acct += "/" + segs[0];
        }
        return acct;
    }

    if (pattern_id == "firebase_hosting") {
        if (host_lower == "firebasestorage.googleapis.com") {
            // /v0/b/<bucket>/o/...
            for (std::size_t i = 0; i + 1U < segs.size(); ++i) {
                if (segs[i] == "b") {
                    return segs[i + 1U];
                }
            }
        }
        const std::size_t dot = host_lower.find('.');
        return (dot != std::string_view::npos)
            ? std::string(host_lower.substr(0, dot))
            : std::string(host_lower);
    }

    if (pattern_id == "bitly" || pattern_id == "tinyurl" ||
        pattern_id == "rebrandly" || pattern_id == "cuttly") {
        return segs.empty() ? std::string(host_lower) : segs[0];
    }

    if (pattern_id == "tally") {
        // tally.so/r/<form_id>
        if (segs.size() >= 2U && segs[0] == "r") {
            return segs[1];
        }
        return segs.empty() ? std::string(host_lower) : segs[0];
    }

    if (pattern_id == "airtable") {
        // airtable.com/app.../shr... or airtable.com/shr...
        if (!segs.empty()) {
            return (segs.size() >= 2U) ? (segs[0] + "/" + segs[1]) : segs[0];
        }
        return std::string(host_lower);
    }

    if (pattern_id == "canva") {
        if (host_lower != "canva.com" && host_lower != "www.canva.com") {
            const std::size_t dot = host_lower.find('.');
            if (dot != std::string_view::npos) {
                return std::string(host_lower.substr(0, dot));
            }
        }
        if (segs.size() >= 2U && segs[0] == "design") {
            return segs[1];
        }
        return segs.empty() ? std::string(host_lower) : segs[0];
    }

    // Subdomain-based SaaS hosting/forms (pages.dev, workers.dev, r2.dev, cloudfront.net,
    // netlify.app, vercel.app, github.io, typeform.com, jotform.com, notion.site, etc.)
    const std::size_t first_dot = host_lower.find('.');
    if (first_dot != std::string_view::npos) {
        const std::string_view first_label = host_lower.substr(0, first_dot);
        if (first_label != "www" && host_lower.find('.', first_dot + 1U) != std::string_view::npos) {
            return std::string(first_label);
        }
    }
    if (!segs.empty()) {
        return segs[0];
    }
    return std::string(host_lower);
}

} // namespace

bool EspRuleEngine::loadDefaults(std::string* error) {
    const auto esp_path = core::resolveAssetPath("esp_signatures.json");
    if (!esp_path.has_value()) {
        if (error != nullptr) {
            *error = "could not resolve data/esp_signatures.json";
        }
        return false;
    }
    const auto saas_path = core::resolveAssetPath("saas_patterns.json");
    if (!saas_path.has_value()) {
        if (error != nullptr) {
            *error = "could not resolve data/saas_patterns.json";
        }
        return false;
    }
    if (!loadEspSignaturesFile(*esp_path, error)) {
        return false;
    }
    if (!loadSaasPatternsFile(*saas_path, error)) {
        return false;
    }
    return true;
}

bool EspRuleEngine::loadEspSignaturesFile(
    const std::filesystem::path& path,
    std::string* error) {
    std::string content;
    if (!readFileToString(path, content, error)) {
        return false;
    }
    return loadEspSignaturesJson(content, error);
}

bool EspRuleEngine::loadEspSignaturesJson(
    std::string_view json_text,
    std::string* error) {
    const auto parsed = nuski::core::JsonValue::parse(json_text);
    if (!parsed.has_value()) {
        if (error != nullptr) {
            *error = "invalid JSON in esp_signatures";
        }
        return false;
    }
    const auto* root = parsed->getIf<nuski::core::JsonValue::Object>();
    if (root == nullptr) {
        if (error != nullptr) {
            *error = "esp_signatures root must be a JSON object";
        }
        return false;
    }

    std::vector<EspProviderRule> providers;
    if (const auto it = root->find("providers"); it != root->end()) {
        const auto* arr = it->second.getIf<nuski::core::JsonValue::Array>();
        if (arr == nullptr) {
            if (error != nullptr) {
                *error = "esp_signatures.providers must be an array";
            }
            return false;
        }
        for (const auto& elem : *arr) {
            const auto* obj = elem.getIf<nuski::core::JsonValue::Object>();
            if (obj == nullptr) {
                continue;
            }
            EspProviderRule rule;
            rule.id = core::toLowerAscii(getStringField(*obj, "id"));
            rule.name = getStringField(*obj, "name");
            rule.headers = getLowerStringArrayField(*obj, "headers");
            rule.feedback_id_suffix = core::toLowerAscii(getStringField(*obj, "feedback_id_suffix"));
            rule.return_path_domains = getLowerStringArrayField(*obj, "return_path_domains");
            rule.dkim_domains = getLowerStringArrayField(*obj, "dkim_domains");
            rule.message_id_domains = getLowerStringArrayField(*obj, "message_id_domains");
            rule.abuse_email = getStringField(*obj, "abuse_email");
            rule.webform_url = getStringField(*obj, "webform_url");

            if (const auto te_it = obj->find("tenant_extract"); te_it != obj->end()) {
                if (const auto* te_obj = te_it->second.getIf<nuski::core::JsonValue::Object>();
                    te_obj != nullptr) {
                    rule.tenant_extract.header =
                        core::toLowerAscii(getStringField(*te_obj, "header"));
                    rule.tenant_extract.delimiter = getStringField(*te_obj, "delimiter");
                    rule.tenant_extract.field_index = getIndexField(*te_obj, "field_index");
                }
            }
            if (!rule.id.empty()) {
                providers.push_back(std::move(rule));
            }
        }
    }

    std::vector<CompromisedMarkerRule> markers;
    if (const auto it = root->find("compromised_host_markers"); it != root->end()) {
        if (const auto* arr = it->second.getIf<nuski::core::JsonValue::Array>(); arr != nullptr) {
            for (const auto& elem : *arr) {
                const auto* obj = elem.getIf<nuski::core::JsonValue::Object>();
                if (obj == nullptr) {
                    continue;
                }
                CompromisedMarkerRule marker;
                marker.id = core::toLowerAscii(getStringField(*obj, "id"));
                marker.header = core::toLowerAscii(getStringField(*obj, "header"));
                marker.substring = core::toLowerAscii(getStringField(*obj, "substring"));
                marker.description = getStringField(*obj, "description");
                if (!marker.id.empty() && !marker.header.empty()) {
                    markers.push_back(std::move(marker));
                }
            }
        }
    }

    esp_providers_ = std::move(providers);
    compromised_markers_ = std::move(markers);
    return true;
}

bool EspRuleEngine::loadSaasPatternsFile(
    const std::filesystem::path& path,
    std::string* error) {
    std::string content;
    if (!readFileToString(path, content, error)) {
        return false;
    }
    return loadSaasPatternsJson(content, error);
}

bool EspRuleEngine::loadSaasPatternsJson(
    std::string_view json_text,
    std::string* error) {
    const auto parsed = nuski::core::JsonValue::parse(json_text);
    if (!parsed.has_value()) {
        if (error != nullptr) {
            *error = "invalid JSON in saas_patterns";
        }
        return false;
    }
    const auto* root = parsed->getIf<nuski::core::JsonValue::Object>();
    if (root == nullptr) {
        if (error != nullptr) {
            *error = "saas_patterns root must be a JSON object";
        }
        return false;
    }

    std::vector<SaasPatternRule> patterns;
    if (const auto it = root->find("patterns"); it != root->end()) {
        const auto* arr = it->second.getIf<nuski::core::JsonValue::Array>();
        if (arr == nullptr) {
            if (error != nullptr) {
                *error = "saas_patterns.patterns must be an array";
            }
            return false;
        }
        for (const auto& elem : *arr) {
            const auto* obj = elem.getIf<nuski::core::JsonValue::Object>();
            if (obj == nullptr) {
                continue;
            }
            SaasPatternRule rule;
            rule.id = core::toLowerAscii(getStringField(*obj, "id"));
            rule.operator_name = getStringField(*obj, "operator");
            rule.kind = core::toLowerAscii(getStringField(*obj, "kind"));
            rule.host_exact = getLowerStringArrayField(*obj, "host_exact");
            rule.host_suffixes = getLowerStringArrayField(*obj, "host_suffixes");
            if (const auto it = obj->find("tenant_subdomain_only"); it != obj->end()) {
                if (auto value = it->second.getIf<bool>()) rule.tenant_subdomain_only = *value;
            }
            rule.host_contains = core::toLowerAscii(getStringField(*obj, "host_contains"));
            rule.path_prefixes = getLowerStringArrayField(*obj, "path_prefixes");
            rule.abuse_email = getStringField(*obj, "abuse_email");
            rule.webform_url = getStringField(*obj, "webform_url");
            if (!rule.id.empty()) {
                patterns.push_back(std::move(rule));
            }
        }
    }

    saas_patterns_ = std::move(patterns);
    ensureBuiltInSaasExtensions();
    return true;
}

void EspRuleEngine::ensureBuiltInSaasExtensions() {
    auto hasId = [&](std::string_view id) {
        for (const auto& p : saas_patterns_) {
            if (p.id == id) {
                return true;
            }
        }
        return false;
    };

    if (!hasId("tally")) {
        SaasPatternRule tally;
        tally.id = "tally";
        tally.operator_name = "Tally";
        tally.kind = "form";
        tally.host_suffixes = {"tally.so"};
        tally.abuse_email = "abuse@tally.so";
        tally.webform_url = "https://tally.so/help/report-abuse";
        saas_patterns_.push_back(std::move(tally));
    }

    if (!hasId("airtable")) {
        SaasPatternRule airtable;
        airtable.id = "airtable";
        airtable.operator_name = "Airtable";
        airtable.kind = "form";
        airtable.host_suffixes = {"airtable.com"};
        airtable.abuse_email = "abuse@airtable.com";
        airtable.webform_url = "https://support.airtable.com/docs/reporting-abuse";
        saas_patterns_.push_back(std::move(airtable));
    }
}

std::vector<core::EspMatch> EspRuleEngine::matchEsp(const core::ParsedMessage& msg) const {
    std::vector<core::EspMatch> matches;

    const std::vector<std::string> dkim_domains = extractDkimDomains(msg);
    const std::string msg_id_domain = extractDomainFromMessageId(msg.message_id);
    const std::string rp_domain = core::toLowerAscii(msg.return_path_domain);
    const std::string fb_lower = core::toLowerAscii(msg.feedback_id);

    // 1. Match ESP providers
    for (const auto& rule : esp_providers_) {
        std::string evidence_header;
        std::string campaign_or_msg;

        // Check provider-specific headers
        for (const auto& req_hdr : rule.headers) {
            for (const auto& h : msg.headers) {
                if (h.name_lower == req_hdr) {
                    evidence_header = h.name_lower;
                    campaign_or_msg = std::string(trimAscii(h.value_utf8));
                    break;
                }
            }
            if (!evidence_header.empty()) {
                break;
            }
        }

        // Check Feedback-ID suffix
        if (evidence_header.empty() && !rule.feedback_id_suffix.empty() && !fb_lower.empty()) {
            const std::size_t suf_len = rule.feedback_id_suffix.size();
            if (fb_lower == rule.feedback_id_suffix ||
                (fb_lower.size() > suf_len &&
                 fb_lower.substr(fb_lower.size() - suf_len) == rule.feedback_id_suffix &&
                 (fb_lower[fb_lower.size() - suf_len - 1U] == ':' ||
                  fb_lower[fb_lower.size() - suf_len - 1U] == '.'))) {
                evidence_header = "feedback-id";
                campaign_or_msg = msg.feedback_id;
            }
        }

        // Check Return-Path domains
        if (evidence_header.empty() && !rp_domain.empty()) {
            for (const auto& dom : rule.return_path_domains) {
                if (domainMatchesSuffix(rp_domain, dom)) {
                    evidence_header = "return-path";
                    campaign_or_msg = msg.return_path_address;
                    break;
                }
            }
        }

        // Check DKIM d= domains
        if (evidence_header.empty() && !dkim_domains.empty()) {
            for (const auto& dkim_d : dkim_domains) {
                for (const auto& dom : rule.dkim_domains) {
                    if (domainMatchesSuffix(dkim_d, dom)) {
                        evidence_header = "dkim-signature";
                        campaign_or_msg = dkim_d;
                        break;
                    }
                }
                if (!evidence_header.empty()) {
                    break;
                }
            }
        }

        // Check Message-ID domains
        if (evidence_header.empty() && !msg_id_domain.empty()) {
            for (const auto& dom : rule.message_id_domains) {
                if (domainMatchesSuffix(msg_id_domain, dom)) {
                    evidence_header = "message-id";
                    campaign_or_msg = msg.message_id;
                    break;
                }
            }
        }

        if (evidence_header.empty()) {
            continue;
        }

        core::EspMatch m;
        m.provider_id = rule.id;
        m.provider_name = rule.name;
        m.abuse_email = rule.abuse_email;
        m.webform_url = rule.webform_url;
        m.is_compromised_host = false;
        m.evidence_header = std::move(evidence_header);
        m.campaign_or_msg_id = core::sanitizeUtf8(campaign_or_msg);

        if (!rule.tenant_extract.header.empty()) {
            const std::string raw_hdr_val = findFirstHeaderValue(msg, rule.tenant_extract.header);
            if (!raw_hdr_val.empty()) {
                if (rule.id == "sparkpost" && rule.tenant_extract.header == "x-msfbl") {
                    if (const auto sp_tenant = decodeSparkPostMsfblTenant(raw_hdr_val);
                        sp_tenant.has_value() && !sp_tenant->empty()) {
                        m.tenant_id = core::sanitizeUtf8(*sp_tenant);
                    }
                }
                if (m.tenant_id.empty()) {
                    m.tenant_id = core::sanitizeUtf8(splitAndPick(
                        raw_hdr_val,
                        rule.tenant_extract.delimiter,
                        rule.tenant_extract.field_index));
                }
            }
        }
        // Microsoft 365 consumer Outlook.com shares the fixed consumer tenant GUID
        // 84df9e7f-e9f6-40af-b435-aaaaaaaaaaaa; identify the specific offending mailbox
        // and route to the dedicated Outlook Consumer abuse desk instead of Office 365.
        if (rule.id == "m365" &&
            core::toLowerAscii(m.tenant_id) == "84df9e7f-e9f6-40af-b435-aaaaaaaaaaaa" &&
            !msg.from_address.empty()) {
            const std::string fdom = core::toLowerAscii(msg.from_domain);
            if (fdom == "outlook.com" || fdom == "hotmail.com" ||
                fdom == "live.com" || fdom == "msn.com") {
                m.tenant_id = core::toLowerAscii(msg.from_address);
                m.provider_name = "Microsoft Outlook Consumer";
                m.abuse_email = "abuse@outlook.com";
            }
        }
        // SendGrid embeds its numeric customer account ID in VERP Return-Path
        // ("bounces+<uid>-...") and base64-encoded in the "(SG)" HTTP pickup Received hop.
        if (rule.id == "sendgrid" && m.tenant_id.empty()) {
            const std::string rp_lower = core::toLowerAscii(msg.return_path_address);
            if (rp_lower.rfind("bounces+", 0) == 0U) {
                std::size_t p = 8U;
                while (p < rp_lower.size() && rp_lower[p] >= '0' && rp_lower[p] <= '9') {
                    ++p;
                }
                if (p > 8U) {
                    m.tenant_id = rp_lower.substr(8U, p - 8U);
                }
            }
            if (m.tenant_id.empty()) {
                for (const auto& h : msg.headers) {
                    if (h.name_lower != "received") continue;
                    if (h.value_utf8.find("(SG)") == std::string::npos) continue;
                    const std::size_t fpos = h.value_utf8.find("from ");
                    if (fpos == std::string::npos) continue;
                    std::size_t s = fpos + 5U;
                    while (s < h.value_utf8.size() && (h.value_utf8[s] == ' ' || h.value_utf8[s] == '\t')) ++s;
                    std::size_t e = s;
                    while (e < h.value_utf8.size() && h.value_utf8[e] != ' ' && h.value_utf8[e] != '\t' &&
                           h.value_utf8[e] != '(' && h.value_utf8[e] != '\r' && h.value_utf8[e] != '\n') {
                        ++e;
                    }
                    if (e > s) {
                        if (auto dec = core::base64Decode(std::string_view(h.value_utf8).substr(s, e - s));
                            dec.has_value() && !dec->empty()) {
                            std::string digits(reinterpret_cast<const char*>(dec->data()), dec->size());
                            const bool all_digits = std::all_of(digits.begin(), digits.end(), [](unsigned char c) {
                                return c >= '0' && c <= '9';
                            });
                            if (all_digits) {
                                m.tenant_id = std::move(digits);
                                break;
                            }
                        }
                    }
                }
            }
        }
        if (m.campaign_or_msg_id.empty() && !msg.feedback_id.empty()) {
            m.campaign_or_msg_id = msg.feedback_id;
        }

        matches.push_back(std::move(m));
    }

    // Authenticated submission and sender tracing headers alone are normal.
    // Look for evidence of a local process or script instead.
    for (const auto& marker : compromised_markers_) {
        for (const auto& h : msg.headers) {
            if (h.name_lower != marker.header) {
                continue;
            }
            std::string trimmed = std::string(trimAscii(h.value_utf8));
            if (trimmed.empty()) {
                // Empty X-Source / X-Source-Args / X-Source-Dir headers are emitted by standard
                // Exim/cPanel servers on normal SMTP submissions and are NOT script-compromise evidence.
                continue;
            }
            if (!marker.substring.empty()) {
                const std::string val_lower = core::toLowerAscii(trimmed);
                if (val_lower.find(marker.substring) == std::string::npos) {
                    continue;
                }
            }

            core::EspMatch m;
            m.provider_id = marker.id;
            m.provider_name = marker.description.empty() ? marker.id : marker.description;
            m.is_compromised_host = true;
            m.evidence_header = h.name_lower;
            if (trimmed.size() > 256U) {
                trimmed.resize(256U);
            }
            m.tenant_id = core::sanitizeUtf8(trimmed);
            matches.push_back(std::move(m));
            break; // one match per marker type per message
        }
    }

    return matches;
}

std::vector<core::SaasMatch> EspRuleEngine::matchSaas(
    const std::vector<core::ExtractedUrl>& urls) const {
    std::vector<core::SaasMatch> matches;
    std::unordered_set<std::string> dedup;

    for (const auto& u : urls) {
        if (u.is_benign || u.host_ascii.empty()) {
            continue;
        }
        const std::string host = core::toLowerAscii(u.host_ascii);
        const std::string path = extractPathFromCanonicalUrl(u.canonical_url);
        const std::string path_lower = core::toLowerAscii(path);

        for (const auto& rule : saas_patterns_) {
            bool host_matched = false;
            bool matched_exact_short_alias = false;

            for (const auto& exact : rule.host_exact) {
                if (host == exact) {
                    host_matched = true;
                    // Dedicated single-purpose short alias (e.g. forms.gle) does not need /forms/ path prefix
                    if (exact == "forms.gle") {
                        matched_exact_short_alias = true;
                    }
                    break;
                }
            }

            if (!host_matched) {
                for (const auto& suf : rule.host_suffixes) {
                    if (!domainMatchesSuffix(host, suf)) {
                        continue;
                    }
                    if (rule.tenant_subdomain_only) {
                        if (host == suf) continue;
                        const auto sub = std::string_view(host).substr(0, host.size() - suf.size() - 1);
                        if (sub == "www" || sub == "help" || sub == "support" || sub == "docs" ||
                            sub == "login" || sub == "accounts" || sub == "status") continue;
                    }
                    if (!rule.host_contains.empty()) {
                        // Match either specific prefix (e.g. s3.amazonaws.com), substring (.s3.),
                        // or leading s3./s3- on amazonaws.com without matching unrelated ec2 hosts.
                        const bool specific_suffix = (suf.find("s3.") == 0U);
                        const bool has_contains = (host.find(rule.host_contains) != std::string::npos);
                        const bool starts_s3 = (host.rfind("s3.", 0) == 0U || host.rfind("s3-", 0) == 0U);
                        const bool has_s3_dash = (host.find(".s3-") != std::string::npos);
                        if (specific_suffix || has_contains || starts_s3 || has_s3_dash) {
                            host_matched = true;
                            break;
                        }
                    } else {
                        host_matched = true;
                        break;
                    }
                }
            }

            if (!host_matched) {
                continue;
            }

            // Gmail proxies embedded signature and inline images through ci*.googleusercontent.com
            // (/mail-sig/, /proxy/, /meips/); these are cached email assets, not user-hosted storage abuse.
            if (rule.id == "google_usercontent") {
                const bool gmail_proxy_path =
                    path_lower.rfind("/mail-sig/", 0) == 0U ||
                    path_lower.rfind("/proxy/", 0) == 0U ||
                    path_lower.rfind("/meips/", 0) == 0U;
                bool gmail_ci_host = false;
                constexpr std::string_view kGucSuffix = ".googleusercontent.com";
                if (host.size() > kGucSuffix.size() + 2U &&
                    host.rfind("ci", 0) == 0U &&
                    host.ends_with(kGucSuffix)) {
                    const std::string_view digits =
                        std::string_view(host).substr(2U, host.size() - kGucSuffix.size() - 2U);
                    gmail_ci_host = !digits.empty() && std::all_of(digits.begin(), digits.end(), [](unsigned char c) {
                        return c >= '0' && c <= '9';
                    });
                }
                if (gmail_proxy_path || gmail_ci_host) {
                    continue;
                }
            }

            if (!rule.path_prefixes.empty() && !matched_exact_short_alias) {
                bool path_ok = false;
                for (const auto& pfx : rule.path_prefixes) {
                    if (path_lower.rfind(pfx, 0) == 0U) {
                        path_ok = true;
                        break;
                    }
                }
                if (!path_ok) {
                    continue;
                }
            }

            const std::string res_id = extractSaasResourceId(rule.id, host, path);
            const std::string key = rule.id + "|" + res_id + "|" + u.canonical_url;
            if (!dedup.insert(key).second) {
                break;
            }

            core::SaasMatch sm;
            sm.provider_id = rule.id;
            sm.kind = rule.kind;
            sm.resource_id = core::sanitizeUtf8(res_id);
            sm.url = u.canonical_url;
            sm.abuse_email = rule.abuse_email;
            sm.webform_url = rule.webform_url;
            matches.push_back(std::move(sm));
            break; // first matching SaaS rule per URL
        }
    }

    return matches;
}

} // namespace spamsheriff::parser
