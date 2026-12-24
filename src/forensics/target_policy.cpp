#include "forensics/target_policy.h"

#include "core/paths.h"
#include "core/sanitize.h"
#include "net/cidr_trie.h"

#include <nuski/core/json.h>

#include <algorithm>
#include <cctype>
#include <charconv>
#include <ctime>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace spamsheriff::forensics {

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

void pushUnique(std::vector<std::string>& vec, std::string val) {
    if (val.empty()) {
        return;
    }
    if (std::find(vec.begin(), vec.end(), val) == vec.end()) {
        vec.push_back(std::move(val));
    }
}

std::string normalizeDomain(std::string_view raw) {
    raw = trimAscii(raw);
    while (!raw.empty() && raw.back() == '.') {
        raw.remove_suffix(1);
    }
    return core::toLowerAscii(raw);
}

bool domainMatchesSuffix(std::string_view domain_lower, std::string_view suffix_lower) noexcept {
    if (domain_lower.empty() || suffix_lower.empty()) {
        return false;
    }
    if (!domain_lower.empty() && domain_lower.back() == '.') {
        domain_lower.remove_suffix(1);
    }
    if (!suffix_lower.empty() && suffix_lower.back() == '.') {
        suffix_lower.remove_suffix(1);
    }
    if (domain_lower == suffix_lower) {
        return true;
    }
    if (domain_lower.size() > suffix_lower.size()) {
        const std::size_t diff = domain_lower.size() - suffix_lower.size();
        return domain_lower[diff - 1U] == '.' && domain_lower.substr(diff) == suffix_lower;
    }
    return false;
}

std::string registrableOf(std::string_view dom, const core::IPslLookup* psl) {
    const std::string low = normalizeDomain(dom);
    if (low.empty()) {
        return {};
    }
    if (psl != nullptr) {
        const std::string reg = psl->registrableDomain(low, true);
        if (!reg.empty()) {
            return reg;
        }
    }
    const std::size_t last_dot = low.rfind('.');
    if (last_dot == std::string::npos || last_dot == 0U) {
        return low;
    }
    const std::size_t prev_dot = low.rfind('.', last_dot - 1U);
    if (prev_dot == std::string::npos) {
        return low;
    }
    return low.substr(prev_dot + 1U);
}

std::string extractEmailLocal(std::string_view email) {
    const std::size_t at = email.find('@');
    if (at == std::string_view::npos) {
        return {};
    }
    return core::toLowerAscii(trimAscii(email.substr(0, at)));
}

std::string extractEmailDomain(std::string_view email) {
    const std::size_t at = email.rfind('@');
    if (at == std::string_view::npos || at + 1U >= email.size()) {
        return {};
    }
    return normalizeDomain(email.substr(at + 1U));
}

bool isValidEmailAddress(std::string_view email) noexcept {
    email = trimAscii(email);
    const std::size_t at = email.find('@');
    if (at == std::string_view::npos || at == 0U || at + 1U >= email.size()) {
        return false;
    }
    if (email.find('@', at + 1U) != std::string_view::npos) {
        return false;
    }
    const std::string_view dom = email.substr(at + 1U);
    if (dom.find('.') == std::string_view::npos) {
        return false;
    }
    for (unsigned char c : email) {
        if (c <= 0x20U || c >= 0x7FU) {
            return false;
        }
    }
    return true;
}

std::string extractHostFromResource(std::string_view resource) {
    std::string_view s = trimAscii(resource);
    const std::size_t scheme = s.find("://");
    if (scheme != std::string_view::npos) {
        s = s.substr(scheme + 3U);
        const std::size_t slash = s.find_first_of("/?#");
        if (slash != std::string_view::npos) {
            s = s.substr(0, slash);
        }
        const std::size_t at = s.rfind('@');
        if (at != std::string_view::npos) {
            s = s.substr(at + 1U);
        }
        if (!s.empty() && s.front() == '[') {
            const std::size_t rb = s.find(']');
            if (rb != std::string_view::npos) {
                s = s.substr(1U, rb - 1U);
            }
        } else {
            const std::size_t colon = s.find(':');
            if (colon != std::string_view::npos) {
                s = s.substr(0, colon);
            }
        }
    } else if (const std::size_t at = s.rfind('@'); at != std::string_view::npos) {
        s = s.substr(at + 1U);
    }
    return normalizeDomain(s);
}

bool isIpLiteral(std::string_view text) {
    std::vector<uint8_t> bytes;
    return net::CidrTrie::parseIp(text, bytes);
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

bool getBoolField(const nuski::core::JsonValue::Object& obj, const std::string& key, bool fallback) {
    const auto it = obj.find(key);
    if (it == obj.end()) {
        return fallback;
    }
    if (const auto* b = it->second.getIf<bool>(); b != nullptr) {
        return *b;
    }
    return fallback;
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
    for (const auto& elem : *arr) {
        if (const auto* s = elem.getIf<std::string>(); s != nullptr && !s->empty()) {
            out.push_back(core::toLowerAscii(*s));
        }
    }
    return out;
}

std::vector<uint32_t> getU32ArrayField(
    const nuski::core::JsonValue::Object& obj,
    const std::string& key) {
    std::vector<uint32_t> out;
    const auto it = obj.find(key);
    if (it == obj.end()) {
        return out;
    }
    const auto* arr = it->second.getIf<nuski::core::JsonValue::Array>();
    if (arr == nullptr) {
        return out;
    }
    for (const auto& elem : *arr) {
        const std::string serialized = elem.serialize();
        uint32_t v = 0;
        const auto r = std::from_chars(serialized.data(), serialized.data() + serialized.size(), v);
        if (r.ec == std::errc{}) {
            out.push_back(v);
        }
    }
    return out;
}

bool hasValidNonWeakDkim(const core::AuthSummary& auth) noexcept {
    for (const auto& sig : auth.dkim_sigs) {
        if (sig.verdict == core::AuthVerdict::Pass &&
            !sig.weak_algorithm && !sig.is_test_key && !sig.body_length_tampered) {
            return true;
        }
    }
    return false;
}

bool hasValidNonWeakDkimForDomain(
    const core::AuthSummary& auth,
    std::string_view domain,
    const core::IPslLookup* psl) {
    const std::string target_reg = registrableOf(domain, psl);
    const std::string target_low = normalizeDomain(domain);
    for (const auto& sig : auth.dkim_sigs) {
        if (sig.verdict != core::AuthVerdict::Pass ||
            sig.weak_algorithm || sig.is_test_key || sig.body_length_tampered) {
            continue;
        }
        const std::string sig_d = normalizeDomain(sig.domain_d);
        if (sig_d == target_low || (!target_reg.empty() && registrableOf(sig_d, psl) == target_reg)) {
            return true;
        }
    }
    return false;
}

bool detectUserPiiInSignedHeaders(const PolicyEvaluationInput& input) {
    if (input.user_pii_in_dkim_signed_region) {
        return true;
    }
    if (input.message == nullptr || input.user_identities.empty() ||
        input.auth.union_signed_headers.empty()) {
        return false;
    }
    std::unordered_set<std::string> signed_set(
        input.auth.union_signed_headers.begin(), input.auth.union_signed_headers.end());

    std::vector<std::string> pii_needles;
    for (const auto& uid : input.user_identities) {
        if (!uid.email_lower.empty()) {
            pii_needles.push_back(core::toLowerAscii(uid.email_lower));
        }
        for (const auto& alias : uid.aliases) {
            if (!alias.empty()) {
                pii_needles.push_back(core::toLowerAscii(alias));
            }
        }
    }
    if (pii_needles.empty()) {
        return false;
    }

    for (const auto& h : input.message->headers) {
        if (signed_set.count(h.name_lower) == 0U) {
            continue;
        }
        const std::string val_low = core::toLowerAscii(h.value_utf8);
        for (const auto& needle : pii_needles) {
            if (val_low.find(needle) != std::string::npos) {
                return true;
            }
        }
    }
    return false;
}

bool whodisHasAuthoritativeOperatorRole(
    const core::WhodisResult& whodis,
    std::string_view contact_domain,
    const core::IPslLookup* psl) {
    if (!whodis.ok) {
        return false;
    }
    const std::string contact_reg = registrableOf(contact_domain, psl);
    if (contact_reg.empty()) {
        return false;
    }
    for (const auto& ent : whodis.entities) {
        bool has_auth_role = false;
        for (const auto& r : ent.roles) {
            const std::string rl = core::toLowerAscii(r);
            if (rl == "registrar" || rl == "rir" || rl == "registry") {
                has_auth_role = true;
                break;
            }
        }
        if (!has_auth_role) {
            continue;
        }
        for (const auto& em : ent.emails) {
            const std::string em_dom = extractEmailDomain(em);
            if (!em_dom.empty() && registrableOf(em_dom, psl) == contact_reg) {
                return true;
            }
        }
    }
    return false;
}

nuski::core::JsonValue::Array toJsonStringArray(const std::vector<std::string>& items) {
    nuski::core::JsonValue::Array arr;
    arr.reserve(items.size());
    for (const auto& s : items) {
        arr.emplace_back(core::sanitizeUtf8(s));
    }
    return arr;
}

} // namespace

bool TargetPolicyEngine::loadDefaults(std::string* error) {
    const auto routing_path = core::resolveAssetPath("abuse_routing.json");
    if (!routing_path.has_value()) {
        if (error != nullptr) {
            *error = "could not resolve data/abuse_routing.json";
        }
        return false;
    }
    if (!loadAbuseRoutingFile(*routing_path, error)) {
        return false;
    }
    const auto benign_path = core::resolveAssetPath("benign_domains.txt");
    if (!benign_path.has_value()) {
        if (error != nullptr) {
            *error = "could not resolve data/benign_domains.txt";
        }
        return false;
    }
    return loadBenignDomainsFile(*benign_path, error);
}

bool TargetPolicyEngine::loadAbuseRoutingFile(
    const std::filesystem::path& path,
    std::string* error) {
    std::string text;
    if (!readFileToString(path, text, error)) {
        return false;
    }
    return loadAbuseRoutingJson(text, error);
}

bool TargetPolicyEngine::loadAbuseRoutingJson(
    std::string_view json_text,
    std::string* error) {
    const auto parsed = nuski::core::JsonValue::parse(json_text);
    if (!parsed.has_value()) {
        if (error != nullptr) {
            *error = "invalid JSON in abuse_routing.json";
        }
        return false;
    }
    const auto* root = parsed->getIf<nuski::core::JsonValue::Object>();
    if (root == nullptr) {
        if (error != nullptr) {
            *error = "abuse_routing.json root must be an object";
        }
        return false;
    }

    const auto readEntries = [&](const char* key) {
        std::vector<VerifiedOperatorEntry> operators;
        const auto it = root->find(key);
        if (it == root->end()) return operators;
        if (const auto* arr = it->second.getIf<nuski::core::JsonValue::Array>(); arr != nullptr) {
            for (const auto& elem : *arr) {
                const auto* obj = elem.getIf<nuski::core::JsonValue::Object>();
                if (obj == nullptr) {
                    continue;
                }
                VerifiedOperatorEntry op;
                op.name = getStringField(*obj, "name");
                op.role = getStringField(*obj, "role");
                op.abuse_email = core::toLowerAscii(getStringField(*obj, "abuse_email"));
                op.domains = getLowerStringArrayField(*obj, "domains");
                op.asns = getU32ArrayField(*obj, "asns");
                op.network_asns = getU32ArrayField(*obj, "network_asns");
                op.webform_url = getStringField(*obj, "webform_url");
                op.prefers_arf = getBoolField(*obj, "prefers_arf", true);
                op.webform_only = getBoolField(*obj, "webform_only", false);
                op.legacy_contacts = getLowerStringArrayField(*obj, "legacy_contacts");
                op.report_guidance = getStringField(*obj, "report_guidance");
                op.source_url = getStringField(*obj, "source_url");
                op.last_verified = getStringField(*obj, "last_verified");
                op.review_required = getBoolField(*obj, "review_required", false);
                op.deduplicate_urls = getBoolField(*obj, "deduplicate_urls", false);
                if (!op.name.empty()) {
                    operators.push_back(std::move(op));
                }
            }
        }
        return operators;
    };

    std::unordered_set<uint32_t> cdns;
    for (uint32_t asn : getU32ArrayField(*root, "cdn_asns")) {
        cdns.insert(asn);
    }

    std::vector<std::string> parking_cidrs =
        getLowerStringArrayField(*root, "registrar_parking_cidrs");

    std::unordered_set<std::string> freemails;
    for (auto& d : getLowerStringArrayField(*root, "freemail_domains")) {
        freemails.insert(std::move(d));
    }

    std::vector<std::string> proxies = getLowerStringArrayField(*root, "privacy_proxy_patterns");

    std::unordered_set<std::string> disallowed;
    for (auto& loc : getLowerStringArrayField(*root, "disallowed_abuse_locals")) {
        disallowed.insert(std::move(loc));
    }

    verified_operators_ = readEntries("verified_operators");
    manual_channels_ = readEntries("manual_channels");
    cdn_asns_ = std::move(cdns);
    registrar_parking_cidrs_ = std::move(parking_cidrs);
    freemail_domains_ = std::move(freemails);
    privacy_proxy_patterns_ = std::move(proxies);
    disallowed_abuse_locals_ = std::move(disallowed);
    return true;
}

bool TargetPolicyEngine::loadBenignDomainsFile(
    const std::filesystem::path& path,
    std::string* error) {
    std::string text;
    if (!readFileToString(path, text, error)) {
        return false;
    }
    loadBenignDomainsString(text);
    return true;
}

void TargetPolicyEngine::loadBenignDomainsString(std::string_view content) {
    benign_domains_.clear();
    std::size_t pos = 0;
    while (pos < content.size()) {
        const std::size_t nl = content.find('\n', pos);
        const std::string_view line = (nl == std::string_view::npos)
            ? content.substr(pos)
            : content.substr(pos, nl - pos);
        const std::size_t hash = line.find('#');
        const std::string_view clean = trimAscii(
            hash == std::string_view::npos ? line : line.substr(0, hash));
        if (!clean.empty()) {
            benign_domains_.insert(normalizeDomain(clean));
        }
        if (nl == std::string_view::npos) {
            break;
        }
        pos = nl + 1U;
    }
}

bool TargetPolicyEngine::isCdnAsn(uint32_t asn) const noexcept {
    return asn != 0U && cdn_asns_.count(asn) > 0U;
}

bool TargetPolicyEngine::isCdnOperator(
    std::string_view contact_email,
    std::string_view domain,
    uint32_t asn,
    std::string_view org_name) const {
    if (isCdnAsn(asn)) {
        return true;
    }
    const VerifiedOperatorEntry* op = findVerifiedOperator(contact_email, domain, asn);
    if (op == nullptr && !org_name.empty()) {
        op = findVerifiedOperatorByOrgName(org_name);
    }
    if (op == nullptr) {
        return false;
    }
    for (uint32_t op_asn : op->asns) {
        if (isCdnAsn(op_asn)) {
            return true;
        }
    }
    return false;
}

bool TargetPolicyEngine::isRegistrarParkingIp(std::string_view ip) const {
    if (ip.empty()) {
        return false;
    }
    for (const auto& cidr : registrar_parking_cidrs_) {
        if (ipMatchesCidr(ip, cidr)) {
            return true;
        }
    }
    return false;
}

bool TargetPolicyEngine::isFreemailDomain(std::string_view domain) const {
    const std::string low = normalizeDomain(domain);
    if (low.empty()) {
        return false;
    }
    if (freemail_domains_.count(low) > 0U) {
        return true;
    }
    for (const auto& fm : freemail_domains_) {
        if (domainMatchesSuffix(low, fm)) {
            return true;
        }
    }
    return false;
}

bool TargetPolicyEngine::isBenignDomain(std::string_view domain) const {
    const std::string low = normalizeDomain(domain);
    if (low.empty()) {
        return false;
    }
    if (benign_domains_.count(low) > 0U) {
        return true;
    }
    for (const auto& b : benign_domains_) {
        if (domainMatchesSuffix(low, b)) {
            return true;
        }
    }
    return false;
}

bool TargetPolicyEngine::isPrivacyProxyContact(std::string_view contact_or_domain) const {
    const std::string low = core::toLowerAscii(contact_or_domain);
    if (low.empty()) {
        return false;
    }
    for (const auto& pat : privacy_proxy_patterns_) {
        if (!pat.empty() && low.find(pat) != std::string::npos) {
            return true;
        }
    }
    return false;
}

bool TargetPolicyEngine::isDisallowedAbuseLocal(std::string_view email) const {
    const std::string local = extractEmailLocal(email);
    if (local.empty()) {
        return false;
    }
    return disallowed_abuse_locals_.count(local) > 0U;
}

std::string TargetPolicyEngine::canonicalAbuseEmail(std::string_view email) const {
    auto normalized = core::toLowerAscii(trimAscii(email));
    for (const auto& op : verified_operators_) {
        if (!op.abuse_email.empty() && std::ranges::find(op.legacy_contacts, normalized) != op.legacy_contacts.end()) {
            return op.abuse_email;
        }
    }
    return normalized;
}

std::vector<std::pair<std::string, std::string>> TargetPolicyEngine::webformReplacements() const {
    std::vector<std::pair<std::string, std::string>> result;
    for (const auto& op : verified_operators_) {
        if (!op.webform_only || !op.webform_url.starts_with("https://")) continue;
        if (!op.abuse_email.empty()) result.emplace_back(op.abuse_email, op.webform_url);
        for (const auto& old : op.legacy_contacts) {
            if (!old.empty()) result.emplace_back(old, op.webform_url);
        }
    }
    return result;
}

const VerifiedOperatorEntry* TargetPolicyEngine::findVerifiedContact(std::string_view contact) const {
    if (contact.empty()) return nullptr;
    const auto email = core::toLowerAscii(trimAscii(contact));
    for (const auto& op : verified_operators_) {
        if ((!op.abuse_email.empty() && email == op.abuse_email) ||
            (!op.webform_url.empty() && contact == op.webform_url)) return &op;
    }
    return nullptr;
}

const VerifiedOperatorEntry* TargetPolicyEngine::findVerifiedOperator(
    std::string_view contact_email,
    std::string_view domain,
    uint32_t asn) const {
    if (auto* op = findVerifiedContact(contact_email)) return op;
    const std::string email_dom = extractEmailDomain(contact_email);
    const std::string dom_low = normalizeDomain(domain);

    for (const auto& op : verified_operators_) {
        if (!email_dom.empty()) {
            for (const auto& od : op.domains) {
                if (domainMatchesSuffix(email_dom, od)) {
                    return &op;
                }
            }
        }
        if (asn != 0U && std::find(op.asns.begin(), op.asns.end(), asn) != op.asns.end()) {
            return &op;
        }
        if (!dom_low.empty()) {
            for (const auto& od : op.domains) {
                if (domainMatchesSuffix(dom_low, od)) {
                    return &op;
                }
            }
        }
    }
    return nullptr;
}

const VerifiedOperatorEntry* TargetPolicyEngine::findVerifiedOperatorByOrgName(
    std::string_view org_name) const {
    const std::string norm = core::toLowerAscii(trimAscii(org_name));
    if (norm.size() < 4U) {
        return nullptr;
    }
    for (const auto& op : verified_operators_) {
        const std::string op_low = core::toLowerAscii(trimAscii(op.name));
        if (op_low.empty()) {
            continue;
        }
        if (norm == op_low) {
            return &op;
        }
        if (op_low.size() < 6U) continue;
        const auto at = norm.find(op_low);
        if (at == std::string::npos) continue;
        const auto end = at + op_low.size();
        auto boundary = [&](std::size_t i) { return !std::isalnum(static_cast<unsigned char>(norm[i])); };
        if ((at == 0 || boundary(at - 1)) && (end == norm.size() || boundary(end))) return &op;
    }
    return nullptr;
}

bool TargetPolicyEngine::isNetworkCorroborated(
    const VerifiedOperatorEntry* provider,
    const VerifiedOperatorEntry* network,
    uint32_t asn) const noexcept {
    if (provider == nullptr) {
        return false;
    }
    if (network != nullptr && provider == network) {
        return true;
    }
    auto hasAsn = [](const std::vector<uint32_t>& list, uint32_t value) noexcept {
        return value != 0U && std::find(list.begin(), list.end(), value) != list.end();
    };
    if (hasAsn(provider->asns, asn) || hasAsn(provider->network_asns, asn)) {
        return true;
    }
    if (network != nullptr) {
        for (uint32_t net_asn : network->asns) {
            if (hasAsn(provider->network_asns, net_asn) || hasAsn(provider->asns, net_asn)) {
                return true;
            }
        }
    }
    return false;
}

AutoSendLockStatus TargetPolicyEngine::evaluateAutoSendLock(
    const std::vector<core::MailhostRecord>& mailhosts,
    const std::optional<core::ProfileRecord>& active_smtp_profile) {
    AutoSendLockStatus status;

    for (const auto& mh : mailhosts) {
        if (mh.kind == core::MailhostKind::DirectIngress &&
            (!mh.trusted_domains.empty() || !mh.trusted_cidrs.empty())) {
            status.has_direct_ingress_mailhost = true;
            break;
        }
    }
    if (!status.has_direct_ingress_mailhost) {
        status.lock_reasons.push_back("AUTO_SEND_LOCKED_NO_DIRECT_INGRESS_MAILHOST");
    }

    if (active_smtp_profile.has_value() &&
        active_smtp_profile->kind == core::ProfileKind::Smtp &&
        active_smtp_profile->canary_verified_at > 0) {
        status.has_verified_canary = true;
    } else {
        status.lock_reasons.push_back("AUTO_SEND_LOCKED_CANARY_UNVERIFIED");
    }

    status.allowed = status.has_direct_ingress_mailhost && status.has_verified_canary;
    return status;
}

std::string TargetPolicyEngine::computeFrozenEvidenceSha256(
    const PolicyEvaluationInput& input,
    const CandidateTargetInput& candidate,
    std::string_view resolved_contact) {
    std::ostringstream oss;
    oss << "msg_sha256=" << (input.message != nullptr ? input.message->sha256_hex : "") << "\n"
        << "injection_ip=" << input.received_chain.injection_ip << "\n"
        << "arrival_utc=" << input.received_chain.arrival_date_utc << "\n"
        << "role=" << core::toString(candidate.role) << "\n"
        << "resource=" << candidate.resource_value << "\n"
        << "contact=" << core::toLowerAscii(resolved_contact) << "\n"
        << "spf=" << core::toString(input.auth.spf_verdict) << "\n"
        << "dkim=" << core::toString(input.auth.dkim_verdict) << "\n"
        << "dmarc=" << core::toString(input.auth.dmarc_verdict) << "\n"
        << "arc_trusted=" << (input.auth.arc_trusted_forwarder ? "1" : "0") << "\n";
    return core::sha256Hex(oss.str());
}

EvaluatedTarget TargetPolicyEngine::evaluateCandidate(
    const PolicyEvaluationInput& input,
    const CandidateTargetInput& candidate) const {
    EvaluatedTarget out;
    out.record.role = candidate.role;
    out.record.operator_name = core::sanitizeUtf8(candidate.operator_name);
    out.record.cluster_id = input.campaign_cluster_id;
    out.record.contact_kind = candidate.preferred_contact_kind;

    uint64_t flags = 0;
    const AutoSendLockStatus lock_status =
        evaluateAutoSendLock(input.mailhosts, input.active_smtp_profile);

    const std::string resource_host = extractHostFromResource(candidate.resource_value);
    const bool resource_is_ip = isIpLiteral(candidate.resource_value);
    const std::string from_domain =
        (input.message != nullptr) ? normalizeDomain(input.message->from_domain) : std::string{};
    const std::string return_path_domain =
        (input.message != nullptr) ? normalizeDomain(input.message->return_path_domain) : std::string{};
    const bool dup_or_multi_from =
        (input.message != nullptr) && input.message->has_duplicate_or_multi_from;

    // --- Determine 3-Class Evidence Provenance (Class A / Class B / Class C) ---
    auto sameIpAddress = [](std::string_view a, std::string_view b) -> bool {
        std::vector<uint8_t> ba, bb;
        return net::CidrTrie::parseIp(a, ba) && net::CidrTrie::parseIp(b, bb) && ba == bb;
    };

    const bool dmarc_passed =
        !dup_or_multi_from &&
        input.auth.dmarc_verdict == core::AuthVerdict::Pass &&
        (input.auth.dmarc_spf_aligned || input.auth.dmarc_dkim_aligned);

    core::EvidenceClass ev_class = core::EvidenceClass::ClassC_Unauthenticated;
    switch (candidate.attribution_source) {
        case AttributionSource::UntrustedReceivedHop:
            ev_class = core::EvidenceClass::ClassC_Unauthenticated;
            break;
        case AttributionSource::InjectionIp:
            if (input.received_chain.has_trusted_boundary &&
                !input.received_chain.injection_ip.empty() &&
                sameIpAddress(candidate.resource_value, input.received_chain.injection_ip)) {
                ev_class = core::EvidenceClass::ClassA_TrustedIngress;
            }
            break;
        case AttributionSource::FromDomain:
        case AttributionSource::ReplyToDomain: {
            if (dmarc_passed && !isFreemailDomain(resource_host) &&
                !from_domain.empty() &&
                registrableOf(resource_host, input.psl) == registrableOf(from_domain, input.psl)) {
                ev_class = core::EvidenceClass::ClassB_CryptoOrAuthoritative;
            }
            break;
        }
        case AttributionSource::ReturnPathDomain: {
            const bool direct_spf_pass =
                input.auth.spf_verdict == core::AuthVerdict::Pass &&
                !input.auth.spf_domain.empty() &&
                registrableOf(input.auth.spf_domain, input.psl) == registrableOf(resource_host, input.psl);
            if (direct_spf_pass) {
                ev_class = core::EvidenceClass::ClassB_CryptoOrAuthoritative;
            }
            break;
        }
        case AttributionSource::DkimDomain:
            if (hasValidNonWeakDkimForDomain(input.auth, resource_host, input.psl)) {
                ev_class = core::EvidenceClass::ClassB_CryptoOrAuthoritative;
            }
            break;
        case AttributionSource::EspHeaderOrFeedbackId:
        case AttributionSource::CompromisedHostMarker: {
            // Require a trusted ingress boundary and evidence for this specific provider.
            const uint32_t probe_asn = (candidate.resource_asn != 0U)
                ? candidate.resource_asn
                : (candidate.whodis.has_value() ? candidate.whodis->asn : 0U);
            const std::string provider_probe = candidate.fallback_contact.empty()
                ? candidate.webform_url
                : canonicalAbuseEmail(candidate.fallback_contact);
            const auto* provider = findVerifiedContact(provider_probe);
            const auto* network = findVerifiedOperator({}, {}, probe_asn);
            // A successful SPF or DKIM check for an unrelated sender does not
            // authenticate vendor-specific headers copied into that message.
            const bool provider_authenticated = provider && std::ranges::any_of(provider->domains, [&](const auto& domain) {
                if (input.auth.spf_verdict == core::AuthVerdict::Pass &&
                    domainMatchesSuffix(normalizeDomain(input.auth.spf_domain), domain)) return true;
                return std::ranges::any_of(input.auth.dkim_sigs, [&](const auto& sig) {
                    return sig.verdict == core::AuthVerdict::Pass && !sig.weak_algorithm &&
                           !sig.is_test_key && !sig.body_length_tampered &&
                           domainMatchesSuffix(normalizeDomain(sig.domain_d), domain);
                });
            });
            const bool corroborated = candidate.attribution_source == AttributionSource::CompromisedHostMarker
                ? sameIpAddress(candidate.resource_value, input.received_chain.injection_ip)
                : provider && (candidate.provider_network_verified ||
                               isNetworkCorroborated(provider, network, probe_asn) ||
                               provider_authenticated);
            if (input.received_chain.has_trusted_boundary &&
                !input.received_chain.injection_ip.empty() &&
                corroborated) {
                ev_class = core::EvidenceClass::ClassB_CryptoOrAuthoritative;
            }
            break;
        }
        case AttributionSource::PayloadUrlDomain:
        case AttributionSource::SaasResource: {
            // Never promote a spoofed From: brand lure URL (e.g., paypal.com in body when
            // From: paypal.com failed DMARC/SPF) to Class B!
            const bool from_spoofed =
                input.auth.dmarc_verdict == core::AuthVerdict::Fail ||
                input.auth.spf_verdict == core::AuthVerdict::Fail ||
                input.auth.spf_verdict == core::AuthVerdict::SoftFail;
            const bool is_spoofed_victim_lure =
                !from_domain.empty() &&
                from_spoofed &&
                !dmarc_passed &&
                !isFreemailDomain(from_domain) &&
                !resource_host.empty() &&
                registrableOf(resource_host, input.psl) == registrableOf(from_domain, input.psl);
            const bool has_infra_evidence =
                (candidate.whodis.has_value() && candidate.whodis->ok) ||
                candidate.role == core::TargetRole::SaasBackend ||
                candidate.role == core::TargetRole::UrlShortener ||
                candidate.role == core::TargetRole::CdnOperator ||
                input.is_phishing_or_malware;
            if (input.received_chain.has_trusted_boundary &&
                !input.received_chain.injection_ip.empty() &&
                !is_spoofed_victim_lure &&
                has_infra_evidence) {
                ev_class = core::EvidenceClass::ClassB_CryptoOrAuthoritative;
            }
            break;
        }
    }
    out.record.evidence_class = ev_class;

    // --- Resolve Abuse Contact via Priority Cascade (Gate 5 preparation) ---
    // Priority: 1. user_override -> 2. Whodis RDAP/WHOIS/RWhois abuse role ->
    //           3. curated abuse_routing.json -> 4. fallback_contact / webform
    std::string resolved_contact;
    std::string contact_source;
    bool rejected_privacy_proxy = false;
    bool rejected_disallowed_local = false;

    auto tryAcceptEmailCandidate = [&](std::string_view cand, std::string_view source) -> bool {
        const std::string c = canonicalAbuseEmail(cand);
        if (c.empty()) {
            return false;
        }
        if (isPrivacyProxyContact(c)) {
            rejected_privacy_proxy = true;
            return false;
        }
        if (isDisallowedAbuseLocal(c)) {
            rejected_disallowed_local = true;
            return false;
        }
        if (!isValidEmailAddress(c)) {
            return false;
        }
        resolved_contact = c;
        contact_source = std::string(source);
        return true;
    };

    if (candidate.preferred_contact_kind == core::ContactKind::WebformDossier) {
        if (!candidate.webform_url.empty() &&
            candidate.webform_url.rfind("https://", 0) == 0U) {
            resolved_contact = candidate.webform_url;
            contact_source = "curated_webform";
        }
    } else {
        if (!candidate.user_override_contact.empty()) {
            (void)tryAcceptEmailCandidate(candidate.user_override_contact, "user_override");
        }
        if (resolved_contact.empty() && candidate.whodis.has_value() && candidate.whodis->ok) {
            // Prefer explicit entities with an abuse role
            for (const auto& ent : candidate.whodis->entities) {
                bool is_abuse_role = false;
                for (const auto& r : ent.roles) {
                    if (core::toLowerAscii(r).find("abuse") != std::string::npos) {
                        is_abuse_role = true;
                        break;
                    }
                }
                if (is_abuse_role) {
                    for (const auto& em : ent.emails) {
                        if (tryAcceptEmailCandidate(em, "whodis_rdap_abuse_entity")) {
                            break;
                        }
                    }
                }
                if (!resolved_contact.empty()) {
                    break;
                }
            }
            if (resolved_contact.empty()) {
                for (const auto& em : candidate.whodis->abuse_emails) {
                    if (tryAcceptEmailCandidate(em, "whodis_abuse_emails")) {
                        break;
                    }
                }
            }
            // Upgrade generic registry contacts (e.g. MYNIC's stale info@dynadot.com) to the
            // verified registrar/operator's official abuse@ desk when available.
            if (!resolved_contact.empty()) {
                const std::size_t at_pos = resolved_contact.find('@');
                const std::string_view local_part = (at_pos != std::string::npos)
                    ? std::string_view(resolved_contact).substr(0, at_pos)
                    : std::string_view{};
                const std::string_view dom_part = (at_pos != std::string::npos && at_pos + 1U < resolved_contact.size())
                    ? std::string_view(resolved_contact).substr(at_pos + 1U)
                    : std::string_view{};
                const bool has_abuse_keyword =
                    local_part.find("abuse") != std::string_view::npos ||
                    local_part.find("security") != std::string_view::npos ||
                    local_part.find("fraud") != std::string_view::npos ||
                    local_part.find("cert") != std::string_view::npos ||
                    local_part.find("spam") != std::string_view::npos ||
                    local_part.find("trust") != std::string_view::npos ||
                    local_part.find("noc") != std::string_view::npos;
                if (!has_abuse_keyword && !dom_part.empty()) {
                    const VerifiedOperatorEntry* op = findVerifiedOperator({}, dom_part, 0U);
                    if (op == nullptr && !candidate.whodis->registrar_name.empty()) {
                        op = findVerifiedOperatorByOrgName(candidate.whodis->registrar_name);
                    }
                    if (op != nullptr && !op->abuse_email.empty() &&
                        core::toLowerAscii(op->abuse_email) != resolved_contact) {
                        (void)tryAcceptEmailCandidate(op->abuse_email, "curated_abuse_routing");
                    }
                }
            }
        }
        if (resolved_contact.empty()) {
            const uint32_t eff_asn = (candidate.resource_asn != 0U)
                ? candidate.resource_asn
                : (candidate.whodis.has_value() ? candidate.whodis->asn : 0U);
            const VerifiedOperatorEntry* op = nullptr;
            if (candidate.role == core::TargetRole::EspOperator && !candidate.fallback_contact.empty()) {
                op = findVerifiedContact(canonicalAbuseEmail(candidate.fallback_contact));
            }
            if (op == nullptr) {
                op = findVerifiedOperator({}, resource_host, eff_asn);
            }
            if (op == nullptr && candidate.role == core::TargetRole::OriginNetwork &&
                candidate.whodis.has_value() && candidate.whodis->ok) {
                op = findVerifiedOperatorByOrgName(candidate.whodis->org_name);
                if (op == nullptr) {
                    for (const auto& ent : candidate.whodis->entities) {
                        bool is_org_role = false;
                        for (const auto& r : ent.roles) {
                            const std::string rl = core::toLowerAscii(r);
                            if (rl == "registrant" || rl == "organization" || rl == "network") {
                                is_org_role = true;
                                break;
                            }
                        }
                        if (is_org_role) {
                            op = findVerifiedOperatorByOrgName(ent.name);
                            if (op != nullptr) {
                                break;
                            }
                        }
                    }
                }
            }
            if (op != nullptr && !op->abuse_email.empty()) {
                (void)tryAcceptEmailCandidate(op->abuse_email, "curated_abuse_routing");
                if (out.record.operator_name.empty()) {
                    out.record.operator_name = op->name;
                }
            }
        }
        if (resolved_contact.empty() && !candidate.fallback_contact.empty()) {
            (void)tryAcceptEmailCandidate(candidate.fallback_contact, "fallback_contact");
        }
    }

    // Operators that explicitly reject public email abuse reports (webform_only=true,
    // e.g. Porkbun, Dynadot, Cloudflare) route as curated WebformDossier targets unless
    // the operator supplied an explicit manual email override.
    if (out.record.contact_kind != core::ContactKind::WebformDossier &&
        candidate.user_override_contact.empty()) {
        const uint32_t op_asn = (candidate.resource_asn != 0U)
            ? candidate.resource_asn
            : (candidate.whodis.has_value() ? candidate.whodis->asn : 0U);
        const VerifiedOperatorEntry* webform_op = nullptr;
        if (!resolved_contact.empty()) {
            webform_op = findVerifiedOperator(
                resolved_contact, extractEmailDomain(resolved_contact), 0U);
        }
        if (webform_op == nullptr) {
            webform_op = findVerifiedOperator({}, resource_host, op_asn);
        }
        if (webform_op == nullptr && candidate.whodis.has_value() && candidate.whodis->ok) {
            if (!candidate.whodis->registrar_name.empty()) {
                webform_op = findVerifiedOperatorByOrgName(candidate.whodis->registrar_name);
            }
            if (webform_op == nullptr && !candidate.whodis->org_name.empty()) {
                webform_op = findVerifiedOperatorByOrgName(candidate.whodis->org_name);
            }
        }
        // Also offer a verified form when the provider publishes no mailbox
        // in our directory. Keep a valid RDAP desk unless the form is mandatory.
        if (webform_op != nullptr && (webform_op->webform_only || resolved_contact.empty()) &&
            !webform_op->webform_url.empty() &&
            webform_op->webform_url.rfind("https://", 0) == 0U) {
            out.record.contact_kind = core::ContactKind::WebformDossier;
            resolved_contact = webform_op->webform_url;
            contact_source = webform_op->webform_only ? "curated_webform_only_operator" : "curated_webform";
            if (out.record.operator_name.empty()) {
                out.record.operator_name = webform_op->name;
            }
        }
    }
    out.record.abuse_contact = resolved_contact;

    // =========================================================================
    // GATE 1: Confirmed Spam Basis
    // =========================================================================
    if (input.ingest_origin_trust == core::IngestOriginTrust::UserConfirmed ||
        input.ingest_origin_trust == core::IngestOriginTrust::CuratedFolder) {
        flags |= EligibilityFlags::kGate1_ConfirmedSpam;
        pushUnique(out.why_eligible, "gate1_confirmed_spam_basis");
    } else {
        pushUnique(out.why_held, "UNCURATED_JUNK_HOLD");
    }

    // =========================================================================
    // GATE 2: Evidence Freshness (Arrival-Date <= 48 hours)
    // =========================================================================
    const int64_t eval_now = (input.evaluation_time_utc > 0)
        ? input.evaluation_time_utc
        : static_cast<int64_t>(std::time(nullptr));
    if (input.received_chain.arrival_date_utc <= 0) {
        pushUnique(out.why_held, "MISSING_TRUSTED_ARRIVAL_DATE_HOLD");
    } else {
        const int64_t age_s = eval_now - input.received_chain.arrival_date_utc;
        if (age_s <= kEvidenceFreshnessMaxSeconds) {
            flags |= EligibilityFlags::kGate2_FreshEvidence;
            pushUnique(out.why_eligible, "gate2_fresh_evidence_within_48h");
        } else if (input.manual_stale_override && input.is_phishing_or_malware) {
            flags |= EligibilityFlags::kGate2_FreshEvidence;
            pushUnique(out.why_eligible, "gate2_manual_stale_override_live_phishing");
        } else {
            pushUnique(out.why_held, "STALE_EVIDENCE_HOLD");
        }
    }

    // =========================================================================
    // GATE 3: Convergent Class A + Class B Evidence & No Forwarder Hold
    // =========================================================================
    bool gate3_ok = true;
    if (!input.received_chain.has_trusted_boundary || input.received_chain.injection_ip.empty()) {
        gate3_ok = false;
        pushUnique(out.why_held, "NO_TRUSTED_INGRESS_BOUNDARY");
    }
    if (input.received_chain.forwarder_detected) {
        if (!input.auth.arc_trusted_forwarder) {
            gate3_ok = false;
            pushUnique(out.why_held, "FORWARDER_DETECTED_HOLD");
        } else if (candidate.attribution_source == AttributionSource::InjectionIp) {
            // Trusted ARC unlocks pre-forwarder auth/DKIM/URL targets, NEVER blaming the forwarder's own IP!
            gate3_ok = false;
            pushUnique(out.why_held, "FORWARDER_IP_EXCLUDED");
        }
    }
    if (candidate.attribution_source == AttributionSource::UntrustedReceivedHop ||
        ev_class == core::EvidenceClass::ClassC_Unauthenticated) {
        gate3_ok = false;
        pushUnique(out.why_held, "CLASS_C_UNAUTHENTICATED_REJECTED");
    }
    if (gate3_ok) {
        flags |= EligibilityFlags::kGate3_ConvergentClassAB;
        pushUnique(out.why_eligible,
                   ev_class == core::EvidenceClass::ClassA_TrustedIngress
                       ? "gate3_class_a_trusted_ingress"
                       : "gate3_convergent_class_a_and_b");
    }

    // =========================================================================
    // GATE 4: Independent Operator, COMPROMISED_HOST Remediation-Only & CDN Cloaking
    // =========================================================================
    bool gate4_ok = true;
    const uint32_t eff_asn = (candidate.resource_asn != 0U)
        ? candidate.resource_asn
        : (candidate.whodis.has_value() ? candidate.whodis->asn : 0U);
    bool msg_has_compromised_marker = candidate.is_compromised_host;
    if (!msg_has_compromised_marker && input.message != nullptr) {
        auto isHardScriptCompromiseMarker = [](std::string_view pid) noexcept {
            return pid == "php_originating_script" ||
                   pid == "php_script" ||
                   pid == "exim_source_args" ||
                   pid == "exim_source_dir";
        };
        for (const auto& em : input.message->esp_matches) {
            if (!em.is_compromised_host) {
                continue;
            }
            if (isHardScriptCompromiseMarker(em.provider_id)) {
                msg_has_compromised_marker = true;
                break;
            }
        }
    }

    if (msg_has_compromised_marker) {
        flags |= EligibilityFlags::kFlagCompromisedRemediationOnly;
        if (candidate.role == core::TargetRole::Registrar ||
            candidate.role == core::TargetRole::AuthoritativeDns) {
            gate4_ok = false;
            pushUnique(out.why_held, "COMPROMISED_HOST_REMEDIATION_ONLY");
        } else {
            pushUnique(out.why_eligible, "gate4_compromised_host_remediation_route");
            pushUnique(out.what_disclosed, "remediation_only_compromised_host_notice");
        }
    }

    const std::string_view org_hint =
        (candidate.whodis.has_value() && candidate.whodis->ok && !candidate.whodis->org_name.empty())
            ? std::string_view(candidate.whodis->org_name)
            : std::string_view(candidate.operator_name);
    const std::string contact_host_for_cdn =
        (out.record.contact_kind == core::ContactKind::WebformDossier)
            ? extractHostFromResource(resolved_contact)
            : std::string{};
    const bool is_ip_host_role =
        candidate.role == core::TargetRole::OriginNetwork ||
        candidate.role == core::TargetRole::OriginAsn ||
        candidate.role == core::TargetRole::HostingProvider ||
        candidate.role == core::TargetRole::CdnOperator;
    const bool cdn_cloaked =
        candidate.is_cdn_cloaked ||
        isCdnAsn(eff_asn) ||
        (is_ip_host_role &&
         isCdnOperator(
             out.record.contact_kind == core::ContactKind::WebformDossier
                 ? std::string_view{}
                 : std::string_view(resolved_contact),
             !contact_host_for_cdn.empty() ? std::string_view(contact_host_for_cdn) : std::string_view(resource_host),
             eff_asn,
             org_hint));
    if (cdn_cloaked) {
        flags |= EligibilityFlags::kFlagCdnCloaked;
        if (candidate.role == core::TargetRole::OriginNetwork ||
            candidate.role == core::TargetRole::OriginAsn ||
            candidate.role == core::TargetRole::HostingProvider) {
            gate4_ok = false;
            pushUnique(out.why_held, "CDN_CLOAKED_NOT_ORIGIN");
        } else {
            pushUnique(out.why_eligible, "gate4_cdn_cloaked_routed_to_cdn_registrar_ns");
        }
    }

    if (gate4_ok) {
        flags |= EligibilityFlags::kGate4_IndependentOperator;
        pushUnique(out.why_eligible, "gate4_independent_operator_verified");
    }

    // =========================================================================
    // GATE 5: MX-Validated Abuse Contact
    // =========================================================================
    bool gate5_ok = false;
    if (out.record.contact_kind == core::ContactKind::WebformDossier) {
        if (!resolved_contact.empty() && resolved_contact.rfind("https://", 0) == 0U) {
            gate5_ok = true;
            pushUnique(out.why_eligible, "gate5_curated_https_webform_dossier");
        } else {
            pushUnique(out.why_held, "MISSING_CURATED_WEBFORM_URL");
        }
    } else {
        if (resolved_contact.empty()) {
            if (rejected_privacy_proxy) {
                pushUnique(out.why_held, "WHOIS_PRIVACY_PROXY_REJECTED");
            }
            if (rejected_disallowed_local) {
                pushUnique(out.why_held, "DISALLOWED_ABUSE_LOCAL_HOLD");
            }
            if (!rejected_privacy_proxy && !rejected_disallowed_local) {
                pushUnique(out.why_held, "NO_VALID_ABUSE_CONTACT");
            }
        } else if (isPrivacyProxyContact(resolved_contact)) {
            pushUnique(out.why_held, "WHOIS_PRIVACY_PROXY_REJECTED");
        } else if (isDisallowedAbuseLocal(resolved_contact)) {
            pushUnique(out.why_held, "DISALLOWED_ABUSE_LOCAL_HOLD");
        } else if (!candidate.contact_mx.checked) {
            pushUnique(out.why_held, "ABUSE_CONTACT_MX_UNCHECKED_HOLD");
        } else if (candidate.contact_mx.status == core::DnsStatus::NxDomain) {
            pushUnique(out.why_held, "ABUSE_CONTACT_NXDOMAIN_HOLD");
        } else if (candidate.contact_mx.is_null_mx) {
            pushUnique(out.why_held, "ABUSE_CONTACT_NULL_MX_HOLD");
        } else if (candidate.contact_mx.status != core::DnsStatus::Ok ||
                   candidate.contact_mx.mx_hosts.empty()) {
            pushUnique(out.why_held, "ABUSE_CONTACT_NO_VALID_MX_HOLD");
        } else {
            gate5_ok = true;
            pushUnique(out.why_eligible, "gate5_mx_validated_contact:" + contact_source);
        }
    }
    if (gate5_ok) {
        flags |= EligibilityFlags::kGate5_ValidatedContact;
    }

    // =========================================================================
    // GATE 6: Anti-Listwash / Self-Hosted Guard (with Verified Operator Exemption)
    // =========================================================================
    bool gate6_ok = true;
    if (out.record.contact_kind == core::ContactKind::WebformDossier &&
        !resolved_contact.empty()) {
        const std::string portal_host = extractHostFromResource(resolved_contact);
        if (!portal_host.empty() && findVerifiedOperator(resolved_contact, portal_host, 0U) != nullptr) {
            flags |= EligibilityFlags::kFlagVerifiedOperatorExempt;
            pushUnique(out.why_eligible, "gate6_verified_operator_exempt");
        }
    } else if (out.record.contact_kind != core::ContactKind::WebformDossier &&
               !resolved_contact.empty()) {
        const std::string contact_dom = extractEmailDomain(resolved_contact);
        const std::string contact_reg = registrableOf(contact_dom, input.psl);

        // Determine if the resolved abuse contact ITSELF belongs to a verified ESP/ISP/SaaS/Registrar entity
        // (NEVER exempt an attacker's abuse_contact merely because the spammer's VM sits on a known hosting ASN!)
        const auto* verified_op = findVerifiedContact(resolved_contact);
        const bool rdap_auth_role =
            candidate.whodis.has_value() &&
            whodisHasAuthoritativeOperatorRole(*candidate.whodis, contact_dom, input.psl);

        // Build set of spammer domains (from, return-path, resource domain)
        std::vector<std::string> spammer_regs;
        if (!from_domain.empty() && !isFreemailDomain(from_domain)) {
            pushUnique(spammer_regs, registrableOf(from_domain, input.psl));
        }
        if (!return_path_domain.empty() && !isFreemailDomain(return_path_domain)) {
            pushUnique(spammer_regs, registrableOf(return_path_domain, input.psl));
        }
        if (!resource_is_ip && !resource_host.empty() && !isFreemailDomain(resource_host)) {
            pushUnique(spammer_regs, registrableOf(resource_host, input.psl));
        }

        const bool contact_on_spammer_domain =
            !contact_reg.empty() &&
            std::find(spammer_regs.begin(), spammer_regs.end(), contact_reg) != spammer_regs.end();

        bool mx_in_injection_subnet = false;
        if (!input.received_chain.injection_ip.empty()) {
            for (const auto& mx_ip : candidate.contact_mx.mx_ips) {
                if (ipsInSameSubnet(mx_ip, input.received_chain.injection_ip)) {
                    mx_in_injection_subnet = true;
                    break;
                }
            }
        }

        // Exempt verified ESP/ISP/SaaS/Registrar entities and authoritative RDAP
        // registrar/RIR/registry entities from self-cluster blocking
        // (for RDAP entities, still ensure contact isn't on the spammer's own unverified domain).
        const bool is_verified_exempt =
            (verified_op != nullptr) || (rdap_auth_role && !contact_on_spammer_domain);

        if (is_verified_exempt) {
            flags |= EligibilityFlags::kFlagVerifiedOperatorExempt;
            pushUnique(out.why_eligible, "gate6_verified_operator_exempt");
        } else if (contact_on_spammer_domain || mx_in_injection_subnet) {
            gate6_ok = false;
            pushUnique(out.why_held, "LISTWASH_SELF_HOSTED_HOLD");
        }
    }
    if (gate6_ok) {
        flags |= EligibilityFlags::kGate6_AntiListwash;
        pushUnique(out.why_eligible, "gate6_anti_listwash_passed");
    }

    // =========================================================================
    // GATE 7: Split Anti-Joe-Job Proof Rules
    // =========================================================================
    bool gate7_ok = true;
    switch (candidate.attribution_source) {
        case AttributionSource::FromDomain: {
            if (isFreemailDomain(resource_host)) {
                gate7_ok = false;
                pushUnique(out.why_held, "FREEMAIL_FROM_EXCLUDED");
            } else if (dup_or_multi_from) {
                gate7_ok = false;
                pushUnique(out.why_held, "DUPLICATE_OR_MULTI_FROM_REJECTED");
            } else {
                const bool dmarc_aligned_pass =
                    input.auth.dmarc_verdict == core::AuthVerdict::Pass &&
                    (input.auth.dmarc_spf_aligned || input.auth.dmarc_dkim_aligned) &&
                    !from_domain.empty() &&
                    registrableOf(resource_host, input.psl) == registrableOf(from_domain, input.psl);
                if (!dmarc_aligned_pass) {
                    gate7_ok = false;
                    pushUnique(out.why_held, "SPOOFED_VICTIM");
                }
            }
            break;
        }
        case AttributionSource::ReplyToDomain: {
            if (isFreemailDomain(resource_host)) {
                gate7_ok = false;
                pushUnique(out.why_held, "FREEMAIL_REPLY_TO_EXCLUDED");
            } else if (dup_or_multi_from) {
                gate7_ok = false;
                pushUnique(out.why_held, "DUPLICATE_OR_MULTI_FROM_REJECTED");
            } else {
                const bool aligned_with_verified_from =
                    input.auth.dmarc_verdict == core::AuthVerdict::Pass &&
                    (input.auth.dmarc_spf_aligned || input.auth.dmarc_dkim_aligned) &&
                    !from_domain.empty() &&
                    registrableOf(resource_host, input.psl) == registrableOf(from_domain, input.psl);
                if (!aligned_with_verified_from) {
                    gate7_ok = false;
                    pushUnique(out.why_held, "SPOOFED_VICTIM");
                }
            }
            break;
        }
        case AttributionSource::ReturnPathDomain: {
            const bool direct_spf_pass =
                input.auth.spf_verdict == core::AuthVerdict::Pass &&
                !input.auth.spf_domain.empty() &&
                registrableOf(input.auth.spf_domain, input.psl) == registrableOf(resource_host, input.psl);
            if (!direct_spf_pass) {
                gate7_ok = false;
                pushUnique(out.why_held, "RETURN_PATH_SPF_NOT_PASS");
            }
            break;
        }
        case AttributionSource::DkimDomain: {
            if (!hasValidNonWeakDkimForDomain(input.auth, resource_host, input.psl)) {
                gate7_ok = false;
                pushUnique(out.why_held, "DKIM_NOT_VALID_NON_WEAK_PASS");
            }
            break;
        }
        case AttributionSource::UntrustedReceivedHop:
            gate7_ok = false;
            pushUnique(out.why_held, "UNTRUSTED_HOP_JOE_JOB_REJECTED");
            break;
        case AttributionSource::InjectionIp:
        case AttributionSource::EspHeaderOrFeedbackId:
        case AttributionSource::CompromisedHostMarker:
        case AttributionSource::PayloadUrlDomain:
        case AttributionSource::SaasResource:
            break;
    }
    if (gate7_ok) {
        flags |= EligibilityFlags::kGate7_AntiJoeJob;
        pushUnique(out.why_eligible, "gate7_anti_joe_job_passed");
    }

    // =========================================================================
    // GATE 8: Anti-Self-Report Guard (mailhosts / non-global-unicast / benign_domains.txt)
    // =========================================================================
    bool gate8_ok = true;
    const std::string contact_dom_low = extractEmailDomain(resolved_contact);

    for (const auto& mh : input.mailhosts) {
        if (resource_is_ip) {
            for (const auto& cidr : mh.trusted_cidrs) {
                if (ipMatchesCidr(candidate.resource_value, cidr)) {
                    gate8_ok = false;
                    pushUnique(out.why_held, "SELF_MAILHOST_GUARD_BLOCKED");
                    break;
                }
            }
        } else if (!resource_host.empty()) {
            for (const auto& td : mh.trusted_domains) {
                if (domainMatchesSuffix(resource_host, core::toLowerAscii(td))) {
                    gate8_ok = false;
                    pushUnique(out.why_held, "SELF_MAILHOST_GUARD_BLOCKED");
                    break;
                }
            }
        }
        if (eff_asn != 0U &&
            std::find(mh.trusted_asns.begin(), mh.trusted_asns.end(), eff_asn) != mh.trusted_asns.end()) {
            gate8_ok = false;
            pushUnique(out.why_held, "SELF_MAILHOST_GUARD_BLOCKED");
        }
        if (!contact_dom_low.empty()) {
            for (const auto& td : mh.trusted_domains) {
                if (domainMatchesSuffix(contact_dom_low, core::toLowerAscii(td))) {
                    gate8_ok = false;
                    pushUnique(out.why_held, "SELF_MAILHOST_GUARD_BLOCKED");
                    break;
                }
            }
        }
    }

    if (resource_is_ip && !isGlobalUnicastIp(candidate.resource_value)) {
        gate8_ok = false;
        pushUnique(out.why_held, "NON_GLOBAL_UNICAST_IP_BLOCKED");
    }

    // Never report the user's own identity/recipient domain (skipping shared freemail/benign/verified operators).
    auto checkUserIdentityDomain = [&](std::string_view raw_ident) {
        std::string dom = extractEmailDomain(raw_ident);
        if (dom.empty()) {
            const std::string norm = normalizeDomain(raw_ident);
            if (norm.find('.') != std::string::npos && norm.find('@') == std::string::npos) {
                dom = norm;
            }
        }
        if (dom.empty()) {
            return;
        }
        const std::string reg = registrableOf(dom, input.psl);
        const std::string guard_dom = !reg.empty() ? reg : dom;
        if (guard_dom.empty() ||
            isFreemailDomain(guard_dom) ||
            isBenignDomain(guard_dom) ||
            findVerifiedOperator({}, guard_dom, 0U) != nullptr) {
            return;
        }
        if (!resource_is_ip && !resource_host.empty() &&
            domainMatchesSuffix(resource_host, guard_dom)) {
            gate8_ok = false;
            pushUnique(out.why_held, "SELF_IDENTITY_DOMAIN_GUARD_BLOCKED");
        }
        if (!contact_dom_low.empty() &&
            domainMatchesSuffix(contact_dom_low, guard_dom)) {
            gate8_ok = false;
            pushUnique(out.why_held, "SELF_IDENTITY_DOMAIN_GUARD_BLOCKED");
        }
    };
    for (const auto& uid : input.user_identities) {
        if (!uid.email_lower.empty()) {
            checkUserIdentityDomain(uid.email_lower);
        }
        for (const auto& alias : uid.aliases) {
            if (!alias.empty()) {
                checkUserIdentityDomain(alias);
            }
        }
    }

    if (!resource_is_ip && !resource_host.empty() && isBenignDomain(resource_host)) {
        gate8_ok = false;
        pushUnique(out.why_held, "BENIGN_DOMAIN_GUARD_BLOCKED");
    }

    if (gate8_ok) {
        flags |= EligibilityFlags::kGate8_AntiSelfReport;
        pushUnique(out.why_eligible, "gate8_anti_self_report_passed");
    }

    // =========================================================================
    // GATE 9: ICANN DNS-Abuse Policy & Privacy Policy
    // =========================================================================
    bool gate9_ok = true;
    const auto* desk = findVerifiedOperator(resolved_contact, {}, 0U);
    if (desk && desk->review_required && out.record.contact_kind != core::ContactKind::WebformDossier) {
        gate9_ok = false;
        flags |= EligibilityFlags::kFlagProviderReview;
        pushUnique(out.why_held, "PROVIDER_SUBMISSION_REVIEW");
    }
    const bool phishing_or_malware = input.is_phishing_or_malware;
    if (candidate.role == core::TargetRole::Registrar && !phishing_or_malware) {
        gate9_ok = false;
        pushUnique(out.why_held, "ICANN_DNS_ABUSE_PHISHING_ONLY_HOLD");
    }

    const bool has_valid_dkim = hasValidNonWeakDkim(input.auth);
    const bool pii_in_signed = detectUserPiiInSignedHeaders(input);

    if (!has_valid_dkim) {
        out.effective_munge_mode = core::MungeMode::StrictPrivacy;
        flags |= EligibilityFlags::kFlagStrictPrivacyMungeRequired;
        pushUnique(out.what_disclosed, "strict_privacy_munge_no_valid_dkim");
    } else if (pii_in_signed) {
        if (input.requested_munge_mode == core::MungeMode::DkimSafe &&
            input.require_dkim_preservation) {
            gate9_ok = false;
            pushUnique(out.why_held, "PRIVACY_PII_IN_DKIM_SIGNED_REGION_HOLD");
            out.effective_munge_mode = core::MungeMode::StrictPrivacy;
        } else {
            out.effective_munge_mode = core::MungeMode::StrictPrivacy;
            flags |= EligibilityFlags::kFlagStrictPrivacyMungeRequired;
            pushUnique(out.what_disclosed, "strict_privacy_munge_pii_in_dkim_signed_region");
        }
    } else {
        out.effective_munge_mode = input.requested_munge_mode;
        pushUnique(out.what_disclosed,
                   out.effective_munge_mode == core::MungeMode::DkimSafe
                       ? "dkim_safe_munge_unsigned_pii_scrubbed"
                       : "strict_privacy_munge_selected");
    }

    if (gate9_ok) {
        flags |= EligibilityFlags::kGate9_IcannAndPrivacy;
        pushUnique(out.why_eligible, "gate9_icann_and_privacy_satisfied");
    }

    // =========================================================================
    // GATE 10: Suppressions, 3-Tier Cooldown & Frozen Evidence Snapshot Hash
    // =========================================================================
    bool gate10_ok = true;
    bool suppressed = false;

    const auto& sup = candidate.cooldown.suppressed_contacts_or_domains;
    const std::string contact_host_low =
        (out.record.contact_kind == core::ContactKind::WebformDossier)
            ? extractHostFromResource(resolved_contact)
            : std::string{};
    const std::string contact_host_reg =
        !contact_host_low.empty() ? registrableOf(contact_host_low, input.psl) : std::string{};
    if ((!resolved_contact.empty() && sup.count(core::toLowerAscii(resolved_contact)) > 0U) ||
        (!contact_dom_low.empty() && sup.count(contact_dom_low) > 0U) ||
        (!contact_host_low.empty() && sup.count(contact_host_low) > 0U) ||
        (!contact_host_reg.empty() && sup.count(contact_host_reg) > 0U) ||
        (!resource_host.empty() && sup.count(resource_host) > 0U) ||
        (!candidate.resource_value.empty() && sup.count(core::toLowerAscii(candidate.resource_value)) > 0U)) {
        gate10_ok = false;
        suppressed = true;
        pushUnique(out.why_held, "SUPPRESSED_CONTACT_OR_DOMAIN");
    }

    if (candidate.cooldown.unchanged_contact_resource_sent_72h) {
        gate10_ok = false;
        pushUnique(out.why_held, "COOLDOWN_72H_UNCHANGED_RESOURCE_HOLD");
    }
    if (candidate.cooldown.sent_global_for_contact_24h >= kGlobalContactCapPer24h) {
        gate10_ok = false;
        pushUnique(out.why_held, "COOLDOWN_GLOBAL_CONTACT_CAP_5_PER_24H_HOLD");
    }
    if (candidate.cooldown.sent_for_contact_campaign_24h >= kCampaignIndividualCapPer24h) {
        if (!candidate.cooldown.digest_already_sent_for_contact_campaign_24h) {
            flags |= EligibilityFlags::kFlagDigestMode;
            pushUnique(out.what_disclosed, "rfc5965_single_part3_campaign_digest");
        } else {
            gate10_ok = false;
            pushUnique(out.why_held, "COOLDOWN_CAMPAIGN_DIGEST_ALREADY_SENT_HOLD");
        }
    }

    const std::string computed_hash =
        computeFrozenEvidenceSha256(input, candidate, resolved_contact);
    out.record.frozen_evidence_sha256 = computed_hash;
    if (!candidate.expected_frozen_evidence_sha256.empty() &&
        candidate.expected_frozen_evidence_sha256 != computed_hash) {
        gate10_ok = false;
        pushUnique(out.why_held, "EVIDENCE_SNAPSHOT_MISMATCH_HOLD");
    }

    if (gate10_ok) {
        flags |= EligibilityFlags::kGate10_SuppressionCooldownHash;
        pushUnique(out.why_eligible, "gate10_suppression_cooldown_snapshot_ok");
    }

    // --- Final Eligibility, Confidence, Disclosure Summary & Auto-Send Lock ---
    const bool all_ten_passed = (flags & EligibilityFlags::kAllTenGatesMask) == EligibilityFlags::kAllTenGatesMask;
    out.eligible = all_ten_passed;
    out.auto_send_allowed = all_ten_passed && input.user_requested_auto_send && lock_status.allowed &&
                            out.record.contact_kind != core::ContactKind::WebformDossier;
    if (out.auto_send_allowed) {
        flags |= EligibilityFlags::kFlagAutoSendAllowed;
    }

    out.record.eligibility_flags = flags;
    if (suppressed) {
        out.record.decision_state = core::DecisionState::Suppressed;
    } else if (!all_ten_passed) {
        out.record.decision_state = core::DecisionState::ReviewHold;
    } else if (out.auto_send_allowed) {
        out.record.decision_state = core::DecisionState::Approved;
    } else {
        out.record.decision_state = core::DecisionState::Draft;
    }

    // Confidence score (0.0 .. 1.0)
    if (!all_ten_passed) {
        out.record.confidence = 0.0;
    } else if (ev_class == core::EvidenceClass::ClassA_TrustedIngress) {
        out.record.confidence = 0.98;
    } else if (has_valid_dkim || input.auth.spf_verdict == core::AuthVerdict::Pass) {
        out.record.confidence = 0.92;
    } else {
        out.record.confidence = 0.85;
    }

    // Populate transparent disclosure list
    pushUnique(out.what_disclosed, "injection_ip:" + input.received_chain.injection_ip);
    pushUnique(out.what_disclosed, "resource:" + candidate.resource_value);
    pushUnique(out.what_disclosed, "evidence_sha256:" + computed_hash.substr(0, 16));

    // Serialize transparent provenance JSON (why_eligible / why_held / what_disclosed)
    nuski::core::JsonValue::Object root;
    root.emplace("evidence_class", std::string(core::toString(ev_class)));
    root.emplace("why_eligible", toJsonStringArray(out.why_eligible));
    root.emplace("why_held", toJsonStringArray(out.why_held));
    root.emplace("what_disclosed", toJsonStringArray(out.what_disclosed));
    root.emplace("effective_munge_mode",
                 out.effective_munge_mode == core::MungeMode::DkimSafe
                     ? std::string("dkim_safe")
                     : std::string("strict_privacy"));
    root.emplace("auto_send_allowed", out.auto_send_allowed);
    root.emplace("auto_send_lock_reasons", toJsonStringArray(lock_status.lock_reasons));
    out.record.reasons_json = nuski::core::JsonValue(std::move(root)).serialize();

    return out;
}

PolicyEvaluationOutput TargetPolicyEngine::evaluateAll(
    const PolicyEvaluationInput& input,
    const std::vector<CandidateTargetInput>& candidates) const {
    PolicyEvaluationOutput out;
    out.auto_send_lock = evaluateAutoSendLock(input.mailhosts, input.active_smtp_profile);
    out.targets.reserve(candidates.size());
    for (const auto& cand : candidates) {
        out.targets.push_back(evaluateCandidate(input, cand));
    }
    return out;
}

} // namespace spamsheriff::forensics
