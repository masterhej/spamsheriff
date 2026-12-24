#include "cli/engine_facade.h"
#include "core/directory.h"

#include "core/paths.h"
#include "core/sanitize.h"
#include "parser/ingest_splitter.h"

#include <nuski/core/json.h>

#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <future>
#include <stdexcept>
#include <thread>
#include <utility>

namespace spamsheriff::cli {

namespace {

using nuski::core::JsonValue;

constexpr std::size_t kWhodisMicroBatchSize = 64U;
constexpr std::chrono::milliseconds kWhodisMicroBatchDelay{3};
constexpr std::size_t kMaxPayloadDomainsPerMessage = 8U;
constexpr std::size_t kMaxPayloadHostsPerMessage = 4U;
constexpr std::size_t kMaxHostingIpsPerHost = 2U;
constexpr std::size_t kMaxDistinctHostingIpsPerMessage = 4U;
constexpr std::size_t kMaxUnrollUrlsPerMessage = 2U;

int64_t systemUnixNow() noexcept {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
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

std::string extractEmailDomain(std::string_view email) {
    email = trimAscii(email);
    const std::size_t at = email.rfind('@');
    if (at == std::string_view::npos || at + 1U >= email.size()) {
        return {};
    }
    std::string dom = core::toLowerAscii(trimAscii(email.substr(at + 1U)));
    while (!dom.empty() && dom.back() == '.') {
        dom.pop_back();
    }
    return dom;
}

std::string extractHostFromUrl(std::string_view url) {
    std::string_view s = trimAscii(url);
    const std::size_t scheme = s.find("://");
    if (scheme != std::string_view::npos) {
        s = s.substr(scheme + 3U);
    }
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
        const std::size_t colon = s.rfind(':');
        if (colon != std::string_view::npos) {
            s = s.substr(0, colon);
        }
    }
    std::string host = core::toLowerAscii(trimAscii(s));
    while (!host.empty() && host.back() == '.') {
        host.pop_back();
    }
    return host;
}

std::string formatShortResource(std::string_view raw) {
    std::string_view s = trimAscii(raw);
    const std::size_t scheme = s.find("://");
    if (scheme != std::string_view::npos) {
        s = s.substr(scheme + 3U);
    }
    const std::size_t q = s.find_first_of("?#");
    if (q != std::string_view::npos) {
        s = s.substr(0, q);
    }
    while (!s.empty() && s.back() == '/') {
        s.remove_suffix(1);
    }
    std::string out = core::sanitizeUtf8(s);
    if (out.size() > 48U) {
        out.resize(45U);
        out += "...";
    }
    return out;
}

bool readFileBytes(const std::filesystem::path& path, std::string& out, std::size_t max_bytes) {
    std::ifstream ifs(path, std::ios::binary | std::ios::ate);
    if (!ifs.is_open()) {
        return false;
    }
    const std::streamoff sz = ifs.tellg();
    if (sz < 0 || static_cast<std::size_t>(sz) > max_bytes) {
        return false;
    }
    ifs.seekg(0, std::ios::beg);
    out.resize(static_cast<std::size_t>(sz));
    if (sz > 0) {
        ifs.read(out.data(), sz);
        if (!ifs) {
            return false;
        }
    }
    return true;
}

std::string computeIpSubnetKey(std::string_view ip) {
    std::vector<uint8_t> bytes;
    if (!net::CidrTrie::parseIp(ip, bytes)) {
        return core::toLowerAscii(ip);
    }
    const uint8_t plen = (bytes.size() == 4U) ? 24U : 48U;
    const auto masked = net::CidrTrie::maskHostBits(bytes, plen);
    return net::CidrTrie::formatPrefix(masked, plen);
}

bool sameIpAddress(std::string_view a, std::string_view b) {
    if (a.empty() || b.empty()) {
        return false;
    }
    if (a == b) {
        return true;
    }
    std::vector<uint8_t> ba;
    std::vector<uint8_t> bb;
    return net::CidrTrie::parseIp(a, ba) && net::CidrTrie::parseIp(b, bb) && ba == bb;
}

bool isValidHostname(std::string_view host) {
    if (host.empty() || host.size() > 253U || host.find('.') == std::string_view::npos) {
        return false;
    }
    if (host.front() == '.' || host.back() == '.' ||
        host.front() == '-' || host.back() == '-') {
        return false;
    }
    std::vector<uint8_t> ip_bytes;
    if (net::CidrTrie::parseIp(host, ip_bytes)) {
        return false;
    }
    std::size_t label_len = 0;
    char prev = '\0';
    for (char c : host) {
        const bool is_alnum =
            (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
        if (c == '.') {
            if (label_len == 0U || prev == '-') {
                return false;
            }
            label_len = 0;
        } else if (is_alnum || c == '-') {
            if (c == '-' && label_len == 0U) {
                return false;
            }
            if (++label_len > 63U) {
                return false;
            }
        } else {
            return false;
        }
        prev = c;
    }
    return label_len > 0U && prev != '-';
}

core::WhodisResult whodisResultFromCidrEntry(
    const std::string& target_ip,
    const core::CidrCacheEntry& entry) {
    core::WhodisResult out;
    out.target = target_ip;
    out.ok = true;
    out.source_protocol = "cidr_cache";
    out.rir = entry.rir;
    out.cidr = net::CidrTrie::formatPrefix(entry.prefix_bytes, entry.prefix_len);
    out.block_type = entry.block_type;
    out.asn = entry.asn;
    out.org_name = entry.org_name;
    out.abuse_emails = entry.abuse_emails;
    out.fetched_at = entry.fetched_at;
    if (!entry.abuse_emails.empty()) {
        core::WhodisEntity ent;
        ent.name = entry.org_name;
        ent.roles = {"abuse"};
        ent.emails = entry.abuse_emails;
        out.entities.push_back(std::move(ent));
    }
    return out;
}

core::AuthVerdict parseAuthVerdict(std::string_view s) noexcept {
    if (s == "pass") return core::AuthVerdict::Pass;
    if (s == "fail") return core::AuthVerdict::Fail;
    if (s == "softfail") return core::AuthVerdict::SoftFail;
    if (s == "neutral") return core::AuthVerdict::Neutral;
    if (s == "temperror") return core::AuthVerdict::TempError;
    if (s == "permerror") return core::AuthVerdict::PermError;
    if (s == "skipped_canary_risk") return core::AuthVerdict::SkippedCanaryRisk;
    return core::AuthVerdict::None;
}

std::string serializeAuthSummary(const core::AuthSummary& auth) {
    JsonValue::Object root;
    root.emplace("spf_verdict", std::string(core::toString(auth.spf_verdict)));
    root.emplace("spf_domain", core::sanitizeUtf8(auth.spf_domain));
    root.emplace("spf_detail", core::sanitizeUtf8(auth.spf_detail));
    root.emplace("dkim_verdict", std::string(core::toString(auth.dkim_verdict)));
    root.emplace("arc_verdict", std::string(core::toString(auth.arc_verdict)));
    root.emplace("arc_trusted_forwarder", auth.arc_trusted_forwarder);
    root.emplace("dmarc_verdict", std::string(core::toString(auth.dmarc_verdict)));
    root.emplace("dmarc_policy", core::sanitizeUtf8(auth.dmarc_policy));
    root.emplace("dmarc_domain", core::sanitizeUtf8(auth.dmarc_domain));
    root.emplace("dmarc_spf_aligned", auth.dmarc_spf_aligned);
    root.emplace("dmarc_dkim_aligned", auth.dmarc_dkim_aligned);

    JsonValue::Array union_arr;
    union_arr.reserve(auth.union_signed_headers.size());
    for (const auto& h : auth.union_signed_headers) {
        union_arr.emplace_back(core::sanitizeUtf8(h));
    }
    root.emplace("union_signed_headers", std::move(union_arr));

    JsonValue::Array sigs_arr;
    sigs_arr.reserve(auth.dkim_sigs.size());
    for (const auto& sig : auth.dkim_sigs) {
        JsonValue::Object so;
        so.emplace("domain_d", core::sanitizeUtf8(sig.domain_d));
        so.emplace("selector_s", core::sanitizeUtf8(sig.selector_s));
        so.emplace("algorithm_a", core::sanitizeUtf8(sig.algorithm_a));
        so.emplace("verdict", std::string(core::toString(sig.verdict)));
        so.emplace("detail", core::sanitizeUtf8(sig.detail));
        so.emplace("body_length_tampered", sig.body_length_tampered);
        so.emplace("is_test_key", sig.is_test_key);
        so.emplace("weak_algorithm", sig.weak_algorithm);
        JsonValue::Array hs;
        hs.reserve(sig.signed_headers_h.size());
        for (const auto& hn : sig.signed_headers_h) {
            hs.emplace_back(core::sanitizeUtf8(hn));
        }
        so.emplace("signed_headers_h", std::move(hs));
        sigs_arr.emplace_back(std::move(so));
    }
    root.emplace("dkim_sigs", std::move(sigs_arr));

    JsonValue::Array arc_arr;
    arc_arr.reserve(auth.arc_sets.size());
    for (const auto& arc : auth.arc_sets) {
        JsonValue::Object ao;
        ao.emplace("instance_i", static_cast<int64_t>(arc.instance_i));
        ao.emplace("cv", core::sanitizeUtf8(arc.cv));
        ao.emplace("seal_domain_d", core::sanitizeUtf8(arc.seal_domain_d));
        ao.emplace("seal_selector_s", core::sanitizeUtf8(arc.seal_selector_s));
        ao.emplace("verdict", std::string(core::toString(arc.verdict)));
        ao.emplace("detail", core::sanitizeUtf8(arc.detail));
        arc_arr.emplace_back(std::move(ao));
    }
    root.emplace("arc_sets", std::move(arc_arr));

    return JsonValue(std::move(root)).serialize();
}

void appendScopeUnique(std::vector<std::string>& values, std::string_view value) {
    value = trimAscii(value);
    if (value.empty()) return;
    // URL paths and query strings are case-sensitive, even on the same host.
    const auto lower = core::toLowerAscii(value);
    const bool url = lower.starts_with("http://") || lower.starts_with("https://");
    for (const auto& existing : values) {
        if (url ? existing == value : core::toLowerAscii(existing) == lower) return;
    }
    values.emplace_back(value);
}

JsonValue::Object targetReasons(std::string_view json) {
    if (auto parsed = JsonValue::parse(json)) {
        if (auto* obj = parsed->getIf<JsonValue::Object>()) return std::move(*obj);
    }
    return {};
}

core::AuthSummary deserializeAuthSummary(std::string_view json_text) {
    core::AuthSummary out;
    const auto parsed = JsonValue::parse(json_text);
    if (!parsed.has_value()) {
        return out;
    }
    const auto* obj = parsed->getIf<JsonValue::Object>();
    if (obj == nullptr) {
        return out;
    }
    auto getStr = [&](const std::string& k) -> std::string {
        const auto it = obj->find(k);
        if (it == obj->end()) return {};
        if (const auto* s = it->second.getIf<std::string>()) return *s;
        return {};
    };
    auto getBool = [&](const std::string& k) -> bool {
        const auto it = obj->find(k);
        if (it == obj->end()) return false;
        if (const auto* b = it->second.getIf<bool>()) return *b;
        return false;
    };

    out.spf_verdict = parseAuthVerdict(getStr("spf_verdict"));
    out.spf_domain = getStr("spf_domain");
    out.spf_detail = getStr("spf_detail");
    out.dkim_verdict = parseAuthVerdict(getStr("dkim_verdict"));
    out.arc_verdict = parseAuthVerdict(getStr("arc_verdict"));
    out.arc_trusted_forwarder = getBool("arc_trusted_forwarder");
    out.dmarc_verdict = parseAuthVerdict(getStr("dmarc_verdict"));
    out.dmarc_policy = getStr("dmarc_policy");
    out.dmarc_domain = getStr("dmarc_domain");
    out.dmarc_spf_aligned = getBool("dmarc_spf_aligned");
    out.dmarc_dkim_aligned = getBool("dmarc_dkim_aligned");

    if (const auto it = obj->find("union_signed_headers"); it != obj->end()) {
        if (const auto* arr = it->second.getIf<JsonValue::Array>()) {
            for (const auto& elem : *arr) {
                if (const auto* s = elem.getIf<std::string>()) {
                    out.union_signed_headers.push_back(*s);
                }
            }
        }
    }

    if (const auto it = obj->find("dkim_sigs"); it != obj->end()) {
        if (const auto* arr = it->second.getIf<JsonValue::Array>()) {
            for (const auto& elem : *arr) {
                const auto* so = elem.getIf<JsonValue::Object>();
                if (so == nullptr) continue;
                core::DkimSignatureInfo sig;
                auto sStr = [&](const std::string& k) -> std::string {
                    const auto sit = so->find(k);
                    if (sit == so->end()) return {};
                    if (const auto* s = sit->second.getIf<std::string>()) return *s;
                    return {};
                };
                auto sBool = [&](const std::string& k) -> bool {
                    const auto sit = so->find(k);
                    if (sit == so->end()) return false;
                    if (const auto* b = sit->second.getIf<bool>()) return *b;
                    return false;
                };
                sig.domain_d = sStr("domain_d");
                sig.selector_s = sStr("selector_s");
                sig.algorithm_a = sStr("algorithm_a");
                sig.verdict = parseAuthVerdict(sStr("verdict"));
                sig.detail = sStr("detail");
                sig.body_length_tampered = sBool("body_length_tampered");
                sig.is_test_key = sBool("is_test_key");
                sig.weak_algorithm = sBool("weak_algorithm");
                if (const auto hit = so->find("signed_headers_h"); hit != so->end()) {
                    if (const auto* harr = hit->second.getIf<JsonValue::Array>()) {
                        for (const auto& he : *harr) {
                            if (const auto* hs = he.getIf<std::string>()) {
                                sig.signed_headers_h.push_back(*hs);
                            }
                        }
                    }
                }
                out.dkim_sigs.push_back(std::move(sig));
            }
        }
    }

    if (const auto it = obj->find("arc_sets"); it != obj->end()) {
        if (const auto* arr = it->second.getIf<JsonValue::Array>()) {
            for (const auto& elem : *arr) {
                const auto* ao = elem.getIf<JsonValue::Object>();
                if (ao == nullptr) continue;
                core::ArcSetInfo arc;
                auto aStr = [&](const std::string& k) -> std::string {
                    const auto ait = ao->find(k);
                    if (ait == ao->end()) return {};
                    if (const auto* s = ait->second.getIf<std::string>()) return *s;
                    return {};
                };
                if (const auto iit = ao->find("instance_i"); iit != ao->end()) {
                    if (const auto* v = iit->second.getIf<int64_t>()) {
                        arc.instance_i = static_cast<uint32_t>(*v);
                    }
                }
                arc.cv = aStr("cv");
                arc.seal_domain_d = aStr("seal_domain_d");
                arc.seal_selector_s = aStr("seal_selector_s");
                arc.verdict = parseAuthVerdict(aStr("verdict"));
                arc.detail = aStr("detail");
                out.arc_sets.push_back(std::move(arc));
            }
        }
    }

    return out;
}

std::string selectPrimaryAbuseEmail(
    const std::optional<core::WhodisResult>& whodis,
    const forensics::TargetPolicyEngine& policy,
    std::string_view resource_host,
    uint32_t asn,
    std::string_view fallback) {
    auto upgradeGenericContact = [&](std::string picked) -> std::string {
        const std::size_t at_pos = picked.find('@');
        const std::string_view local_part = (at_pos != std::string::npos)
            ? std::string_view(picked).substr(0, at_pos)
            : std::string_view{};
        const std::string_view dom_part = (at_pos != std::string::npos && at_pos + 1U < picked.size())
            ? std::string_view(picked).substr(at_pos + 1U)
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
            const auto* op = policy.findVerifiedOperator({}, dom_part, 0U);
            if (op == nullptr && whodis.has_value() && whodis->ok && !whodis->registrar_name.empty()) {
                op = policy.findVerifiedOperatorByOrgName(whodis->registrar_name);
            }
            if (op != nullptr && !op->abuse_email.empty()) {
                return core::toLowerAscii(op->abuse_email);
            }
        }
        return picked;
    };

    if (whodis.has_value() && whodis->ok) {
        for (const auto& ent : whodis->entities) {
            for (const auto& role : ent.roles) {
                if (core::toLowerAscii(role).find("abuse") != std::string::npos) {
                    for (const auto& em : ent.emails) {
                        if (!em.empty() && !policy.isPrivacyProxyContact(em) && !policy.isDisallowedAbuseLocal(em)) {
                            return upgradeGenericContact(policy.canonicalAbuseEmail(em));
                        }
                    }
                }
            }
        }
        for (const auto& em : whodis->abuse_emails) {
            if (!em.empty() && !policy.isPrivacyProxyContact(em) && !policy.isDisallowedAbuseLocal(em)) {
                return upgradeGenericContact(policy.canonicalAbuseEmail(em));
            }
        }
    }
    if (!fallback.empty()) {
        const std::string canon_fallback = policy.canonicalAbuseEmail(fallback);
        if (const auto* fb_op = policy.findVerifiedContact(canon_fallback);
            fb_op != nullptr && !fb_op->abuse_email.empty()) {
            return core::toLowerAscii(fb_op->abuse_email);
        }
    }
    if (const auto* op = policy.findVerifiedOperator({}, resource_host, asn);
        op != nullptr && !op->abuse_email.empty()) {
        return core::toLowerAscii(op->abuse_email);
    }
    if (whodis.has_value() && whodis->ok) {
        if (const auto* op = policy.findVerifiedOperatorByOrgName(whodis->org_name);
            op != nullptr && !op->abuse_email.empty()) {
            return core::toLowerAscii(op->abuse_email);
        }
        if (!whodis->registrar_name.empty()) {
            if (const auto* op = policy.findVerifiedOperatorByOrgName(whodis->registrar_name);
                op != nullptr && !op->abuse_email.empty()) {
                return core::toLowerAscii(op->abuse_email);
            }
        }
    }
    if (!fallback.empty()) {
        return policy.canonicalAbuseEmail(fallback);
    }
    return {};
}

bool isEligibleForArfDraft(core::DecisionState st) noexcept {
    return st == core::DecisionState::Draft || st == core::DecisionState::Approved;
}

bool isExactOrSubdomainOf(std::string_view host_lower, std::string_view suffix_lower) noexcept {
    if (host_lower.empty() || suffix_lower.empty()) {
        return false;
    }
    while (!host_lower.empty() && host_lower.back() == '.') {
        host_lower.remove_suffix(1);
    }
    while (!suffix_lower.empty() && suffix_lower.back() == '.') {
        suffix_lower.remove_suffix(1);
    }
    if (host_lower == suffix_lower) {
        return true;
    }
    if (host_lower.size() > suffix_lower.size()) {
        const std::size_t diff = host_lower.size() - suffix_lower.size();
        return host_lower[diff - 1U] == '.' && host_lower.substr(diff) == suffix_lower;
    }
    return false;
}

bool isExchangeOnlineOutboundHost(std::string_view host) {
    std::string h = core::toLowerAscii(trimAscii(host));
    while (!h.empty() && h.back() == '.') {
        h.pop_back();
    }
    return isExactOrSubdomainOf(h, "protection.outlook.com");
}

bool isMicrosoftConsumerDomain(std::string_view domain) {
    const std::string d = core::toLowerAscii(trimAscii(domain));
    return d == "outlook.com" || d == "hotmail.com" || d == "live.com" || d == "msn.com";
}

std::string canonicalLineEndingSha256(std::string_view raw) {
    std::string normalized;
    normalized.reserve(raw.size());
    for (char c : raw) {
        if (c != '\r') {
            normalized.push_back(c);
        }
    }
    return core::sha256Hex(normalized);
}

std::string extractFirstEmailDomainFromHeader(std::string_view value) {
    std::size_t pos = 0;
    while (pos < value.size()) {
        const std::size_t at = value.find('@', pos);
        if (at == std::string_view::npos || at + 1U >= value.size()) {
            break;
        }
        std::size_t end = at + 1U;
        while (end < value.size()) {
            const char c = value[end];
            const bool ok =
                (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') || c == '-' || c == '.';
            if (!ok) {
                break;
            }
            ++end;
        }
        std::string dom = core::toLowerAscii(trimAscii(value.substr(at + 1U, end - (at + 1U))));
        while (!dom.empty() && dom.back() == '.') {
            dom.pop_back();
        }
        if (isValidHostname(dom)) {
            return dom;
        }
        pos = at + 1U;
    }
    return {};
}

std::string extractRecipientDomainFallback(const core::ParsedMessage& parsed) {
    for (const std::string_view hdr_name :
         {std::string_view("delivered-to"),
          std::string_view("envelope-to"),
          std::string_view("x-original-to")}) {
        for (const auto& h : parsed.headers) {
            if (h.name_lower == hdr_name) {
                const std::string dom = extractFirstEmailDomainFromHeader(h.value_utf8);
                if (!dom.empty()) {
                    return dom;
                }
            }
        }
    }
    return {};
}

bool hasDeliveryStatusReportContentType(std::string_view value) {
    const std::string low = core::toLowerAscii(value);
    const std::size_t semi = low.find(';');
    const std::string_view primary = trimAscii(
        semi == std::string_view::npos ? std::string_view(low) : std::string_view(low).substr(0, semi));
    if (primary != "multipart/report") {
        return false;
    }
    std::size_t pos = 0;
    while ((pos = low.find("report-type", pos)) != std::string::npos) {
        const bool valid_prefix =
            (pos == 0U || low[pos - 1U] == ';' || low[pos - 1U] == ' ' || low[pos - 1U] == '\t');
        pos += 11U;
        if (!valid_prefix) {
            continue;
        }
        while (pos < low.size() && (low[pos] == ' ' || low[pos] == '\t')) {
            ++pos;
        }
        if (pos >= low.size() || low[pos] != '=') {
            continue;
        }
        ++pos;
        while (pos < low.size() && (low[pos] == ' ' || low[pos] == '\t' || low[pos] == '"')) {
            ++pos;
        }
        constexpr std::string_view kDeliveryStatus = "delivery-status";
        if (low.compare(pos, kDeliveryStatus.size(), kDeliveryStatus) == 0) {
            const std::size_t after = pos + kDeliveryStatus.size();
            if (after >= low.size() || low[after] == ';' || low[after] == '"' ||
                low[after] == ' ' || low[after] == '\t' || low[after] == '\r' || low[after] == '\n') {
                return true;
            }
        }
    }
    return false;
}

bool isBounceNdrMessage(const core::ParsedMessage& parsed) {
    if (parsed.is_bounce_ndr) {
        return true;
    }
    bool has_delivery_status = false;
    bool has_embedded_rfc822_or_headers = false;
    for (const auto& part : parsed.parts) {
        if (part.content_type == "message/delivery-status" ||
            part.content_type == "message/global-delivery-status") {
            has_delivery_status = true;
        } else if (part.content_type == "message/rfc822" ||
                   part.content_type == "message/global" ||
                   part.content_type == "text/rfc822-headers" ||
                   part.content_type == "message/global-headers") {
            has_embedded_rfc822_or_headers = true;
        }
    }
    if (has_delivery_status) {
        return true;
    }
    bool has_null_return_path = false;
    bool has_auto_submitted_bounce = false;
    for (const auto& h : parsed.headers) {
        if (h.name_lower == "content-type") {
            if (hasDeliveryStatusReportContentType(h.value_utf8)) {
                return true;
            }
        } else if (h.name_lower == "return-path") {
            if (trimAscii(h.value_utf8) == "<>") {
                has_null_return_path = true;
            }
        } else if (h.name_lower == "auto-submitted") {
            std::string_view av = trimAscii(h.value_utf8);
            const std::size_t semi = av.find(';');
            if (semi != std::string_view::npos) {
                av = trimAscii(av.substr(0, semi));
            }
            const std::string low_av = core::toLowerAscii(av);
            if (low_av == "auto-replied" || low_av == "auto-generated") {
                has_auto_submitted_bounce = true;
            }
        }
    }
    if (has_null_return_path && has_embedded_rfc822_or_headers) {
        if (has_auto_submitted_bounce) {
            return true;
        }
        const std::string from_low = core::toLowerAscii(parsed.from_address);
        const std::size_t at = from_low.find('@');
        const std::string_view local =
            (at == std::string::npos) ? std::string_view(from_low) : std::string_view(from_low).substr(0, at);
        if (local == "mailer-daemon" || local == "postmaster" ||
            local == "mail-delivery-subsystem") {
            return true;
        }
    }
    return false;
}

const forensics::VerifiedOperatorEntry* resolveVerifiedOperatorFromWhodis(
    const forensics::TargetPolicyEngine& policy,
    const core::WhodisResult& wr) {
    if (!wr.ok) {
        return nullptr;
    }
    const auto* organization = policy.findVerifiedOperatorByOrgName(wr.org_name);
    const auto match_desk = [&](std::string_view email) -> const forensics::VerifiedOperatorEntry* {
        const std::string canon = policy.canonicalAbuseEmail(email);
        if (const auto* exact = policy.findVerifiedContact(canon)) return exact;
        // A regional alias can identify the same operator behind a proxy ASN
        // only when the network organization's name independently agrees.
        if (organization && policy.findVerifiedOperator(canon, {}, 0U) == organization) return organization;
        return nullptr;
    };
    for (const auto& ent : wr.entities) {
        bool is_abuse_role = false;
        for (const auto& r : ent.roles) {
            if (core::toLowerAscii(r).find("abuse") != std::string::npos) {
                is_abuse_role = true;
                break;
            }
        }
        if (!is_abuse_role) {
            continue;
        }
        for (const auto& em : ent.emails) {
            if (const auto* op = match_desk(em); op != nullptr) {
                return op;
            }
        }
    }
    for (const auto& em : wr.abuse_emails) {
        if (const auto* op = match_desk(em); op != nullptr) {
            return op;
        }
    }
    if (wr.asn != 0U) {
        if (const auto* op = policy.findVerifiedOperator({}, {}, wr.asn); op != nullptr) {
            return op;
        }
    }
    if (organization) return organization;
    for (const auto& ent : wr.entities) {
        if (ent.name.empty()) {
            continue;
        }
        bool is_org_role = false;
        for (const auto& r : ent.roles) {
            const std::string rl = core::toLowerAscii(r);
            if (rl == "registrant" || rl == "organization" || rl == "network") {
                is_org_role = true;
                break;
            }
        }
        if (is_org_role) {
            if (const auto* op = policy.findVerifiedOperatorByOrgName(ent.name); op != nullptr) {
                return op;
            }
        }
    }
    return nullptr;
}

bool isGate5ContactHold(std::string_view reason) noexcept {
    return reason == "MISSING_CURATED_WEBFORM_URL" ||
           reason == "WHOIS_PRIVACY_PROXY_REJECTED" ||
           reason == "DISALLOWED_ABUSE_LOCAL_HOLD" ||
           reason == "NO_VALID_ABUSE_CONTACT" ||
           reason == "ABUSE_CONTACT_MX_UNCHECKED_HOLD" ||
           reason == "ABUSE_CONTACT_NXDOMAIN_HOLD" ||
           reason == "ABUSE_CONTACT_NULL_MX_HOLD" ||
           reason == "ABUSE_CONTACT_NO_VALID_MX_HOLD";
}

std::string combineOperatorLabelWithIp(std::string_view op_label, std::string_view ip) {
    if (op_label.empty()) {
        return ip.empty() ? std::string{} : ("Origin Network (IP " + std::string(ip) + ")");
    }
    if (ip.empty() || op_label.find(ip) != std::string_view::npos) {
        return std::string(op_label);
    }
    const std::size_t lp = op_label.rfind('(');
    if (lp != std::string_view::npos && op_label.back() == ')') {
        return std::string(op_label.substr(0, lp)) + "(IP " + std::string(ip) + ", " +
               std::string(op_label.substr(lp + 1U));
    }
    return std::string(op_label) + " (IP " + std::string(ip) + ")";
}

std::string mergeHostingAndRegistrarLabel(
    std::string_view hosting_label,
    std::string_view registrar_label) {
    if (hosting_label.empty()) {
        if (registrar_label.empty()) {
            return {};
        }
        std::string out(registrar_label);
        if (out.find("Hosting") == std::string::npos && out.find("Hosts") == std::string::npos) {
            out += " & Hosting";
        }
        return out;
    }
    std::string out(hosting_label);
    if (out.find("Hosts & Registers") != std::string::npos ||
        out.find("Registrar") != std::string::npos) {
        return out;
    }
    const std::size_t pos = out.find("(Hosts ");
    if (pos != std::string::npos) {
        out.replace(pos, 7U, "(Hosts & Registers ");
        return out;
    }
    out += " & Registrar";
    return out;
}

std::string mergeSameRoleOperatorLabel(
    std::string_view primary_label,
    std::string_view secondary_label) {
    if (primary_label.empty()) {
        return std::string(secondary_label);
    }
    if (secondary_label.empty() || primary_label == secondary_label) {
        return std::string(primary_label);
    }
    auto extractParenDetail = [](std::string_view lbl) -> std::string_view {
        const std::size_t lp = lbl.rfind('(');
        if (lp != std::string_view::npos && lbl.back() == ')' && lp + 1U < lbl.size() - 1U) {
            return trimAscii(lbl.substr(lp + 1U, lbl.size() - lp - 2U));
        }
        return {};
    };

    std::string_view sec_detail = extractParenDetail(secondary_label);
    if (sec_detail.empty()) {
        sec_detail = trimAscii(secondary_label);
    }
    if (primary_label.find("(Hosts ") != std::string_view::npos ||
        primary_label.find("(Hosts & Registers ") != std::string_view::npos) {
        if (sec_detail.rfind("Hosts & Registers ", 0) == 0U) {
            sec_detail = trimAscii(sec_detail.substr(18U));
        } else if (sec_detail.rfind("Hosts ", 0) == 0U) {
            sec_detail = trimAscii(sec_detail.substr(6U));
        }
    } else if (primary_label.find("(CDN ") != std::string_view::npos) {
        if (sec_detail.rfind("CDN ", 0) == 0U) {
            sec_detail = trimAscii(sec_detail.substr(4U));
        }
    } else if (primary_label.find("(Drop-box: ") != std::string_view::npos) {
        if (sec_detail.rfind("Drop-box: ", 0) == 0U) {
            sec_detail = trimAscii(sec_detail.substr(10U));
        }
    }

    if (sec_detail.empty() || primary_label.find(sec_detail) != std::string_view::npos) {
        return std::string(primary_label);
    }
    if (primary_label.back() == ')' && primary_label.rfind('(') != std::string_view::npos) {
        std::string out(primary_label.substr(0, primary_label.size() - 1U));
        out += ", ";
        out.append(sec_detail);
        out.push_back(')');
        return out;
    }
    std::string out(primary_label);
    out += " (";
    out.append(sec_detail);
    out.push_back(')');
    return out;
}

} // namespace

struct EngineFacade::MessageWorkContext {
    std::string sha256;
    std::string canonical_sha256;
    std::string blob_sha256;
    core::IngestSource source = core::IngestSource::Cli;
    core::IngestOriginTrust trust = core::IngestOriginTrust::UserConfirmed;
    core::OpSecMode opsec_mode = core::OpSecMode::Passive;

    core::ParsedMessage parsed;
    forensics::ReceivedChainResult received_chain;
    forensics::PrehashedAuthData prehashed;

    std::vector<core::MailhostRecord> mailhosts;
    std::vector<core::UserIdentityRecord> identities;
    std::vector<std::string> identity_strings;

    std::string injection_ip;
    std::string recipient_reg;
    bool is_bounce_ndr = false;
    std::vector<std::string> payload_domains;
    std::vector<std::string> payload_hosts;
    std::unordered_set<std::string> saas_domains;
    std::vector<std::string> unroll_urls;

    // Phase B state (mutated strictly on reactor_ thread, read in Phase C)
    forensics::DkimKeyMap dkim_keys;
    forensics::DkimArcVerifyResult dkim_arc_verify;
    forensics::SpfResult spf_result;
    forensics::DmarcResult dmarc_result;
    std::optional<core::WhodisResult> ip_whodis;
    std::unordered_map<std::string, core::WhodisResult> domain_whodis;
    std::unordered_map<std::string, std::vector<std::string>> hosting_ip_domains;
    std::unordered_map<std::string, core::WhodisResult> hosting_ip_whodis;
    std::vector<std::string> hosting_ip_order;
    std::unordered_set<std::string> hosting_ips_queried;
    std::string fcrdns_helo_domain;
    std::unordered_map<std::string, forensics::MxValidationInfo> mx_results;
    std::vector<std::string> unrolled_final_urls;

    int stage1_remaining = 0;
    int auth_prereqs_remaining = 0;
    int stage2_remaining = 0;
    std::atomic<bool> completed{false};
};

EngineFacade::EngineFacade(EngineOptions options)
    : options_(std::move(options)),
      opsec_mode_(options_.initial_opsec_mode) {
    if (options_.worker_threads > 0U) {
        worker_count_ = std::clamp<std::size_t>(options_.worker_threads, 1U, 16U);
    } else {
        const unsigned int hw = std::thread::hardware_concurrency();
        const std::size_t computed = (hw > 2U) ? static_cast<std::size_t>(hw - 2U) : 2U;
        worker_count_ = std::clamp<std::size_t>(computed, 2U, 6U);
    }
    max_phase_a_credits_ = worker_count_;
    max_in_flight_limit_ = 4U * worker_count_;
    max_phase_c_retry_queue_ = std::max<std::size_t>(options_.thread_pool_queue_capacity, 64U);
}

EngineFacade::~EngineFacade() {
    shutdown();
}

bool EngineFacade::initialize(std::string* error) {
    if (initialized_.load(std::memory_order_acquire)) {
        return true;
    }

    core::initProcessRuntime();
    shutting_down_.store(false, std::memory_order_release);
    shutdown_done_.store(false, std::memory_order_release);
    alive_flag_->store(true, std::memory_order_release);

    data_dir_ = options_.data_dir.empty() ? core::defaultDataDir() : options_.data_dir;
    if (!core::ensureSecureDir(data_dir_, 0700U)) {
        if (error != nullptr) {
            *error = "failed to secure data directory: " + core::pathToUtf8(data_dir_);
        }
        return false;
    }

    // 1. Load static data assets (PSL, benign domains, ESP/SaaS rules, abuse routing)
    if (const auto psl_path = core::resolveAssetPath("public_suffix_list.dat"); psl_path.has_value()) {
        (void)psl_.loadFromFile(*psl_path);
    }
    (void)url_extractor_.loadDefaultBenignDomains();
    (void)esp_engine_.loadDefaults();
    (void)policy_engine_.loadDefaults();
    auto update = core::signedDirectory(data_dir_);
    if (update && !policy_engine_.loadAbuseRoutingFile(*update)) update.reset();
    curated_portals_ =
        dispatch::WebformDossierExporter::loadCuratedPortalUrls(update.value_or(std::filesystem::path{}));

    // 2. Open split WAL Store and recover crash-orphaned SENDING outbox rows on startup
    if (!store_.open(data_dir_, error)) {
        return false;
    }
    {
        std::string rec_err;
        (void)store_.recoverOrphanedSendingOnStartup(&rec_err);
    }

    // 3. Initialize atomic BlobStore and credential vault
    blob_store_ = std::make_unique<store::BlobStore>(data_dir_ / "blobs");
    if (!blob_store_->init(error)) {
        store_.close();
        return false;
    }

    if (!vault_.unlockWithKeyfile(data_dir_ / "vault.key", true, error)) {
        store_.close();
        return false;
    }

    // 4. Hydrate in-memory config caches, campaigns, and row summaries from state.db
    refreshConfigCachesFromStore();
    hydrateStateFromStore();

    // 5. Start Plane 2 NetReactor and network/dispatch subsystems
    if (!reactor_.start()) {
        if (error != nullptr) {
            *error = "failed to start NetReactor";
        }
        store_.close();
        return false;
    }

    cidr_trie_ = std::make_unique<net::CidrTrie>(&store_);
    (void)cidr_trie_->loadFromStore(store_);

    if (options_.dns_override == nullptr) {
        net::DnsAresOptions dns_opts;
        dns_opts.store = &store_;
        dns_opts.psl = &psl_;
        dns_opts.user_identities = snapshotUserIdentityStrings();
        if (!options_.dns_servers.empty()) {
            dns_opts.servers = options_.dns_servers;
        } else if (const char* env_dns = std::getenv("SPAMSHERIFF_DNS_SERVERS");
                   env_dns != nullptr && env_dns[0] != '\0') {
            std::string_view sv(env_dns);
            std::size_t pos = 0;
            while (pos <= sv.size()) {
                const std::size_t comma = sv.find(',', pos);
                const std::string_view tok = trimAscii(
                    comma == std::string_view::npos ? sv.substr(pos) : sv.substr(pos, comma - pos));
                if (!tok.empty()) {
                    dns_opts.servers.emplace_back(tok);
                }
                if (comma == std::string_view::npos) {
                    break;
                }
                pos = comma + 1U;
            }
        }
        owned_dns_ = std::make_unique<net::DnsAresClient>(reactor_, std::move(dns_opts));
    }

    if (options_.whodis_override == nullptr && options_.auto_start_whodis) {
        net::WhodisClientOptions wopts;
        wopts.engine_path = options_.whodis_engine_path;
        wopts.store = &store_;
        wopts.cidr_trie = cidr_trie_.get();
        wopts.enable_cli_fallback = options_.enable_whodis_cli_fallback;
        wopts.auto_start = true;
        owned_whodis_ = std::make_unique<net::WhodisClient>(reactor_, std::move(wopts));
    }

    {
        dispatch::SmtpPoolOptions sopts;
        sopts.now_fn = [this] { return effectiveNowUtc(); };
        if (options_.smtp_tls_override.has_value()) {
            sopts.tls = *options_.smtp_tls_override;
        }
        smtp_pool_ = std::make_unique<dispatch::SmtpPool>(reactor_, std::move(sopts));
    }

    {
        dispatch::ImapClientOptions iopts;
        if (options_.imap_tls_override.has_value()) {
            iopts.tls = *options_.imap_tls_override;
        }
        imap_client_ = std::make_unique<dispatch::ImapClient>(reactor_, std::move(iopts));
    }

    {
        dispatch::RedirectUnrollerOptions uopts;
        uopts.proxy_url = options_.unroller_proxy_url;
        uopts.allow_loopback_for_test = options_.allow_loopback_unroller_for_test;
        {
            std::lock_guard<std::mutex> lock(config_mu_);
            active_unroller_proxy_url_ = options_.unroller_proxy_url;
        }
        unroller_ = std::make_unique<dispatch::RedirectUnroller>(reactor_, std::move(uopts));
    }

    // 6. Start Plane 3A bounded CPU ThreadPool plus a dedicated serial dispatch lane.
    const std::size_t qcap = std::max<std::size_t>(options_.thread_pool_queue_capacity, 512U);
    thread_pool_ = std::make_unique<nuski::ThreadPool>(worker_count_ + 1U, qcap);
    dispatch_lane_ = std::make_unique<nuski::SerialLane>(256U);

    initialized_.store(true, std::memory_order_release);
    for (auto& hash : store_.pendingImports()) {
        if (store_.getMessageBySha256(hash))
            store_.finishImport(hash);
        else if (auto raw = blob_store_->get(hash))
            ingestRawBytesWithTrust(std::move(*raw), core::IngestSource::ImapPull,
                                    core::IngestOriginTrust::UncuratedJunk);
    }
    return true;
}

void EngineFacade::shutdown() {
    if (shutdown_done_.exchange(true, std::memory_order_acq_rel)) {
        return;
    }

    shutting_down_.store(true, std::memory_order_release);
    alive_flag_->store(false, std::memory_order_release);
    initialized_.store(false, std::memory_order_release);

    stopWatchFolder();

    // Drain any queued unstarted intake items so waitUntilIdle callers unblock cleanly.
    {
        std::size_t dropped = 0;
        {
            std::lock_guard<std::mutex> lock(intake_mu_);
            dropped = intake_queue_.size();
            intake_queue_.clear();
        }
        if (dropped > 0U) {
            const uint64_t cur = in_flight_messages_.load(std::memory_order_acquire);
            const uint64_t sub = std::min<uint64_t>(cur, static_cast<uint64_t>(dropped));
            in_flight_messages_.fetch_sub(sub, std::memory_order_acq_rel);
        }
    }

    idle_cv_.notify_all();

    // Tear down reactor-bound subsystems while NetReactor is still running.
    if (smtp_pool_) {
        smtp_pool_->closeAll();
    }
    if (unroller_) {
        unroller_->cancelAll();
    }
    if (owned_dns_) {
        owned_dns_->cancelAll();
    }
    owned_whodis_.reset();

    completePendingPhaseCRetries();

    // Join the dedicated SMTP dispatch lane before stopping the reactor that completes its I/O.
    dispatch_lane_.reset();

    // Stop NetReactor first so no further Phase B callbacks can submit tasks to thread_pool_.
    reactor_.stop();

    // Join all Plane 3A worker threads while store_, blob_store_, cidr_trie_, and psl_ are still alive.
    thread_pool_.reset();

    smtp_pool_.reset();
    imap_client_.reset();
    unroller_.reset();
    owned_dns_.reset();
    cidr_trie_.reset();

    store_.close();
    vault_.lock();
    blob_store_.reset();

    {
        std::lock_guard<std::mutex> lock(idle_mu_);
        in_flight_messages_.store(0, std::memory_order_release);
    }
    idle_cv_.notify_all();
}

bool EngineFacade::waitUntilIdle(std::chrono::milliseconds timeout) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    std::unique_lock<std::mutex> lock(idle_mu_);
    return idle_cv_.wait_until(lock, deadline, [this]() {
        return shutting_down_.load(std::memory_order_acquire) ||
               in_flight_messages_.load(std::memory_order_acquire) == 0U;
    });
}

IntakeProgress EngineFacade::intakeProgress() const noexcept {
    return {in_flight_messages_.load(), intake_added_.load(), intake_duplicates_.load(), intake_skipped_.load(),
            intake_replies_.load()};
}

void EngineFacade::setObservers(EngineObservers observers) {
    std::lock_guard<std::mutex> lock(observers_mu_);
    observers_ = std::move(observers);
}

void EngineFacade::setOpSecMode(core::OpSecMode mode) {
    opsec_mode_.store(mode, std::memory_order_release);
}

void EngineFacade::ingestFiles(std::vector<std::filesystem::path> paths, core::IngestSource source) {
    ingestFilesWithTrust(std::move(paths), source, core::IngestOriginTrust::UserConfirmed);
}

void EngineFacade::ingestRawBytes(std::string raw_bytes, core::IngestSource source) {
    ingestRawBytesWithTrust(std::move(raw_bytes), source, core::IngestOriginTrust::UserConfirmed);
}

void EngineFacade::ingestFilesWithTrust(
    std::vector<std::filesystem::path> paths,
    core::IngestSource source,
    core::IngestOriginTrust trust) {
    if (!initialized_.load(std::memory_order_acquire) || shutting_down_.load(std::memory_order_acquire)) {
        return;
    }

    std::vector<std::filesystem::path> expanded;
    for (const auto& p : paths) {
        std::error_code ec;
        if (std::filesystem::is_directory(p, ec) && !ec) {
            std::vector<std::filesystem::path> dir_files;
            for (const auto& ent : std::filesystem::directory_iterator(p, ec)) {
                if (ec) break;
                if (!ent.is_regular_file(ec) || ec) continue;
                const std::string ext = core::toLowerAscii(core::pathToUtf8(ent.path().extension()));
                if (ext == ".eml" || ext == ".mbox") {
                    dir_files.push_back(ent.path());
                }
            }
            std::sort(dir_files.begin(), dir_files.end());
            if (dir_files.empty()) ++intake_skipped_;
            for (auto& df : dir_files) {
                expanded.push_back(std::move(df));
            }
        } else if (std::filesystem::is_regular_file(p, ec) && !ec) {
            expanded.push_back(p);
        } else {
            ++intake_skipped_;
        }
    }

    for (auto& fp : expanded) {
        PendingIntakeItem item;
        const std::string ext = core::toLowerAscii(core::pathToUtf8(fp.extension()));
        item.kind = (ext == ".mbox") ? PendingIntakeItem::Kind::MboxFile : PendingIntakeItem::Kind::EmlFile;
        item.file_path = std::move(fp);
        item.source = source;
        item.trust = trust;
        enqueueIntakeItem(std::move(item));
    }
}

void EngineFacade::ingestRawBytesWithTrust(
    std::string raw_bytes,
    core::IngestSource source,
    core::IngestOriginTrust trust) {
    if (!initialized_.load(std::memory_order_acquire) || shutting_down_.load(std::memory_order_acquire)) {
        return;
    }
    if (raw_bytes.empty()) {
        return;
    }

    if (source == core::IngestSource::Paste) {
        auto split = parser::splitMultiPaste(raw_bytes);
        for (auto& sm : split) {
            if (sm.raw_bytes.empty() || sm.truncated_oversize) {
                ++intake_skipped_;
                continue;
            }
            PendingIntakeItem item;
            item.kind = PendingIntakeItem::Kind::RawBytes;
            item.raw_bytes = std::move(sm.raw_bytes);
            item.source = source;
            item.trust = trust;
            enqueueIntakeItem(std::move(item));
        }
        return;
    }

    PendingIntakeItem item;
    item.kind = PendingIntakeItem::Kind::RawBytes;
    item.raw_bytes = std::move(raw_bytes);
    item.source = source;
    item.trust = trust;
    enqueueIntakeItem(std::move(item));
}

void EngineFacade::enqueueIntakeItem(PendingIntakeItem item) {
    if (shutting_down_.load(std::memory_order_acquire) || !thread_pool_) {
        return;
    }
    in_flight_messages_.fetch_add(1, std::memory_order_acq_rel);
    {
        std::lock_guard<std::mutex> lock(intake_mu_);
        intake_queue_.push_back(std::move(item));
    }
    pumpPhaseA();
}

void EngineFacade::pumpPhaseA() {
    if (shutting_down_.load(std::memory_order_acquire) || !thread_pool_) {
        return;
    }

    for (;;) {
        PendingIntakeItem next_item;
        {
            std::lock_guard<std::mutex> lock(intake_mu_);
            if (shutting_down_.load(std::memory_order_acquire) ||
                in_flight_phase_a_ >= max_phase_a_credits_ ||
                intake_queue_.empty()) {
                return;
            }
            next_item = std::move(intake_queue_.front());
            intake_queue_.pop_front();
            ++in_flight_phase_a_;
        }

        try {
            (void)thread_pool_->submit([this, item = std::move(next_item)]() mutable {
                runPhaseAItem(std::move(item));
                {
                    std::lock_guard<std::mutex> lock(intake_mu_);
                    if (in_flight_phase_a_ > 0U) {
                        --in_flight_phase_a_;
                    }
                }
                pumpPhaseA();
            });
        } catch (...) {
            // Re-queue if pool rejected; release credit and stop pumping for now.
            {
                std::lock_guard<std::mutex> lock(intake_mu_);
                if (in_flight_phase_a_ > 0U) {
                    --in_flight_phase_a_;
                }
                intake_queue_.push_front(std::move(next_item));
            }
            return;
        }
    }
}

void EngineFacade::runPhaseAItem(PendingIntakeItem item) {
    if (shutting_down_.load(std::memory_order_acquire)) {
        completeMessageWork({});
        return;
    }

    if (item.kind == PendingIntakeItem::Kind::MboxFile) {
        const auto stats = parser::streamMboxFile(
            item.file_path,
            [this, src = item.source, tr = item.trust](parser::SplitMessage&& sm) -> bool {
                if (shutting_down_.load(std::memory_order_acquire)) {
                    return false;
                }
                if (!sm.raw_bytes.empty() && !sm.truncated_oversize) {
                    bool admitted = false;
                    {
                        std::unique_lock<std::mutex> lock(idle_mu_);
                        idle_cv_.wait(lock, [this]() {
                            return shutting_down_.load(std::memory_order_acquire) ||
                                   in_flight_messages_.load(std::memory_order_acquire) < max_in_flight_limit_;
                        });
                        if (!shutting_down_.load(std::memory_order_acquire)) {
                            in_flight_messages_.fetch_add(1, std::memory_order_acq_rel);
                            admitted = true;
                        }
                    }
                    if (!admitted) {
                        return false;
                    }
                    runPhaseARawMessage(std::move(sm.raw_bytes), src, tr);
                }
                return true;
            });
        intake_skipped_ += stats.oversized_skipped;
        if (!stats.error.empty() || (!stats.messages_emitted && !stats.oversized_skipped)) ++intake_skipped_;
        completeMessageWork({});
        return;
    }

    std::string raw_bytes;
    if (item.kind == PendingIntakeItem::Kind::EmlFile) {
        if (!readFileBytes(item.file_path, raw_bytes, parser::kMaxRawMessageBytes) || raw_bytes.empty()) {
            ++intake_skipped_;
            completeMessageWork({});
            return;
        }
    } else {
        raw_bytes = std::move(item.raw_bytes);
        if (raw_bytes.empty() || raw_bytes.size() > parser::kMaxRawMessageBytes) {
            ++intake_skipped_;
            completeMessageWork({});
            return;
        }
    }

    runPhaseARawMessage(std::move(raw_bytes), item.source, item.trust);
}

void EngineFacade::runPhaseARawMessage(
    std::string raw_bytes,
    core::IngestSource source,
    core::IngestOriginTrust trust) {
    const std::string sha256 = core::sha256Hex(raw_bytes);
    const std::string canonical_sha256 = canonicalLineEndingSha256(raw_bytes);

    // Deduplicate by raw SHA-256 and LF-normalized SHA-256 across persisted state.db
    // and active in-flight messages so identical emails with LF vs CRLF line endings
    // cannot be ingested twice.
    bool duplicate = false;
    {
        std::lock_guard<std::mutex> lock(dedup_mu_);
        if (known_sha256s_.contains(sha256) ||
            known_canonical_sha256s_.contains(canonical_sha256) ||
            active_sha256s_.contains(sha256) ||
            active_canonical_sha256s_.contains(canonical_sha256)) {
            duplicate = true;
        } else {
            active_sha256s_.insert(sha256);
            active_canonical_sha256s_.insert(canonical_sha256);
            active_sha256_to_canonical_.emplace(sha256, canonical_sha256);
        }
    }
    if (duplicate) {
        if (source == core::IngestSource::ImapPull) store_.finishImport(sha256);
        ++intake_duplicates_;
        completeMessageWork({});
        return;
    }

    if (store_.getMessageBySha256(sha256).has_value() ||
        (canonical_sha256 != sha256 && store_.getMessageBySha256(canonical_sha256).has_value())) {
        if (source == core::IngestSource::ImapPull) store_.finishImport(sha256);
        ++intake_duplicates_;
        {
            std::lock_guard<std::mutex> lock(dedup_mu_);
            known_sha256s_.insert(sha256);
            known_canonical_sha256s_.insert(canonical_sha256);
        }
        completeMessageWork(sha256);
        return;
    }

    // A reply to one of our own reports belongs in the review inbox. Do not
    // treat its sender or any links in the quoted complaint as new targets.
    const std::size_t hdr_end = std::min(raw_bytes.find("\r\n\r\n"), raw_bytes.find("\n\n"));
    const auto header = core::toLowerAscii(
        std::string_view(raw_bytes).substr(0, std::min<size_t>(hdr_end, 16384)));
    if (raw_bytes.find("<arf-") != std::string::npos || header.find("in-reply-to:") != header.npos ||
        header.find("ticket") != header.npos || header.find("case #") != header.npos ||
        header.find("cdoccm@microsoft.com") != header.npos || header.find("subject: sir") != header.npos) {
        if (auto reply = cases::parseReply(raw_bytes); reply && store_.matchesReply(*reply)) {
            const bool saved = store_.queueReply(*reply);
            if (saved)
                ++intake_replies_;
            else if (store_.queueReply(*reply, true))
                ++intake_duplicates_;
            else {
                ++intake_skipped_;
                completeMessageWork(sha256);
                return;
            }
            if (source == core::IngestSource::ImapPull) store_.finishImport(sha256);
            completeMessageWork(sha256);
            return;
        }
    }

    // Store raw immutable bytes in atomic zlib BlobStore.
    const auto blob_sha = blob_store_ ? blob_store_->put(raw_bytes) : std::nullopt;
    if (!blob_sha.has_value()) {
        ++intake_skipped_;
        completeMessageWork(sha256);
        return;
    }

    auto ctx = std::make_shared<MessageWorkContext>();
    ctx->sha256 = sha256;
    ctx->canonical_sha256 = canonical_sha256;
    ctx->blob_sha256 = *blob_sha;
    ctx->source = source;
    ctx->trust = trust;
    ctx->opsec_mode = opsec_mode_.load(std::memory_order_acquire);
    ctx->mailhosts = snapshotMailhosts();
    ctx->identities = snapshotUserIdentities();
    ctx->identity_strings = snapshotUserIdentityStrings();

    // Pure-CPU MIME/HTML/PDF/ICS/SVG parse + URL/ESP/SaaS extraction + SimHash/DOM hash
    parser::ParseOptions parse_opts;
    parse_opts.psl = &psl_;
    parse_opts.url_extractor = &url_extractor_;
    parse_opts.esp_engine = &esp_engine_;
    parse_opts.user_identities = ctx->identity_strings;
    ctx->parsed = mime_parser_.parse(raw_bytes, parse_opts);
    if (ctx->parsed.sha256_hex.empty()) {
        ctx->parsed.sha256_hex = sha256;
    }

    // Pure-CPU top-down Received: trust-boundary walk.
    // On first run (0 calibrated DirectIngress mailhosts) for user-submitted spam,
    // infer the external injection boundary automatically so SpamSheriff works out-of-the-box
    // while keeping Auto-Send strictly locked until the user trusts/calibrates their mailhost.
    bool has_direct_mailhost = false;
    for (const auto& mh : ctx->mailhosts) {
        if (mh.kind == core::MailhostKind::DirectIngress) {
            has_direct_mailhost = true;
            break;
        }
    }
    if (!has_direct_mailhost && ctx->trust == core::IngestOriginTrust::UserConfirmed) {
        ctx->received_chain = forensics::inferInboundBoundaryWhenUncalibrated(ctx->parsed);
    } else {
        ctx->received_chain = forensics::walkReceivedChain(ctx->parsed, ctx->mailhosts);
    }

    // Pure-CPU DKIM/ARC canonical body & header pre-hashing
    ctx->prehashed = forensics::prehashDkimAndArc(
        raw_bytes,
        ctx->parsed,
        ctx->opsec_mode,
        &psl_,
        ctx->identity_strings);

    // Determine Phase B lookup descriptors
    ctx->is_bounce_ndr = isBounceNdrMessage(ctx->parsed);
    {
        const std::string raw_recipient_dom = !ctx->parsed.recipient_domain.empty()
            ? ctx->parsed.recipient_domain
            : extractRecipientDomainFallback(ctx->parsed);
        if (!raw_recipient_dom.empty()) {
            std::string rlow = core::toLowerAscii(trimAscii(raw_recipient_dom));
            while (!rlow.empty() && rlow.back() == '.') {
                rlow.pop_back();
            }
            const std::string rreg_raw = psl_.registrableDomain(rlow, true);
            const std::string rreg = !rreg_raw.empty() ? rreg_raw : rlow;
            if (!rreg.empty() &&
                !policy_engine_.isFreemailDomain(rreg) &&
                !policy_engine_.isBenignDomain(rreg) &&
                policy_engine_.findVerifiedOperator({}, rreg, 0U) == nullptr) {
                ctx->recipient_reg = rreg;
            }
        }
    }

    if (ctx->received_chain.has_trusted_boundary &&
        !ctx->received_chain.injection_ip.empty() &&
        forensics::isGlobalUnicastIp(ctx->received_chain.injection_ip)) {
        ctx->injection_ip = ctx->received_chain.injection_ip;
    }

    // Domains handled directly by SaaS abuse desks (e.g. calendly.com, t.me) must NOT
    // also generate redundant registrar or web-hosting lookups.
    for (const auto& sm : ctx->parsed.saas_matches) {
        const std::string host = extractHostFromUrl(sm.url);
        if (!host.empty()) {
            ctx->saas_domains.insert(host);
            const std::string reg = psl_.registrableDomain(host, true);
            if (!reg.empty()) {
                ctx->saas_domains.insert(reg);
            }
        }
    }

    std::unordered_set<std::string> seen_domains;
    std::unordered_set<std::string> seen_hosts;
    auto tryAddPayloadHost = [&](std::string_view candidate_host) {
        if (ctx->payload_hosts.size() >= kMaxPayloadHostsPerMessage) {
            return;
        }
        std::string h = core::toLowerAscii(trimAscii(candidate_host));
        while (!h.empty() && h.back() == '.') {
            h.pop_back();
        }
        if (!isValidHostname(h)) {
            return;
        }
        const std::string reg_raw = psl_.registrableDomain(h, true);
        const std::string reg = !reg_raw.empty() ? reg_raw : h;
        if (!ctx->recipient_reg.empty() &&
            (isExactOrSubdomainOf(h, ctx->recipient_reg) ||
             isExactOrSubdomainOf(reg, ctx->recipient_reg))) {
            return;
        }
        if (policy_engine_.isBenignDomain(h) || policy_engine_.isBenignDomain(reg) ||
            policy_engine_.isFreemailDomain(h) || policy_engine_.isFreemailDomain(reg)) {
            return;
        }
        if (ctx->saas_domains.count(h) > 0U || ctx->saas_domains.count(reg) > 0U) {
            return;
        }
        if (ctx->opsec_mode == core::OpSecMode::Passive &&
            core::detectCanaryDomain(h, psl_, ctx->identity_strings).is_canary) {
            return;
        }
        if (seen_hosts.insert(h).second) {
            ctx->payload_hosts.push_back(std::move(h));
        }
    };

    for (const auto& u : ctx->parsed.urls) {
        if (u.is_benign || u.is_ip_literal) {
            continue;
        }
        const std::string host_low = core::toLowerAscii(u.host_ascii);
        const std::string dom = core::toLowerAscii(
            !u.etld_plus_one.empty() ? u.etld_plus_one : u.host_ascii);

        // Collect hosting-IP and domain-registrar lookup candidates using host-level
        // Passive canary checks (URL path/query tracking tokens do not make a clean
        // hostname or apex a DNS/Whodis canary, whereas a canary subdomain must suppress
        // both the host and its registrable apex).
        std::string host_norm = std::string(trimAscii(host_low));
        while (!host_norm.empty() && host_norm.back() == '.') {
            host_norm.pop_back();
        }
        const bool host_is_canary =
            ctx->opsec_mode == core::OpSecMode::Passive &&
            !host_norm.empty() &&
            core::detectCanaryDomain(host_norm, psl_, ctx->identity_strings).is_canary;
        if (host_is_canary) {
            continue;
        }
        if (!host_low.empty()) {
            tryAddPayloadHost(host_low);
        }
        if (!dom.empty() && dom != host_low) {
            tryAddPayloadHost(dom);
        }

        if (dom.empty() || policy_engine_.isBenignDomain(dom) || policy_engine_.isFreemailDomain(dom)) {
            continue;
        }
        if (!ctx->recipient_reg.empty() &&
            (isExactOrSubdomainOf(dom, ctx->recipient_reg) ||
             (!host_low.empty() && isExactOrSubdomainOf(host_low, ctx->recipient_reg)))) {
            continue;
        }
        if (ctx->saas_domains.count(dom) > 0U || (!host_low.empty() && ctx->saas_domains.count(host_low) > 0U)) {
            continue;
        }
        if (policy_engine_.findVerifiedOperator({}, dom, 0U) != nullptr ||
            (!host_low.empty() && policy_engine_.findVerifiedOperator({}, host_low, 0U) != nullptr)) {
            continue;
        }
        if (seen_domains.insert(dom).second && ctx->payload_domains.size() < kMaxPayloadDomainsPerMessage) {
            ctx->payload_domains.push_back(dom);
        }
        if (ctx->opsec_mode == core::OpSecMode::Active &&
            !u.is_canary &&
            ctx->unroll_urls.size() < kMaxUnrollUrlsPerMessage &&
            (u.canonical_url.rfind("http://", 0) == 0U || u.canonical_url.rfind("https://", 0) == 0U)) {
            ctx->unroll_urls.push_back(u.canonical_url);
        }
    }

    // Ensure the spammer's own DKIM-signed From: domain (e.g. spammer.example) is also
    // resolved via Whodis for Registrar attribution even if no URL in the body shares it.
    // Do NOT add unlinked From: domains to payload_hosts (web-hosting IP lookup) — those
    // typically resolve to registrar default parking pages (e.g. GoDaddy AWS Global
    // Accelerator or Porkbun parking) and cause false hosting-provider abuse reports.
    // Skip for backscatter/NDR bounces so the innocent bouncing victim MTA domain is never queried.
    if (!ctx->is_bounce_ndr && !ctx->parsed.from_domain.empty()) {
        const std::string from_low = core::toLowerAscii(ctx->parsed.from_domain);
        const std::string from_reg_raw = psl_.registrableDomain(from_low, true);
        const std::string from_reg = !from_reg_raw.empty() ? from_reg_raw : from_low;
        const bool is_recipient_from =
            !ctx->recipient_reg.empty() &&
            (isExactOrSubdomainOf(from_reg, ctx->recipient_reg) ||
             isExactOrSubdomainOf(from_low, ctx->recipient_reg));
        if (!from_reg.empty() &&
            !is_recipient_from &&
            !policy_engine_.isBenignDomain(from_reg) &&
            !policy_engine_.isFreemailDomain(from_reg) &&
            ctx->saas_domains.count(from_reg) == 0U &&
            ctx->saas_domains.count(from_low) == 0U) {
            bool has_matching_dkim = false;
            for (const auto& sig : ctx->prehashed.dkim_sigs) {
                const std::string sd = core::toLowerAscii(sig.info.domain_d);
                const std::string sreg = psl_.registrableDomain(sd, true);
                if (sd == from_low || sd == from_reg || (!sreg.empty() && sreg == from_reg)) {
                    has_matching_dkim = true;
                    break;
                }
            }
            if ((has_matching_dkim || ctx->payload_domains.empty()) &&
                policy_engine_.findVerifiedOperator({}, from_reg, 0U) == nullptr &&
                policy_engine_.findVerifiedOperator({}, from_low, 0U) == nullptr &&
                seen_domains.count(from_reg) == 0U &&
                ctx->payload_domains.size() < kMaxPayloadDomainsPerMessage) {
                seen_domains.insert(from_reg);
                ctx->payload_domains.push_back(from_reg);
            }
        }
    }

    if (shutting_down_.load(std::memory_order_acquire) || !reactor_.isRunning()) {
        completeMessageWork(sha256);
        return;
    }

    // Hand off to Plane 2 NetReactor for non-blocking Phase B network enrichment.
    reactor_.post([this, ctx = std::move(ctx)]() mutable {
        if (shutting_down_.load(std::memory_order_acquire)) {
            if (!ctx->completed.exchange(true, std::memory_order_acq_rel)) {
                completeMessageWork(ctx->sha256);
            }
            return;
        }
        startPhaseBOnReactor(std::move(ctx));
    });
}

void EngineFacade::startPhaseBOnReactor(std::shared_ptr<MessageWorkContext> ctx) {
    // Setup guard ensures synchronous mock callbacks cannot fire Stage 2 before all ops are armed.
    ctx->stage1_remaining = 1;

    auto finishStage1Op = [this, ctx]() {
        if (ctx->completed.load(std::memory_order_acquire)) {
            return;
        }
        if (--ctx->stage1_remaining == 0) {
            startPhaseBStage2MxOnReactor(ctx);
        }
    };

    core::IDnsResolver* dns = activeDns();
    auto alive = alive_flag_;

    auto enqueuePayloadHostA = [this, ctx, alive, dns, finishStage1Op](const std::string& host) mutable {
        if (dns == nullptr || host.empty()) {
            return;
        }
        ++ctx->stage1_remaining;
        dns_in_flight_.fetch_add(1, std::memory_order_relaxed);
        dns->resolve(
            host,
            core::DnsRecordType::A,
            ctx->opsec_mode,
            [this, ctx, alive, host, finishStage1Op](core::DnsResponse resp) mutable {
                if (!alive->load(std::memory_order_acquire)) {
                    return;
                }
                dns_in_flight_.fetch_sub(1, std::memory_order_relaxed);
                auto apply = [this, ctx, alive, host, resp = std::move(resp),
                              finishStage1Op]() mutable {
                    if (!alive->load(std::memory_order_acquire) ||
                        ctx->completed.load(std::memory_order_acquire)) {
                        return;
                    }
                    if (shutting_down_.load(std::memory_order_acquire)) {
                        if (!ctx->completed.exchange(true, std::memory_order_acq_rel)) {
                            completeMessageWork(ctx->sha256);
                        }
                        return;
                    }
                    if (resp.status == core::DnsStatus::Ok) {
                        std::unordered_set<std::string> seen_ips_for_host;
                        std::size_t added_for_host = 0;
                        for (const auto& rec : resp.records) {
                            if (rec.type != core::DnsRecordType::A) {
                                continue;
                            }
                            const std::string ip = std::string(trimAscii(rec.value));
                            if (ip.empty() || !forensics::isGlobalUnicastIp(ip)) {
                                continue;
                            }
                            const std::string key_ip =
                                sameIpAddress(ip, ctx->injection_ip) ? ctx->injection_ip : ip;
                            if (!seen_ips_for_host.insert(key_ip).second) {
                                continue;
                            }
                            if (++added_for_host > kMaxHostingIpsPerHost) {
                                break;
                            }

                            auto& dom_list = ctx->hosting_ip_domains[key_ip];
                            if (std::find(dom_list.begin(), dom_list.end(), host) == dom_list.end()) {
                                dom_list.push_back(host);
                            }

                            if (key_ip != ctx->injection_ip &&
                                ctx->hosting_ips_queried.count(key_ip) == 0U &&
                                ctx->hosting_ips_queried.size() < kMaxDistinctHostingIpsPerMessage) {
                                ctx->hosting_ips_queried.insert(key_ip);
                                ctx->hosting_ip_order.push_back(key_ip);
                                ++ctx->stage1_remaining;
                                resolveIpRegistrationOnReactor(
                                    key_ip,
                                    ctx->opsec_mode,
                                    [this, ctx, alive, key_ip, finishStage1Op](core::WhodisResult wres) mutable {
                                        if (!alive->load(std::memory_order_acquire) ||
                                            ctx->completed.load(std::memory_order_acquire)) {
                                            return;
                                        }
                                        if (shutting_down_.load(std::memory_order_acquire)) {
                                            if (!ctx->completed.exchange(true, std::memory_order_acq_rel)) {
                                                completeMessageWork(ctx->sha256);
                                            }
                                            return;
                                        }
                                        ctx->hosting_ip_whodis[key_ip] = std::move(wres);
                                        finishStage1Op();
                                    },
                                    /*exact_ip_only=*/true);
                            }
                        }
                    }
                    finishStage1Op();
                };
                if (reactor_.isReactorThread()) {
                    apply();
                } else {
                    reactor_.post(std::move(apply));
                }
            });
    };

    // 1. Async Auth pipeline: parallel DKIM/ARC key fetch + SPF -> Plane 3A EVP verify -> DMARC
    if (dns != nullptr) {
        ++ctx->stage1_remaining;
        ctx->auth_prereqs_remaining = 2;

        auto finishAuthPipeline = [this, ctx, alive, finishStage1Op]() mutable {
            if (!alive->load(std::memory_order_acquire) || shutting_down_.load(std::memory_order_acquire)) {
                if (!ctx->completed.exchange(true, std::memory_order_acq_rel)) {
                    completeMessageWork(ctx->sha256);
                }
                return;
            }
            auto runDmarc = [this, ctx, alive, finishStage1Op]() mutable {
                core::IDnsResolver* cur_dns = activeDns();
                if (cur_dns == nullptr || ctx->parsed.from_domain.empty()) {
                    finishStage1Op();
                    return;
                }
                forensics::DmarcEvalInput dmarc_in;
                dmarc_in.from_domain = ctx->parsed.from_domain;
                dmarc_in.has_duplicate_or_multi_from = ctx->parsed.has_duplicate_or_multi_from;
                dmarc_in.spf_result = ctx->spf_result;
                dmarc_in.dkim_sigs = ctx->dkim_arc_verify.dkim_sigs;
                dmarc_in.opsec_mode = ctx->opsec_mode;
                dmarc_in.psl = &psl_;
                dmarc_in.user_identities = ctx->identity_strings;

                dns_in_flight_.fetch_add(1, std::memory_order_relaxed);
                forensics::evaluateDmarcAsync(
                    std::move(dmarc_in),
                    *cur_dns,
                    [this, ctx, alive, finishStage1Op](forensics::DmarcResult dres) mutable {
                        if (!alive->load(std::memory_order_acquire)) {
                            return;
                        }
                        dns_in_flight_.fetch_sub(1, std::memory_order_relaxed);
                        auto apply = [ctx, dres = std::move(dres), finishStage1Op]() mutable {
                            ctx->dmarc_result = std::move(dres);
                            finishStage1Op();
                        };
                        if (reactor_.isReactorThread()) {
                            apply();
                        } else {
                            reactor_.post(std::move(apply));
                        }
                    });
            };

            const bool needs_crypto = !ctx->prehashed.dkim_sigs.empty() || ctx->prehashed.arc_present;
            if (!needs_crypto || !thread_pool_) {
                if (needs_crypto) {
                    const int64_t arrival_ts = ctx->received_chain.arrival_date_utc > 0
                        ? ctx->received_chain.arrival_date_utc
                        : effectiveNowUtc();
                    ctx->dkim_arc_verify = forensics::verifyDkimAndArcCrypto(
                        ctx->prehashed, ctx->dkim_keys, arrival_ts, ctx->mailhosts);
                }
                runDmarc();
                return;
            }

            // Offload OpenSSL EVP signature verification to Plane 3A CPU pool.
            try {
                (void)thread_pool_->submit([this, ctx, alive, runDmarc = std::move(runDmarc)]() mutable {
                    if (!alive->load(std::memory_order_acquire) || shutting_down_.load(std::memory_order_acquire)) {
                        if (!ctx->completed.exchange(true, std::memory_order_acq_rel)) {
                            completeMessageWork(ctx->sha256);
                        }
                        return;
                    }
                    const int64_t arrival_ts = ctx->received_chain.arrival_date_utc > 0
                        ? ctx->received_chain.arrival_date_utc
                        : effectiveNowUtc();
                    auto verify_res = forensics::verifyDkimAndArcCrypto(
                        ctx->prehashed, ctx->dkim_keys, arrival_ts, ctx->mailhosts);
                    reactor_.post([this, ctx, alive, verify_res = std::move(verify_res),
                                   runDmarc = std::move(runDmarc)]() mutable {
                        if (!alive->load(std::memory_order_acquire) || shutting_down_.load(std::memory_order_acquire)) {
                            if (!ctx->completed.exchange(true, std::memory_order_acq_rel)) {
                                completeMessageWork(ctx->sha256);
                            }
                            return;
                        }
                        ctx->dkim_arc_verify = std::move(verify_res);
                        runDmarc();
                    });
                });
            } catch (...) {
                const int64_t arrival_ts = ctx->received_chain.arrival_date_utc > 0
                    ? ctx->received_chain.arrival_date_utc
                    : effectiveNowUtc();
                ctx->dkim_arc_verify = forensics::verifyDkimAndArcCrypto(
                    ctx->prehashed, ctx->dkim_keys, arrival_ts, ctx->mailhosts);
                runDmarc();
            }
        };

        auto onAuthPrereqDone = [ctx, finishAuthPipeline]() mutable {
            if (--ctx->auth_prereqs_remaining == 0) {
                finishAuthPipeline();
            }
        };

        // 1a. Fetch DKIM/ARC public keys asynchronously
        dns_in_flight_.fetch_add(1, std::memory_order_relaxed);
        forensics::fetchDkimArcKeysAsync(
            ctx->prehashed,
            ctx->opsec_mode,
            *dns,
            [this, ctx, alive, onAuthPrereqDone](forensics::DkimKeyMap keys) mutable {
                if (!alive->load(std::memory_order_acquire)) {
                    return;
                }
                dns_in_flight_.fetch_sub(1, std::memory_order_relaxed);
                auto apply = [ctx, keys = std::move(keys), onAuthPrereqDone]() mutable {
                    ctx->dkim_keys = std::move(keys);
                    onAuthPrereqDone();
                };
                if (reactor_.isReactorThread()) {
                    apply();
                } else {
                    reactor_.post(std::move(apply));
                }
            });

        // 1b. Evaluate SPF asynchronously
        if (!ctx->injection_ip.empty() &&
            (!ctx->parsed.return_path_address.empty() || !ctx->received_chain.injection_helo.empty())) {
            forensics::SpfEvalInput spf_in;
            spf_in.injection_ip = ctx->injection_ip;
            spf_in.return_path_address = ctx->parsed.return_path_address;
            spf_in.helo_domain = ctx->received_chain.injection_helo;
            spf_in.opsec_mode = ctx->opsec_mode;

            dns_in_flight_.fetch_add(1, std::memory_order_relaxed);
            forensics::evaluateSpfAsync(
                std::move(spf_in),
                *dns,
                [this, ctx, alive, onAuthPrereqDone, finishStage1Op, enqueuePayloadHostA](
                    forensics::SpfResult sres) mutable {
                    if (!alive->load(std::memory_order_acquire)) {
                        return;
                    }
                    dns_in_flight_.fetch_sub(1, std::memory_order_relaxed);
                    auto apply = [this, ctx, alive, sres = std::move(sres),
                                  onAuthPrereqDone, finishStage1Op, enqueuePayloadHostA]() mutable {
                        if (!alive->load(std::memory_order_acquire) ||
                            ctx->completed.load(std::memory_order_acquire)) {
                            return;
                        }
                        if (shutting_down_.load(std::memory_order_acquire)) {
                            if (!ctx->completed.exchange(true, std::memory_order_acq_rel)) {
                                completeMessageWork(ctx->sha256);
                            }
                            return;
                        }
                        ctx->spf_result = std::move(sres);

                        // SPF-authenticated sender domain (even when DKIM is absent and a third-party
                        // landing domain is present): resolve its registrar via Whodis without adding
                        // unlinked sender domains to payload_hosts (web-hosting IP lookup).
                        if (!ctx->is_bounce_ndr &&
                            ctx->spf_result.verdict == core::AuthVerdict::Pass &&
                            !ctx->spf_result.evaluated_domain.empty()) {
                            std::string spf_host = core::toLowerAscii(trimAscii(ctx->spf_result.evaluated_domain));
                            while (!spf_host.empty() && spf_host.back() == '.') {
                                spf_host.pop_back();
                            }
                            const std::string spf_reg_raw = psl_.registrableDomain(spf_host, true);
                            const std::string spf_reg = !spf_reg_raw.empty() ? spf_reg_raw : spf_host;
                            const bool is_recipient_spf =
                                !ctx->recipient_reg.empty() &&
                                (isExactOrSubdomainOf(spf_reg, ctx->recipient_reg) ||
                                 isExactOrSubdomainOf(spf_host, ctx->recipient_reg));
                            const bool spf_canary_blocked =
                                (ctx->opsec_mode == core::OpSecMode::Passive) &&
                                ((!spf_host.empty() &&
                                  core::detectCanaryDomain(spf_host, psl_, ctx->identity_strings).is_canary) ||
                                 (!spf_reg.empty() &&
                                  core::detectCanaryDomain(spf_reg, psl_, ctx->identity_strings).is_canary));
                            if (!spf_reg.empty() &&
                                !is_recipient_spf &&
                                !spf_canary_blocked &&
                                !policy_engine_.isBenignDomain(spf_reg) &&
                                !policy_engine_.isFreemailDomain(spf_reg) &&
                                ctx->saas_domains.count(spf_reg) == 0U &&
                                ctx->saas_domains.count(spf_host) == 0U &&
                                policy_engine_.findVerifiedOperator({}, spf_reg, 0U) == nullptr &&
                                policy_engine_.findVerifiedOperator({}, spf_host, 0U) == nullptr) {
                                if (std::find(ctx->payload_domains.begin(), ctx->payload_domains.end(), spf_reg) ==
                                        ctx->payload_domains.end() &&
                                    ctx->payload_domains.size() < kMaxPayloadDomainsPerMessage) {
                                    ctx->payload_domains.push_back(spf_reg);
                                    ++ctx->stage1_remaining;
                                    resolveDomainRegistrationOnReactor(
                                        spf_reg,
                                        ctx->opsec_mode,
                                        [this, ctx, alive, spf_reg, finishStage1Op](core::WhodisResult wres) mutable {
                                            if (!alive->load(std::memory_order_acquire) ||
                                                ctx->completed.load(std::memory_order_acquire)) {
                                                return;
                                            }
                                            if (shutting_down_.load(std::memory_order_acquire)) {
                                                if (!ctx->completed.exchange(true, std::memory_order_acq_rel)) {
                                                    completeMessageWork(ctx->sha256);
                                                }
                                                return;
                                            }
                                            ctx->domain_whodis[spf_reg] = std::move(wres);
                                            finishStage1Op();
                                        });
                                }
                            }
                        }

                        onAuthPrereqDone();
                    };
                    if (reactor_.isReactorThread()) {
                        apply();
                    } else {
                        reactor_.post(std::move(apply));
                    }
                });
        } else {
            onAuthPrereqDone();
        }
    }

    // 2. Injection IP registration via CidrTrie LPM -> singleflight /24 micro-batched Whodis
    if (!ctx->injection_ip.empty()) {
        ++ctx->stage1_remaining;
        resolveIpRegistrationOnReactor(
            ctx->injection_ip,
            ctx->opsec_mode,
            [ctx, finishStage1Op](core::WhodisResult res) mutable {
                ctx->ip_whodis = std::move(res);
                finishStage1Op();
            });
    }

    // 3. Unique non-benign payload eTLD+1 domain registrar lookups via cached/deduped Whodis
    const std::vector<std::string> initial_domains = ctx->payload_domains;
    for (const auto& dom : initial_domains) {
        ++ctx->stage1_remaining;
        resolveDomainRegistrationOnReactor(
            dom,
            ctx->opsec_mode,
            [ctx, dom, finishStage1Op](core::WhodisResult res) mutable {
                ctx->domain_whodis[dom] = std::move(res);
                finishStage1Op();
            });
    }

    // 3b. Async DNS A resolution for clean payload hosts -> Whodis IP registration for distinct web hosts
    if (dns != nullptr) {
        const std::vector<std::string> initial_hosts = ctx->payload_hosts;
        for (const auto& host : initial_hosts) {
            enqueuePayloadHostA(host);
        }
    }

    // 3c. Forward-Confirmed DNS (FCrDNS) check on external injection rDNS / HELO:
    //     only if A(peer_host) == injection_ip do we attribute its registrable domain.
    //     Skip for backscatter/NDR bounces so the innocent bouncing victim MTA is never attributed.
    const std::string& raw_peer_host =
        !ctx->received_chain.injection_rdns.empty()
            ? ctx->received_chain.injection_rdns
            : ctx->received_chain.injection_helo;
    if (!ctx->is_bounce_ndr && dns != nullptr && !ctx->injection_ip.empty() && !raw_peer_host.empty()) {
        std::string helo = core::toLowerAscii(trimAscii(raw_peer_host));
        while (!helo.empty() && helo.back() == '.') {
            helo.pop_back();
        }
        const bool helo_canary_blocked =
            (ctx->opsec_mode == core::OpSecMode::Passive) &&
            core::detectCanaryDomain(helo, psl_, ctx->identity_strings).is_canary;
        if (isValidHostname(helo) && !helo_canary_blocked) {
            const std::string helo_reg_raw = psl_.registrableDomain(helo, true);
            const std::string helo_reg = !helo_reg_raw.empty() ? helo_reg_raw : helo;
            const bool is_recipient_helo =
                !ctx->recipient_reg.empty() &&
                (isExactOrSubdomainOf(helo, ctx->recipient_reg) ||
                 isExactOrSubdomainOf(helo_reg, ctx->recipient_reg));
            if (!helo_reg.empty() &&
                !is_recipient_helo &&
                !policy_engine_.isBenignDomain(helo) &&
                !policy_engine_.isBenignDomain(helo_reg) &&
                !policy_engine_.isFreemailDomain(helo) &&
                !policy_engine_.isFreemailDomain(helo_reg) &&
                ctx->saas_domains.count(helo) == 0U &&
                ctx->saas_domains.count(helo_reg) == 0U &&
                policy_engine_.findVerifiedOperator({}, helo_reg, 0U) == nullptr) {
                ++ctx->stage1_remaining;
                dns_in_flight_.fetch_add(1, std::memory_order_relaxed);
                dns->resolve(
                    helo,
                    core::DnsRecordType::A,
                    ctx->opsec_mode,
                    [this, ctx, alive, helo_reg, finishStage1Op](core::DnsResponse resp) mutable {
                        if (!alive->load(std::memory_order_acquire)) {
                            return;
                        }
                        dns_in_flight_.fetch_sub(1, std::memory_order_relaxed);
                        auto apply = [this, ctx, alive, helo_reg, resp = std::move(resp),
                                      finishStage1Op]() mutable {
                            if (!alive->load(std::memory_order_acquire) ||
                                ctx->completed.load(std::memory_order_acquire)) {
                                return;
                            }
                            if (shutting_down_.load(std::memory_order_acquire)) {
                                if (!ctx->completed.exchange(true, std::memory_order_acq_rel)) {
                                    completeMessageWork(ctx->sha256);
                                }
                                return;
                            }
                            bool fcrdns_match = false;
                            if (resp.status == core::DnsStatus::Ok) {
                                for (const auto& rec : resp.records) {
                                    if (rec.type != core::DnsRecordType::A) {
                                        continue;
                                    }
                                    const std::string ip = std::string(trimAscii(rec.value));
                                    if (!ip.empty() && sameIpAddress(ip, ctx->injection_ip)) {
                                        fcrdns_match = true;
                                        break;
                                    }
                                }
                            }
                            if (fcrdns_match) {
                                ctx->fcrdns_helo_domain = helo_reg;
                                ++ctx->stage1_remaining;
                                resolveDomainRegistrationOnReactor(
                                    helo_reg,
                                    ctx->opsec_mode,
                                    [this, ctx, alive, helo_reg, finishStage1Op](core::WhodisResult wres) mutable {
                                        if (!alive->load(std::memory_order_acquire) ||
                                            ctx->completed.load(std::memory_order_acquire)) {
                                            return;
                                        }
                                        if (shutting_down_.load(std::memory_order_acquire)) {
                                            if (!ctx->completed.exchange(true, std::memory_order_acq_rel)) {
                                                completeMessageWork(ctx->sha256);
                                            }
                                            return;
                                        }
                                        ctx->domain_whodis[helo_reg] = std::move(wres);
                                        finishStage1Op();
                                    });
                            }
                            finishStage1Op();
                        };
                        if (reactor_.isReactorThread()) {
                            apply();
                        } else {
                            reactor_.post(std::move(apply));
                        }
                    });
            }
        }
    }

    // 4. Opt-in RedirectUnroller strictly in OpSecMode::Active (NEVER in Passive mode)
    if (ctx->opsec_mode == core::OpSecMode::Active && unroller_ != nullptr) {
        for (const auto& url : ctx->unroll_urls) {
            ++ctx->stage1_remaining;
            unroller_->unroll(
                url,
                core::OpSecMode::Active,
                ctx->identities,
                [this, ctx, alive, finishStage1Op](dispatch::UnrollResult ures) mutable {
                    if (!alive->load(std::memory_order_acquire)) {
                        return;
                    }
                    auto apply = [ctx, ures = std::move(ures), finishStage1Op]() mutable {
                        if (ures.status == dispatch::UnrollStatus::Completed && !ures.final_url.empty()) {
                            ctx->unrolled_final_urls.push_back(std::move(ures.final_url));
                        }
                        finishStage1Op();
                    };
                    if (reactor_.isReactorThread()) {
                        apply();
                    } else {
                        reactor_.post(std::move(apply));
                    }
                });
        }
    }

    // Release setup guard.
    finishStage1Op();
}

void EngineFacade::startPhaseBStage2MxOnReactor(std::shared_ptr<MessageWorkContext> ctx) {
    if (shutting_down_.load(std::memory_order_acquire)) {
        if (!ctx->completed.exchange(true, std::memory_order_acq_rel)) {
            completeMessageWork(ctx->sha256);
        }
        return;
    }

    // Collect unique email domains of all candidate abuse contacts for Gate 5 MX validation.
    std::unordered_set<std::string> mx_domains;
    auto collectEmail = [&](std::string_view email) {
        const std::string dom = extractEmailDomain(policy_engine_.canonicalAbuseEmail(email));
        if (!dom.empty()) {
            mx_domains.insert(dom);
        }
    };
    auto collectWhodis = [&](const core::WhodisResult& wr, std::string_view resource_host) {
        if (wr.ok) {
            for (const auto& ent : wr.entities) {
                for (const auto& em : ent.emails) {
                    collectEmail(em);
                    if (const auto* op_em = policy_engine_.findVerifiedOperator({}, extractEmailDomain(em), 0U);
                        op_em != nullptr && !op_em->abuse_email.empty()) {
                        collectEmail(op_em->abuse_email);
                    }
                }
            }
            for (const auto& em : wr.abuse_emails) {
                collectEmail(em);
                if (const auto* op_em = policy_engine_.findVerifiedOperator({}, extractEmailDomain(em), 0U);
                    op_em != nullptr && !op_em->abuse_email.empty()) {
                    collectEmail(op_em->abuse_email);
                }
            }
            if (const auto* op = policy_engine_.findVerifiedOperator({}, resource_host, wr.asn);
                op != nullptr && !op->abuse_email.empty()) {
                collectEmail(op->abuse_email);
            } else if (const auto* op_by_name = policy_engine_.findVerifiedOperatorByOrgName(wr.org_name);
                       op_by_name != nullptr && !op_by_name->abuse_email.empty()) {
                collectEmail(op_by_name->abuse_email);
            }
            if (!wr.registrar_name.empty()) {
                if (const auto* op_reg = policy_engine_.findVerifiedOperatorByOrgName(wr.registrar_name);
                    op_reg != nullptr && !op_reg->abuse_email.empty()) {
                    collectEmail(op_reg->abuse_email);
                }
            }
        }
    };

    if (ctx->ip_whodis.has_value()) {
        collectWhodis(*ctx->ip_whodis, {});
    }
    for (const auto& [host_ip, wr] : ctx->hosting_ip_whodis) {
        (void)host_ip;
        collectWhodis(wr, {});
    }
    for (const auto& [dom, wr] : ctx->domain_whodis) {
        collectWhodis(wr, dom);
    }
    for (const auto& em : ctx->parsed.esp_matches) {
        collectEmail(em.abuse_email);
    }
    if (!ctx->is_bounce_ndr &&
        (isExchangeOnlineOutboundHost(ctx->received_chain.injection_rdns) ||
         isExchangeOnlineOutboundHost(ctx->received_chain.injection_helo))) {
        collectEmail("junk@office365.microsoft.com");
        if (isMicrosoftConsumerDomain(ctx->parsed.from_domain)) {
            collectEmail("abuse@outlook.com");
        }
    }
    for (const auto& sm : ctx->parsed.saas_matches) {
        collectEmail(sm.abuse_email);
    }
    if (!ctx->is_bounce_ndr) {
        for (const auto& db_email : ctx->parsed.dropbox_emails) {
            const std::string db_dom = extractEmailDomain(db_email);
            if (!db_dom.empty() && policy_engine_.isFreemailDomain(db_dom)) {
                if (const auto* op = policy_engine_.findVerifiedOperator({}, db_dom, 0U);
                    op != nullptr && !op->abuse_email.empty()) {
                    collectEmail(op->abuse_email);
                }
            }
        }
    }

    if (mx_domains.empty() || activeDns() == nullptr) {
        submitPhaseC(std::move(ctx));
        return;
    }

    ctx->stage2_remaining = 1;
    auto finishMxOp = [this, ctx]() {
        if (--ctx->stage2_remaining == 0) {
            submitPhaseC(ctx);
        }
    };

    for (const auto& dom : mx_domains) {
        ++ctx->stage2_remaining;
        resolveContactMxOnReactor(
            dom,
            ctx->opsec_mode,
            [ctx, dom, finishMxOp](forensics::MxValidationInfo info) mutable {
                ctx->mx_results[dom] = std::move(info);
                finishMxOp();
            });
    }
    finishMxOp();
}

void EngineFacade::resolveIpRegistrationOnReactor(
    const std::string& ip,
    core::OpSecMode mode,
    std::function<void(core::WhodisResult)> cb,
    bool exact_ip_only) {
    if (!exact_ip_only) {
        metric_total_ip_lookups_.fetch_add(1, std::memory_order_relaxed);
    }

    // 1. Check authoritative RIR CidrTrie LPM first (zero Whodis calls on hit!)
    if (cidr_trie_ != nullptr) {
        if (const auto hit = cidr_trie_->lookup(ip); hit.has_value()) {
            metric_cidr_cache_hits_.fetch_add(1, std::memory_order_relaxed);
            if (cb) {
                cb(whodisResultFromCidrEntry(ip, *hit));
            }
            return;
        }
    }

    if (activeWhodis() == nullptr) {
        core::WhodisResult err;
        err.target = ip;
        err.ok = false;
        err.error = "whodis client unavailable";
        if (cb) {
            cb(std::move(err));
        }
        return;
    }

    // 2. Singleflight deduplication by /24 (IPv4) / /48 (IPv6) or exact IP
    const std::string sf_key = exact_ip_only ? ("exact:" + core::toLowerAscii(ip)) : computeIpSubnetKey(ip);
    auto it = inflight_ip_sf_.find(sf_key);
    if (it != inflight_ip_sf_.end()) {
        it->second.push_back(IpSingleflightWaiter{ip, std::move(cb)});
        return;
    }

    inflight_ip_sf_[sf_key].push_back(IpSingleflightWaiter{ip, std::move(cb)});
    whodis_ip_batch_queue_.push_back(QueuedWhodisIp{ip, sf_key, mode});

    if (whodis_ip_batch_queue_.size() >= kWhodisMicroBatchSize) {
        flushWhodisIpBatchOnReactor();
    } else {
        scheduleWhodisIpFlushOnReactor();
    }
}

void EngineFacade::scheduleWhodisIpFlushOnReactor() {
    if (whodis_ip_flush_timer_ != 0) {
        return;
    }
    auto alive = alive_flag_;
    whodis_ip_flush_timer_ = reactor_.callAfter(kWhodisMicroBatchDelay, [this, alive]() {
        if (!alive->load(std::memory_order_acquire) || shutting_down_.load(std::memory_order_acquire)) {
            return;
        }
        whodis_ip_flush_timer_ = 0;
        flushWhodisIpBatchOnReactor();
    });
}

void EngineFacade::flushWhodisIpBatchOnReactor() {
    if (whodis_ip_flush_timer_ != 0) {
        reactor_.cancelTimer(whodis_ip_flush_timer_);
        whodis_ip_flush_timer_ = 0;
    }
    core::IWhodisClient* whodis = activeWhodis();
    while (!whodis_ip_batch_queue_.empty()) {
        const std::size_t take = std::min<std::size_t>(kWhodisMicroBatchSize, whodis_ip_batch_queue_.size());
        std::vector<QueuedWhodisIp> batch(
            std::make_move_iterator(whodis_ip_batch_queue_.begin()),
            std::make_move_iterator(whodis_ip_batch_queue_.begin() + static_cast<std::ptrdiff_t>(take)));
        whodis_ip_batch_queue_.erase(
            whodis_ip_batch_queue_.begin(),
            whodis_ip_batch_queue_.begin() + static_cast<std::ptrdiff_t>(take));

        if (whodis == nullptr) {
            for (const auto& q : batch) {
                auto wit = inflight_ip_sf_.find(q.sf_key);
                if (wit == inflight_ip_sf_.end()) continue;
                auto waiters = std::move(wit->second);
                inflight_ip_sf_.erase(wit);
                for (auto& w : waiters) {
                    core::WhodisResult err;
                    err.target = w.ip;
                    err.ok = false;
                    err.error = "whodis unavailable";
                    if (w.cb) w.cb(std::move(err));
                }
            }
            continue;
        }

        std::vector<std::string> targets;
        targets.reserve(batch.size());
        core::OpSecMode mode = core::OpSecMode::Passive;
        for (const auto& q : batch) {
            targets.push_back(q.ip);
            if (q.mode == core::OpSecMode::Active) {
                mode = core::OpSecMode::Active;
            }
        }

        metric_whodis_batches_sent_.fetch_add(1, std::memory_order_relaxed);
        metric_whodis_targets_queried_.fetch_add(targets.size(), std::memory_order_relaxed);

        auto alive = alive_flag_;
        (void)whodis->lookupRegistration(
            std::move(targets),
            mode,
            [this, alive, batch = std::move(batch)](std::vector<core::WhodisResult> results) mutable {
                if (!alive->load(std::memory_order_acquire)) {
                    return;
                }
                auto deliver = [this, alive, batch = std::move(batch),
                                results = std::move(results)]() mutable {
                    if (!alive->load(std::memory_order_acquire) || shutting_down_.load(std::memory_order_acquire)) {
                        return;
                    }
                    for (std::size_t i = 0; i < batch.size(); ++i) {
                        const auto& q = batch[i];
                        core::WhodisResult res;
                        if (i < results.size()) {
                            res = std::move(results[i]);
                        } else {
                            res.target = q.ip;
                            res.ok = false;
                            res.error = "missing whodis result";
                        }

                        if (res.ok && !res.cidr.empty() && cidr_trie_ != nullptr) {
                            (void)cidr_trie_->insertWhodisResult(res, q.ip);
                        }

                        auto wit = inflight_ip_sf_.find(q.sf_key);
                        if (wit == inflight_ip_sf_.end()) {
                            continue;
                        }
                        auto waiters = std::move(wit->second);
                        inflight_ip_sf_.erase(wit);

                        for (auto& w : waiters) {
                            if (w.ip == q.ip) {
                                if (w.cb) {
                                    w.cb(res);
                                }
                                continue;
                            }
                            // Subsequent snowshoe IPs waiting on the same /24 check CidrTrie first!
                            if (cidr_trie_ != nullptr) {
                                if (const auto hit = cidr_trie_->lookup(w.ip); hit.has_value()) {
                                    metric_cidr_cache_hits_.fetch_add(1, std::memory_order_relaxed);
                                    if (w.cb) {
                                        w.cb(whodisResultFromCidrEntry(w.ip, *hit));
                                    }
                                    continue;
                                }
                            }
                            if (!res.ok) {
                                core::WhodisResult fail = res;
                                fail.target = w.ip;
                                if (w.cb) {
                                    w.cb(std::move(fail));
                                }
                            } else {
                                // Authoritative prefix did not cover other IP (e.g. narrower SWIP):
                                // issue exact-IP lookup so we never misattribute across customers.
                                resolveIpRegistrationOnReactor(w.ip, q.mode, std::move(w.cb), true);
                            }
                        }
                    }
                };
                if (reactor_.isReactorThread()) {
                    deliver();
                } else {
                    reactor_.post(std::move(deliver));
                }
            });
    }
}

void EngineFacade::resolveDomainRegistrationOnReactor(
    const std::string& domain,
    core::OpSecMode mode,
    std::function<void(core::WhodisResult)> cb) {
    const std::string key = core::toLowerAscii(domain);
    if (const auto cit = domain_whodis_cache_.find(key); cit != domain_whodis_cache_.end()) {
        if (cb) {
            cb(cit->second);
        }
        return;
    }

    if (activeWhodis() == nullptr) {
        core::WhodisResult err;
        err.target = key;
        err.ok = false;
        err.error = "whodis client unavailable";
        if (cb) {
            cb(std::move(err));
        }
        return;
    }

    auto it = inflight_domain_sf_.find(key);
    if (it != inflight_domain_sf_.end()) {
        it->second.push_back(std::move(cb));
        return;
    }

    inflight_domain_sf_[key].push_back(std::move(cb));
    whodis_domain_batch_queue_.push_back(QueuedWhodisDomain{key, mode});

    if (whodis_domain_batch_queue_.size() >= kWhodisMicroBatchSize) {
        flushWhodisDomainBatchOnReactor();
    } else {
        scheduleWhodisDomainFlushOnReactor();
    }
}

void EngineFacade::scheduleWhodisDomainFlushOnReactor() {
    if (whodis_domain_flush_timer_ != 0) {
        return;
    }
    auto alive = alive_flag_;
    whodis_domain_flush_timer_ = reactor_.callAfter(kWhodisMicroBatchDelay, [this, alive]() {
        if (!alive->load(std::memory_order_acquire) || shutting_down_.load(std::memory_order_acquire)) {
            return;
        }
        whodis_domain_flush_timer_ = 0;
        flushWhodisDomainBatchOnReactor();
    });
}

void EngineFacade::flushWhodisDomainBatchOnReactor() {
    if (whodis_domain_flush_timer_ != 0) {
        reactor_.cancelTimer(whodis_domain_flush_timer_);
        whodis_domain_flush_timer_ = 0;
    }
    core::IWhodisClient* whodis = activeWhodis();
    while (!whodis_domain_batch_queue_.empty()) {
        const std::size_t take = std::min<std::size_t>(kWhodisMicroBatchSize, whodis_domain_batch_queue_.size());
        std::vector<QueuedWhodisDomain> batch(
            std::make_move_iterator(whodis_domain_batch_queue_.begin()),
            std::make_move_iterator(whodis_domain_batch_queue_.begin() + static_cast<std::ptrdiff_t>(take)));
        whodis_domain_batch_queue_.erase(
            whodis_domain_batch_queue_.begin(),
            whodis_domain_batch_queue_.begin() + static_cast<std::ptrdiff_t>(take));

        if (whodis == nullptr) {
            for (const auto& q : batch) {
                auto wit = inflight_domain_sf_.find(q.domain);
                if (wit == inflight_domain_sf_.end()) continue;
                auto waiters = std::move(wit->second);
                inflight_domain_sf_.erase(wit);
                for (auto& w : waiters) {
                    core::WhodisResult err;
                    err.target = q.domain;
                    err.ok = false;
                    err.error = "whodis unavailable";
                    if (w) w(err);
                }
            }
            continue;
        }

        std::vector<std::string> targets;
        targets.reserve(batch.size());
        core::OpSecMode mode = core::OpSecMode::Passive;
        for (const auto& q : batch) {
            targets.push_back(q.domain);
            if (q.mode == core::OpSecMode::Active) {
                mode = core::OpSecMode::Active;
            }
        }

        metric_whodis_batches_sent_.fetch_add(1, std::memory_order_relaxed);
        metric_whodis_targets_queried_.fetch_add(targets.size(), std::memory_order_relaxed);

        auto alive = alive_flag_;
        (void)whodis->lookupRegistration(
            std::move(targets),
            mode,
            [this, alive, batch = std::move(batch)](std::vector<core::WhodisResult> results) mutable {
                if (!alive->load(std::memory_order_acquire)) {
                    return;
                }
                auto deliver = [this, alive, batch = std::move(batch),
                                results = std::move(results)]() mutable {
                    if (!alive->load(std::memory_order_acquire) || shutting_down_.load(std::memory_order_acquire)) {
                        return;
                    }
                    for (std::size_t i = 0; i < batch.size(); ++i) {
                        const std::string& dom = batch[i].domain;
                        core::WhodisResult res;
                        if (i < results.size()) {
                            res = std::move(results[i]);
                        } else {
                            res.target = dom;
                            res.ok = false;
                            res.error = "missing whodis domain result";
                        }
                        if (res.ok) {
                            domain_whodis_cache_[dom] = res;
                        }
                        auto wit = inflight_domain_sf_.find(dom);
                        if (wit == inflight_domain_sf_.end()) {
                            continue;
                        }
                        auto waiters = std::move(wit->second);
                        inflight_domain_sf_.erase(wit);
                        for (auto& w : waiters) {
                            if (w) {
                                w(res);
                            }
                        }
                    }
                };
                if (reactor_.isReactorThread()) {
                    deliver();
                } else {
                    reactor_.post(std::move(deliver));
                }
            });
    }
}

void EngineFacade::resolveContactMxOnReactor(
    const std::string& domain,
    core::OpSecMode mode,
    std::function<void(forensics::MxValidationInfo)> cb) {
    const std::string key = core::toLowerAscii(domain);
    if (const auto cit = mx_cache_.find(key); cit != mx_cache_.end()) {
        if (cb) {
            cb(cit->second);
        }
        return;
    }

    core::IDnsResolver* dns = activeDns();
    if (dns == nullptr) {
        forensics::MxValidationInfo info;
        info.checked = false;
        if (cb) {
            cb(std::move(info));
        }
        return;
    }

    auto it = inflight_mx_sf_.find(key);
    if (it != inflight_mx_sf_.end()) {
        it->second.push_back(std::move(cb));
        return;
    }

    inflight_mx_sf_[key].push_back(std::move(cb));
    dns_in_flight_.fetch_add(1, std::memory_order_relaxed);
    auto alive = alive_flag_;

    // Curated abuse-desk domains explicitly listed in abuse_routing.json (e.g.
    // office365.microsoft.com) cannot be spammer tracking canaries and must not be
    // suppressed by Passive-mode Base32/digit subdomain heuristics.
    bool is_curated_contact_domain = false;
    for (const auto& op : policy_engine_.operators()) {
        if (!op.abuse_email.empty() && extractEmailDomain(op.abuse_email) == key) {
            is_curated_contact_domain = true;
            break;
        }
    }
    const core::OpSecMode mx_mode = is_curated_contact_domain ? core::OpSecMode::Active : mode;

    dns->resolve(
        key,
        core::DnsRecordType::MX,
        mx_mode,
        [this, alive, key, mx_mode](core::DnsResponse resp) mutable {
            if (!alive->load(std::memory_order_acquire)) {
                return;
            }
            dns_in_flight_.fetch_sub(1, std::memory_order_relaxed);
            auto handleMx = [this, alive, key, mx_mode, resp = std::move(resp)]() mutable {
                if (!alive->load(std::memory_order_acquire) || shutting_down_.load(std::memory_order_acquire)) {
                    return;
                }

                forensics::MxValidationInfo info;
                info.checked = true;
                info.status = resp.status;
                info.is_null_mx = net::DnsAresClient::isNullMx(resp);

                std::vector<core::DnsRecord> mx_recs = resp.records;
                std::sort(mx_recs.begin(), mx_recs.end(), [](const auto& a, const auto& b) {
                    return a.priority < b.priority;
                });
                for (const auto& rec : mx_recs) {
                    if (rec.type != core::DnsRecordType::MX) {
                        continue;
                    }
                    std::string host = core::toLowerAscii(trimAscii(rec.value));
                    while (!host.empty() && host.back() == '.') {
                        host.pop_back();
                    }
                    if (!host.empty()) {
                        info.mx_hosts.push_back(std::move(host));
                    }
                }

                auto finish = [this, key](forensics::MxValidationInfo final_info) {
                    mx_cache_[key] = final_info;
                    auto wit = inflight_mx_sf_.find(key);
                    if (wit == inflight_mx_sf_.end()) {
                        return;
                    }
                    auto waiters = std::move(wit->second);
                    inflight_mx_sf_.erase(wit);
                    for (auto& w : waiters) {
                        if (w) {
                            w(final_info);
                        }
                    }
                };

                core::IDnsResolver* cur_dns = activeDns();
                if (info.status == core::DnsStatus::Ok && !info.is_null_mx &&
                    !info.mx_hosts.empty() && cur_dns != nullptr) {
                    const std::string primary_mx = info.mx_hosts.front();
                    dns_in_flight_.fetch_add(1, std::memory_order_relaxed);
                    cur_dns->resolve(
                        primary_mx,
                        core::DnsRecordType::A,
                        mx_mode,
                        [this, alive, info = std::move(info), finish = std::move(finish)](
                            core::DnsResponse a_resp) mutable {
                            if (!alive->load(std::memory_order_acquire)) {
                                return;
                            }
                            dns_in_flight_.fetch_sub(1, std::memory_order_relaxed);
                            auto applyA = [alive, shutting = &shutting_down_,
                                           info = std::move(info),
                                           a_resp = std::move(a_resp),
                                           finish = std::move(finish)]() mutable {
                                if (!alive->load(std::memory_order_acquire) ||
                                    shutting->load(std::memory_order_acquire)) {
                                    return;
                                }
                                if (a_resp.status == core::DnsStatus::Ok) {
                                    for (const auto& r : a_resp.records) {
                                        if (r.type == core::DnsRecordType::A && !r.value.empty()) {
                                            info.mx_ips.push_back(r.value);
                                        }
                                    }
                                }
                                finish(std::move(info));
                            };
                            if (reactor_.isReactorThread()) {
                                applyA();
                            } else {
                                reactor_.post(std::move(applyA));
                            }
                        });
                    return;
                }

                finish(std::move(info));
            };

            if (reactor_.isReactorThread()) {
                handleMx();
            } else {
                reactor_.post(std::move(handleMx));
            }
        });
}

void EngineFacade::submitPhaseC(std::shared_ptr<MessageWorkContext> ctx) {
    if (shutting_down_.load(std::memory_order_acquire) || !thread_pool_) {
        if (!ctx->completed.exchange(true, std::memory_order_acq_rel)) {
            completeMessageWork(ctx->sha256);
        }
        return;
    }
    try {
        (void)thread_pool_->submit([this, ctx = std::move(ctx)]() mutable {
            runPhaseC(std::move(ctx));
        });
    } catch (const std::length_error&) {
        enqueuePhaseCRetry(std::move(ctx));
    } catch (...) {
        if (!ctx->completed.exchange(true, std::memory_order_acq_rel)) {
            completeMessageWork(ctx->sha256);
        }
    }
}

void EngineFacade::enqueuePhaseCRetry(std::shared_ptr<MessageWorkContext> ctx) {
    if (shutting_down_.load(std::memory_order_acquire)) {
        if (!ctx->completed.exchange(true, std::memory_order_acq_rel)) {
            completeMessageWork(ctx->sha256);
        }
        return;
    }

    bool queued = false;
    {
        std::lock_guard<std::mutex> lock(phase_c_retry_mu_);
        if (phase_c_retry_queue_.size() < max_phase_c_retry_queue_) {
            phase_c_retry_queue_.push_back(ctx);
            queued = true;
        }
    }

    if (!queued) {
        auto alive = alive_flag_;
        (void)reactor_.callAfter(std::chrono::milliseconds(25), [this, alive, ctx = std::move(ctx)]() mutable {
            if (!alive->load(std::memory_order_acquire) || shutting_down_.load(std::memory_order_acquire)) {
                if (!ctx->completed.exchange(true, std::memory_order_acq_rel)) {
                    completeMessageWork(ctx->sha256);
                }
                return;
            }
            submitPhaseC(std::move(ctx));
        });
        return;
    }
    schedulePhaseCRetryDrain();
}

void EngineFacade::schedulePhaseCRetryDrain() {
    std::lock_guard<std::mutex> lock(phase_c_retry_mu_);
    if (phase_c_retry_timer_ != 0 || phase_c_retry_queue_.empty()) {
        return;
    }
    auto alive = alive_flag_;
    phase_c_retry_timer_ = reactor_.callAfter(std::chrono::milliseconds(10), [this, alive]() {
        if (!alive->load(std::memory_order_acquire)) {
            return;
        }
        {
            std::lock_guard<std::mutex> lock(phase_c_retry_mu_);
            phase_c_retry_timer_ = 0;
        }
        drainPhaseCRetryQueue();
    });
}

void EngineFacade::drainPhaseCRetryQueue() {
    for (;;) {
        std::shared_ptr<MessageWorkContext> ctx;
        {
            std::lock_guard<std::mutex> lock(phase_c_retry_mu_);
            if (phase_c_retry_queue_.empty()) {
                return;
            }
            ctx = phase_c_retry_queue_.front();
        }

        if (shutting_down_.load(std::memory_order_acquire) || !thread_pool_) {
            {
                std::lock_guard<std::mutex> lock(phase_c_retry_mu_);
                if (!phase_c_retry_queue_.empty() && phase_c_retry_queue_.front() == ctx) {
                    phase_c_retry_queue_.pop_front();
                }
            }
            if (!ctx->completed.exchange(true, std::memory_order_acq_rel)) {
                completeMessageWork(ctx->sha256);
            }
            continue;
        }

        try {
            (void)thread_pool_->submit([this, ctx]() mutable {
                runPhaseC(std::move(ctx));
            });
            {
                std::lock_guard<std::mutex> lock(phase_c_retry_mu_);
                if (!phase_c_retry_queue_.empty() && phase_c_retry_queue_.front() == ctx) {
                    phase_c_retry_queue_.pop_front();
                }
            }
        } catch (const std::length_error&) {
            schedulePhaseCRetryDrain();
            return;
        } catch (...) {
            {
                std::lock_guard<std::mutex> lock(phase_c_retry_mu_);
                if (!phase_c_retry_queue_.empty() && phase_c_retry_queue_.front() == ctx) {
                    phase_c_retry_queue_.pop_front();
                }
            }
            if (!ctx->completed.exchange(true, std::memory_order_acq_rel)) {
                completeMessageWork(ctx->sha256);
            }
        }
    }
}

void EngineFacade::completePendingPhaseCRetries() noexcept {
    std::deque<std::shared_ptr<MessageWorkContext>> pending;
    net::NetReactor::TimerId timer_id = 0;
    {
        std::lock_guard<std::mutex> lock(phase_c_retry_mu_);
        pending.swap(phase_c_retry_queue_);
        timer_id = std::exchange(phase_c_retry_timer_, net::NetReactor::TimerId{0});
    }
    if (timer_id != 0) {
        reactor_.cancelTimer(timer_id);
    }
    for (const auto& ctx : pending) {
        if (ctx && !ctx->completed.exchange(true, std::memory_order_acq_rel)) {
            completeMessageWork(ctx->sha256);
        }
    }
}

void EngineFacade::runPhaseC(std::shared_ptr<MessageWorkContext> ctx) {
    if (shutting_down_.load(std::memory_order_acquire)) {
        if (!ctx->completed.exchange(true, std::memory_order_acq_rel)) {
            completeMessageWork(ctx->sha256);
        }
        return;
    }

    // 1. Assemble AuthSummary
    core::AuthSummary auth;
    auth.spf_verdict = ctx->spf_result.verdict;
    auth.spf_domain = ctx->spf_result.evaluated_domain;
    auth.spf_detail = ctx->spf_result.detail;
    auth.dkim_verdict = ctx->dkim_arc_verify.dkim_verdict;
    auth.dkim_sigs = ctx->dkim_arc_verify.dkim_sigs;
    auth.arc_verdict = ctx->dkim_arc_verify.arc_verdict;
    auth.arc_sets = ctx->dkim_arc_verify.arc_sets;
    auth.arc_trusted_forwarder = ctx->dkim_arc_verify.arc_trusted_forwarder;
    auth.dmarc_verdict = ctx->dmarc_result.verdict;
    auth.dmarc_policy = ctx->dmarc_result.policy;
    auth.dmarc_domain = ctx->dmarc_result.policy_domain;
    auth.dmarc_spf_aligned = ctx->dmarc_result.spf_aligned;
    auth.dmarc_dkim_aligned = ctx->dmarc_result.dkim_aligned;
    auth.union_signed_headers = ctx->dkim_arc_verify.union_signed_headers;

    // 2. Campaign clustering (Plane 3A)
    std::vector<std::string> verified_dkim_domains;
    for (const auto& sig : auth.dkim_sigs) {
        if (sig.verdict == core::AuthVerdict::Pass &&
            !sig.weak_algorithm && !sig.is_test_key && !sig.body_length_tampered &&
            !sig.domain_d.empty()) {
            verified_dkim_domains.push_back(sig.domain_d);
        }
    }

    std::vector<std::string> ns_hosts;
    for (const auto& [dom, wr] : ctx->domain_whodis) {
        (void)dom;
        if (wr.ok) {
            for (const auto& ns : wr.name_servers) {
                ns_hosts.push_back(ns);
            }
        }
    }

    const uint32_t origin_asn =
        (!ctx->is_bounce_ndr && ctx->ip_whodis.has_value() && ctx->ip_whodis->ok)
            ? ctx->ip_whodis->asn
            : 0U;

    const parser::ClusterInput cluster_input = parser::CampaignClusterer::buildInput(
        ctx->parsed,
        verified_dkim_domains,
        ns_hosts,
        ctx->is_bounce_ndr ? std::string{} : ctx->injection_ip,
        origin_asn);

    parser::ClusterAssignResult cluster_res;
    std::optional<core::CampaignSummary> canonical_campaign;
    std::vector<core::CampaignSummary> merged_campaigns;
    {
        std::lock_guard<std::mutex> lock(cluster_mu_);
        cluster_res = clusterer_.addMessage(cluster_input);
        canonical_campaign = clusterer_.getSummary(cluster_res.canonical_cluster_id);
        for (const auto& merged_id : cluster_res.merged_from_ids) {
            if (auto ms = clusterer_.getSummary(merged_id); ms.has_value()) {
                merged_campaigns.push_back(std::move(*ms));
            }
        }
    }

    // 3. Build CandidateTargetInputs
    const auto suppressions = snapshotSuppressionSet();
    auto lookupMxForEmail = [&](std::string_view email) -> forensics::MxValidationInfo {
        const std::string dom = extractEmailDomain(email);
        if (!dom.empty()) {
            if (const auto it = ctx->mx_results.find(dom); it != ctx->mx_results.end()) {
                return it->second;
            }
        }
        return {};
    };

    struct CandidateScope {
        std::vector<std::string> ips;
        std::vector<std::string> domains;
        std::vector<std::string> resources;
        std::string portal;
    };
    std::vector<forensics::CandidateTargetInput> candidates;
    std::vector<CandidateScope> candidate_scopes;

    // 3a. OriginNetwork candidate for Class A trusted injection IP
    //     For backscatter/NDR bounces, never emit outer OriginNetwork (innocent bouncing victim MTA).
    if (!ctx->is_bounce_ndr && !ctx->injection_ip.empty()) {
        forensics::CandidateTargetInput cand;
        cand.role = core::TargetRole::OriginNetwork;
        cand.attribution_source = forensics::AttributionSource::InjectionIp;
        cand.resource_value = ctx->injection_ip;
        cand.whodis = ctx->ip_whodis;
        if (ctx->ip_whodis.has_value() && ctx->ip_whodis->ok) {
            cand.resource_asn = ctx->ip_whodis->asn;
            cand.operator_name = ctx->ip_whodis->org_name;
        }
        const std::string probe_email = selectPrimaryAbuseEmail(
            cand.whodis, policy_engine_, {}, cand.resource_asn, {});
        cand.contact_mx = lookupMxForEmail(probe_email);
        cand.cooldown.suppressed_contacts_or_domains = suppressions;
        CandidateScope scope;
        scope.ips.push_back(ctx->injection_ip);
        candidates.push_back(std::move(cand));
        candidate_scopes.push_back(std::move(scope));
    }

    // 3b. EspOperator / CompromisedHost candidates
    //     For backscatter/NDR bounces, never emit outer EspOperator (innocent bouncing victim MTA).
    const forensics::VerifiedOperatorEntry* ip_verified_op =
        (ctx->ip_whodis.has_value() && ctx->ip_whodis->ok)
            ? resolveVerifiedOperatorFromWhodis(policy_engine_, *ctx->ip_whodis)
            : nullptr;
    if (!ctx->is_bounce_ndr) {
        std::vector<core::EspMatch> effective_esp_matches = ctx->parsed.esp_matches;
        const bool has_m365_match = std::any_of(
            effective_esp_matches.begin(), effective_esp_matches.end(),
            [](const core::EspMatch& em) { return em.provider_id == "m365"; });
        if (!has_m365_match && ip_verified_op != nullptr &&
            (isExchangeOnlineOutboundHost(ctx->received_chain.injection_rdns) ||
             isExchangeOnlineOutboundHost(ctx->received_chain.injection_helo))) {
            const bool is_consumer = isMicrosoftConsumerDomain(ctx->parsed.from_domain);
            const std::string_view contact =
                is_consumer ? std::string_view("abuse@outlook.com")
                            : std::string_view("junk@office365.microsoft.com");
            if (const auto* o365_op = policy_engine_.findVerifiedContact(contact);
                o365_op != nullptr &&
                policy_engine_.isNetworkCorroborated(o365_op, ip_verified_op, origin_asn)) {
                core::EspMatch synth;
                synth.provider_id = "m365";
                synth.provider_name = is_consumer
                    ? "Microsoft Outlook Consumer"
                    : "Microsoft 365 / Exchange Online";
                synth.abuse_email = std::string(contact);
                synth.webform_url = o365_op->webform_url;
                effective_esp_matches.push_back(std::move(synth));
            }
        }

        for (const auto& em : effective_esp_matches) {
            forensics::CandidateTargetInput cand;
            CandidateScope scope;
            if (!ctx->injection_ip.empty()) {
                scope.ips.push_back(ctx->injection_ip);
            }
            if (em.is_compromised_host) {
                cand.role = core::TargetRole::CompromisedHost;
                cand.attribution_source = forensics::AttributionSource::CompromisedHostMarker;
                cand.is_compromised_host = true;
                cand.resource_value = !ctx->injection_ip.empty() ? ctx->injection_ip : em.provider_id;
                cand.whodis = ctx->ip_whodis;
                if (ctx->ip_whodis.has_value() && ctx->ip_whodis->ok) {
                    cand.resource_asn = ctx->ip_whodis->asn;
                }
            } else {
                cand.role = core::TargetRole::EspOperator;
                cand.attribution_source = forensics::AttributionSource::EspHeaderOrFeedbackId;
                cand.resource_value = em.provider_id;
                if (!em.tenant_id.empty()) {
                    scope.resources.push_back(em.provider_id + ":" + em.tenant_id);
                }
                // Class A ESP corroboration: when the trusted injection IP's Whodis resolves to the
                // same operator or parent network ASN as the ESP match (e.g. Microsoft AS8075 + m365
                // or Outlook Consumer, AWS AS16509 + Amazon SES, Google IP + google_workspace),
                // corroborate via ASN/domain so Gate 3 promotes the verified ESP tenant to Class B
                // even if spammer SPF/DKIM fails — without ever promoting spoofed X-headers from an
                // unrelated IP!
                const std::string esp_contact = !em.abuse_email.empty()
                    ? policy_engine_.canonicalAbuseEmail(em.abuse_email)
                    : em.webform_url;
                const forensics::VerifiedOperatorEntry* esp_op =
                    policy_engine_.findVerifiedContact(esp_contact);
                if (esp_op == nullptr) {
                    esp_op = policy_engine_.findVerifiedOperator(esp_contact, em.provider_id, 0U);
                }
                if (esp_op != nullptr && ip_verified_op != nullptr &&
                    policy_engine_.isNetworkCorroborated(esp_op, ip_verified_op, origin_asn)) {
                    cand.provider_network_verified = true;
                    cand.resource_asn = !ip_verified_op->asns.empty()
                        ? ip_verified_op->asns.front()
                        : ctx->ip_whodis->asn;
                    if (policy_engine_.findVerifiedOperator({}, cand.resource_value, 0U) == nullptr) {
                        if (!esp_op->domains.empty()) {
                            cand.resource_value = esp_op->domains.front();
                        } else if (!ip_verified_op->domains.empty()) {
                            cand.resource_value = ip_verified_op->domains.front();
                        }
                    }
                }
            }
            cand.operator_name = em.provider_name;
            if (!em.tenant_id.empty()) {
                cand.operator_name += " (Acct " + em.tenant_id + ")";
            }
            cand.fallback_contact = em.abuse_email;
            cand.webform_url = em.webform_url;
            if (em.abuse_email.empty() && !em.webform_url.empty()) {
                cand.preferred_contact_kind = core::ContactKind::WebformDossier;
            }
            const std::string probe_email = selectPrimaryAbuseEmail(
                cand.whodis, policy_engine_, cand.resource_value, cand.resource_asn, em.abuse_email);
            cand.contact_mx = lookupMxForEmail(probe_email);
            cand.cooldown.suppressed_contacts_or_domains = suppressions;
            candidates.push_back(std::move(cand));
            candidate_scopes.push_back(std::move(scope));
        }
    }

    // Detect spoofed From: domain when DMARC failed, or when SPF Fail/SoftFail
    // applies to the From: domain itself (never due to an unrelated Return-Path/HELO).
    const std::string from_dom_low = core::toLowerAscii(ctx->parsed.from_domain);
    const std::string from_dom_reg_raw =
        !from_dom_low.empty() ? psl_.registrableDomain(from_dom_low, true) : std::string{};
    const std::string from_dom_reg = !from_dom_reg_raw.empty() ? from_dom_reg_raw : from_dom_low;
    std::string spf_dom_low = core::toLowerAscii(trimAscii(auth.spf_domain));
    while (!spf_dom_low.empty() && spf_dom_low.back() == '.') {
        spf_dom_low.pop_back();
    }
    const std::string spf_reg_raw =
        !spf_dom_low.empty() ? psl_.registrableDomain(spf_dom_low, true) : std::string{};
    const std::string spf_reg = !spf_reg_raw.empty() ? spf_reg_raw : spf_dom_low;
    const bool dmarc_passed =
        !ctx->parsed.has_duplicate_or_multi_from &&
        auth.dmarc_verdict == core::AuthVerdict::Pass &&
        (auth.dmarc_spf_aligned || auth.dmarc_dkim_aligned);
    const bool spf_failed_for_from =
        (auth.spf_verdict == core::AuthVerdict::Fail ||
         auth.spf_verdict == core::AuthVerdict::SoftFail) &&
        !auth.spf_domain.empty() &&
        !spf_reg.empty() &&
        spf_reg == from_dom_reg;
    const bool from_spoofed =
        !from_dom_reg.empty() &&
        !dmarc_passed &&
        !policy_engine_.isFreemailDomain(from_dom_low) &&
        (auth.dmarc_verdict == core::AuthVerdict::Fail || spf_failed_for_from);

    auto isSpoofedFromHost = [&](std::string_view host) -> bool {
        if (!from_spoofed) {
            return false;
        }
        const std::string h_low = core::toLowerAscii(host);
        const std::string h_reg_raw = psl_.registrableDomain(h_low, true);
        const std::string h_reg = !h_reg_raw.empty() ? h_reg_raw : h_low;
        return !h_reg.empty() && h_reg == from_dom_reg;
    };

    // Order hosting_ip_domains deterministically by ctx->payload_hosts order so
    // HostingProvider and OriginNetwork labels never vary with async DNS completion order.
    std::unordered_map<std::string, std::size_t> payload_host_rank;
    payload_host_rank.reserve(ctx->payload_hosts.size());
    for (std::size_t i = 0; i < ctx->payload_hosts.size(); ++i) {
        payload_host_rank.emplace(ctx->payload_hosts[i], i);
    }
    auto rankPayloadHost = [&](const std::string& host) -> std::size_t {
        if (const auto it = payload_host_rank.find(host); it != payload_host_rank.end()) {
            return it->second;
        }
        return ctx->payload_hosts.size();
    };
    for (auto& [ip, doms] : ctx->hosting_ip_domains) {
        (void)ip;
        std::sort(doms.begin(), doms.end(), [&](const std::string& a, const std::string& b) {
            const std::size_t ra = rankPayloadHost(a);
            const std::size_t rb = rankPayloadHost(b);
            return (ra != rb) ? (ra < rb) : (a < b);
        });
    }
    auto collectOrderedNonSpoofedDomains = [&](const std::string& ip) -> std::vector<std::string> {
        std::vector<std::string> out_domains;
        if (const auto dit = ctx->hosting_ip_domains.find(ip); dit != ctx->hosting_ip_domains.end()) {
            out_domains.reserve(dit->second.size());
            for (const auto& h : dit->second) {
                if (!isSpoofedFromHost(h)) {
                    out_domains.push_back(h);
                }
            }
        }
        return out_domains;
    };
    std::vector<std::string> ordered_hosting_ips = ctx->hosting_ip_order;
    std::sort(
        ordered_hosting_ips.begin(),
        ordered_hosting_ips.end(),
        [&](const std::string& a, const std::string& b) {
            auto ipRank = [&](const std::string& ip) -> std::size_t {
                if (const auto dit = ctx->hosting_ip_domains.find(ip);
                    dit != ctx->hosting_ip_domains.end() && !dit->second.empty()) {
                    return rankPayloadHost(dit->second.front());
                }
                return ctx->payload_hosts.size();
            };
            const std::size_t ra = ipRank(a);
            const std::size_t rb = ipRank(b);
            return (ra != rb) ? (ra < rb) : (a < b);
        });

    // 3c. HostingProvider / CdnOperator candidates for distinct resolved website hosting IPs
    for (const auto& host_ip : ordered_hosting_ips) {
        const std::vector<std::string> non_spoofed_domains = collectOrderedNonSpoofedDomains(host_ip);
        if (non_spoofed_domains.empty()) {
            continue;
        }
        // Skip well-known registrar parking / redirect clusters (e.g. GoDaddy AWS Global
        // Accelerator parking, Porkbun parking, Namecheap/Sedo parking); domain-level abuse
        // routes to the Registrar without filing false hosting-provider reports.
        if (policy_engine_.isRegistrarParkingIp(host_ip)) {
            continue;
        }

        forensics::CandidateTargetInput cand;
        cand.role = core::TargetRole::HostingProvider;
        cand.attribution_source = forensics::AttributionSource::PayloadUrlDomain;
        cand.resource_value = host_ip;
        std::string org_name;
        if (const auto wit = ctx->hosting_ip_whodis.find(host_ip); wit != ctx->hosting_ip_whodis.end()) {
            cand.whodis = wit->second;
            if (wit->second.ok) {
                cand.resource_asn = wit->second.asn;
                org_name = wit->second.org_name;
                if (const auto* op_by_name = policy_engine_.findVerifiedOperatorByOrgName(wit->second.org_name);
                    op_by_name != nullptr && !op_by_name->abuse_email.empty()) {
                    cand.fallback_contact = op_by_name->abuse_email;
                }
            }
        }
        if (org_name.empty()) {
            if (const auto* op = policy_engine_.findVerifiedOperator({}, {}, cand.resource_asn);
                op != nullptr && !op->name.empty()) {
                org_name = op->name;
            } else {
                org_name = "Hosting Provider";
            }
        }
        const std::string probe_email = selectPrimaryAbuseEmail(
            cand.whodis, policy_engine_, {}, cand.resource_asn, cand.fallback_contact);
        const bool is_cdn_host = policy_engine_.isCdnOperator(
            probe_email, {}, cand.resource_asn, org_name);
        if (is_cdn_host) {
            cand.role = core::TargetRole::CdnOperator;
            cand.is_cdn_cloaked = true;
            if (const auto* cdn_op = policy_engine_.findVerifiedOperator(probe_email, {}, cand.resource_asn);
                cdn_op != nullptr && cdn_op->webform_only && !cdn_op->webform_url.empty()) {
                cand.preferred_contact_kind = core::ContactKind::WebformDossier;
                cand.webform_url = cdn_op->webform_url;
            }
            cand.operator_name = org_name + " (CDN " + non_spoofed_domains.front() + " @ " + host_ip + ")";
        } else {
            cand.operator_name = org_name + " (Hosts " + non_spoofed_domains.front() + " @ " + host_ip + ")";
        }
        cand.contact_mx = lookupMxForEmail(probe_email);
        cand.cooldown.suppressed_contacts_or_domains = suppressions;
        CandidateScope scope;
        scope.ips.push_back(host_ip);
        scope.domains = non_spoofed_domains;
        candidates.push_back(std::move(cand));
        candidate_scopes.push_back(std::move(scope));
    }

    // 3d. Registrar candidates for non-benign payload domains and Forward-Confirmed HELO domain
    std::vector<std::string> registrar_domains = ctx->payload_domains;
    if (!ctx->fcrdns_helo_domain.empty() &&
        std::find(registrar_domains.begin(), registrar_domains.end(), ctx->fcrdns_helo_domain) ==
            registrar_domains.end()) {
        registrar_domains.push_back(ctx->fcrdns_helo_domain);
    }
    for (const auto& dom : registrar_domains) {
        forensics::CandidateTargetInput cand;
        cand.role = core::TargetRole::Registrar;
        cand.attribution_source = forensics::AttributionSource::PayloadUrlDomain;
        cand.resource_value = dom;
        if (const auto it = ctx->domain_whodis.find(dom); it != ctx->domain_whodis.end()) {
            cand.whodis = it->second;
            if (it->second.ok && !it->second.registrar_name.empty()) {
                cand.operator_name = it->second.registrar_name + " (" + dom + ")";
            } else {
                cand.operator_name = dom;
            }
        }
        const std::string probe_email = selectPrimaryAbuseEmail(
            cand.whodis, policy_engine_, dom, 0U, {});
        cand.contact_mx = lookupMxForEmail(probe_email);
        cand.cooldown.suppressed_contacts_or_domains = suppressions;
        CandidateScope scope;
        scope.domains.push_back(dom);
        candidates.push_back(std::move(cand));
        candidate_scopes.push_back(std::move(scope));
    }

    // 3d. SaasBackend candidates
    for (const auto& sm : ctx->parsed.saas_matches) {
        forensics::CandidateTargetInput cand;
        cand.role = sm.kind == "shortener" ? core::TargetRole::UrlShortener : core::TargetRole::SaasBackend;
        cand.attribution_source = forensics::AttributionSource::SaasResource;
        cand.resource_value = sm.url;
        std::string display_name = sm.provider_id;
        if (const auto* op = policy_engine_.findVerifiedOperator(sm.abuse_email.empty() ? sm.webform_url : sm.abuse_email, sm.provider_id, 0U);
            op != nullptr && !op->name.empty()) {
            display_name = op->name;
        } else if (!display_name.empty() && display_name[0] >= 'a' && display_name[0] <= 'z') {
            display_name[0] = static_cast<char>(display_name[0] - 'a' + 'A');
        }
        const std::string short_res = formatShortResource(sm.url);
        cand.operator_name = short_res.empty() ? display_name : (display_name + " (" + short_res + ")");
        cand.fallback_contact = sm.abuse_email;
        cand.webform_url = sm.webform_url;
        if (sm.abuse_email.empty() && !sm.webform_url.empty()) {
            cand.preferred_contact_kind = core::ContactKind::WebformDossier;
        }
        const std::string probe_email = selectPrimaryAbuseEmail(
            std::nullopt, policy_engine_, sm.provider_id, 0U, sm.abuse_email);
        cand.contact_mx = lookupMxForEmail(probe_email);
        cand.cooldown.suppressed_contacts_or_domains = suppressions;
        CandidateScope scope;
        scope.portal = sm.webform_url;
        if (!sm.url.empty()) {
            scope.resources.push_back(sm.url);
            const std::string url_host = extractHostFromUrl(sm.url);
            if (!url_host.empty()) {
                scope.domains.push_back(url_host);
            }
        }
        candidates.push_back(std::move(cand));
        candidate_scopes.push_back(std::move(scope));
    }

    // 3e. Scam drop-box SaasBackend candidates (e.g. 419 advance-fee scams directing replies to
    //     a verified freemail account like Gmail/Yahoo/Proton/iCloud)
    if (!ctx->is_bounce_ndr) {
        for (const auto& db_email : ctx->parsed.dropbox_emails) {
            const std::string db_dom = extractEmailDomain(db_email);
            if (db_dom.empty() || !policy_engine_.isFreemailDomain(db_dom)) {
                continue;
            }
            const auto* op = policy_engine_.findVerifiedOperator({}, db_dom, 0U);
            if (op == nullptr || op->abuse_email.empty()) {
                continue;
            }
            forensics::CandidateTargetInput cand;
            cand.role = core::TargetRole::SaasBackend;
            cand.attribution_source = forensics::AttributionSource::SaasResource;
            cand.resource_value = db_email;
            cand.operator_name = op->name + " (Drop-box: " + db_email + ")";
            cand.fallback_contact = op->abuse_email;
            cand.webform_url = op->webform_url;
            cand.contact_mx = lookupMxForEmail(op->abuse_email);
            cand.cooldown.suppressed_contacts_or_domains = suppressions;
            CandidateScope scope;
            scope.resources.push_back(db_email);
            candidates.push_back(std::move(cand));
            candidate_scopes.push_back(std::move(scope));
        }
    }

    // 4. Evaluate all candidates through 10-point TargetPolicyEngine
    std::optional<core::ProfileRecord> active_smtp;
    {
        const int64_t active_pid = active_smtp_profile_id_.load(std::memory_order_acquire);
        if (active_pid > 0) {
            if (auto prof = store_.getProfile(active_pid);
                prof.has_value() && prof->kind == core::ProfileKind::Smtp) {
                active_smtp = std::move(prof);
            }
        }
        if (!active_smtp.has_value()) {
            const auto smtp_profiles = store_.listProfiles(core::ProfileKind::Smtp);
            if (!smtp_profiles.empty()) {
                active_smtp = smtp_profiles.front();
            }
        }
    }

    forensics::PolicyEvaluationInput policy_in;
    policy_in.message = &ctx->parsed;
    policy_in.received_chain = ctx->received_chain;
    if (ctx->is_bounce_ndr) {
        // On a backscatter/NDR bounce, preserve has_trusted_boundary and injection_ip while
        // clearing forwarder_detected so SRS0=/forwarder headers on an innocent bouncing
        // forwarder do not hold valid embedded SaaS/website spam payloads.
        policy_in.received_chain.forwarder_detected = false;
    }
    policy_in.auth = auth;
    policy_in.ingest_origin_trust = ctx->trust;
    policy_in.evaluation_time_utc = effectiveNowUtc();
    // Mixed-script URLs and parser warnings are useful for review but cannot
    // authorize registrar complaints for this message's other domains.
    policy_in.mailhosts = ctx->mailhosts;
    policy_in.user_identities = ctx->identities;
    if (!ctx->recipient_reg.empty()) {
        bool recipient_covered = false;
        auto identMatchesRecipient = [&](std::string_view raw_ident) -> bool {
            std::string dom = extractEmailDomain(raw_ident);
            if (dom.empty()) {
                dom = core::toLowerAscii(trimAscii(raw_ident));
                while (!dom.empty() && dom.back() == '.') {
                    dom.pop_back();
                }
            }
            if (dom.empty()) {
                return false;
            }
            const std::string reg_raw = psl_.registrableDomain(dom, true);
            const std::string reg = !reg_raw.empty() ? reg_raw : dom;
            return isExactOrSubdomainOf(reg, ctx->recipient_reg);
        };
        for (const auto& uid : policy_in.user_identities) {
            if (identMatchesRecipient(uid.email_lower)) {
                recipient_covered = true;
                break;
            }
            for (const auto& alias : uid.aliases) {
                if (identMatchesRecipient(alias)) {
                    recipient_covered = true;
                    break;
                }
            }
            if (recipient_covered) {
                break;
            }
        }
        if (!recipient_covered) {
            core::UserIdentityRecord synthetic_uid;
            synthetic_uid.email_lower = "@" + ctx->recipient_reg;
            policy_in.user_identities.push_back(std::move(synthetic_uid));
        }
    }
    policy_in.active_smtp_profile = active_smtp;
    policy_in.user_requested_auto_send = auto_send_enabled_.load(std::memory_order_acquire);
    policy_in.requested_munge_mode = core::MungeMode::DkimSafe;
    policy_in.campaign_cluster_id = cluster_res.canonical_cluster_id;
    policy_in.psl = &psl_;

    forensics::PolicyEvaluationOutput policy_out = policy_engine_.evaluateAll(policy_in, candidates);

    // 4b. Consolidate duplicate abuse contacts & same-operator targets into one crisp target
    // per abuse desk, preserve per-target IP/domain/resource scope in reasons_json, prune
    // blank-contact clutter when real targets exist, and pre-approve clean email targets for
    // 1-click reporting (Auto-Send remains strictly locked; WebformDossier stays Draft).
    {
        struct EvaluatedWithOp {
            forensics::EvaluatedTarget target;
            const forensics::VerifiedOperatorEntry* verified_op = nullptr;
            CandidateScope scope;
        };

        auto mergeScope = [&](CandidateScope& dst, const CandidateScope& src) {
            for (const auto& ip : src.ips) appendScopeUnique(dst.ips, ip);
            for (const auto& dom : src.domains) appendScopeUnique(dst.domains, dom);
            for (const auto& res : src.resources) appendScopeUnique(dst.resources, res);
            if (dst.portal != src.portal) dst.portal.clear();
        };
        auto writeScopeToReasonsJson = [&](forensics::EvaluatedTarget& et, const CandidateScope& scope) {
            JsonValue::Object root = targetReasons(et.record.reasons_json);
            if (ctx->is_bounce_ndr) root["delivery_notice"] = JsonValue(true);
            if (!scope.portal.empty()) root["service_portal"] = JsonValue(scope.portal);
            if (!scope.ips.empty()) {
                JsonValue::Array arr;
                arr.reserve(scope.ips.size());
                for (const auto& ip : scope.ips) arr.emplace_back(core::sanitizeUtf8(ip));
                root["target_ips"] = JsonValue(std::move(arr));
            }
            if (!scope.domains.empty()) {
                JsonValue::Array arr;
                arr.reserve(scope.domains.size());
                for (const auto& d : scope.domains) arr.emplace_back(core::sanitizeUtf8(d));
                root["target_domains"] = JsonValue(std::move(arr));
            }
            if (!scope.resources.empty()) {
                JsonValue::Array arr;
                arr.reserve(scope.resources.size());
                for (const auto& r : scope.resources) arr.emplace_back(core::sanitizeUtf8(r));
                root["target_resource"] = JsonValue(core::sanitizeUtf8(scope.resources.front()));
                root["target_resources"] = JsonValue(std::move(arr));
            }
            et.record.reasons_json = JsonValue(std::move(root)).serialize();
        };

        auto resolveTargetOperator = [&](const forensics::EvaluatedTarget& et,
                                         const forensics::CandidateTargetInput& cand)
            -> const forensics::VerifiedOperatorEntry* {
            const uint32_t eff_asn = (cand.resource_asn != 0U)
                ? cand.resource_asn
                : (cand.whodis.has_value() && cand.whodis->ok ? cand.whodis->asn : 0U);
            if (!et.record.abuse_contact.empty()) {
                if (const auto* op = policy_engine_.findVerifiedOperator(et.record.abuse_contact, {}, 0U);
                    op != nullptr) {
                    return op;
                }
                if (et.record.contact_kind == core::ContactKind::WebformDossier) {
                    const std::string portal_host = extractHostFromUrl(et.record.abuse_contact);
                    if (!portal_host.empty()) {
                        if (const auto* op = policy_engine_.findVerifiedOperator({}, portal_host, 0U);
                            op != nullptr) {
                            return op;
                        }
                    }
                }
            }
            if (eff_asn != 0U) {
                if (const auto* op = policy_engine_.findVerifiedOperator({}, {}, eff_asn);
                    op != nullptr) {
                    return op;
                }
            }
            if (!et.record.operator_name.empty()) {
                if (const auto* op = policy_engine_.findVerifiedOperatorByOrgName(et.record.operator_name);
                    op != nullptr) {
                    return op;
                }
            }
            if (cand.whodis.has_value() && cand.whodis->ok) {
                if (const auto* op = resolveVerifiedOperatorFromWhodis(policy_engine_, *cand.whodis);
                    op != nullptr) {
                    return op;
                }
            }
            return nullptr;
        };

        auto rankTarget = [](const forensics::EvaluatedTarget& et) -> int {
            int score = et.eligible ? 1000 : 0;
            if (et.record.evidence_class == core::EvidenceClass::ClassA_TrustedIngress) {
                score += 300;
            } else if (et.record.evidence_class == core::EvidenceClass::ClassB_CryptoOrAuthoritative) {
                score += 200;
            }
            switch (et.record.role) {
                case core::TargetRole::OriginNetwork: score += 60; break;
                case core::TargetRole::EspOperator: score += 50; break;
                case core::TargetRole::CompromisedHost: score += 45; break;
                case core::TargetRole::SaasBackend: score += 40; break;
                case core::TargetRole::HostingProvider: score += 35; break;
                case core::TargetRole::CdnOperator: score += 30; break;
                case core::TargetRole::Registrar: score += 20; break;
                default: score += 10; break;
            }
            score += static_cast<int>(et.record.confidence * 10.0);
            return score;
        };

        std::vector<EvaluatedWithOp> items;
        items.reserve(policy_out.targets.size());
        for (std::size_t i = 0; i < policy_out.targets.size(); ++i) {
            const forensics::VerifiedOperatorEntry* op =
                (i < candidates.size()) ? resolveTargetOperator(policy_out.targets[i], candidates[i]) : nullptr;
            CandidateScope scope = (i < candidate_scopes.size()) ? std::move(candidate_scopes[i]) : CandidateScope{};
            items.push_back(EvaluatedWithOp{std::move(policy_out.targets[i]), op, std::move(scope)});
        }

        auto pushUniqueHold = [](std::vector<std::string>& dst, const std::string& val) {
            if (!val.empty() && std::find(dst.begin(), dst.end(), val) == dst.end()) {
                dst.push_back(val);
            }
        };

        auto rebuildReasonsJson = [](forensics::EvaluatedTarget& et) {
            JsonValue::Object root;
            if (const auto parsed_json = JsonValue::parse(et.record.reasons_json); parsed_json.has_value()) {
                if (const auto* obj = parsed_json->getIf<JsonValue::Object>(); obj != nullptr) {
                    root = *obj;
                }
            }
            root["evidence_class"] = JsonValue(std::string(core::toString(et.record.evidence_class)));
            JsonValue::Array held_arr;
            held_arr.reserve(et.why_held.size());
            for (const auto& r : et.why_held) {
                held_arr.emplace_back(core::sanitizeUtf8(r));
            }
            root["why_held"] = JsonValue(std::move(held_arr));
            JsonValue::Array elig_arr;
            elig_arr.reserve(et.why_eligible.size());
            for (const auto& r : et.why_eligible) {
                elig_arr.emplace_back(core::sanitizeUtf8(r));
            }
            root["why_eligible"] = JsonValue(std::move(elig_arr));
            root["auto_send_allowed"] = JsonValue(et.auto_send_allowed);
            et.record.reasons_json = JsonValue(std::move(root)).serialize();
        };

        constexpr uint64_t kOriginSafetyGatesMask =
            forensics::EligibilityFlags::kGate3_ConvergentClassAB |
            forensics::EligibilityFlags::kGate4_IndependentOperator |
            forensics::EligibilityFlags::kGate6_AntiListwash |
            forensics::EligibilityFlags::kGate7_AntiJoeJob |
            forensics::EligibilityFlags::kGate8_AntiSelfReport |
            forensics::EligibilityFlags::kGate10_SuppressionCooldownHash;
        constexpr uint64_t kNonGate5GatesMask =
            forensics::EligibilityFlags::kAllTenGatesMask &
            ~forensics::EligibilityFlags::kGate5_ValidatedContact;
        constexpr uint64_t kPreserveInfoFlagsMask =
            forensics::EligibilityFlags::kFlagCompromisedRemediationOnly |
            forensics::EligibilityFlags::kFlagCdnCloaked |
            forensics::EligibilityFlags::kFlagProviderReview |
            forensics::EligibilityFlags::kFlagStrictPrivacyMungeRequired |
            forensics::EligibilityFlags::kFlagDigestMode |
            forensics::EligibilityFlags::kFlagVerifiedOperatorExempt;

        auto consolidateOriginAndEsp = [&](forensics::EvaluatedTarget& orig,
                                           const forensics::EvaluatedTarget& esp) {
            const bool orig_suppressed =
                (orig.record.decision_state == core::DecisionState::Suppressed);
            const bool esp_suppressed =
                (esp.record.decision_state == core::DecisionState::Suppressed);
            const bool orig_has_safety_hold =
                orig_suppressed ||
                (orig.record.eligibility_flags & kOriginSafetyGatesMask) != kOriginSafetyGatesMask ||
                (orig.record.eligibility_flags & forensics::EligibilityFlags::kFlagCdnCloaked) != 0ULL;
            const bool esp_gate5_ok =
                !esp.record.abuse_contact.empty() &&
                (esp.record.eligibility_flags & forensics::EligibilityFlags::kGate5_ValidatedContact) != 0ULL;
            const bool substitute_contact = !orig_has_safety_hold && esp_gate5_ok;

            if (substitute_contact) {
                orig.record.abuse_contact = esp.record.abuse_contact;
                orig.record.contact_kind = esp.record.contact_kind;
                orig.record.frozen_evidence_sha256 = esp.record.frozen_evidence_sha256;
                if (!esp.record.operator_name.empty()) {
                    orig.record.operator_name =
                        combineOperatorLabelWithIp(esp.record.operator_name, ctx->injection_ip);
                }
            }

            std::vector<std::string> merged_holds;
            for (const auto& reason : orig.why_held) {
                if (substitute_contact && isGate5ContactHold(reason)) {
                    continue;
                }
                pushUniqueHold(merged_holds, reason);
            }
            for (const auto& reason : esp.why_held) {
                pushUniqueHold(merged_holds, reason);
            }
            orig.why_held = std::move(merged_holds);

            const uint64_t merged_non_g5 =
                (orig.record.eligibility_flags & esp.record.eligibility_flags) & kNonGate5GatesMask;
            const uint64_t merged_g5 = substitute_contact
                ? (esp.record.eligibility_flags & forensics::EligibilityFlags::kGate5_ValidatedContact)
                : (orig.record.eligibility_flags & forensics::EligibilityFlags::kGate5_ValidatedContact);
            const uint64_t merged_gates = merged_non_g5 | merged_g5;
            const uint64_t merged_info =
                (orig.record.eligibility_flags | esp.record.eligibility_flags) & kPreserveInfoFlagsMask;

            const bool all_ten_passed =
                (merged_gates & forensics::EligibilityFlags::kAllTenGatesMask) ==
                forensics::EligibilityFlags::kAllTenGatesMask;
            orig.eligible = orig.why_held.empty() && all_ten_passed && !orig_suppressed && !esp_suppressed;
            orig.auto_send_allowed = orig.eligible && orig.auto_send_allowed && esp.auto_send_allowed;
            orig.record.eligibility_flags =
                merged_gates | merged_info |
                (orig.auto_send_allowed ? forensics::EligibilityFlags::kFlagAutoSendAllowed : 0ULL);

            if (orig_suppressed || esp_suppressed) {
                orig.record.decision_state = core::DecisionState::Suppressed;
                orig.record.confidence = 0.0;
            } else if (!orig.eligible) {
                orig.record.decision_state = core::DecisionState::ReviewHold;
                orig.record.confidence = 0.0;
            } else {
                const double class_floor =
                    (orig.record.evidence_class == core::EvidenceClass::ClassA_TrustedIngress)
                        ? 0.98
                        : 0.92;
                orig.record.confidence = std::max({orig.record.confidence, esp.record.confidence, class_floor});
                orig.record.decision_state =
                    orig.auto_send_allowed ? core::DecisionState::Approved : core::DecisionState::Draft;
            }

            rebuildReasonsJson(orig);
        };

        // 4b.1 Exact abuse_contact deduplication (preserving HostingProvider + Registrar roles
        //      and safely consolidating OriginNetwork + EspOperator without erasing safety holds).
        std::vector<EvaluatedWithOp> deduped;
        std::unordered_map<std::string, std::size_t> by_contact;
        bool has_non_empty_contact = false;
        for (const auto& item : items) {
            if (!item.target.record.abuse_contact.empty()) {
                has_non_empty_contact = true;
                break;
            }
        }

        for (auto& item : items) {
            const std::string contact_key = core::toLowerAscii(item.target.record.abuse_contact);
            if (contact_key.empty()) {
                // Keep blank-contact diagnostic targets ONLY when zero real contacts were resolved.
                if (!has_non_empty_contact && deduped.empty()) {
                    deduped.push_back(std::move(item));
                }
                continue;
            }

            if (const auto it = by_contact.find(contact_key); it != by_contact.end()) {
                auto& existing = deduped[it->second];
                const bool pair_orig_esp =
                    (existing.target.record.role == core::TargetRole::OriginNetwork &&
                     item.target.record.role == core::TargetRole::EspOperator);
                const bool pair_esp_orig =
                    (existing.target.record.role == core::TargetRole::EspOperator &&
                     item.target.record.role == core::TargetRole::OriginNetwork);

                if (pair_orig_esp || pair_esp_orig) {
                    if (pair_esp_orig) {
                        std::swap(existing, item);
                    }
                    if (existing.verified_op == nullptr) {
                        existing.verified_op = item.verified_op;
                    }
                    mergeScope(existing.scope, item.scope);
                    if (item.target.record.evidence_class != core::EvidenceClass::ClassC_Unauthenticated) {
                        consolidateOriginAndEsp(existing.target, item.target);
                    }
                    continue;
                }

                const bool incoming_wins = rankTarget(item.target) > rankTarget(existing.target);
                auto& primary = incoming_wins ? item : existing;
                auto& secondary = incoming_wins ? existing : item;

                primary.target.record.eligibility_flags |=
                    (secondary.target.record.eligibility_flags & kPreserveInfoFlagsMask);
                primary.target.record.confidence =
                    std::max(primary.target.record.confidence, secondary.target.record.confidence);
                if (primary.verified_op == nullptr) {
                    primary.verified_op = secondary.verified_op;
                }
                mergeScope(primary.scope, secondary.scope);

                if (primary.target.record.role == core::TargetRole::HostingProvider &&
                    secondary.target.record.role == core::TargetRole::Registrar) {
                    primary.target.record.operator_name = mergeHostingAndRegistrarLabel(
                        primary.target.record.operator_name, secondary.target.record.operator_name);
                } else if (primary.target.record.role == core::TargetRole::Registrar &&
                           secondary.target.record.role == core::TargetRole::HostingProvider) {
                    primary.target.record.operator_name = mergeHostingAndRegistrarLabel(
                        secondary.target.record.operator_name, primary.target.record.operator_name);
                } else if (primary.target.record.role == secondary.target.record.role &&
                           (primary.target.record.role == core::TargetRole::Registrar ||
                            primary.target.record.role == core::TargetRole::HostingProvider ||
                            primary.target.record.role == core::TargetRole::CdnOperator ||
                            primary.target.record.role == core::TargetRole::SaasBackend)) {
                    primary.target.record.operator_name = mergeSameRoleOperatorLabel(
                        primary.target.record.operator_name, secondary.target.record.operator_name);
                } else if (primary.target.record.operator_name.empty() &&
                           !secondary.target.record.operator_name.empty()) {
                    primary.target.record.operator_name = secondary.target.record.operator_name;
                }

                if (incoming_wins) {
                    existing = std::move(item);
                }
            } else {
                by_contact.emplace(contact_key, deduped.size());
                deduped.push_back(std::move(item));
            }
        }

        // 4b.2 Same-Operator OriginNetwork + EspOperator consolidation:
        //      route to the dedicated EspOperator abuse_contact when OriginNetwork has no
        //      hard origin safety hold and EspOperator passed Gate 5 MX, keeping Class A
        //      evidence_class, max confidence (0.98), and combined IP + Acct label.
        //      Never drop OriginNetwork if EspOperator failed Gate 5 or had no contact, and
        //      NEVER erase or clear hard safety holds (e.g. CDN_CLOAKED_NOT_ORIGIN, Gate
        //      4/6/7/8/10 holds, or Suppressed state) on OriginNetwork!
        std::vector<bool> drop_idx(deduped.size(), false);
        for (std::size_t oi = 0; oi < deduped.size(); ++oi) {
            if (drop_idx[oi] || deduped[oi].target.record.role != core::TargetRole::OriginNetwork ||
                deduped[oi].verified_op == nullptr) {
                continue;
            }
            for (std::size_t ei = 0; ei < deduped.size(); ++ei) {
                if (ei == oi || drop_idx[ei] ||
                    deduped[ei].target.record.role != core::TargetRole::EspOperator ||
                    deduped[ei].verified_op == nullptr ||
                    !policy_engine_.isNetworkCorroborated(
                        deduped[ei].verified_op, deduped[oi].verified_op, origin_asn)) {
                    continue;
                }
                const auto& esp = deduped[ei].target;
                const bool esp_gate5_ok =
                    !esp.record.abuse_contact.empty() &&
                    (esp.record.eligibility_flags & forensics::EligibilityFlags::kGate5_ValidatedContact) != 0ULL;
                const bool esp_usable =
                    esp_gate5_ok &&
                    esp.record.decision_state != core::DecisionState::Suppressed &&
                    esp.record.evidence_class != core::EvidenceClass::ClassC_Unauthenticated &&
                    (esp.record.eligibility_flags & forensics::EligibilityFlags::kGate8_AntiSelfReport) != 0ULL;
                if (!esp_usable) {
                    continue;
                }

                mergeScope(deduped[oi].scope, deduped[ei].scope);
                consolidateOriginAndEsp(deduped[oi].target, esp);
                if (core::toLowerAscii(deduped[oi].target.record.abuse_contact) ==
                    core::toLowerAscii(esp.record.abuse_contact)) {
                    deduped[oi].verified_op = deduped[ei].verified_op;
                }
                drop_idx[ei] = true;
                break;
            }
        }

        // 4b.3 Deduplicate HostingProvider targets by VerifiedOperatorEntry:
        //      skip any HostingProvider whose VerifiedOperatorEntry already has an OriginNetwork or
        //      EspOperator target on the same message, and among multiple HostingProvider targets for
        //      the same VerifiedOperatorEntry prefer the curated op->abuse_email when MX-validated.
        std::unordered_map<const forensics::VerifiedOperatorEntry*, std::size_t> origin_or_esp_ops;
        for (std::size_t i = 0; i < deduped.size(); ++i) {
            if (drop_idx[i] || deduped[i].verified_op == nullptr) {
                continue;
            }
            const auto role = deduped[i].target.record.role;
            if ((role == core::TargetRole::OriginNetwork || role == core::TargetRole::EspOperator) &&
                !deduped[i].target.record.abuse_contact.empty() &&
                deduped[i].target.record.decision_state != core::DecisionState::Suppressed &&
                (deduped[i].target.record.eligibility_flags &
                 forensics::EligibilityFlags::kGate5_ValidatedContact) != 0ULL) {
                origin_or_esp_ops.emplace(deduped[i].verified_op, i);
            }
        }

        auto rankHostingForSameOp = [&](const EvaluatedWithOp& item) -> int {
            int score = rankTarget(item.target);
            const bool gate5_ok =
                (item.target.record.eligibility_flags &
                 forensics::EligibilityFlags::kGate5_ValidatedContact) != 0ULL;
            if (gate5_ok && item.verified_op != nullptr && !item.verified_op->abuse_email.empty() &&
                core::toLowerAscii(item.target.record.abuse_contact) == item.verified_op->abuse_email) {
                score += 5000;
            }
            return score;
        };

        std::unordered_map<const forensics::VerifiedOperatorEntry*, std::size_t> hosting_by_op;
        for (std::size_t i = 0; i < deduped.size(); ++i) {
            if (drop_idx[i] ||
                deduped[i].target.record.role != core::TargetRole::HostingProvider ||
                deduped[i].verified_op == nullptr) {
                continue;
            }
            if (const auto oit = origin_or_esp_ops.find(deduped[i].verified_op);
                oit != origin_or_esp_ops.end()) {
                for (const auto& dom : deduped[i].scope.domains) {
                    appendScopeUnique(deduped[oit->second].scope.domains, dom);
                }
                drop_idx[i] = true;
                continue;
            }
            if (const auto it = hosting_by_op.find(deduped[i].verified_op); it != hosting_by_op.end()) {
                const std::size_t prev_idx = it->second;
                if (rankHostingForSameOp(deduped[i]) > rankHostingForSameOp(deduped[prev_idx])) {
                    deduped[i].target.record.eligibility_flags |= deduped[prev_idx].target.record.eligibility_flags;
                    deduped[i].target.record.confidence =
                        std::max(deduped[i].target.record.confidence, deduped[prev_idx].target.record.confidence);
                    deduped[i].target.record.operator_name = mergeSameRoleOperatorLabel(
                        deduped[i].target.record.operator_name,
                        deduped[prev_idx].target.record.operator_name);
                    mergeScope(deduped[i].scope, deduped[prev_idx].scope);
                    drop_idx[prev_idx] = true;
                    it->second = i;
                } else {
                    deduped[prev_idx].target.record.eligibility_flags |= deduped[i].target.record.eligibility_flags;
                    deduped[prev_idx].target.record.confidence =
                        std::max(deduped[prev_idx].target.record.confidence, deduped[i].target.record.confidence);
                    deduped[prev_idx].target.record.operator_name = mergeSameRoleOperatorLabel(
                        deduped[prev_idx].target.record.operator_name,
                        deduped[i].target.record.operator_name);
                    mergeScope(deduped[prev_idx].scope, deduped[i].scope);
                    drop_idx[i] = true;
                }
            } else {
                hosting_by_op.emplace(deduped[i].verified_op, i);
            }
        }

        // Enrich standalone OriginNetwork / EspOperator target labels with the injection IP,
        // annotate OriginNetwork when the injection IP also hosts spam website domains, and
        // persist each surviving target's exact IP/domain/resource scope into reasons_json.
        const std::vector<std::string> origin_hosted_domains =
            (!ctx->is_bounce_ndr && !ctx->injection_ip.empty())
                ? collectOrderedNonSpoofedDomains(ctx->injection_ip)
                : std::vector<std::string>{};

        std::vector<forensics::EvaluatedTarget> consolidated;
        consolidated.reserve(deduped.size());
        for (std::size_t i = 0; i < deduped.size(); ++i) {
            if (drop_idx[i]) {
                continue;
            }
            auto& et = deduped[i].target;
            auto& scope = deduped[i].scope;
            if ((et.record.role == core::TargetRole::OriginNetwork ||
                 et.record.role == core::TargetRole::EspOperator) &&
                !ctx->injection_ip.empty() &&
                et.record.operator_name.find(ctx->injection_ip) == std::string::npos) {
                et.record.operator_name =
                    combineOperatorLabelWithIp(et.record.operator_name, ctx->injection_ip);
            }
            if (et.record.role == core::TargetRole::OriginNetwork && !origin_hosted_domains.empty()) {
                for (const auto& dom : origin_hosted_domains) {
                    appendScopeUnique(scope.domains, dom);
                }
                std::string hosts_label = "hosts " + origin_hosted_domains.front();
                if (origin_hosted_domains.size() > 1U) {
                    hosts_label += ", " + origin_hosted_domains[1U];
                }
                if (!et.record.operator_name.empty() && et.record.operator_name.back() == ')') {
                    et.record.operator_name.pop_back();
                    et.record.operator_name += ", " + hosts_label + ")";
                } else if (!et.record.operator_name.empty()) {
                    et.record.operator_name += " (" + hosts_label + ")";
                } else {
                    et.record.operator_name = "Origin Network (" + hosts_label + ")";
                }
            }
            writeScopeToReasonsJson(et, scope);
            consolidated.push_back(std::move(et));
        }

        // 4b.4 Pre-approve clean, non-spoofed email targets for 1-click user-initiated reporting,
        //      including UserConfirmed spam aged <= 14 days (Gate 2 and Auto-Send remain strictly <= 48h).
        //      WebformDossier targets never auto-approve for SMTP (stay Draft / Portal).
        constexpr uint64_t kAllExceptGate2 =
            forensics::EligibilityFlags::kAllTenGatesMask &
            ~forensics::EligibilityFlags::kGate2_FreshEvidence;
        constexpr int64_t kInteractiveFreshnessMaxSeconds = 14LL * 86400LL;
        const int64_t arrival_utc = policy_in.received_chain.arrival_date_utc;
        const bool within_14_days =
            (arrival_utc > 0) &&
            ((policy_in.evaluation_time_utc - arrival_utc) <= kInteractiveFreshnessMaxSeconds);

        for (auto& et : consolidated) {
            if (et.record.abuse_contact.empty() ||
                et.record.decision_state == core::DecisionState::Suppressed) {
                continue;
            }
            const bool is_portal = (et.record.contact_kind == core::ContactKind::WebformDossier);
            if (is_portal) {
                et.auto_send_allowed = false;
                et.record.eligibility_flags &= ~forensics::EligibilityFlags::kFlagAutoSendAllowed;
                if (et.record.decision_state == core::DecisionState::Approved) {
                    et.record.decision_state = core::DecisionState::Draft;
                }
            }
            if (ctx->trust == core::IngestOriginTrust::UserConfirmed ||
                ctx->trust == core::IngestOriginTrust::CuratedFolder) {
                if (et.eligible && et.record.decision_state == core::DecisionState::Draft) {
                    if (!is_portal) {
                        et.record.decision_state = core::DecisionState::Approved;
                    }
                } else if (ctx->trust == core::IngestOriginTrust::UserConfirmed &&
                           et.record.evidence_class != core::EvidenceClass::ClassC_Unauthenticated) {
                    // Confirming unwanted mail is not evidence of DNS abuse. A registrar
                    // stays unchecked until the operator reviews that specific recipient.
                    const bool registrar_only = et.record.role == core::TargetRole::Registrar &&
                        et.why_held.size() == 1U && et.why_held.front() == "ICANN_DNS_ABUSE_PHISHING_ONLY_HOLD";
                    if (is_portal && registrar_only) {
                        et.record.decision_state = core::DecisionState::Draft;
                    }
                    if (within_14_days && et.why_held.size() == 1U &&
                        et.why_held.front() == "STALE_EVIDENCE_HOLD" &&
                        (et.record.eligibility_flags & kAllExceptGate2) == kAllExceptGate2) {
                        et.record.decision_state = is_portal
                            ? core::DecisionState::Draft
                            : core::DecisionState::Approved;
                        et.record.confidence = std::max(et.record.confidence, 0.85);
                        et.auto_send_allowed = false;
                        et.record.eligibility_flags &= ~forensics::EligibilityFlags::kFlagAutoSendAllowed;
                    }
                }
            }
        }

        policy_out.targets = std::move(consolidated);
    }

    // 5. Build Artifacts list
    std::vector<core::ArtifactRecord> artifacts;
    if (!ctx->is_bounce_ndr && !ctx->injection_ip.empty()) {
        core::ArtifactRecord art;
        art.kind = core::ArtifactKind::IpAddress;
        art.canonical_value = ctx->injection_ip;
        art.raw_value = ctx->injection_ip;
        art.provenance_class = core::EvidenceClass::ClassA_TrustedIngress;
        art.provenance_detail = "trusted_ingress_injection_ip";
        artifacts.push_back(std::move(art));
    }
    for (const auto& host_ip : ordered_hosting_ips) {
        if (collectOrderedNonSpoofedDomains(host_ip).empty()) {
            continue;
        }
        core::ArtifactRecord art;
        art.kind = core::ArtifactKind::IpAddress;
        art.canonical_value = host_ip;
        art.raw_value = host_ip;
        art.provenance_class = core::EvidenceClass::ClassB_CryptoOrAuthoritative;
        art.provenance_detail = "payload_hosting_ip";
        artifacts.push_back(std::move(art));
    }
    if (!ctx->fcrdns_helo_domain.empty()) {
        core::ArtifactRecord art;
        art.kind = core::ArtifactKind::Domain;
        art.canonical_value = ctx->fcrdns_helo_domain;
        art.raw_value = ctx->fcrdns_helo_domain;
        art.provenance_class = core::EvidenceClass::ClassB_CryptoOrAuthoritative;
        art.provenance_detail = "fcrdns_helo_domain";
        artifacts.push_back(std::move(art));
    }
    for (const auto& d : verified_dkim_domains) {
        core::ArtifactRecord art;
        art.kind = core::ArtifactKind::Domain;
        art.canonical_value = d;
        art.raw_value = d;
        art.provenance_class = core::EvidenceClass::ClassB_CryptoOrAuthoritative;
        art.provenance_detail = "verified_dkim_d";
        artifacts.push_back(std::move(art));
    }
    for (const auto& u : ctx->parsed.urls) {
        if (u.is_benign) continue;
        core::ArtifactRecord art;
        art.kind = core::ArtifactKind::Url;
        art.canonical_value = u.canonical_url;
        art.raw_value = u.raw_url;
        art.provenance_class = core::EvidenceClass::ClassC_Unauthenticated;
        art.provenance_detail = u.source_context;
        artifacts.push_back(std::move(art));
        if (artifacts.size() >= 64U) break;
    }
    if (!ctx->is_bounce_ndr) {
        for (const auto& em : ctx->parsed.esp_matches) {
            core::ArtifactRecord art;
            art.kind = core::ArtifactKind::EspTenant;
            art.canonical_value = em.provider_id + (em.tenant_id.empty() ? "" : (":" + em.tenant_id));
            art.raw_value = em.evidence_header;
            art.provenance_class = core::EvidenceClass::ClassB_CryptoOrAuthoritative;
            art.provenance_detail = em.provider_name;
            artifacts.push_back(std::move(art));
        }
    }
    for (const auto& sm : ctx->parsed.saas_matches) {
        core::ArtifactRecord art;
        art.kind = core::ArtifactKind::SaasResource;
        art.canonical_value = sm.provider_id + ":" + sm.resource_id;
        art.raw_value = sm.url;
        art.provenance_class = core::EvidenceClass::ClassB_CryptoOrAuthoritative;
        art.provenance_detail = sm.kind;
        artifacts.push_back(std::move(art));
    }
    if (!ctx->is_bounce_ndr) {
        for (const auto& db_email : ctx->parsed.dropbox_emails) {
            const std::string db_dom = extractEmailDomain(db_email);
            if (!db_dom.empty() && policy_engine_.isFreemailDomain(db_dom) &&
                policy_engine_.findVerifiedOperator({}, db_dom, 0U) != nullptr) {
                core::ArtifactRecord art;
                art.kind = core::ArtifactKind::SaasResource;
                art.canonical_value = db_email;
                art.raw_value = db_email;
                art.provenance_class = core::EvidenceClass::ClassB_CryptoOrAuthoritative;
                art.provenance_detail = "scam_dropbox_email";
                artifacts.push_back(std::move(art));
            }
        }
    }

    // 6. Determine message state & persist atomically to Plane 3B Store
    const bool whitelisted = isSenderWhitelisted(ctx->parsed.from_address, ctx->parsed.from_domain);
    if (whitelisted) {
        for (auto& et : policy_out.targets) {
            et.record.decision_state = core::DecisionState::Skipped;
            et.auto_send_allowed = false;
            et.record.eligibility_flags &= ~forensics::EligibilityFlags::kFlagAutoSendAllowed;
            auto reasons = targetReasons(et.record.reasons_json);
            et.why_held.emplace_back("WHITELISTED_SENDER");
            JsonValue::Array holds;
            for (const auto& hold : et.why_held) holds.emplace_back(hold);
            reasons["why_held"] = JsonValue(std::move(holds));
            reasons["auto_send_allowed"] = JsonValue(false);
            et.record.reasons_json = JsonValue(std::move(reasons)).serialize();
        }
    }
    bool any_approved = false;
    bool any_draft = false;
    bool any_held = false;
    uint32_t email_target_count = 0;
    uint32_t portal_count = 0;
    uint32_t approved_count = 0;
    uint32_t held_count = 0;
    for (const auto& et : policy_out.targets) {
        if (et.record.contact_kind == core::ContactKind::WebformDossier) {
            ++portal_count;
            if (et.record.decision_state == core::DecisionState::Draft) {
                any_draft = true;
            } else if (et.record.decision_state == core::DecisionState::ReviewHold ||
                       et.record.decision_state == core::DecisionState::Suppressed) {
                any_held = true;
                ++held_count;
            }
            continue;
        }
        ++email_target_count;
        if (et.record.decision_state == core::DecisionState::Approved) {
            any_approved = true;
            ++approved_count;
        } else if (et.record.decision_state == core::DecisionState::Draft) {
            any_draft = true;
        } else if (et.record.decision_state == core::DecisionState::ReviewHold ||
                   et.record.decision_state == core::DecisionState::Suppressed) {
            any_held = true;
            ++held_count;
        }
    }

    core::MessageRecord msg_rec;
    msg_rec.sha256 = ctx->sha256;
    msg_rec.blob_sha256 = ctx->blob_sha256;
    msg_rec.ingest_source = ctx->source;
    msg_rec.ingest_origin_trust = ctx->trust;
    if (whitelisted) {
        msg_rec.state = core::MessageState::Ignored;
    } else if (any_approved) {
        msg_rec.state = core::MessageState::Approved;
    } else if (any_draft) {
        msg_rec.state = core::MessageState::Analyzed;
    } else if (any_held) {
        msg_rec.state = core::MessageState::Held;
    } else {
        msg_rec.state = core::MessageState::Analyzed;
    }
    msg_rec.cluster_id = cluster_res.canonical_cluster_id;
    msg_rec.arrived_at = (ctx->received_chain.arrival_date_utc > 0)
        ? ctx->received_chain.arrival_date_utc
        : ctx->parsed.header_date_utc;
    msg_rec.subject_utf8 = core::sanitizeUtf8(ctx->parsed.subject_utf8);
    msg_rec.injection_ip = ctx->is_bounce_ndr ? std::string{} : ctx->injection_ip;
    msg_rec.auth_json = serializeAuthSummary(auth);
    msg_rec.evidence_hash = core::sha256Hex(
        ctx->sha256 + "|" + msg_rec.injection_ip + "|" + msg_rec.auth_json);

    const auto inserted_id = store_.insertMessage(msg_rec);
    if (inserted_id && msg_rec.ingest_source == core::IngestSource::ImapPull) store_.finishImport(msg_rec.sha256);
    if (inserted_id.has_value()) {
        const int64_t msg_id = *inserted_id;
        msg_rec.id = msg_id;

        (void)store_.replaceReceivedHops(msg_id, ctx->received_chain.hops);
        (void)store_.replaceArtifacts(msg_id, artifacts);

        if (canonical_campaign.has_value()) {
            (void)store_.upsertCampaign(*canonical_campaign);
        }
        for (const auto& mc : merged_campaigns) {
            (void)store_.upsertCampaign(mc);
        }

        core::RowSummary row;
        for (const auto& et : policy_out.targets) {
            core::TargetRecord tr = et.record;
            tr.msg_id = msg_id;
            tr.cluster_id = cluster_res.canonical_cluster_id;
            if (auto id = store_.insertTarget(tr)) {
                tr.id = *id;
                appendReportForm(row.forms, tr);
            }
        }

        row.msg_id = msg_id;
        row.cluster_id = msg_rec.cluster_id;
        row.arrived_at = msg_rec.arrived_at;
        row.subject_utf8 = msg_rec.subject_utf8;
        row.from_address = ctx->parsed.from_address;
        row.from_domain = ctx->parsed.from_domain;
        row.injection_ip = msg_rec.injection_ip;
        row.origin_asn = origin_asn;
        row.state = msg_rec.state;
        row.target_count = email_target_count;
        row.portal_count = portal_count;
        row.approved_count = approved_count;
        row.held_count = held_count;
        row.has_dkim_pass = (auth.dkim_verdict == core::AuthVerdict::Pass);
        row.has_spf_pass = (auth.spf_verdict == core::AuthVerdict::Pass);

        {
            std::lock_guard<std::mutex> lock(rows_mu_);
            row_summaries_[msg_id] = std::move(row);
            CachedAuthMeta meta;
            meta.auth = std::move(auth);
            meta.from_address = ctx->parsed.from_address;
            meta.from_domain = ctx->parsed.from_domain;
            meta.origin_asn = origin_asn;
            meta.queue_id = ctx->received_chain.injection_queue_id;
            auth_meta_cache_[msg_id] = std::move(meta);
        }

        {
            std::lock_guard<std::mutex> lock(dedup_mu_);
            known_sha256s_.insert(ctx->sha256);
            if (!ctx->canonical_sha256.empty()) {
                known_canonical_sha256s_.insert(ctx->canonical_sha256);
                msg_canonical_sha256s_[msg_id] = ctx->canonical_sha256;
            }
        }

        ++intake_added_;
        notifyRowsChanged();
    } else {
        ++intake_skipped_;
    }

    if (!ctx->completed.exchange(true, std::memory_order_acq_rel)) {
        completeMessageWork(ctx->sha256);
    }
}

void EngineFacade::completeMessageWork(const std::string& sha256) {
    if (!sha256.empty()) {
        std::lock_guard<std::mutex> lock(dedup_mu_);
        active_sha256s_.erase(sha256);
        if (const auto cit = active_sha256_to_canonical_.find(sha256);
            cit != active_sha256_to_canonical_.end()) {
            active_canonical_sha256s_.erase(cit->second);
            active_sha256_to_canonical_.erase(cit);
        }
    }
    uint64_t cur = in_flight_messages_.load(std::memory_order_acquire);
    while (cur > 0U &&
           !in_flight_messages_.compare_exchange_weak(
               cur, cur - 1U, std::memory_order_acq_rel, std::memory_order_acquire)) {
    }
    // Duplicates and unreadable inputs produce no new row snapshot.
    if (cur == 1 && !shutting_down_.load()) {
        decltype(EngineObservers::on_intake_idle) cb;
        {
            std::lock_guard<std::mutex> guard(observers_mu_);
            cb = observers_.on_intake_idle;
        }
        if (cb) cb();
    }
    {
        std::lock_guard<std::mutex> lock(idle_mu_);
    }
    idle_cv_.notify_all();
}

bool EngineFacade::isSmtpProfilePaused(int64_t profile_id) const {
    return smtp_pool_ && smtp_pool_->isProfilePaused(profile_id);
}

dispatch::SmtpRateLimit EngineFacade::effectiveSmtpRateLimit(int64_t profile_id) const {
    const auto profile = store_.getProfile(profile_id);
    if (!profile || !smtp_pool_) return {};
    return smtp_pool_->effectiveRateLimit(profile_id, profile->rate_preset);
}

static std::string_view contactDomain(std::string_view contact) {
    const auto at = contact.rfind('@');
    return at == std::string_view::npos ? std::string_view{} : contact.substr(at + 1);
}

bool EngineFacade::isContactPermanentlySuppressed(std::string_view contact) const {
    const auto domain = contactDomain(contact);
    return store_.isSuppressed(contact) || (!domain.empty() && store_.isSuppressed(domain));
}

static bool protectedDecision(core::DecisionState state) {
    using core::DecisionState;
    return state == DecisionState::Accepted || state == DecisionState::DeliveryUnknown ||
           state == DecisionState::Queued || state == DecisionState::Sending;
}

bool EngineFacade::hasProtectedOutbox(int64_t target_id) const {
    for (const auto& row : store_.listOutboxForTarget(target_id)) {
        if (protectedDecision(row.state)) return true;
    }
    return false;
}

static bool validMailbox(std::string_view address) {
    const auto at = address.find('@');
    if (at == 0 || at == address.npos || address.rfind('@') != at ||
        address.find_first_of(" \t\r\n<>,;") != address.npos || address.find(char{}) != address.npos) {
        return false;
    }
    if (std::any_of(address.begin(), address.end(), [](unsigned char c) { return c < 32 || c == 127; }) ||
        !core::isValidUtf8(address))
        return false;
    const auto domain = address.substr(at + 1);
    return domain.find('.') != domain.npos && core::canonicalizeDomain(domain).valid;
}

bool EngineFacade::canDispatchMessage(int64_t msg_id) const {
    const auto msg = store_.getMessageById(msg_id);
    return msg && !msg->archived && msg->state != core::MessageState::Ignored;
}

bool EngineFacade::setMessagesArchived(const std::vector<int64_t>& ids, bool archived, std::string* error) {
    if (ids.empty()) return true;
    if (!store_.setMessagesArchived(ids, archived, error)) return false;
    {
        std::lock_guard lock(rows_mu_);
        for (const auto id : ids) {
            if (auto it = row_summaries_.find(id); it != row_summaries_.end()) it->second.archived = archived;
        }
    }
    notifyRowsChanged();
    return true;
}

bool EngineFacade::ignoreMessage(int64_t msg_id, std::string_view reason, std::string* error) {
    return ignoreMessageImpl(msg_id, reason, error, nullptr);
}

bool EngineFacade::ignoreMessageImpl(int64_t msg_id, std::string_view reason, std::string* error,
                                     const WhitelistMessageResult* whitelist) {
    using core::DecisionState;
    std::vector<int64_t> skipped;
    if (!store_.stateTransaction(
            [&] {
                const auto msg = store_.getMessageById(msg_id);
                if (!msg || msg->archived) {
                    if (error) *error = "Restore archived messages before changing their decisions.";
                    return false;
                }
                for (const auto& t : store_.listTargetsForMessage(msg_id)) {
                    bool active =
                        t.decision_state == DecisionState::Queued || t.decision_state == DecisionState::Sending;
                    bool protect = protectedDecision(t.decision_state);
                    for (const auto& out : store_.listOutboxForTarget(t.id)) {
                        active |= out.state == DecisionState::Queued || out.state == DecisionState::Sending;
                        protect |= protectedDecision(out.state);
                    }
                    if (active) {
                        if (error) *error = "message has queued or sending targets";
                        return false;
                    }
                    if (protect || t.decision_state == DecisionState::Skipped) continue;
                    auto reasons = targetReasons(t.reasons_json);
                    reasons["pre_ignore_decision_state"] = JsonValue(core::toString(t.decision_state));
                    reasons["operator_ignore_reason"] = JsonValue(core::sanitizeUtf8(reason));
                    reasons["auto_send_allowed"] = JsonValue(false);
                    const auto json = JsonValue(std::move(reasons)).serialize();
                    if (!store_.updateTargetDecision(t.id, DecisionState::Skipped, json, error)) return false;
                    skipped.push_back(t.id);
                }
                if (whitelist && !addWhitelist(whitelist->entry, whitelist->kind, reason, error)) return false;
                return store_.updateMessageState(msg_id, core::MessageState::Ignored, error);
            },
            error))
        return false;
    {
        std::lock_guard lock(cooldown_mu_);
        for (auto id : skipped) retry_targets_.erase(id);
    }
    updateRowSummaryForMessage(msg_id);
    notifyRowsChanged();
    return true;
}

static core::DecisionState savedIgnoreDecision(const JsonValue& value) {
    using core::DecisionState;
    if (const auto* saved = value.getIf<std::string>()) {
        for (auto state : {DecisionState::Draft, DecisionState::ReviewHold, DecisionState::Approved,
                           DecisionState::Deferred, DecisionState::Rejected, DecisionState::Suppressed}) {
            if (*saved == core::toString(state)) return state;
        }
    }
    return DecisionState::ReviewHold;
}

bool EngineFacade::unignoreMessage(int64_t msg_id, std::string* error) {
    using core::DecisionState;
    using core::MessageState;
    if (!store_.stateTransaction(
            [&] {
                const auto msg = store_.getMessageById(msg_id);
                if (!msg || msg->archived || msg->state != MessageState::Ignored) {
                    if (error) *error = "message is missing or not ignored";
                    return false;
                }
                bool accepted = false;
                bool approved = false;
                bool failed = false;
                bool held = false;
                for (const auto& t : store_.listTargetsForMessage(msg_id)) {
                    auto state = t.decision_state;
                    if (state == DecisionState::Skipped && !hasProtectedOutbox(t.id)) {
                        auto reasons = targetReasons(t.reasons_json);
                        const auto saved = reasons.find("pre_ignore_decision_state");
                        if (saved != reasons.end()) {
                            state = savedIgnoreDecision(saved->second);
                            reasons.erase(saved);
                            if (t.contact_kind == core::ContactKind::WebformDossier &&
                                state == DecisionState::Approved) {
                                state = DecisionState::Draft;
                            }
                        } else {
                            constexpr auto gates = forensics::EligibilityFlags::kAllTenGatesMask;
                            if (t.contact_kind == core::ContactKind::WebformDossier) {
                                const bool valid_portal =
                                    (t.eligibility_flags & gates) == gates &&
                                    t.abuse_contact.rfind("https://", 0) == 0U &&
                                    !isContactPermanentlySuppressed(t.abuse_contact);
                                state = valid_portal ? DecisionState::Draft : DecisionState::ReviewHold;
                            } else {
                                const bool eligible = (t.eligibility_flags & gates) == gates &&
                                                      validMailbox(t.abuse_contact) &&
                                                      !isContactPermanentlySuppressed(t.abuse_contact);
                                state = eligible ? DecisionState::Approved : DecisionState::ReviewHold;
                            }
                        }
                        reasons.erase("operator_ignore_reason");
                        const auto json = JsonValue(std::move(reasons)).serialize();
                        if (!store_.updateTargetDecision(t.id, state, json, error)) return false;
                    }
                    accepted |= state == DecisionState::Accepted;
                    approved |= state == DecisionState::Approved;
                    failed |= state == DecisionState::Deferred || state == DecisionState::Rejected ||
                              state == DecisionState::DeliveryUnknown;
                    held |= state == DecisionState::ReviewHold || state == DecisionState::Suppressed;
                }
                auto restored = MessageState::Analyzed;
                if (approved) {
                    restored = MessageState::Approved;
                } else if (accepted) {
                    restored = MessageState::Reported;
                } else if (failed) {
                    restored = MessageState::Failed;
                } else if (held) {
                    restored = MessageState::Held;
                }
                return store_.updateMessageState(msg_id, restored, error);
            },
            error))
        return false;
    updateRowSummaryForMessage(msg_id);
    notifyRowsChanged();
    return true;
}

bool EngineFacade::deleteMessage(int64_t msg_id, std::string* error) {
    const auto msg = store_.getMessageById(msg_id);
    const auto targets = store_.listTargetsForMessage(msg_id);
    if (!store_.deleteMessage(msg_id, error)) return false;
    {
        std::scoped_lock lock(rows_mu_, dedup_mu_, cooldown_mu_, config_mu_);
        row_summaries_.erase(msg_id);
        auth_meta_cache_.erase(msg_id);
        chain_messages_.erase(msg_id);
        if (msg) {
            known_sha256s_.erase(msg->sha256);
            if (const auto cit = msg_canonical_sha256s_.find(msg_id); cit != msg_canonical_sha256s_.end()) {
                known_canonical_sha256s_.erase(cit->second);
                msg_canonical_sha256s_.erase(cit);
            }
        }
        for (const auto& t : targets) {
            retry_targets_.erase(t.id);
            target_munge_overrides_.erase(t.id);
        }
    }
    notifyRowsChanged();
    return true;
}

bool EngineFacade::requestStatistics(std::stop_token stop, std::function<void(stats::Snapshot)> done) {
    if (!initialized_ || shutting_down_ || !thread_pool_ || !done) return false;
    try {
        (void)thread_pool_->submit([this, stop, done = std::move(done)] {
            stats::Snapshot snapshot;
            snapshot.now = effectiveNowUtc();
            try {
                const auto sources = store_.statisticsSources();
                if (!sources) {
                    snapshot.failed = true;
                } else {
                    const auto identities = snapshotUserIdentityStrings();
                    parser::ParseOptions opts;
                    opts.compute_hashes = opts.extract_urls = opts.extract_pdf_links = opts.run_esp_saas_rules = false;
                    snapshot.messages.reserve(sources->size());
                    for (const auto& row : *sources) {
                        if (stop.stop_requested() || shutting_down_) return;
                        if (row.ignored) { ++snapshot.ignored; continue; }
                        const auto raw = blob_store_->get(row.blob);
                        if (!raw) { ++snapshot.unreadable; continue; }
                        auto header = std::string_view(*raw).substr(0, opts.limits.max_header_block_bytes);
                        header = header.substr(0, std::min(header.find("\r\n\r\n"), header.find("\n\n")));
                        auto parsed = mime_parser_.parse(header, opts);
                        // Some bounces use a null reverse path and an embedded
                        // message without the usual multipart/report wrapper.
                        if (parsed.return_path_address.empty() && !parsed.is_bounce_ndr &&
                            std::ranges::any_of(parsed.headers, [](const auto& h) {
                                return h.name_lower == "return-path" && trimAscii(h.value_utf8) == "<>";
                            })) parsed = mime_parser_.parse(*raw, opts);
                        if (isBounceNdrMessage(parsed)) { ++snapshot.bounces; continue; }
                        auto addresses = parser::statisticsMailboxes(parsed, identities);
                        auto& mail = snapshot.messages.emplace_back();
                        mail.timestamp = row.timestamp;
                        mail.recipient = std::move(addresses.recipient);
                        mail.delivered_to = std::move(addresses.delivered_to);
                        mail.inferred_recipient = addresses.inferred_recipient;
                        mail.sender = std::move(addresses.sender);
                        mail.sending_ip = row.sending_ip;
                        mail.reported = row.reported;
                        for (const auto& art : store_.listArtifacts(row.id)) {
                            if (art.kind != core::ArtifactKind::Url) continue;
                            auto host = extractHostFromUrl(art.canonical_value);
                            if (!host.empty()) mail.linked_hosts.push_back(std::move(host));
                        }
                    }
                }
            } catch (const std::exception&) {
                snapshot.failed = true;
            }
            if (!stop.stop_requested() && !shutting_down_) done(std::move(snapshot));
        });
    } catch (const std::exception&) {
        return false;
    }
    return true;
}

EngineFacade::CachedAuthMeta EngineFacade::senderFor(const core::MessageRecord& msg) const {
    {
        std::lock_guard lock(rows_mu_);
        const auto it = auth_meta_cache_.find(msg.id);
        if (it != auth_meta_cache_.end() && !it->second.from_address.empty()) return it->second;
    }
    CachedAuthMeta sender;
    if (!blob_store_) return sender;
    const auto raw = blob_store_->get(msg.blob_sha256);
    if (!raw) return sender;
    parser::ParseOptions opts;
    opts.compute_hashes = opts.extract_urls = opts.extract_pdf_links = opts.run_esp_saas_rules = false;
    auto header = std::string_view(*raw).substr(0, opts.limits.max_header_block_bytes);
    header = header.substr(0, std::min(header.find("\r\n\r\n"), header.find("\n\n")));
    const auto parsed = mime_parser_.parse(header, opts);
    sender.from_address = parsed.from_address;
    sender.from_domain = parsed.from_domain;
    return sender;
}

bool EngineFacade::isFreemail(std::string_view domain) const {
    return policy_engine_.isFreemailDomain(domain) ||
           policy_engine_.isFreemailDomain(psl_.registrableDomain(domain, true));
}

bool EngineFacade::addWhitelist(std::string_view entry, std::string_view kind, std::string_view reason,
                                std::string* error) {
    auto key = core::toLowerAscii(trimAscii(entry));
    if (kind == "domain") {
        const auto domain = core::canonicalizeDomain(key);
        if (!domain.valid || key.find(char{}) != key.npos || key.find('@') != key.npos ||
            psl_.registrableDomain(domain.ascii_domain, true).empty() || isFreemail(domain.ascii_domain)) {
            if (error) *error = "invalid, public suffix or freemail domain";
            return false;
        }
        key = domain.ascii_domain;
    } else if (kind != "address" || !validMailbox(key)) {
        if (error) *error = "invalid whitelist address or kind";
        return false;
    }
    return store_.addWhitelist(key, kind, reason, effectiveNowUtc(), error);
}

bool EngineFacade::removeWhitelist(std::string_view entry, std::string* error) {
    auto key = core::toLowerAscii(trimAscii(entry));
    if (key.find('@') == key.npos) {
        const auto domain = core::canonicalizeDomain(key);
        if (!domain.valid || key.find(char{}) != key.npos) {
            if (error) *error = "invalid whitelist domain";
            return false;
        }
        key = domain.ascii_domain;
    }
    return store_.removeWhitelist(key, error);
}

std::vector<store::Store::WhitelistRecord> EngineFacade::listWhitelist() const { return store_.listWhitelist(); }

static core::DomainCanonicalResult canonicalSenderDomain(std::string_view address, std::string_view domain) {
    return core::canonicalizeDomain(trimAscii(domain).empty() ? contactDomain(address) : domain);
}

bool EngineFacade::isSenderWhitelisted(std::string_view from_address, std::string_view from_domain) const {
    const auto address = core::toLowerAscii(trimAscii(from_address));
    if (validMailbox(address) && store_.isWhitelistedEntry(address)) return true;
    const auto domain = canonicalSenderDomain(address, from_domain);
    if (!domain.valid || isFreemail(domain.ascii_domain)) return false;
    const auto reg = psl_.registrableDomain(domain.ascii_domain, true);
    if (reg.empty()) return false;
    std::string_view candidate = domain.ascii_domain;
    while (candidate.size() >= reg.size()) {
        if (store_.isWhitelistedEntry(candidate)) return true;
        if (candidate == reg) break;
        const auto dot = candidate.find('.');
        if (dot == candidate.npos) break;
        candidate.remove_prefix(dot + 1);
    }
    return false;
}

WhitelistMessageResult EngineFacade::resolveWhitelistTargetForMessage(int64_t msg_id) const {
    WhitelistMessageResult result;
    const auto msg = store_.getMessageById(msg_id);
    if (!msg) {
        result.error = "message not found";
        return result;
    }
    const auto sender = senderFor(*msg);
    const auto address = core::toLowerAscii(trimAscii(sender.from_address));
    const auto domain = canonicalSenderDomain(address, sender.from_domain);
    if (domain.valid && validMailbox(address)) {
        const bool exact = isFreemail(domain.ascii_domain);
        result.kind = exact ? "address" : "domain";
        result.entry = exact ? address : psl_.registrableDomain(domain.ascii_domain, true);
    }
    result.ok = !result.entry.empty();
    if (!result.ok) result.error = "cannot resolve a safe From address or domain";
    return result;
}

WhitelistMessageResult EngineFacade::whitelistMessage(int64_t msg_id, std::string_view reason) {
    auto result = resolveWhitelistTargetForMessage(msg_id);
    if (!result.ok) return result;
    result.ok = false;
    if (!ignoreMessageImpl(msg_id, reason, &result.error, &result)) return result;
    result.ignored_msg_ids.push_back(msg_id);
    for (const auto& msg : store_.listMessages(INT64_MAX)) {
        if (msg.id == msg_id || msg.archived || msg.state == core::MessageState::Ignored ||
            msg.state == core::MessageState::Reported)
            continue;
        const auto sender = senderFor(msg);
        if (result.kind == "address") {
            if (core::toLowerAscii(trimAscii(sender.from_address)) != result.entry) continue;
        } else {
            const auto domain = canonicalSenderDomain(sender.from_address, sender.from_domain);
            if (!domain.valid || isFreemail(domain.ascii_domain) ||
                psl_.registrableDomain(domain.ascii_domain, true) != result.entry)
                continue;
        }
        const auto targets = store_.listTargetsForMessage(msg.id);
        if (!targets.empty() && std::all_of(targets.begin(), targets.end(), [](const auto& t) {
                return protectedDecision(t.decision_state) || t.decision_state == core::DecisionState::Skipped;
            }))
            continue;
        if (ignoreMessage(msg.id, reason)) result.ignored_msg_ids.push_back(msg.id);
    }
    result.ok = true;
    return result;
}

std::vector<core::TargetRecord> EngineFacade::resumableTargets(
    std::optional<int64_t> filter_msg_id, bool include_rejected) const {
    using core::DecisionState;
    std::vector<core::TargetRecord> targets;
    for (auto state : {DecisionState::Deferred, DecisionState::Rejected, DecisionState::Suppressed}) {
        if (!include_rejected && state == DecisionState::Rejected) continue;
        for (auto& t : store_.listTargetsByState(state)) {
            if (t.form_submitted || (filter_msg_id && t.msg_id != *filter_msg_id) ||
                !canDispatchMessage(t.msg_id) || t.abuse_contact.empty() ||
                t.contact_kind == core::ContactKind::WebformDossier ||
                isContactPermanentlySuppressed(t.abuse_contact) || hasProtectedOutbox(t.id))
                continue;
            targets.push_back(std::move(t));
        }
    }
    return targets;
}

std::size_t EngineFacade::resumableTargetCount(std::optional<int64_t> filter_msg_id) const {
    return resumableTargets(filter_msg_id, true).size();
}

void EngineFacade::approveTarget(int64_t target_id) {
    const auto target = store_.getTargetById(target_id);
    if (!target.has_value()) {
        return;
    }
    if (target->contact_kind == core::ContactKind::WebformDossier) {
        return;
    }
    using core::DecisionState;
    const auto state = target->decision_state;
    const auto message = store_.getMessageById(target->msg_id);
    if (target->form_submitted || !message || message->archived || protectedDecision(state) ||
        hasProtectedOutbox(target_id))
        return;
    if (state == DecisionState::Suppressed && isContactPermanentlySuppressed(target->abuse_contact)) {
        const auto domain = contactDomain(target->abuse_contact);
        (void)store_.removeSuppression(target->abuse_contact);
        if (!domain.empty()) (void)store_.removeSuppression(domain);
        refreshConfigCachesFromStore();
    }
    if (store_.stateTransaction([&] {
            const auto msg = store_.getMessageById(target->msg_id);
            if (!msg || msg->archived || hasProtectedOutbox(target_id) ||
                !store_.updateTargetDecision(target_id, DecisionState::Approved))
                return false;
            return msg->state != core::MessageState::Ignored ||
                   store_.updateMessageState(target->msg_id, core::MessageState::Approved);
        })) {
        if (state == DecisionState::Suppressed || state == DecisionState::Deferred ||
            state == DecisionState::Rejected) {
            std::lock_guard<std::mutex> guard(cooldown_mu_);
            retry_targets_.insert(target_id);
        }
        updateRowSummaryForMessage(target->msg_id);
        notifyRowsChanged();
    }
}

void EngineFacade::holdTarget(int64_t target_id, std::string reason) {
    const auto target = store_.getTargetById(target_id);
    if (!target.has_value()) {
        return;
    }
    if (target->form_submitted || !canDispatchMessage(target->msg_id)) return;
    JsonValue::Object root = targetReasons(target->reasons_json);
    root["operator_hold_reason"] = JsonValue(core::sanitizeUtf8(reason));
    const std::string reasons_json = JsonValue(std::move(root)).serialize();
    if (store_.updateTargetDecision(target_id, core::DecisionState::ReviewHold, reasons_json)) {
        updateRowSummaryForMessage(target->msg_id);
        notifyRowsChanged();
    }
}

void EngineFacade::suppressContact(
    std::string contact_or_domain,
    std::string kind,
    std::string reason) {
    if (!store_.isOpen()) {
        return;
    }
    if (store_.addSuppression(contact_or_domain, kind, reason, effectiveNowUtc())) {
        refreshConfigCachesFromStore();
    }
}

void EngineFacade::sendApprovedBatch(int64_t smtp_profile_id, bool dry_run) {
    scheduleBatch(smtp_profile_id, dry_run, std::nullopt, false, false);
}

void EngineFacade::sendApprovedForMessage(int64_t msg_id, int64_t smtp_profile_id, bool dry_run) {
    scheduleBatch(smtp_profile_id, dry_run, msg_id, false, false);
}

void EngineFacade::resumeFailedBatch(int64_t smtp_profile_id, bool dry_run, bool include_rejected) {
    scheduleBatch(smtp_profile_id, dry_run, std::nullopt, true, include_rejected);
}

void EngineFacade::resumeFailedForMessage(
    int64_t msg_id, int64_t smtp_profile_id, bool dry_run, bool include_rejected) {
    scheduleBatch(smtp_profile_id, dry_run, msg_id, true, include_rejected);
}

bool EngineFacade::recordCase(int64_t target_id, cases::Action action, std::string ticket, std::string note,
                              int64_t reply_id) {
    auto t = store_.getTargetById(target_id);
    if (!t) return false;
    if (action == cases::Action::Submitted &&
        !dispatch::WebformDossierExporter::isAllowedCuratedPortalUrl(reportPortal(*t), curated_portals_))
        return false;
    if (!store_.logCase(target_id, {effectiveNowUtc(), action, std::move(ticket), std::move(note), {}}, reply_id))
        return false;
    updateRowSummaryForMessage(t->msg_id);
    notifyRowsChanged();
    return true;
}

std::vector<core::TargetRecord> EngineFacade::reviewBatch(bool retry, std::optional<int64_t> message) const {
    auto list = store_.listTargetsByState(core::DecisionState::Approved);
    std::erase_if(list, [&](const auto& t) {
        return t.form_submitted || (message && t.msg_id != *message) || !canDispatchMessage(t.msg_id) ||
               t.contact_kind == core::ContactKind::WebformDossier || t.abuse_contact.empty() ||
               isContactPermanentlySuppressed(t.abuse_contact) || hasProtectedOutbox(t.id);
    });
    if (retry) {
        auto retries = resumableTargets(message, true);
        list.insert(list.end(), retries.begin(), retries.end());
    }
    return list;
}

void EngineFacade::sendReviewed(int64_t profile_id, bool resume, Selection selected) {
    if (selected && !selected->empty()) scheduleBatch(profile_id, false, {}, resume, resume, std::move(selected));
}

void EngineFacade::scheduleBatch(int64_t profile_id, bool dry_run, std::optional<int64_t> filter_msg_id,
                                 bool resume, bool include_rejected, Selection selected) {
    auto failed = [this, profile_id] {
        BatchDispatchSummary summary;
        summary.profile_id = profile_id;
        summary.failure = BatchDispatchSummary::Failure::Internal;
        notifyBatchComplete(summary);
    };
    if (!initialized_.load() || shutting_down_.load() || !dispatch_lane_) {
        failed();
        return;
    }
    try {
        (void)dispatch_lane_->submit([=, this] {
            if (shutting_down_.load()) return;
            try {
                (void)dispatchBatchSync(profile_id, dry_run, nullptr, nullptr, filter_msg_id, resume,
                                        include_rejected, selected);
            } catch (const std::exception&) {
                // Do not forward exceptions (which may include private data) to the UI.
                failed();
            }
        });
    } catch (const std::length_error&) {
        auto alive = alive_flag_;
        (void)reactor_.callAfter(std::chrono::milliseconds(25), [=, this] {
            if (alive->load() && !shutting_down_.load()) {
                scheduleBatch(profile_id, dry_run, filter_msg_id, resume, include_rejected, selected);
            }
        });
    } catch (...) {
        failed();
    }
}

void EngineFacade::notifyReportProgress(const core::TargetRecord& target, core::ReportStage stage, bool digest) {
    decltype(EngineObservers::on_report_progress) cb;
    {
        std::lock_guard guard(observers_mu_);
        cb = observers_.on_report_progress;
    }
    if (cb) cb({target.id, target.msg_id, target.abuse_contact, target.role, stage, digest});
}

void EngineFacade::notifyBatchComplete(const BatchDispatchSummary& summary) {
    decltype(EngineObservers::on_batch_complete) cb;
    {
        std::lock_guard<std::mutex> guard(observers_mu_);
        cb = observers_.on_batch_complete;
    }
    if (cb) cb(summary);
}

std::vector<core::RowSummary> EngineFacade::listRowSummaries() const {
    std::vector<core::RowSummary> out;
    {
        std::lock_guard<std::mutex> lock(rows_mu_);
        out.reserve(row_summaries_.size());
        for (const auto& [id, row] : row_summaries_) {
            (void)id;
            out.push_back(row);
        }
    }
    std::sort(out.begin(), out.end(), [](const core::RowSummary& a, const core::RowSummary& b) {
        return a.msg_id < b.msg_id;
    });
    return out;
}

std::optional<core::MessageDetail> EngineFacade::getMessageDetail(int64_t msg_id) const {
    const auto msg = store_.getMessageById(msg_id);
    if (!msg.has_value()) {
        return std::nullopt;
    }

    core::MessageDetail detail;
    detail.message = *msg;
    detail.hops = store_.listReceivedHops(msg_id);
    detail.artifacts = store_.listArtifacts(msg_id);
    detail.targets = store_.listTargetsForMessage(msg_id);

    {
        std::lock_guard<std::mutex> lock(rows_mu_);
        if (const auto it = auth_meta_cache_.find(msg_id); it != auth_meta_cache_.end()) {
            detail.auth = it->second.auth;
        } else {
            detail.auth = deserializeAuthSummary(msg->auth_json);
        }
    }

    if (!msg->cluster_id.empty()) {
        std::lock_guard<std::mutex> lock(cluster_mu_);
        if (auto cs = clusterer_.getSummary(msg->cluster_id); cs.has_value()) {
            detail.campaign = std::move(*cs);
        }
    }

    if (blob_store_) {
        if (const auto raw = blob_store_->get(msg->blob_sha256); raw.has_value()) {
            constexpr std::size_t kPreviewCap = 64U * 1024U;
            const std::string_view slice(
                raw->data(), std::min<std::size_t>(raw->size(), kPreviewCap));
            detail.sanitized_raw_preview = core::sanitizeUtf8(slice);
        }
    }

    for (const auto& t : detail.targets) {
        if (t.contact_kind != core::ContactKind::WebformDossier && !t.abuse_contact.empty()) {
            const auto arf = buildArfForTarget(t.id);
            if (arf.ok) {
                detail.arf_preview = arf.rfc5322_message;
                break;
            }
        }
    }

    for (const auto& t : detail.targets) {
        const auto outs = store_.listOutboxForTarget(t.id);
        for (const auto& o : outs) {
            if (!o.redacted_transcript.empty()) {
                if (!detail.redacted_transcript.empty()) {
                    detail.redacted_transcript.append("\n---\n");
                }
                detail.redacted_transcript.append(o.redacted_transcript);
            }
        }
    }

    return detail;
}

core::EngineStatus EngineFacade::status() const {
    core::EngineStatus st;
    {
        std::lock_guard<std::mutex> lock(intake_mu_);
        st.queued_messages = static_cast<uint32_t>(intake_queue_.size());
    }
    const uint64_t inflight = in_flight_messages_.load(std::memory_order_acquire);
    st.analyzing_messages = static_cast<uint32_t>(
        inflight > st.queued_messages ? (inflight - st.queued_messages) : 0U);
    st.dns_in_flight = dns_in_flight_.load(std::memory_order_acquire);
    if (owned_whodis_) {
        st.whodis_active_runs = static_cast<uint32_t>(owned_whodis_->activeRunCountForTest());
    }
    const uint64_t total_ip = metric_total_ip_lookups_.load(std::memory_order_acquire);
    const uint64_t hits = metric_cidr_cache_hits_.load(std::memory_order_acquire);
    st.whodis_cache_hit_ratio = (total_ip > 0U)
        ? (static_cast<double>(hits) / static_cast<double>(total_ip))
        : 0.0;
    st.opsec_mode = opsec_mode_.load(std::memory_order_acquire);
    st.auto_send_enabled = auto_send_enabled_.load(std::memory_order_acquire);
    st.canary_verified = canEnableAutoSend(0);
    return st;
}

std::optional<dispatch::ArfRequest> EngineFacade::buildArfRequestForTarget(
    int64_t target_id,
    std::optional<core::MungeMode> requested_munge,
    bool relay_supports_8bitmime,
    bool force_headers_only,
    int64_t smtp_profile_id,
    std::string* error) const {
    auto fail = [&](const std::string& e) -> std::optional<dispatch::ArfRequest> {
        if (error != nullptr) {
            *error = e;
        }
        return std::nullopt;
    };

    const auto target = store_.getTargetById(target_id);
    if (!target.has_value()) {
        return fail("target not found: " + std::to_string(target_id));
    }
    const auto msg = store_.getMessageById(target->msg_id);
    if (!msg.has_value()) {
        return fail("message not found for target: " + std::to_string(target->msg_id));
    }

    std::optional<std::string> raw_email;
    if (blob_store_) {
        raw_email = blob_store_->get(msg->blob_sha256);
    }
    if (!raw_email.has_value() || raw_email->empty()) {
        return fail("original raw message blob unavailable");
    }

    core::AuthSummary auth;
    uint32_t origin_asn = 0;
    std::string queue_id;
    {
        std::lock_guard<std::mutex> lock(rows_mu_);
        if (const auto it = auth_meta_cache_.find(msg->id); it != auth_meta_cache_.end()) {
            auth = it->second.auth;
            origin_asn = it->second.origin_asn;
            queue_id = it->second.queue_id;
        } else {
            auth = deserializeAuthSummary(msg->auth_json);
        }
    }

    const auto hops = store_.listReceivedHops(msg->id);
    if (queue_id.empty()) {
        for (const auto& h : hops) {
            if (h.trust_class == core::TrustClass::InjectionBoundary && !h.queue_id.empty()) {
                queue_id = h.queue_id;
                break;
            }
        }
    }

    const auto artifacts = store_.listArtifacts(msg->id);
    std::vector<std::string> all_urls;
    for (const auto& a : artifacts) {
        if (a.kind == core::ArtifactKind::Url && !a.canonical_value.empty()) {
            all_urls.push_back(a.canonical_value);
        }
    }

    const auto reasons = targetReasons(target->reasons_json);
    // Extract per-target IP/domain/resource scope persisted in reasons_json (with safe
    // fallback from operator_name for targets created by older versions of SpamSheriff).
    std::vector<std::string> target_ips;
    std::vector<std::string> target_domains;
    std::vector<std::string> target_resources;
    {
        auto readArr = [&](const char* key, std::vector<std::string>& out) {
            const auto it = reasons.find(key);
            if (it == reasons.end()) return;
            if (const auto* arr = it->second.getIf<JsonValue::Array>(); arr != nullptr) {
                for (const auto& el : *arr) {
                    if (const auto* s = el.getIf<std::string>(); s != nullptr) {
                        appendScopeUnique(out, *s);
                    }
                }
            }
        };
        readArr("target_ips", target_ips);
        readArr("target_domains", target_domains);
        readArr("target_resources", target_resources);
        if (const auto it = reasons.find("target_resource"); it != reasons.end()) {
            if (const auto* s = it->second.getIf<std::string>(); s != nullptr) {
                appendScopeUnique(target_resources, *s);
            }
        }

        // Legacy fallback: recover domain/IP scope from operator_name if absent from reasons_json.
        if (target_ips.empty() && target_domains.empty() && target_resources.empty() &&
            !target->operator_name.empty()) {
            const std::size_t lp = target->operator_name.rfind('(');
            if (lp != std::string::npos && target->operator_name.back() == ')' &&
                lp + 1U < target->operator_name.size() - 1U) {
                std::string_view inner = trimAscii(
                    std::string_view(target->operator_name).substr(lp + 1U, target->operator_name.size() - lp - 2U));
                if (target->role == core::TargetRole::HostingProvider ||
                    target->role == core::TargetRole::CdnOperator) {
                    if (inner.rfind("Hosts & Registers ", 0) == 0U) {
                        inner = trimAscii(inner.substr(18U));
                    } else if (inner.rfind("Hosts ", 0) == 0U) {
                        inner = trimAscii(inner.substr(6U));
                    } else if (inner.rfind("CDN ", 0) == 0U) {
                        inner = trimAscii(inner.substr(4U));
                    }
                    std::size_t pos = 0;
                    while (pos < inner.size()) {
                        const std::size_t comma = inner.find(',', pos);
                        const std::string_view tok = trimAscii(
                            comma == std::string_view::npos ? inner.substr(pos) : inner.substr(pos, comma - pos));
                        const std::size_t at_sep = tok.find(" @ ");
                        if (at_sep != std::string_view::npos) {
                            const std::string_view dom_tok = trimAscii(tok.substr(0, at_sep));
                            const std::string_view ip_tok = trimAscii(tok.substr(at_sep + 3U));
                            if (isValidHostname(dom_tok)) appendScopeUnique(target_domains, dom_tok);
                            if (forensics::isGlobalUnicastIp(ip_tok)) appendScopeUnique(target_ips, ip_tok);
                        }
                        if (comma == std::string_view::npos) break;
                        pos = comma + 1U;
                    }
                } else if (target->role == core::TargetRole::Registrar ||
                           target->role == core::TargetRole::AuthoritativeDns) {
                    std::size_t pos = 0;
                    while (pos < inner.size()) {
                        const std::size_t comma = inner.find(',', pos);
                        const std::string_view tok = trimAscii(
                            comma == std::string_view::npos ? inner.substr(pos) : inner.substr(pos, comma - pos));
                        if (isValidHostname(tok)) appendScopeUnique(target_domains, tok);
                        if (comma == std::string_view::npos) break;
                        pos = comma + 1U;
                    }
                } else if (target->role == core::TargetRole::SaasBackend ||
                           target->role == core::TargetRole::UrlShortener) {
                    if (inner.rfind("Drop-box: ", 0) == 0U) {
                        appendScopeUnique(target_resources, trimAscii(inner.substr(10U)));
                    } else {
                        appendScopeUnique(target_resources, inner);
                        const std::string host = extractHostFromUrl(inner);
                        if (isValidHostname(host)) appendScopeUnique(target_domains, host);
                    }
                }
            }
        }
    }

    const bool is_origin_role =
        target->role == core::TargetRole::OriginNetwork ||
        target->role == core::TargetRole::OriginAsn ||
        target->role == core::TargetRole::EspOperator ||
        target->role == core::TargetRole::CompromisedHost;

    std::vector<std::string> reported_uris;
    auto pushUriUnique = [&](std::string_view uri) {
        if (uri.empty() || reported_uris.size() >= 10U) return;
        for (const auto& ex : reported_uris) {
            if (ex == uri) return;
        }
        reported_uris.emplace_back(uri);
    };

    if (is_origin_role) {
        for (const auto& u : all_urls) {
            pushUriUnique(u);
        }
    } else {
        // Non-origin targets (HostingProvider, CdnOperator, Registrar, SaasBackend, UrlShortener)
        // receive ONLY URLs matching that operator's own domains or exact reported resources.
        bool matched_explicit_http_resource = false;
        for (const auto& res_item : target_resources) {
            if (res_item.rfind("http://", 0) == 0U || res_item.rfind("https://", 0) == 0U) {
                pushUriUnique(res_item);
                matched_explicit_http_resource = true;
            }
        }
        if (!matched_explicit_http_resource && !target_domains.empty()) {
            // Sibling hosts can use entirely different providers. Only the DNS
            // operator/registrar is responsible for the registered domain as a whole.
            const bool domain_scope = target->role == core::TargetRole::Registrar ||
                                      target->role == core::TargetRole::AuthoritativeDns;
            for (const auto& u : all_urls) {
                const std::string u_host = extractHostFromUrl(u);
                if (u_host.empty()) continue;
                if (std::ranges::any_of(target_domains, [&](const auto& domain) {
                        const auto lower = core::toLowerAscii(domain);
                        return domain_scope ? isExactOrSubdomainOf(u_host, lower) : u_host == lower;
                    })) {
                    pushUriUnique(u);
                }
            }
        }
    }

    dispatch::ArfRequest req;
    req.reporter_from = resolveReporterFromEmail(smtp_profile_id);
    req.abuse_to = target->abuse_contact;
    req.feedback_type = "abuse";
    req.report_time_utc = effectiveNowUtc();
    req.arrival_time_utc = msg->arrived_at;
    req.source_ip = msg->injection_ip;
    req.source_asn = origin_asn;
    if ((target->role == core::TargetRole::HostingProvider ||
         target->role == core::TargetRole::CdnOperator) &&
        !target_ips.empty()) {
        req.target_host_ip = target_ips.front();
        req.target_host_ips = std::move(target_ips);
    }
    req.queue_id = queue_id;
    // Each matched ESP has its own account reference. Never take the first
    // tenant found in the whole message, which may belong to another service.
    if (is_origin_role) {
        for (const auto& value : target_resources) {
            const auto colon = value.find(':');
            if (colon == std::string::npos || colon + 1 == value.size()) continue;
            const bool tenant = std::ranges::any_of(artifacts, [&](const auto& a) {
                return a.kind == core::ArtifactKind::EspTenant && a.canonical_value == value;
            });
            if (tenant) {
                req.esp_account_ref = value.substr(colon + 1);
                break;
            }
        }
    }
    req.chain.enabled = messageChainEnabled(msg->id);
    if (auto i = reasons.find("delivery_notice"); i != reasons.end() && i->second.getIf<bool>()) {
        req.chain.delivery_notice = *i->second.getIf<bool>();
    }
    req.chain.trusted_ingress = !msg->injection_ip.empty() && std::ranges::any_of(hops, [&](const auto& hop) {
        return hop.trust_class == core::TrustClass::InjectionBoundary && hop.from_ip == msg->injection_ip;
    });
    if (req.chain.enabled) {
        std::unordered_set<std::string> hosts;
        for (const auto& url : all_urls) {
            if (auto host = extractHostFromUrl(url); !host.empty()) hosts.insert(std::move(host));
        }
        req.chain.link_hosts = hosts.size();
        for (const auto& other : store_.listTargetsForMessage(msg->id)) {
            if (other.abuse_contact.empty() || other.evidence_class == core::EvidenceClass::ClassC_Unauthenticated ||
                other.decision_state == core::DecisionState::Suppressed ||
                other.decision_state == core::DecisionState::Skipped) continue;
            req.chain.roles.push_back(other.role);
        }
    }
    if (!target_domains.empty()) {
        req.reported_domain = target_domains.front();
        req.reported_domains = std::move(target_domains);
    }
    if (!target_resources.empty()) {
        req.reported_resource = target_resources.front();
    }
    req.reported_uris = std::move(reported_uris);
    req.target_operator = target->operator_name;
    req.target_role = target->role;
    req.raw_original_email = std::move(*raw_email);
    req.auth = std::move(auth);
    req.user_identities = snapshotUserIdentities();
    req.relay_supports_8bitmime = relay_supports_8bitmime;
    req.force_headers_only = force_headers_only;

    if (requested_munge.has_value()) {
        req.requested_munge_mode = requested_munge;
    } else if (const auto override_mode = targetMungeMode(target_id); override_mode.has_value()) {
        req.requested_munge_mode = *override_mode;
    } else if ((target->eligibility_flags & forensics::EligibilityFlags::kFlagStrictPrivacyMungeRequired) != 0ULL) {
        req.requested_munge_mode = core::MungeMode::StrictPrivacy;
    } else {
        req.requested_munge_mode = core::MungeMode::DkimSafe;
    }

    return req;
}

dispatch::ArfBuildResult EngineFacade::buildArfForTarget(
    int64_t target_id,
    std::optional<core::MungeMode> requested_munge,
    bool relay_supports_8bitmime,
    bool force_headers_only,
    int64_t smtp_profile_id) const {
    std::string build_error;
    auto req = buildArfRequestForTarget(
        target_id,
        requested_munge,
        relay_supports_8bitmime,
        force_headers_only,
        smtp_profile_id,
        &build_error);
    if (!req.has_value()) {
        dispatch::ArfBuildResult err;
        err.error = std::move(build_error);
        return err;
    }
    return dispatch::ArfBuilder::build(*req);
}

std::string EngineFacade::buildDossierForTarget(
    int64_t target_id,
    std::optional<core::MungeMode> requested_munge,
    int64_t smtp_profile_id) const {
    auto req = buildArfRequestForTarget(
        target_id,
        requested_munge,
        true,
        false,
        smtp_profile_id,
        nullptr);
    if (!req.has_value()) {
        return {};
    }
    return dispatch::WebformDossierExporter::buildDossierText(*req);
}

dispatch::AbuseForm EngineFacade::buildFormForTarget(int64_t target_id) const {
    auto req = buildArfRequestForTarget(target_id, core::MungeMode::StrictPrivacy, true, false, 0, nullptr);
    return req ? dispatch::WebformDossierExporter::buildForm(*req) : dispatch::AbuseForm{};
}

std::string EngineFacade::reportPortal(const core::TargetRecord& target) const {
    if (target.contact_kind == core::ContactKind::WebformDossier) return target.abuse_contact;
    const auto reasons = targetReasons(target.reasons_json);
    if (auto it = reasons.find("service_portal"); it != reasons.end()) {
        if (const auto* url = it->second.getIf<std::string>()) return *url;
    }
    const auto* op = reportOperator(target);
    // The Gmail sender form cannot handle Google-hosted websites or storage.
    if (op && op->abuse_email == "abuse@google.com" &&
        target.role != core::TargetRole::OriginNetwork && target.role != core::TargetRole::EspOperator &&
        target.role != core::TargetRole::OriginAsn) return {};
    return op ? op->webform_url : std::string{};
}

bool EngineFacade::needsReportForm(const core::TargetRecord& target) const {
    using enum core::DecisionState;
    if (target.form_submitted) return false;
    const auto state = target.decision_state;
    if (state == Rejected) return true;
    if (target.contact_kind == core::ContactKind::WebformDossier) {
        return state == Draft || state == ReviewHold || state == Approved;
    }
    // On later messages, a known hard bounce presents as Suppressed. An
    // operator block, cooldown or an uncertain delivery is not a form prompt.
    if (state != Suppressed) return false;
    std::lock_guard lock(config_mu_);
    return bounced_mailboxes_.contains(core::toLowerAscii(target.abuse_contact));
}

void EngineFacade::appendReportForm(
    std::vector<core::ReportFormLink>& forms, const core::TargetRecord& target) const {
    if (!needsReportForm(target)) return;
    auto url = reportPortal(target);
    if (!dispatch::WebformDossierExporter::isAllowedCuratedPortalUrl(url, curated_portals_)) return;
    const auto* op = reportOperator(target);
    auto provider = op ? op->name : target.operator_name;
    if (provider.empty()) provider = url.substr(8, url.find('/', 8) - 8);
    forms.push_back({target.msg_id, target.id, std::move(provider), std::move(url),
                     target.decision_state == core::DecisionState::Rejected});
}

const forensics::VerifiedOperatorEntry* EngineFacade::reportOperator(const core::TargetRecord& target) const {
    return policy_engine_.findVerifiedOperator(target.abuse_contact, {}, 0U);
}

std::size_t EngineFacade::writeArfDraftsToDir(
    const std::filesystem::path& out_dir,
    std::optional<core::MungeMode> requested_munge,
    std::string* error) const {
    if (error != nullptr) error->clear();
    if (out_dir.empty()) {
        if (error != nullptr) {
            *error = "output directory is empty";
        }
        return 0U;
    }
    if (!core::ensureSecureDir(out_dir, 0700U)) {
        if (error != nullptr) {
            *error = "failed to create output directory: " + core::pathToUtf8(out_dir);
        }
        return 0U;
    }

    std::size_t written = 0U;
    const auto messages = store_.listMessages(5000);
    for (const auto& msg : messages) {
        if (msg.archived || msg.state == core::MessageState::Ignored) continue;
        const auto targets = store_.listTargetsForMessage(msg.id);
        for (const auto& t : targets) {
            if (t.form_submitted || !isEligibleForArfDraft(t.decision_state)) {
                continue;
            }
            if (t.contact_kind == core::ContactKind::WebformDossier || t.abuse_contact.empty()) {
                continue;
            }
            const auto arf = buildArfForTarget(t.id, requested_munge);
            if (!arf.ok) {
                if (error != nullptr && error->empty()) {
                    *error = "failed to build draft for target " + std::to_string(t.id) + ": " + arf.error;
                }
                continue;
            }
            const std::filesystem::path file_path =
                out_dir / core::utf8ToPath("arf_msg" + std::to_string(msg.id) +
                                           "_target" + std::to_string(t.id) + ".eml");
            std::ofstream ofs(file_path, std::ios::binary | std::ios::trunc);
            if (ofs.is_open()) {
                ofs.write(arf.rfc5322_message.data(), static_cast<std::streamsize>(arf.rfc5322_message.size()));
                ofs.close();
            }
            if (ofs) {
                ++written;
            } else if (error != nullptr && error->empty()) {
                *error = "failed to write draft: " + core::pathToUtf8(file_path);
            }
        }
    }
    return written;
}

bool EngineFacade::sendApprovedBatchSync(
    int64_t profile_id,
    bool dry_run,
    std::vector<DispatchItemResult>* results_out,
    std::string* error,
    std::optional<int64_t> filter_msg_id) {
    return dispatchBatchSync(profile_id, dry_run, results_out, error, filter_msg_id, false, false);
}

bool EngineFacade::resumeFailedBatchSync(
    int64_t profile_id, bool dry_run, bool include_rejected,
    std::vector<DispatchItemResult>* results_out, std::string* error, std::optional<int64_t> filter_msg_id) {
    return dispatchBatchSync(profile_id, dry_run, results_out, error, filter_msg_id, true, include_rejected);
}

bool EngineFacade::dispatchBatchSync(int64_t profile_id, bool dry_run,
                                     std::vector<DispatchItemResult>* results_out, std::string* error,
                                     std::optional<int64_t> filter_msg_id, bool resume, bool include_rejected,
                                     Selection selected) {
    BatchDispatchSummary summary;
    summary.profile_id = profile_id;
    const bool ok =
        runBatch(summary, dry_run, results_out, error, filter_msg_id, resume, include_rejected, selected);
    if (!ok && summary.failure == BatchDispatchSummary::Failure::None) {
        summary.failure = BatchDispatchSummary::Failure::Internal;
    }
    // Notify once, after any dispatch lock is released, including on early failure.
    notifyBatchComplete(summary);
    return ok;
}

bool EngineFacade::runBatch(BatchDispatchSummary& summary, bool dry_run,
                            std::vector<DispatchItemResult>* results_out, std::string* error,
                            std::optional<int64_t> filter_msg_id, bool resume, bool include_rejected,
                            Selection selected) {
    const auto profile_id = summary.profile_id;
    if (!initialized_.load(std::memory_order_acquire)) {
        if (error != nullptr) {
            *error = "engine is not initialized";
        }
        return false;
    }

    auto collectApprovedTargets = [&]() {
        auto list = store_.listTargetsByState(core::DecisionState::Approved);
        if (filter_msg_id.has_value()) {
            const int64_t want_msg = *filter_msg_id;
            list.erase(
                std::remove_if(list.begin(), list.end(), [want_msg](const core::TargetRecord& t) {
                    return t.msg_id != want_msg;
                }),
                list.end());
        }
        std::erase_if(list, [&](const auto& t) { return !canDispatchMessage(t.msg_id) || hasProtectedOutbox(t.id); });
        if (resume && dry_run) {
            const auto retries = resumableTargets(filter_msg_id, include_rejected);
            list.insert(list.end(), retries.begin(), retries.end());
        }
        std::erase_if(list,
                      [&](const auto& t) { return t.form_submitted || (selected && !selected->contains(t.id)); });
        return list;
    };

    using Stage = core::ReportStage;
    auto appendSkippedResult = [&](const core::TargetRecord& target, std::string detail) {
        notifyReportProgress(target, Stage::Skipped);
        ++summary.skipped_count;
        if (results_out == nullptr) {
            return;
        }
        DispatchItemResult item;
        item.target_id = target.id;
        item.msg_id = target.msg_id;
        item.abuse_contact = target.abuse_contact;
        item.dry_run = dry_run;
        item.smtp_result.final_state = core::DecisionState::Skipped;
        item.smtp_result.error_detail = std::move(detail);
        item.smtp_result.redacted_transcript = item.smtp_result.error_detail;
        results_out->push_back(std::move(item));
    };

    // Dry-run path: compose ARFs without acquiring DispatchLock or touching SMTP.
    if (dry_run) {
        const auto approved = collectApprovedTargets();
        for (const auto& t : approved) {
            if (t.contact_kind == core::ContactKind::WebformDossier || t.abuse_contact.empty()) {
                ++summary.skipped_count;
                continue;
            }
            const auto arf = buildArfForTarget(t.id, std::nullopt, true, false, profile_id);
            DispatchItemResult item;
            item.target_id = t.id;
            item.msg_id = t.msg_id;
            item.abuse_contact = t.abuse_contact;
            item.dry_run = true;
            item.smtp_result.final_state = arf.ok ? core::DecisionState::Skipped : core::DecisionState::Deferred;
            item.smtp_result.redacted_transcript = arf.ok
                ? ("dry-run: composed ARF " + arf.arf_message_id)
                : ("dry-run: ARF build failed: " + arf.error);
            if (arf.ok) ++summary.skipped_count;
            else ++summary.deferred_count;
            if (!arf.ok) {
                item.smtp_result.error_detail = arf.error;
            }
            if (results_out != nullptr) {
                results_out->push_back(std::move(item));
            }
        }
        return true;
    }

    // Resolve SMTP profile
    std::optional<core::ProfileRecord> profile;
    if (profile_id > 0) {
        profile = store_.getProfile(profile_id);
    } else {
        const auto smtp_profiles = store_.listProfiles(core::ProfileKind::Smtp);
        if (!smtp_profiles.empty()) {
            profile = smtp_profiles.front();
        }
    }
    if (!profile.has_value() || profile->kind != core::ProfileKind::Smtp) {
        summary.failure = BatchDispatchSummary::Failure::MissingProfile;
        if (error != nullptr) {
            *error = "no configured SMTP profile found";
        }
        return false;
    }

    core::SecureString decrypted_secret;
    if (!profile->secret_ref.empty()) {
        std::string dec_err;
        auto dec = vault_.decrypt(profile->id, kVaultPasswordField, profile->secret_ref, &dec_err);
        if (!dec.has_value()) {
            summary.failure = BatchDispatchSummary::Failure::Credentials;
            if (error != nullptr) {
                *error = "failed to decrypt SMTP profile secret: " + dec_err;
            }
            return false;
        }
        decrypted_secret = std::move(*dec);
    }

    // Acquire exclusive multi-process dispatch.lock before claiming/sending.
    store::DispatchLock lock(store_.dispatchLockPath());
    if (!lock.acquire(error)) {
        summary.failure = BatchDispatchSummary::Failure::DispatchLock;
        return false;
    }

    // Recover any crash-orphaned SENDING rows under the held lock.
    if (!store_.recoverOrphanedSending(lock, error)) return false;
    summary.profile_id = profile->id;
    if (resume) {
        smtp_pool_->resumeProfile(profile->id, true);
        for (const auto& t : resumableTargets(filter_msg_id, include_rejected)) {
            if (selected && !selected->contains(t.id)) continue;
            bool restored = false;
            if (!store_.stateTransaction(
                    [&] {
                        const auto current = store_.getTargetById(t.id);
                        if (!current || current->form_submitted || current->decision_state != t.decision_state ||
                            !canDispatchMessage(t.msg_id)) {
                            return true;
                        }
                        restored =
                            store_.updateTargetDecision(t.id, core::DecisionState::Approved, std::nullopt, error);
                        return restored;
                    },
                    error))
                return false;
            if (!restored) continue;
            updateRowSummaryForMessage(t.msg_id);
            std::lock_guard<std::mutex> guard(cooldown_mu_);
            retry_targets_.insert(t.id);
        }
    }

    struct DigestGroup {
        std::string abuse_contact;
        std::string campaign_id;
        std::vector<core::TargetRecord> targets;
        std::vector<dispatch::DigestSample> samples;
    };

    // Enqueue all currently Approved targets with deterministic dedup keys + CooldownCoalescer.
    const auto approved = collectApprovedTargets();
    std::unordered_map<int64_t, dispatch::ArfBuildResult> prepared_arfs;
    std::unordered_map<int64_t, std::vector<core::TargetRecord>> targets_by_outbox;
    std::unordered_map<std::string, DigestGroup> digest_groups;

    const int64_t now_utc = effectiveNowUtc();
    const std::string mail_from = resolveReporterFromEmail(profile->id);

    for (const auto& t : approved) notifyReportProgress(t, Stage::Preparing);
    for (const auto& t : approved) {
        if (t.contact_kind == core::ContactKind::WebformDossier || t.abuse_contact.empty()) {
            appendSkippedResult(t, "no email recipient");
            continue;
        }
        if (isContactPermanentlySuppressed(t.abuse_contact)) {
            if (store_.updateTargetDecision(t.id, core::DecisionState::Suppressed)) {
                updateRowSummaryForMessage(t.msg_id);
            }
            appendSkippedResult(t, "suppressed abuse contact");
            continue;
        }

        // Validate the real ARF and immutable original blob BEFORE consuming any cooldown state.
        std::string build_error;
        auto req = buildArfRequestForTarget(t.id, std::nullopt, true, false, profile->id, &build_error);
        if (!req) {
            appendSkippedResult(t, "ARF build failed: " + build_error);
            continue;
        }
        const auto arf = dispatch::ArfBuilder::build(*req);
        if (!arf.ok) {
            appendSkippedResult(t, "ARF build failed: " + arf.error);
            continue;
        }

        // Some providers open one case per URL. Use the exact scoped URLs
        // across messages and restarts, without retaining them in the outbox.
        std::string url_hash;
        const auto* op = reportOperator(t);
        if (op && op->deduplicate_urls && !req->reported_uris.empty() &&
            (t.role == core::TargetRole::SaasBackend || t.role == core::TargetRole::HostingProvider ||
             t.role == core::TargetRole::CdnOperator || t.role == core::TargetRole::UrlShortener)) {
            std::ranges::sort(req->reported_uris);
            auto key = core::toLowerAscii(t.abuse_contact);
            for (const auto& url : req->reported_uris) key.append("\n").append(url);
            url_hash = core::sha256Hex(key);
            if (store_.hasRecentUrlReport(url_hash, now_utc - dispatch::CooldownCoalescer::kResourceDedupWindowSec)) {
                const std::string reason = "Repeat URL. Check the existing report before following up.";
                holdTarget(t.id, reason);
                appendSkippedResult(t, reason);
                continue;
            }
        }

        const auto msg = store_.getMessageById(t.msg_id);
        dispatch::DigestSample sample;
        if (msg.has_value()) {
            sample.message_sha256 = msg->sha256;
            sample.arrival_time_utc = msg->arrived_at;
            sample.source_ip = msg->injection_ip;
            sample.subject_utf8 = msg->subject_utf8;
            for (const auto& h : store_.listReceivedHops(msg->id)) {
                if (h.trust_class == core::TrustClass::InjectionBoundary && !h.queue_id.empty()) {
                    sample.queue_id = h.queue_id;
                    break;
                }
            }
        }

        const std::string campaign_id = t.cluster_id.empty()
            ? ("single-" + std::to_string(t.id))
            : t.cluster_id;
        dispatch::CooldownCoalescer::Decision cd;
        {
            std::lock_guard<std::mutex> cd_lock(cooldown_mu_);
            if (retry_targets_.contains(t.id)) {
                cd.action = dispatch::CooldownCoalescer::Action::SendIndividual;
            } else {
                cd = cooldown_.evaluateAndRecord(
                    t.abuse_contact,
                    campaign_id,
                    t.abuse_contact + "|" + std::string(core::toString(t.role)) + "|" + std::to_string(t.msg_id),
                    t.frozen_evidence_sha256.empty() ? std::to_string(t.id) : t.frozen_evidence_sha256,
                    now_utc,
                    sample);
            }
        }

        if (cd.action == dispatch::CooldownCoalescer::Action::Suppress) {
            if (store_.updateTargetDecision(t.id, core::DecisionState::Suppressed)) {
                updateRowSummaryForMessage(t.msg_id);
            }
            appendSkippedResult(t, "cooldown suppressed report");
            continue;
        }

        if (cd.action == dispatch::CooldownCoalescer::Action::CoalesceIntoDigest) {
            const std::string group_key = core::toLowerAscii(t.abuse_contact) + "\x1F" + core::toLowerAscii(campaign_id);
            auto& group = digest_groups[group_key];
            group.abuse_contact = t.abuse_contact;
            group.campaign_id = campaign_id;
            group.targets.push_back(t);
            group.samples.push_back(sample);
            continue;
        }

        core::OutboxDispatchRecord out_rec;
        out_rec.target_id = t.id;
        out_rec.profile_id = profile->id;
        out_rec.arf_message_id = arf.arf_message_id;
        out_rec.dedup_key = "target:" + std::to_string(t.id);
        if (!url_hash.empty()) out_rec.dedup_key = "urls:" + url_hash + ":" + out_rec.dedup_key;
        out_rec.state = core::DecisionState::Queued;
        out_rec.created_at = now_utc;

        std::string enq_err;
        const auto outbox_id = store_.enqueueOutbox(out_rec, &enq_err);
        if (outbox_id.has_value()) {
            prepared_arfs[*outbox_id] = arf;
            targets_by_outbox[*outbox_id] = {t};
            notifyReportProgress(t, Stage::Queued);
            (void)store_.updateTargetDecision(t.id, core::DecisionState::Queued);
            updateRowSummaryForMessage(t.msg_id);
        } else {
            appendSkippedResult(t, "outbox enqueue failed: " + enq_err);
        }
    }

    // Flush every pending digest exactly once as a single-Part-3 representative ARF.
    // Validate & enqueue BEFORE consuming cooldown digest state so build/enqueue failures
    // never lose pending digest samples or permanently suppress unsent targets.
    for (auto& [group_key, group] : digest_groups) {
        (void)group_key;
        if (group.targets.empty() || group.samples.empty()) {
            continue;
        }

        bool cap_reached = false;
        {
            std::lock_guard<std::mutex> cd_lock(cooldown_mu_);
            cap_reached = cooldown_.globalCountLast24h(group.abuse_contact, now_utc) >=
                          dispatch::CooldownCoalescer::kGlobalContactCap24h;
        }
        if (cap_reached) {
            for (const auto& t : group.targets) {
                appendSkippedResult(t, "cooldown global 24h contact cap reached");
            }
            continue;
        }

        const auto representative = group.targets.front();
        std::string req_error;
        auto req = buildArfRequestForTarget(
            representative.id,
            std::nullopt,
            true,
            false,
            profile->id,
            &req_error);
        if (!req.has_value()) {
            for (const auto& t : group.targets) {
                appendSkippedResult(t, "digest ARF build failed: " + req_error);
            }
            continue;
        }
        req->incident_count = static_cast<uint32_t>(group.samples.size());
        req->digest_samples = group.samples;

        const auto digest_arf = dispatch::ArfBuilder::build(*req);
        if (!digest_arf.ok) {
            for (const auto& t : group.targets) {
                appendSkippedResult(t, "digest ARF build failed: " + digest_arf.error);
            }
            continue;
        }

        core::OutboxDispatchRecord out_rec;
        out_rec.target_id = representative.id;
        out_rec.profile_id = profile->id;
        out_rec.arf_message_id = digest_arf.arf_message_id;
        out_rec.dedup_key = "digest:" + core::toLowerAscii(group.abuse_contact) + ":" +
                            core::toLowerAscii(group.campaign_id) + ":" + std::to_string(representative.id);
        out_rec.state = core::DecisionState::Queued;
        out_rec.created_at = now_utc;

        std::string enq_err;
        // All digest members must still be sendable when the representative enters the outbox.
        std::optional<int64_t> outbox_id;
        if (!store_.stateTransaction(
                [&] {
                    for (const auto& t : group.targets) {
                        if (!canDispatchMessage(t.msg_id) ||
                            store_.getTargetById(t.id).value_or(core::TargetRecord{}).form_submitted) {
                            enq_err = "digest member deleted, ignored or archived";
                            return false;
                        }
                        if (!store_.updateTargetDecision(t.id, core::DecisionState::Queued, std::nullopt,
                                                         &enq_err)) {
                            return false;
                        }
                    }
                    outbox_id = store_.enqueueOutbox(out_rec, &enq_err);
                    return outbox_id && store_.linkDigest(*outbox_id, group.targets);
                },
                &enq_err)) {
            for (const auto& t : group.targets) {
                appendSkippedResult(t, "digest outbox enqueue failed: " + enq_err);
            }
            continue;
        }

        // Consume digest slot in cooldown tracker strictly AFTER successful build & enqueue.
        {
            std::lock_guard<std::mutex> cd_lock(cooldown_mu_);
            (void)cooldown_.takeDigestToSend(group.abuse_contact, group.campaign_id, now_utc);
        }

        prepared_arfs[*outbox_id] = digest_arf;
        targets_by_outbox[*outbox_id] = group.targets;
        for (const auto& t : group.targets) {
            notifyReportProgress(t, Stage::Queued, true);
            updateRowSummaryForMessage(t.msg_id);
        }
    }

    if (!targets_by_outbox.empty()) {
        notifyRowsChanged();
    }

    // A reviewed send must never drain another pending batch, even after a crash.
    std::vector<int64_t> approved_outbox;
    if (selected) {
        for (const auto& [id, _] : prepared_arfs)
            approved_outbox.push_back(id);
        std::sort(approved_outbox.begin(), approved_outbox.end(), std::greater<>{});
    }
    for (;;) {
        auto done = std::make_shared<std::promise<std::pair<std::optional<int64_t>, dispatch::SmtpSendResult>>>();
        auto fut = done->get_future();

        if (selected && approved_outbox.empty()) break;
        const auto claim_id = selected ? approved_outbox.back() : 0;
        if (selected) approved_outbox.pop_back();
        smtp_pool_->dispatchNextOutbox(
            store_, lock, *profile,
            [&](const core::OutboxDispatchRecord& claimed) -> std::optional<dispatch::SmtpSendRequest> {
                dispatch::ArfBuildResult arf;
                core::TargetRecord target;
                if (const auto it = prepared_arfs.find(claimed.id); it != prepared_arfs.end()) {
                    arf = std::move(it->second);
                    target = targets_by_outbox[claimed.id].front();
                } else {
                    if (claimed.dedup_key.rfind("digest:", 0) == 0U) {
                        return std::nullopt;
                    }
                    auto t_opt = store_.getTargetById(claimed.target_id);
                    if (!t_opt.has_value()) {
                        return std::nullopt;
                    }
                    target = *t_opt;
                    arf = buildArfForTarget(target.id, std::nullopt, true, false, profile->id);
                    if (!arf.ok) {
                        return std::nullopt;
                    }
                    targets_by_outbox[claimed.id] = {target};
                }

                const auto& members = targets_by_outbox.at(claimed.id);
                const bool digest = claimed.dedup_key.starts_with("digest:");
                for (const auto& sending_target : members) {
                    notifyReportProgress(sending_target, Stage::Connecting, digest);
                    (void)store_.updateTargetDecision(sending_target.id, core::DecisionState::Sending);
                    updateRowSummaryForMessage(sending_target.msg_id);
                }
                notifyRowsChanged();

                dispatch::SmtpSendRequest sreq;
                sreq.profile = *profile;
                sreq.secret = std::string(decrypted_secret.view());
                sreq.mail_from = mail_from;
                sreq.rcpt_to = target.abuse_contact;
                sreq.rfc5322_message = std::move(arf.rfc5322_message);
                sreq.requires_8bitmime = arf.requires_8bitmime;
                sreq.tls_override = options_.smtp_tls_override;
                sreq.on_stage = [this, members, digest](Stage stage) {
                    for (const auto& t : members) notifyReportProgress(t, stage, digest);
                };
                sreq.on_transcript_line = [this](std::string_view line) {
                    emitTranscriptLine(std::string(line));
                };
                return sreq;
            },
            [done](std::optional<int64_t> outbox_id, dispatch::SmtpSendResult res) mutable {
                done->set_value({outbox_id, std::move(res)});
            },
            claim_id);

        auto [outbox_id, smtp_res] = fut.get();
        summary.profile_paused = smtp_res.profile_paused || smtp_pool_->isProfilePaused(profile->id);
        summary.quota_exceeded = smtp_res.quota_exceeded;
        if (summary.profile_paused || summary.quota_exceeded) {
            summary.retry_after_seconds = smtp_res.retry_after_seconds;
            summary.pause_or_quota_detail = smtp_res.error_detail.empty()
                ? "SMTP profile paused" : smtp_res.error_detail;
        }
        if (!outbox_id.has_value()) {
            break;
        }

        std::vector<core::TargetRecord> affected_targets;
        if (const auto tit = targets_by_outbox.find(*outbox_id); tit != targets_by_outbox.end()) {
            affected_targets = tit->second;
        }
        if (affected_targets.empty()) {
            if (const auto orec = store_.getOutboxById(*outbox_id); orec.has_value()) {
                if (const auto trec = store_.getTargetById(orec->target_id); trec.has_value()) {
                    affected_targets.push_back(*trec);
                }
            }
        }

        int64_t target_id = 0;
        int64_t msg_id = 0;
        std::string contact;
        if (!affected_targets.empty()) {
            target_id = affected_targets.front().id;
            msg_id = affected_targets.front().msg_id;
            contact = affected_targets.front().abuse_contact;
        }

        const core::DecisionState final_state = smtp_res.delivery_unknown
            ? core::DecisionState::DeliveryUnknown
            : smtp_res.final_state;

        const auto count = std::max<std::size_t>(1, affected_targets.size());
        Stage outcome = Stage::Skipped;
        switch (final_state) {
            case core::DecisionState::Accepted:
                summary.sent_count += count;
                outcome = Stage::Accepted;
                break;
            case core::DecisionState::Deferred:
                summary.deferred_count += count;
                outcome = Stage::Deferred;
                break;
            case core::DecisionState::Rejected:
                summary.rejected_count += count;
                outcome = Stage::Rejected;
                break;
            case core::DecisionState::DeliveryUnknown:
                summary.delivery_unknown_count += count;
                outcome = Stage::Unconfirmed;
                break;
            default:
                summary.skipped_count += count;
                break;
        }
        {
            std::lock_guard<std::mutex> guard(cooldown_mu_);
            for (const auto& t : affected_targets) retry_targets_.erase(t.id);
        }

        std::vector<int64_t> affected_msg_ids;
        for (const auto& target : affected_targets) {
            notifyReportProgress(target, outcome, affected_targets.size() > 1);
            (void)store_.updateTargetDecision(target.id, final_state);
            if (std::find(affected_msg_ids.begin(), affected_msg_ids.end(), target.msg_id) == affected_msg_ids.end()) {
                affected_msg_ids.push_back(target.msg_id);
            }
        }
        for (const int64_t affected_msg_id : affected_msg_ids) {
            persistMessageStateAfterDispatch(affected_msg_id);
            updateRowSummaryForMessage(affected_msg_id);
        }
        if (!affected_msg_ids.empty()) {
            notifyRowsChanged();
        }

        if (smtp_res.suppress_recipient && !contact.empty()) {
            suppressContact(contact, "smtp_51x", smtp_res.error_detail);
        }

        {
            std::function<void(int64_t, dispatch::SmtpSendResult)> cb;
            {
                std::lock_guard<std::mutex> olock(observers_mu_);
                cb = observers_.on_dispatch_complete;
            }
            if (cb) {
                cb(target_id, smtp_res);
            }
        }

        if (results_out != nullptr) {
            DispatchItemResult item;
            item.target_id = target_id;
            item.msg_id = msg_id;
            item.outbox_id = *outbox_id;
            item.abuse_contact = contact;
            item.dry_run = false;
            item.smtp_result = std::move(smtp_res);
            results_out->push_back(std::move(item));
        }

        if (summary.quota_exceeded || summary.profile_paused) break;
    }

    if (summary.quota_exceeded || summary.profile_paused) {
        std::vector<int64_t> deferred;
        if (!store_.deferQueuedOutboxForProfile(
                profile->id, lock, summary.pause_or_quota_detail, &deferred, error)) return false;

        // Only the representative of a digest has an outbox row.
        std::unordered_set<int64_t> ids(deferred.begin(), deferred.end());
        for (const auto& [outbox_id, members] : targets_by_outbox) {
            (void)outbox_id;
            if (!members.empty() && ids.contains(members.front().id)) {
                for (const auto& member : members) ids.insert(member.id);
            }
        }
        std::unordered_set<int64_t> messages;
        for (auto id : ids) {
            const auto t = store_.getTargetById(id);
            if (!t || t->decision_state == core::DecisionState::Accepted ||
                t->decision_state == core::DecisionState::DeliveryUnknown) continue;
            if (!store_.updateTargetDecision(id, core::DecisionState::Deferred, std::nullopt, error)) return false;
            messages.insert(t->msg_id);
            notifyReportProgress(*t, Stage::Deferred);
            ++summary.deferred_count;
        }
        for (auto msg_id : messages) {
            persistMessageStateAfterDispatch(msg_id);
            updateRowSummaryForMessage(msg_id);
        }
    }
    notifyRowsChanged();
    lock.release();
    return true;
}

forensics::MailhostCalibrationResult EngineFacade::calibrateMailhostsFromDir(
    const std::filesystem::path& dir,
    bool persist) {
    forensics::MailhostCalibrationResult res;
    std::error_code ec;
    if (!std::filesystem::is_directory(dir, ec) || ec) {
        res.error = "calibration directory does not exist: " + core::pathToUtf8(dir);
        return res;
    }

    parser::ParseOptions popts;
    popts.extract_urls = false;
    popts.extract_pdf_links = false;
    popts.run_esp_saas_rules = false;
    popts.compute_hashes = false;

    std::vector<core::ParsedMessage> samples;
    std::vector<std::filesystem::path> files;
    for (const auto& ent : std::filesystem::directory_iterator(dir, ec)) {
        if (ec) break;
        if (!ent.is_regular_file(ec) || ec) continue;
        const std::string ext = core::toLowerAscii(core::pathToUtf8(ent.path().extension()));
        if (ext == ".eml" || ext == ".mbox") {
            files.push_back(ent.path());
        }
    }
    std::sort(files.begin(), files.end());

    for (const auto& f : files) {
        const std::string ext = core::toLowerAscii(core::pathToUtf8(f.extension()));
        if (ext == ".mbox") {
            (void)parser::streamMboxFile(f, [&](parser::SplitMessage&& sm) -> bool {
                if (!sm.raw_bytes.empty() && !sm.truncated_oversize) {
                    samples.push_back(mime_parser_.parse(sm.raw_bytes, popts));
                }
                return true;
            });
        } else {
            std::string raw;
            if (readFileBytes(f, raw, parser::kMaxRawMessageBytes) && !raw.empty()) {
                samples.push_back(mime_parser_.parse(raw, popts));
            }
        }
    }

    res = forensics::calibrateMailhostsFromSamples(samples, &psl_, effectiveNowUtc());
    if (res.ok && persist && store_.isOpen()) {
        std::string err;
        if (const auto id = addMailhost(res.mailhost, &err); id.has_value()) {
            res.mailhost.id = *id;
        }
    }
    return res;
}

dispatch::ImapPullResult EngineFacade::pullImapFolderSync(
    int64_t imap_profile_id,
    std::string folder_name,
    bool manual_curated_folder,
    bool ingest_pulled,
    std::string* error) {
    dispatch::ImapPullResult out;
    if (!initialized_.load(std::memory_order_acquire) || !imap_client_) {
        out.error_detail = "engine is not initialized";
        if (error != nullptr) *error = out.error_detail;
        return out;
    }

    std::optional<core::ProfileRecord> profile;
    if (imap_profile_id > 0) {
        profile = store_.getProfile(imap_profile_id);
    } else {
        const auto profiles = store_.listProfiles(core::ProfileKind::Imap);
        if (!profiles.empty()) {
            profile = profiles.front();
        }
    }
    if (!profile.has_value() || profile->kind != core::ProfileKind::Imap) {
        out.error_detail = "no configured IMAP profile found";
        if (error != nullptr) *error = out.error_detail;
        return out;
    }

    core::SecureString secret;
    if (!profile->secret_ref.empty()) {
        std::string dec_err;
        auto dec = vault_.decrypt(profile->id, kVaultPasswordField, profile->secret_ref, &dec_err);
        if (!dec.has_value()) {
            out.error_detail = "failed to decrypt IMAP profile secret: " + dec_err;
            if (error != nullptr) *error = out.error_detail;
            return out;
        }
        secret = std::move(*dec);
    }

    dispatch::ImapPullRequest req;
    req.profile = *profile;
    req.secret = std::string(secret.view());
    req.folder_name = folder_name.empty() ? "INBOX" : std::move(folder_name);
    req.manual_curated_folder = manual_curated_folder;
    req.tls_override = options_.imap_tls_override;
    req.on_transcript_line = [this](std::string_view line) {
        emitTranscriptLine(std::string(line));
    };

    auto done = std::make_shared<std::promise<dispatch::ImapPullResult>>();
    auto fut = done->get_future();
    imap_client_->pullFolder(
        std::move(req),
        store_,
        [done](dispatch::ImapPullResult res) mutable {
            done->set_value(std::move(res));
        });

    out = fut.get();
    if (!out.ok && error != nullptr) {
        *error = out.error_detail;
    }

    if (out.ok && ingest_pulled) {
        const core::IngestOriginTrust trust = manual_curated_folder
            ? core::IngestOriginTrust::CuratedFolder
            : core::IngestOriginTrust::UncuratedJunk;
        for (const auto& m : out.messages) {
            ingestRawBytesWithTrust(m.raw_rfc5322, core::IngestSource::ImapPull, trust);
        }
    }
    return out;
}

bool EngineFacade::startWatchFolder(const std::filesystem::path& watch_dir, std::string* error) {
    if (!initialized_.load(std::memory_order_acquire)) {
        if (error != nullptr) {
            *error = "engine is not initialized";
        }
        return false;
    }
    stopWatchFolder();

    DirectoryWatcherOptions wopts;
    wopts.watch_dir = watch_dir;
    dir_watcher_ = std::make_unique<DirectoryWatcher>(
        reactor_,
        std::move(wopts),
        [this](std::filesystem::path /*moved_path*/, std::string raw_bytes, std::string /*orig_name*/) {
            if (!shutting_down_.load(std::memory_order_acquire)) {
                ingestRawBytesWithTrust(
                    std::move(raw_bytes),
                    core::IngestSource::WatchFolder,
                    core::IngestOriginTrust::CuratedFolder);
            }
        });
    if (!dir_watcher_->start(error)) {
        dir_watcher_.reset();
        return false;
    }
    return true;
}

void EngineFacade::stopWatchFolder() {
    if (dir_watcher_) {
        dir_watcher_->stop();
        dir_watcher_.reset();
    }
}

bool EngineFacade::isWatchingFolder() const noexcept {
    return dir_watcher_ && dir_watcher_->isRunning();
}

// --- CRUD Wrappers ---

std::optional<int64_t> EngineFacade::saveProfile(
    core::ProfileRecord profile,
    std::optional<std::string_view> secret_plaintext,
    std::string* error) {
    const auto id = store_.insertProfile(profile, error);
    if (!id.has_value()) {
        return std::nullopt;
    }
    if (secret_plaintext.has_value() && !secret_plaintext->empty()) {
        const auto enc = vault_.encrypt(*id, kVaultPasswordField, *secret_plaintext, error);
        if (!enc.has_value()) {
            (void)store_.deleteProfile(*id);
            return std::nullopt;
        }
        profile.id = *id;
        profile.secret_ref = *enc;
        if (!store_.updateProfile(profile, error)) {
            return std::nullopt;
        }
    }
    return id;
}

bool EngineFacade::updateProfile(
    core::ProfileRecord profile,
    std::optional<std::string_view> secret_plaintext,
    std::string* error) {
    bool connection_changed = false;
    if (const auto existing = store_.getProfile(profile.id); existing.has_value()) {
        connection_changed =
            existing->kind != profile.kind ||
            existing->host != profile.host ||
            existing->port != profile.port ||
            existing->tls_mode != profile.tls_mode ||
            existing->username != profile.username ||
            secret_plaintext.has_value();
        if (connection_changed && profile.kind == core::ProfileKind::Smtp) {
            // Connection or credential changes invalidate prior Canary Gate verification.
            profile.canary_verified_at = 0;
        }
    }
    if (secret_plaintext.has_value()) {
        if (secret_plaintext->empty()) {
            profile.secret_ref.clear();
        } else {
            const auto enc = vault_.encrypt(profile.id, kVaultPasswordField, *secret_plaintext, error);
            if (!enc.has_value()) {
                return false;
            }
            profile.secret_ref = *enc;
        }
    }
    const bool ok = store_.updateProfile(profile, error);
    if (ok && connection_changed && profile.kind == core::ProfileKind::Smtp) {
        canary_gate_.invalidateProfile(profile.id);
        const int64_t active_pid = active_smtp_profile_id_.load(std::memory_order_acquire);
        if ((active_pid == 0 || active_pid == profile.id) && !canEnableAutoSend(profile.id)) {
            auto_send_enabled_.store(false, std::memory_order_release);
        }
    }
    return ok;
}

bool EngineFacade::deleteProfile(int64_t profile_id, std::string* error) {
    return store_.deleteProfile(profile_id, error);
}

std::optional<core::ProfileRecord> EngineFacade::getProfile(int64_t profile_id) const {
    return store_.getProfile(profile_id);
}

std::vector<core::ProfileRecord> EngineFacade::listProfiles(
    std::optional<core::ProfileKind> kind) const {
    return store_.listProfiles(kind);
}

std::optional<int64_t> EngineFacade::addMailhost(const core::MailhostRecord& mh, std::string* error) {
    const auto id = store_.insertMailhost(mh, error);
    if (id.has_value()) {
        refreshConfigCachesFromStore();
    }
    return id;
}

std::optional<int64_t> EngineFacade::trustMailhostDomain(std::string_view hostname, std::string* error) {
    std::string host = core::toLowerAscii(trimAscii(hostname));
    while (!host.empty() && host.back() == '.') {
        host.pop_back();
    }
    if (host.empty()) {
        if (error != nullptr) {
            *error = "mailhost hostname is empty";
        }
        return std::nullopt;
    }
    for (const auto& existing : store_.listMailhosts()) {
        if (existing.kind != core::MailhostKind::DirectIngress) {
            continue;
        }
        for (const auto& td : existing.trusted_domains) {
            if (core::toLowerAscii(td) == host) {
                return existing.id;
            }
        }
    }
    core::MailhostRecord mh;
    mh.kind = core::MailhostKind::DirectIngress;
    mh.label = "My Mailhost (" + host + ")";
    mh.trusted_domains = {host};
    mh.authserv_ids = {host};
    mh.calibrated_at = effectiveNowUtc();
    return addMailhost(mh, error);
}

bool EngineFacade::deleteMailhost(int64_t mailhost_id, std::string* error) {
    const bool ok = store_.deleteMailhost(mailhost_id, error);
    if (ok) {
        refreshConfigCachesFromStore();
    }
    return ok;
}

std::vector<core::MailhostRecord> EngineFacade::listMailhosts() const {
    return store_.listMailhosts();
}

std::optional<int64_t> EngineFacade::addUserIdentity(
    const core::UserIdentityRecord& identity,
    std::string* error) {
    const auto id = store_.insertUserIdentity(identity, error);
    if (id.has_value()) {
        refreshConfigCachesFromStore();
    }
    return id;
}

bool EngineFacade::deleteUserIdentity(int64_t identity_id, std::string* error) {
    const bool ok = store_.deleteUserIdentity(identity_id, error);
    if (ok) {
        refreshConfigCachesFromStore();
    }
    return ok;
}

std::vector<core::UserIdentityRecord> EngineFacade::listUserIdentities() const {
    return store_.listUserIdentities();
}

bool EngineFacade::removeSuppression(std::string_view contact_or_domain, std::string* error) {
    const bool ok = store_.removeSuppression(contact_or_domain, error);
    if (ok) {
        refreshConfigCachesFromStore();
    }
    return ok;
}

std::vector<store::Store::SuppressionRecord> EngineFacade::listSuppressions() const {
    return store_.listSuppressions();
}

std::vector<core::CampaignSummary> EngineFacade::listCampaigns() const {
    return store_.listCampaigns();
}

std::vector<core::TargetRecord> EngineFacade::listTargetsForMessage(int64_t msg_id) const {
    return store_.listTargetsForMessage(msg_id);
}

std::vector<core::TargetRecord> EngineFacade::listTargetsByState(core::DecisionState state) const {
    return store_.listTargetsByState(state);
}

std::vector<core::OutboxDispatchRecord> EngineFacade::listRecentOutbox(int64_t limit) const {
    return store_.listRecentOutbox(limit);
}

// --- CanaryGate & Auto-Send Helpers ---

bool EngineFacade::sendCanaryChallenge(
    int64_t smtp_profile_id,
    std::string_view sender_email,
    std::string_view test_mailbox_email,
    std::string* challenge_token_out,
    dispatch::SmtpSendResult* result_out,
    std::string* error) {
    if (!initialized_.load(std::memory_order_acquire) || !smtp_pool_) {
        if (error != nullptr) *error = "engine is not initialized";
        return false;
    }

    auto profile = store_.getProfile(smtp_profile_id);
    if (!profile.has_value() || profile->kind != core::ProfileKind::Smtp) {
        if (error != nullptr) *error = "SMTP profile not found";
        return false;
    }

    core::SecureString secret;
    if (!profile->secret_ref.empty()) {
        auto dec = vault_.decrypt(profile->id, kVaultPasswordField, profile->secret_ref, error);
        if (!dec.has_value()) {
            return false;
        }
        secret = std::move(*dec);
    }

    struct CanaryOutcome {
        bool ok = false;
        std::string token;
        dispatch::SmtpSendResult smtp;
    };
    auto done = std::make_shared<std::promise<CanaryOutcome>>();
    auto fut = done->get_future();

    canary_gate_.sendCanary(
        *smtp_pool_,
        *profile,
        secret.view(),
        sender_email,
        test_mailbox_email,
        [done](bool ok, std::string token, dispatch::SmtpSendResult res) mutable {
            done->set_value(CanaryOutcome{ok, std::move(token), std::move(res)});
        },
        options_.smtp_tls_override);

    auto outcome = fut.get();
    if (challenge_token_out != nullptr) {
        *challenge_token_out = outcome.token;
    }
    if (result_out != nullptr) {
        *result_out = outcome.smtp;
    }
    if (!outcome.ok && error != nullptr) {
        *error = outcome.smtp.error_detail;
    }
    return outcome.ok;
}

void EngineFacade::syncMailbox(int64_t id, std::string folder, bool replies,
                               std::function<void(bool, std::string)> done) {
    if (!done) return;
    if (!initialized_ || shutting_down_ || !imap_client_ || folder.empty() || folder.size() > 512 ||
        cases::safeText(folder, 512) != folder) {
        done(false, "Select an account and enter a valid folder name.");
        return;
    }
    const auto account = store_.getProfile(id);
    if (!account || account->kind != core::ProfileKind::Imap) {
        done(false, "Select a saved IMAP account.");
        return;
    }
    dispatch::ImapPullRequest req;
    req.profile = *account;
    if (!account->secret_ref.empty()) {
        auto secret = vault_.decrypt(id, kVaultPasswordField, account->secret_ref, nullptr);
        if (!secret) {
            done(false, "Unlock the profile or update its password.");
            return;
        }
        req.secret = std::string(secret->view());
    }
    req.folder_name = folder;
    req.defer_cursor = true;
    req.tls_override = options_.imap_tls_override;
    imap_client_->pullFolder(
        std::move(req), store_, [this, id, folder, replies, done](dispatch::ImapPullResult result) {
            if (!result.ok) {
                done(false, result.error_detail);
                return;
            }
            if (shutting_down_) return;
            try {
                (void)thread_pool_->submit([this, id, folder, replies, done,
                                            result = std::move(result)]() mutable {
                    try {
                        size_t count = 0, skipped = result.skipped_oversized_uids.size();
                        for (auto& msg : result.messages) {
                            if (shutting_down_) return;
                            if (replies) {
                                auto reply = cases::parseReply(msg.raw_rfc5322);
                                if (!reply) {
                                    ++skipped;
                                    continue;
                                }
                                if (!store_.queueReply(*reply, true)) {
                                    done(false, "Could not save replies. Retry sync.");
                                    return;
                                }
                            } else {
                                const auto hash = blob_store_->put(msg.raw_rfc5322);
                                if (!hash || !store_.stageImport(*hash)) {
                                    done(false, "Could not save incoming mail. Retry sync.");
                                    return;
                                }
                                ingestRawBytesWithTrust(std::move(msg.raw_rfc5322), core::IngestSource::ImapPull,
                                                        core::IngestOriginTrust::UncuratedJunk);
                            }
                            ++count;
                        }
                        if (!store_.upsertImapCursor(
                                {id, folder, result.uidvalidity, result.new_last_uid, false})) {
                            done(false, "Could not save sync position. Retry sync.");
                            return;
                        }
                        done(true, std::to_string(count) +
                                       (replies ? " replies checked. Review in Cases." : " messages checked.") +
                                       (skipped ? " Skipped " + std::to_string(skipped) + "." : ""));
                    } catch (...) {
                        done(false, "Import interrupted. Retry sync.");
                    }
                });
            } catch (...) {
                done(false, "Busy. Retry sync.");
            }
        });
}

void EngineFacade::testMailProfileAsync(
    core::ProfileRecord profile, std::optional<std::string_view> secret_plaintext,
    std::function<void(bool ok, dispatch::SmtpSendResult result, std::string summary)> cb) {
    if (!initialized_.load(std::memory_order_acquire) || !smtp_pool_) {
        if (cb) {
            cb(false, dispatch::SmtpSendResult{}, "Engine is not initialized");
        }
        return;
    }
    if (profile.host.empty() || profile.port == 0U) {
        if (cb) {
            cb(false, dispatch::SmtpSendResult{}, "Host and valid port are required");
        }
        return;
    }

    core::SecureString resolved_secret;
    if (secret_plaintext.has_value() && !secret_plaintext->empty()) {
        resolved_secret = core::SecureString(*secret_plaintext);
    } else if (profile.id > 0) {
        const auto saved = store_.getProfile(profile.id);
        if (saved && !saved->secret_ref.empty()) {
            if (saved->host != profile.host || saved->kind != profile.kind ||
                saved->username != profile.username || saved->port != profile.port ||
                saved->tls_mode != profile.tls_mode) {
                if (cb) cb(false, {}, "Re-enter your password to test changed account settings.");
                return;
            }
            std::string dec_err;
            auto dec = vault_.decrypt(saved->id, kVaultPasswordField, saved->secret_ref, &dec_err);
            if (!dec.has_value()) {
                if (cb) {
                    cb(false, dispatch::SmtpSendResult{}, "Failed to decrypt stored password: " + dec_err);
                }
                return;
            }
            resolved_secret = std::move(*dec);
        }
    }

    if (profile.kind == core::ProfileKind::Imap) {
        dispatch::ImapPullRequest req;
        req.profile = std::move(profile);
        req.secret = std::string(resolved_secret.view());
        req.verify_only = true;
        req.tls_override = options_.imap_tls_override;
        imap_client_->pullFolder(std::move(req), store_, [cb = std::move(cb)](dispatch::ImapPullResult result) {
            if (cb)
                cb(result.ok, {},
                   result.ok ? "Connected and authenticated over " + result.tls_protocol_version
                             : result.error_detail);
        });
        return;
    }
    const std::string host = profile.host;
    const uint16_t port = profile.port;
    const bool has_auth = !profile.username.empty();

    dispatch::SmtpSendRequest sreq;
    sreq.profile = std::move(profile);
    sreq.secret = std::string(resolved_secret.view());
    sreq.verify_only = true;
    sreq.tls_override = options_.smtp_tls_override;
    sreq.on_transcript_line = [this](std::string_view line) {
        emitTranscriptLine(std::string(line));
    };

    smtp_pool_->verifyConnection(
        std::move(sreq),
        [host, port, has_auth, cb = std::move(cb)](dispatch::SmtpSendResult res) mutable {
            const bool ok = (res.final_state == core::DecisionState::Accepted);
            std::string summary;
            if (ok) {
                summary = std::string("Connected") + (has_auth ? " & authenticated" : "") +
                          " to " + host + ":" + std::to_string(port);
                if (!res.tls_protocol_version.empty()) {
                    summary += " (" + res.tls_protocol_version + ")";
                }
            } else {
                summary = res.error_detail.empty()
                    ? "SMTP connection test failed"
                    : res.error_detail;
            }
            if (cb) {
                cb(ok, std::move(res), std::move(summary));
            }
        });
}

void EngineFacade::sendCanaryChallengeAsync(
    int64_t smtp_profile_id,
    std::string sender_email,
    std::string test_mailbox_email,
    std::function<void(bool ok, std::string challenge_token, dispatch::SmtpSendResult result, std::string error)> cb) {
    if (!initialized_.load(std::memory_order_acquire) || !smtp_pool_) {
        if (cb) {
            cb(false, {}, dispatch::SmtpSendResult{}, "engine is not initialized");
        }
        return;
    }

    auto profile = store_.getProfile(smtp_profile_id);
    if (!profile.has_value() || profile->kind != core::ProfileKind::Smtp) {
        if (cb) {
            cb(false, {}, dispatch::SmtpSendResult{}, "SMTP profile not found");
        }
        return;
    }

    core::SecureString secret;
    if (!profile->secret_ref.empty()) {
        std::string dec_err;
        auto dec = vault_.decrypt(profile->id, kVaultPasswordField, profile->secret_ref, &dec_err);
        if (!dec.has_value()) {
            if (cb) {
                cb(false, {}, dispatch::SmtpSendResult{}, dec_err);
            }
            return;
        }
        secret = std::move(*dec);
    }

    canary_gate_.sendCanary(
        *smtp_pool_,
        *profile,
        secret.view(),
        sender_email,
        test_mailbox_email,
        [cb = std::move(cb)](bool ok, std::string token, dispatch::SmtpSendResult res) mutable {
            if (cb) {
                std::string err = ok ? std::string{} : res.error_detail;
                cb(ok, std::move(token), std::move(res), std::move(err));
            }
        },
        options_.smtp_tls_override);
}

void EngineFacade::setActiveSmtpProfileId(int64_t profile_id) {
    active_smtp_profile_id_.store(profile_id, std::memory_order_release);
    if (auto_send_enabled_.load(std::memory_order_acquire) && !canEnableAutoSend(profile_id)) {
        auto_send_enabled_.store(false, std::memory_order_release);
    }
}

void EngineFacade::setMessageChainEnabled(int64_t msg_id, bool enabled) {
    std::lock_guard lock(config_mu_);
    if (enabled) chain_messages_.insert(msg_id);
    else chain_messages_.erase(msg_id);
}

bool EngineFacade::messageChainEnabled(int64_t msg_id) const {
    std::lock_guard lock(config_mu_);
    return options_.include_chain || chain_messages_.contains(msg_id);
}

void EngineFacade::setTargetMungeMode(int64_t target_id, core::MungeMode mode) {
    if (target_id <= 0) {
        return;
    }
    std::lock_guard<std::mutex> lock(config_mu_);
    target_munge_overrides_[target_id] = mode;
}

std::optional<core::MungeMode> EngineFacade::targetMungeMode(int64_t target_id) const {
    std::lock_guard<std::mutex> lock(config_mu_);
    const auto it = target_munge_overrides_.find(target_id);
    if (it == target_munge_overrides_.end()) {
        return std::nullopt;
    }
    return it->second;
}

void EngineFacade::setUnrollerProxyUrl(std::string proxy_url) {
    {
        std::lock_guard<std::mutex> lock(config_mu_);
        active_unroller_proxy_url_ = proxy_url;
    }
    if (!initialized_.load(std::memory_order_acquire) || shutting_down_.load(std::memory_order_acquire)) {
        options_.unroller_proxy_url = std::move(proxy_url);
        return;
    }
    auto done = std::make_shared<std::promise<void>>();
    auto fut = done->get_future();
    reactor_.post([this, proxy_url = std::move(proxy_url), done]() mutable {
        options_.unroller_proxy_url = proxy_url;
        if (unroller_) {
            unroller_->cancelAll();
            unroller_.reset();
        }
        dispatch::RedirectUnrollerOptions uopts;
        uopts.proxy_url = std::move(proxy_url);
        uopts.allow_loopback_for_test = options_.allow_loopback_unroller_for_test;
        unroller_ = std::make_unique<dispatch::RedirectUnroller>(reactor_, std::move(uopts));
        done->set_value();
    });
    (void)fut.wait_for(std::chrono::seconds(2));
}

std::string EngineFacade::unrollerProxyUrl() const {
    std::lock_guard<std::mutex> lock(config_mu_);
    return active_unroller_proxy_url_;
}

bool EngineFacade::confirmCanaryChallenge(int64_t smtp_profile_id, std::string_view received_text) {
    return canary_gate_.confirmChallenge(smtp_profile_id, received_text, &store_);
}

bool EngineFacade::canEnableAutoSend(int64_t smtp_profile_id) const {
    if (!store_.isOpen()) {
        return false;
    }
    if (smtp_profile_id > 0) {
        return canary_gate_.canEnableAutoSend(store_, smtp_profile_id);
    }
    const auto profiles = store_.listProfiles(core::ProfileKind::Smtp);
    for (const auto& p : profiles) {
        if (canary_gate_.canEnableAutoSend(store_, p.id)) {
            return true;
        }
    }
    return false;
}

bool EngineFacade::setAutoSendEnabled(bool enabled, int64_t smtp_profile_id, std::string* error) {
    if (!enabled) {
        auto_send_enabled_.store(false, std::memory_order_release);
        return true;
    }
    if (!canEnableAutoSend(smtp_profile_id)) {
        if (error != nullptr) {
            *error = "auto-send remains locked until >= 1 direct_ingress mailhost and verified canary exist";
        }
        auto_send_enabled_.store(false, std::memory_order_release);
        return false;
    }
    auto_send_enabled_.store(true, std::memory_order_release);
    return true;
}

WhodisMetrics EngineFacade::whodisMetrics() const {
    WhodisMetrics m;
    m.total_ip_lookups = metric_total_ip_lookups_.load(std::memory_order_acquire);
    m.cidr_cache_hits = metric_cidr_cache_hits_.load(std::memory_order_acquire);
    m.whodis_batches_sent = metric_whodis_batches_sent_.load(std::memory_order_acquire);
    m.whodis_targets_queried = metric_whodis_targets_queried_.load(std::memory_order_acquire);
    return m;
}

// --- Internal Helpers ---

core::IDnsResolver* EngineFacade::activeDns() const noexcept {
    return (options_.dns_override != nullptr) ? options_.dns_override : owned_dns_.get();
}

core::IWhodisClient* EngineFacade::activeWhodis() const noexcept {
    return (options_.whodis_override != nullptr) ? options_.whodis_override : owned_whodis_.get();
}

std::vector<core::MailhostRecord> EngineFacade::snapshotMailhosts() const {
    std::lock_guard<std::mutex> lock(config_mu_);
    return cached_mailhosts_;
}

std::vector<core::UserIdentityRecord> EngineFacade::snapshotUserIdentities() const {
    std::lock_guard<std::mutex> lock(config_mu_);
    return cached_identities_;
}

std::vector<std::string> EngineFacade::snapshotUserIdentityStrings() const {
    std::lock_guard<std::mutex> lock(config_mu_);
    std::vector<std::string> out;
    for (const auto& id : cached_identities_) {
        if (!id.email_lower.empty()) {
            out.push_back(id.email_lower);
        }
        for (const auto& alias : id.aliases) {
            if (!alias.empty()) {
                out.push_back(core::toLowerAscii(alias));
            }
        }
    }
    return out;
}

std::unordered_set<std::string> EngineFacade::snapshotSuppressionSet() const {
    std::lock_guard<std::mutex> lock(config_mu_);
    return cached_suppressions_;
}

void EngineFacade::refreshConfigCachesFromStore() {
    auto mhs = store_.listMailhosts();
    auto ids = store_.listUserIdentities();
    auto sups = store_.listSuppressions();
    std::unordered_set<std::string> sup_set;
    std::unordered_set<std::string> bounced;
    sup_set.reserve(sups.size());
    for (const auto& s : sups) {
        auto key = core::toLowerAscii(s.contact_or_domain);
        if (s.kind == "hard_bounce_5_1_x" || s.kind == "smtp_51x") bounced.insert(key);
        sup_set.insert(std::move(key));
    }
    std::lock_guard<std::mutex> lock(config_mu_);
    cached_mailhosts_ = std::move(mhs);
    cached_identities_ = std::move(ids);
    cached_suppressions_ = std::move(sup_set);
    bounced_mailboxes_ = std::move(bounced);
}

void EngineFacade::hydrateStateFromStore() {
    (void)store_.migrateLegacyTargetContacts(
        policy_engine_.webformReplacements(), forensics::EligibilityFlags::kFlagAutoSendAllowed);

    const auto campaigns = store_.listCampaigns();
    {
        std::lock_guard<std::mutex> lock(cluster_mu_);
        for (const auto& c : campaigns) {
            clusterer_.loadExistingCluster(c);
        }
    }

    const auto messages = store_.listMessages(5000);
    std::unordered_set<std::string> shas;
    std::unordered_set<std::string> canonical_shas;
    std::unordered_map<int64_t, std::string> msg_canonical_shas;
    std::unordered_map<int64_t, CachedAuthMeta> metadata;
    std::unordered_map<int64_t, core::RowSummary> rows;
    std::unordered_map<int64_t, core::TargetRecord> target_by_id;
    for (const auto& msg : messages) {
        shas.insert(msg.sha256);
        const auto targets = store_.listTargetsForMessage(msg.id);
        const auto auth = deserializeAuthSummary(msg.auth_json);

        core::RowSummary row;
        row.msg_id = msg.id;
        row.cluster_id = msg.cluster_id;
        row.arrived_at = msg.arrived_at;
        row.subject_utf8 = msg.subject_utf8;
        CachedAuthMeta sender;
        if (blob_store_) {
            if (const auto raw = blob_store_->get(msg.blob_sha256)) {
                const std::string canon = canonicalLineEndingSha256(*raw);
                canonical_shas.insert(canon);
                msg_canonical_shas.emplace(msg.id, canon);
                parser::ParseOptions opts;
                opts.compute_hashes = opts.extract_urls = opts.extract_pdf_links =
                    opts.run_esp_saas_rules = false;
                auto hdr = std::string_view(*raw).substr(0, opts.limits.max_header_block_bytes);
                hdr = hdr.substr(0, std::min(hdr.find("\r\n\r\n"), hdr.find("\n\n")));
                const auto parsed = mime_parser_.parse(hdr, opts);
                sender.from_address = parsed.from_address;
                sender.from_domain = parsed.from_domain;
            }
        }
        if (sender.from_domain.empty()) {
            sender.from_domain = !auth.dmarc_domain.empty() ? auth.dmarc_domain : auth.spf_domain;
        }
        row.from_address = sender.from_address;
        row.from_domain = sender.from_domain;
        sender.auth = auth;
        metadata.emplace(msg.id, std::move(sender));
        row.injection_ip = msg.injection_ip;
        row.state = msg.state;
        row.archived = msg.archived;
        for (const auto& t : targets) {
            target_by_id.emplace(t.id, t);
            if (t.form_submitted) {
                ++row.submitted_count;
                continue;
            }
            appendReportForm(row.forms, t);
            if (t.contact_kind == core::ContactKind::WebformDossier) {
                ++row.portal_count;
                if (t.decision_state == core::DecisionState::ReviewHold ||
                    t.decision_state == core::DecisionState::Suppressed) {
                    ++row.held_count;
                }
                continue;
            }
            ++row.target_count;
            switch (t.decision_state) {
                case core::DecisionState::Approved:
                    ++row.approved_count;
                    break;
                case core::DecisionState::ReviewHold:
                case core::DecisionState::Suppressed:
                    ++row.held_count;
                    break;
                case core::DecisionState::Accepted:
                    ++row.sent_count;
                    break;
                case core::DecisionState::Queued:
                case core::DecisionState::Sending:
                    ++row.sending_count;
                    break;
                case core::DecisionState::Deferred:
                case core::DecisionState::Rejected:
                case core::DecisionState::DeliveryUnknown:
                    ++row.failed_count;
                    break;
                default:
                    break;
            }
        }
        row.has_dkim_pass = (auth.dkim_verdict == core::AuthVerdict::Pass);
        row.has_spf_pass = (auth.spf_verdict == core::AuthVerdict::Pass);
        rows[msg.id] = std::move(row);
    }

    {
        std::lock_guard<std::mutex> lock(dedup_mu_);
        known_sha256s_ = std::move(shas);
        known_canonical_sha256s_ = std::move(canonical_shas);
        msg_canonical_sha256s_ = std::move(msg_canonical_shas);
    }
    {
        std::lock_guard<std::mutex> lock(rows_mu_);
        row_summaries_ = std::move(rows);
        auth_meta_cache_ = std::move(metadata);
    }

    // Hydrate CooldownCoalescer from persisted recent outbox dispatches so 24h contact caps,
    // campaign digest windows, and 72h resource dedup survive application restarts.
    const int64_t now_utc = effectiveNowUtc();
    auto recent_outbox = store_.listRecentOutbox(500);
    std::vector<core::OutboxDispatchRecord> active_outbox;
    active_outbox.reserve(recent_outbox.size());
    for (auto& out : recent_outbox) {
        if (out.state != core::DecisionState::Accepted &&
            out.state != core::DecisionState::Queued &&
            out.state != core::DecisionState::Sending &&
            out.state != core::DecisionState::DeliveryUnknown) {
            continue;
        }
        const int64_t ts = (out.sent_at > 0) ? out.sent_at : out.created_at;
        if (ts <= 0 || (now_utc - ts) >= dispatch::CooldownCoalescer::kResourceDedupWindowSec) {
            continue;
        }
        active_outbox.push_back(std::move(out));
    }
    std::sort(active_outbox.begin(), active_outbox.end(), [](const auto& a, const auto& b) {
        const int64_t ta = (a.sent_at > 0) ? a.sent_at : a.created_at;
        const int64_t tb = (b.sent_at > 0) ? b.sent_at : b.created_at;
        return (ta != tb) ? (ta < tb) : (a.id < b.id);
    });
    if (!active_outbox.empty()) {
        std::lock_guard<std::mutex> lock(cooldown_mu_);
        for (const auto& out : active_outbox) {
            std::optional<core::TargetRecord> target;
            if (const auto it = target_by_id.find(out.target_id); it != target_by_id.end()) {
                target = it->second;
            } else {
                target = store_.getTargetById(out.target_id);
            }
            if (!target.has_value() || target->abuse_contact.empty() ||
                target->contact_kind == core::ContactKind::WebformDossier) {
                continue;
            }
            const int64_t ts = (out.sent_at > 0) ? out.sent_at : out.created_at;
            const std::string campaign_id = target->cluster_id.empty()
                ? ("single-" + std::to_string(target->id))
                : target->cluster_id;
            const std::string resource_key =
                target->abuse_contact + "|" + std::string(core::toString(target->role)) + "|" +
                std::to_string(target->msg_id);
            const std::string evidence_hash = target->frozen_evidence_sha256.empty()
                ? std::to_string(target->id)
                : target->frozen_evidence_sha256;
            const bool is_digest = out.dedup_key.rfind("digest:", 0) == 0U;
            cooldown_.seedDispatched(
                target->abuse_contact, campaign_id, resource_key, evidence_hash, ts, is_digest, now_utc);
        }
    }
}

void EngineFacade::persistMessageStateAfterDispatch(int64_t msg_id) {
    auto msg = store_.getMessageById(msg_id);
    if (!msg || msg->archived || msg->state == core::MessageState::Ignored) {
        return;
    }
    const auto targets = store_.listTargetsForMessage(msg_id);
    bool any_accepted = false;
    bool any_approved = false;
    bool any_sending = false;
    bool any_failed = false;
    for (const auto& target : targets) {
        if (target.contact_kind == core::ContactKind::WebformDossier) {
            continue;
        }
        switch (target.decision_state) {
            case core::DecisionState::Accepted:
                any_accepted = true;
                break;
            case core::DecisionState::Approved:
                any_approved = true;
                break;
            case core::DecisionState::Queued:
            case core::DecisionState::Sending:
                any_sending = true;
                break;
            case core::DecisionState::Deferred:
            case core::DecisionState::Rejected:
            case core::DecisionState::DeliveryUnknown:
                any_failed = true;
                break;
            default:
                break;
        }
    }
    core::MessageState next_state = msg->state;
    if (any_sending) {
        next_state = core::MessageState::Sending;
    } else if (any_accepted && !any_approved) {
        next_state = core::MessageState::Reported;
    } else if (any_failed && !any_accepted && !any_approved) {
        next_state = core::MessageState::Failed;
    }
    if (next_state != msg->state) {
        (void)store_.stateTransaction([&] {
            return canDispatchMessage(msg_id) && store_.updateMessageState(msg_id, next_state);
        });
    }
}

void EngineFacade::updateRowSummaryForMessage(int64_t msg_id) {
    const auto msg = store_.getMessageById(msg_id);
    if (!msg.has_value()) {
        return;
    }
    const auto targets = store_.listTargetsForMessage(msg_id);
    uint32_t email_target_count = 0;
    uint32_t portal_count = 0;
    uint32_t approved_count = 0;
    uint32_t held_count = 0;
    uint32_t sent_count = 0;
    uint32_t sending_count = 0;
    uint32_t failed_count = 0;
    std::vector<core::ReportFormLink> forms;
    for (const auto& t : targets) {
        if (t.form_submitted) continue;
        appendReportForm(forms, t);
        if (t.contact_kind == core::ContactKind::WebformDossier) {
            ++portal_count;
            if (t.decision_state == core::DecisionState::ReviewHold ||
                t.decision_state == core::DecisionState::Suppressed) {
                ++held_count;
            }
            continue;
        }
        ++email_target_count;
        switch (t.decision_state) {
            case core::DecisionState::Approved:
                ++approved_count;
                break;
            case core::DecisionState::ReviewHold:
            case core::DecisionState::Suppressed:
                ++held_count;
                break;
            case core::DecisionState::Accepted:
                ++sent_count;
                break;
            case core::DecisionState::Queued:
            case core::DecisionState::Sending:
                ++sending_count;
                break;
            case core::DecisionState::Deferred:
            case core::DecisionState::Rejected:
            case core::DecisionState::DeliveryUnknown:
                ++failed_count;
                break;
            default:
                break;
        }
    }

    std::lock_guard<std::mutex> lock(rows_mu_);
    auto& row = row_summaries_[msg_id];
    row.msg_id = msg_id;
    row.cluster_id = msg->cluster_id;
    row.arrived_at = msg->arrived_at;
    row.subject_utf8 = msg->subject_utf8;
    row.injection_ip = msg->injection_ip;
    row.archived = msg->archived;
    row.forms = std::move(forms);
    row.submitted_count =
        static_cast<uint32_t>(std::ranges::count(targets, true, &core::TargetRecord::form_submitted));
    row.target_count = email_target_count;
    row.portal_count = portal_count;
    row.approved_count = approved_count;
    row.held_count = held_count;
    row.sent_count = sent_count;
    row.sending_count = sending_count;
    row.failed_count = failed_count;
    if (msg->state == core::MessageState::Ignored) {
        row.state = msg->state;
    } else if (sending_count > 0U) {
        row.state = core::MessageState::Sending;
    } else if (sent_count > 0U && approved_count == 0U) {
        row.state = core::MessageState::Reported;
    } else if (failed_count > 0U && sent_count == 0U && approved_count == 0U) {
        row.state = core::MessageState::Failed;
    } else if (approved_count > 0U) {
        row.state = core::MessageState::Approved;
    } else {
        row.state = msg->state;
    }
}

void EngineFacade::notifyRowsChanged() {
    std::function<void(std::vector<core::RowSummary>)> cb;
    {
        std::lock_guard<std::mutex> lock(observers_mu_);
        cb = observers_.on_rows_changed;
    }
    if (cb) {
        cb(listRowSummaries());
    }
}

void EngineFacade::emitTranscriptLine(std::string line) {
    std::function<void(std::string)> cb;
    {
        std::lock_guard<std::mutex> lock(observers_mu_);
        cb = observers_.on_transcript_line;
    }
    if (cb) {
        cb(std::move(line));
    }
}

int64_t EngineFacade::effectiveNowUtc() const noexcept {
    if (options_.evaluation_time_override.has_value()) {
        return *options_.evaluation_time_override;
    }
    return systemUnixNow();
}

std::string EngineFacade::resolveReporterFromEmail(int64_t smtp_profile_id) const {
    std::optional<core::ProfileRecord> profile;
    if (smtp_profile_id > 0) {
        profile = store_.getProfile(smtp_profile_id);
        if (profile.has_value() && profile->kind != core::ProfileKind::Smtp) {
            profile.reset();
        }
    } else {
        const auto smtp_profiles = store_.listProfiles(core::ProfileKind::Smtp);
        if (!smtp_profiles.empty()) {
            profile = smtp_profiles.front();
        }
    }
    if (profile.has_value() && profile->username.find('@') != std::string::npos) {
        return profile->username;
    }
    return "abuse-reporter@localhost.invalid";
}

} // namespace spamsheriff::cli
