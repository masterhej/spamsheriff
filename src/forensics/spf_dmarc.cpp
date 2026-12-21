#include "forensics/spf_dmarc.h"

#include "core/sanitize.h"
#include "forensics/received_chain.h"
#include "net/cidr_trie.h"

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace spamsheriff::forensics {

namespace {

bool isAsciiSpace(char c) noexcept {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

std::string_view trimAscii(std::string_view s) noexcept {
    while (!s.empty() && isAsciiSpace(s.front())) {
        s.remove_prefix(1);
    }
    while (!s.empty() && isAsciiSpace(s.back())) {
        s.remove_suffix(1);
    }
    return s;
}

std::vector<std::string_view> splitWhitespace(std::string_view s) {
    std::vector<std::string_view> out;
    std::size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && isAsciiSpace(s[i])) {
            ++i;
        }
        if (i >= s.size()) {
            break;
        }
        const std::size_t start = i;
        while (i < s.size() && !isAsciiSpace(s[i])) {
            ++i;
        }
        out.push_back(s.substr(start, i - start));
    }
    return out;
}

std::string normalizeDomain(std::string_view raw) {
    raw = trimAscii(raw);
    while (!raw.empty() && (raw.front() == '<' || raw.front() == '[')) {
        raw.remove_prefix(1);
    }
    while (!raw.empty() && (raw.back() == '>' || raw.back() == ']' || raw.back() == '.')) {
        raw.remove_suffix(1);
    }
    return core::toLowerAscii(raw);
}

std::vector<std::string> splitLabels(std::string_view domain) {
    std::vector<std::string> labels;
    std::size_t pos = 0;
    while (pos <= domain.size()) {
        const std::size_t dot = domain.find('.', pos);
        const std::string_view lbl = (dot == std::string_view::npos)
            ? domain.substr(pos)
            : domain.substr(pos, dot - pos);
        if (!lbl.empty()) {
            labels.emplace_back(lbl);
        }
        if (dot == std::string_view::npos) {
            break;
        }
        pos = dot + 1U;
    }
    return labels;
}

std::string joinLabels(const std::vector<std::string>& labels, std::size_t start_idx) {
    std::string out;
    for (std::size_t i = start_idx; i < labels.size(); ++i) {
        if (i > start_idx) {
            out.push_back('.');
        }
        out.append(labels[i]);
    }
    return out;
}

bool domainEqualsOrSubdomain(std::string_view candidate, std::string_view parent) noexcept {
    if (candidate.empty() || parent.empty()) {
        return false;
    }
    if (candidate == parent) {
        return true;
    }
    if (candidate.size() > parent.size()) {
        const std::size_t diff = candidate.size() - parent.size();
        return candidate[diff - 1U] == '.' && candidate.substr(diff) == parent;
    }
    return false;
}

std::string fallbackRegistrableDomain(std::string_view dom) {
    const auto labels = splitLabels(dom);
    if (labels.size() <= 2U) {
        return std::string(dom);
    }
    return labels[labels.size() - 2U] + "." + labels[labels.size() - 1U];
}

// Detects RFC 7208 %{l...} or %{s...} macros (case-insensitive) that leak recipient/local-part canaries.
bool containsCanarySpfMacro(std::string_view text) noexcept {
    for (std::size_t i = 0; i + 3U < text.size(); ++i) {
        if (text[i] == '%' && text[i + 1U] == '{') {
            const char letter = static_cast<char>(
                (text[i + 2U] >= 'A' && text[i + 2U] <= 'Z')
                    ? (text[i + 2U] - 'A' + 'a')
                    : text[i + 2U]);
            if (letter == 'l' || letter == 's') {
                return true;
            }
        }
    }
    return false;
}

// Minimal RFC 7208 macro expansion for Active mode (and non-canary Passive macros like %{d}, %{i}, %{h}).
std::string expandSpfMacros(
    std::string_view spec,
    std::string_view ip,
    std::string_view local_part,
    std::string_view sender,
    std::string_view domain,
    std::string_view helo) {
    std::string out;
    out.reserve(spec.size() + 32U);
    for (std::size_t i = 0; i < spec.size(); ++i) {
        if (spec[i] != '%' || i + 1U >= spec.size()) {
            out.push_back(spec[i]);
            continue;
        }
        const char next = spec[i + 1U];
        if (next == '%') {
            out.push_back('%');
            ++i;
            continue;
        }
        if (next == '_') {
            out.push_back(' ');
            ++i;
            continue;
        }
        if (next == '-') {
            out.append("%20");
            ++i;
            continue;
        }
        if (next == '{') {
            const std::size_t close = spec.find('}', i + 2U);
            if (close == std::string_view::npos || close == i + 2U) {
                out.push_back(spec[i]);
                continue;
            }
            const char raw_letter = spec[i + 2U];
            const char letter = (raw_letter >= 'A' && raw_letter <= 'Z')
                ? static_cast<char>(raw_letter - 'A' + 'a')
                : raw_letter;
            bool reverse_labels = false;
            for (std::size_t k = i + 3U; k < close; ++k) {
                if (spec[k] == 'r' || spec[k] == 'R') {
                    reverse_labels = true;
                }
            }
            std::string val;
            switch (letter) {
                case 'i': val = std::string(ip); break;
                case 'd': val = std::string(domain); break;
                case 'h': val = std::string(helo); break;
                case 'l': val = std::string(local_part); break;
                case 's': val = std::string(sender); break;
                case 'v': val = (ip.find(':') != std::string_view::npos) ? "ip6" : "in-addr"; break;
                default: break;
            }
            if (reverse_labels && !val.empty()) {
                auto parts = splitLabels(val);
                std::reverse(parts.begin(), parts.end());
                val = joinLabels(parts, 0U);
            }
            out.append(val);
            i = close;
            continue;
        }
        out.push_back(spec[i]);
    }
    return core::toLowerAscii(out);
}

bool parseDualCidr(
    std::string_view cidr_spec,
    uint8_t& out_v4_len,
    uint8_t& out_v6_len) noexcept {
    out_v4_len = 32U;
    out_v6_len = 128U;
    if (cidr_spec.empty()) {
        return true;
    }
    if (cidr_spec.front() != '/') {
        return false;
    }
    cidr_spec.remove_prefix(1);
    const std::size_t dbl = cidr_spec.find("//");
    std::string_view v4_part;
    std::string_view v6_part;
    if (cidr_spec.starts_with("/")) {
        // "//v6" form
        v6_part = cidr_spec.substr(1U);
    } else if (dbl != std::string_view::npos) {
        v4_part = cidr_spec.substr(0, dbl);
        v6_part = cidr_spec.substr(dbl + 2U);
    } else {
        v4_part = cidr_spec;
    }

    if (!v4_part.empty()) {
        int v = -1;
        const auto r = std::from_chars(v4_part.data(), v4_part.data() + v4_part.size(), v);
        if (r.ec != std::errc{} || r.ptr != v4_part.data() + v4_part.size() || v < 0 || v > 32) {
            return false;
        }
        out_v4_len = static_cast<uint8_t>(v);
    }
    if (!v6_part.empty()) {
        int v = -1;
        const auto r = std::from_chars(v6_part.data(), v6_part.data() + v6_part.size(), v);
        if (r.ec != std::errc{} || r.ptr != v6_part.data() + v6_part.size() || v < 0 || v > 128) {
            return false;
        }
        out_v6_len = static_cast<uint8_t>(v);
    }
    return true;
}

bool ipMatchesMaskedTarget(
    const std::vector<uint8_t>& client_bytes,
    std::string_view target_ip_str,
    uint8_t v4_len,
    uint8_t v6_len) {
    std::vector<uint8_t> target_bytes;
    if (!net::CidrTrie::parseIp(target_ip_str, target_bytes)) {
        return false;
    }
    if (target_bytes.size() != client_bytes.size()) {
        return false;
    }
    const uint8_t plen = (client_bytes.size() == 4U) ? v4_len : v6_len;
    return net::CidrTrie::maskHostBits(client_bytes, plen) ==
           net::CidrTrie::maskHostBits(target_bytes, plen);
}

core::AuthVerdict qualifierToVerdict(char q) noexcept {
    switch (q) {
        case '+': return core::AuthVerdict::Pass;
        case '-': return core::AuthVerdict::Fail;
        case '~': return core::AuthVerdict::SoftFail;
        case '?': return core::AuthVerdict::Neutral;
        default: return core::AuthVerdict::Pass;
    }
}

bool isSpf1Record(std::string_view txt) noexcept {
    const std::string_view trimmed = trimAscii(txt);
    if (trimmed.size() < 6U) {
        return false;
    }
    if (core::toLowerAscii(trimmed.substr(0, 6U)) != "v=spf1") {
        return false;
    }
    return trimmed.size() == 6U || isAsciiSpace(trimmed[6]);
}

std::string buildReversePtrName(const std::vector<uint8_t>& ip_bytes) {
    if (ip_bytes.size() == 4U) {
        return std::to_string(ip_bytes[3]) + "." +
               std::to_string(ip_bytes[2]) + "." +
               std::to_string(ip_bytes[1]) + "." +
               std::to_string(ip_bytes[0]) + ".in-addr.arpa";
    }
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(72U);
    for (int i = 15; i >= 0; --i) {
        const uint8_t b = ip_bytes[static_cast<std::size_t>(i)];
        out.push_back(kHex[b & 0x0FU]);
        out.push_back('.');
        out.push_back(kHex[(b >> 4U) & 0x0FU]);
        out.push_back('.');
    }
    out.append("ip6.arpa");
    return out;
}

// --- Async Non-Blocking SPF State Machine ---
struct SpfFrame {
    std::string domain;
    std::vector<std::string> terms;
    std::size_t term_idx = 0;
    std::string redirect_domain;
    bool has_all = false;
    bool is_include = false;
    char include_qualifier = '+';
};

struct SpfMachine : public std::enable_shared_from_this<SpfMachine> {
    core::IDnsResolver& resolver;
    core::OpSecMode opsec_mode = core::OpSecMode::Passive;
    std::string client_ip;
    std::vector<uint8_t> client_ip_bytes;
    bool is_ipv6 = false;
    std::string local_part;
    std::string sender_full;
    std::string helo_domain;
    std::string top_domain;
    bool used_helo_fallback = false;

    uint32_t dns_lookups = 0;
    uint32_t void_lookups = 0;
    std::vector<SpfFrame> stack;
    bool finished = false;
    std::function<void(SpfResult)> cb;

    SpfMachine(core::IDnsResolver& r, std::function<void(SpfResult)> callback)
        : resolver(r), cb(std::move(callback)) {}

    void finish(core::AuthVerdict verdict, std::string detail) {
        if (finished) {
            return;
        }
        finished = true;
        SpfResult res;
        res.verdict = verdict;
        res.evaluated_domain = top_domain;
        res.used_helo_fallback = used_helo_fallback;
        res.dns_lookup_count = dns_lookups;
        res.void_lookup_count = void_lookups;
        res.detail = std::move(detail);
        if (auto done = std::move(cb)) {
            done(std::move(res));
        }
    }

    bool countDnsLookup() {
        ++dns_lookups;
        if (dns_lookups > kSpfMaxDnsLookups) {
            finish(core::AuthVerdict::PermError, "spf_dns_lookup_limit_exceeded");
            return false;
        }
        return true;
    }

    bool countVoidLookup(const core::DnsResponse& resp) {
        if (resp.status == core::DnsStatus::NxDomain ||
            resp.status == core::DnsStatus::NoData ||
            (resp.status == core::DnsStatus::Ok && resp.records.empty())) {
            ++void_lookups;
            if (void_lookups > kSpfMaxVoidLookups) {
                finish(core::AuthVerdict::PermError, "spf_void_lookup_limit_exceeded");
                return false;
            }
        }
        return true;
    }

    void fetchPolicyForDomain(std::string domain, bool is_include, char include_qual) {
        auto self = shared_from_this();
        resolver.resolve(
            domain,
            core::DnsRecordType::TXT,
            opsec_mode,
            [self, domain, is_include, include_qual](core::DnsResponse resp) {
                if (self->finished) {
                    return;
                }
                if (resp.status == core::DnsStatus::SkippedCanaryRisk) {
                    self->finish(core::AuthVerdict::SkippedCanaryRisk, "dns_resolver_canary_refused");
                    return;
                }
                if (resp.status == core::DnsStatus::Timeout || resp.status == core::DnsStatus::ServFail) {
                    self->finish(core::AuthVerdict::TempError, "spf_txt_dns_temperror");
                    return;
                }
                if (resp.status == core::DnsStatus::NxDomain || resp.status == core::DnsStatus::NoData) {
                    if (!self->countVoidLookup(resp)) {
                        return;
                    }
                    if (is_include) {
                        self->finish(core::AuthVerdict::PermError, "spf_include_missing_record");
                    } else {
                        self->finish(core::AuthVerdict::None, "spf_no_record");
                    }
                    return;
                }
                if (resp.status != core::DnsStatus::Ok) {
                    self->finish(core::AuthVerdict::TempError, "spf_txt_dns_error");
                    return;
                }

                std::vector<std::string> spf_records;
                for (const auto& rec : resp.records) {
                    if (rec.type == core::DnsRecordType::TXT && isSpf1Record(rec.value)) {
                        spf_records.push_back(rec.value);
                    }
                }

                if (spf_records.size() > 1U) {
                    // RFC 7208 §4.5: multiple v=spf1 records MUST return PermError
                    self->finish(core::AuthVerdict::PermError, "spf_multiple_v_spf1_records");
                    return;
                }
                if (spf_records.empty()) {
                    // Void TXT lookup (0 v=spf1 records)
                    ++self->void_lookups;
                    if (self->void_lookups > kSpfMaxVoidLookups) {
                        self->finish(core::AuthVerdict::PermError, "spf_void_lookup_limit_exceeded");
                        return;
                    }
                    if (is_include) {
                        self->finish(core::AuthVerdict::PermError, "spf_include_missing_v_spf1");
                    } else {
                        self->finish(core::AuthVerdict::None, "spf_no_v_spf1_record");
                    }
                    return;
                }

                // Parse terms of the single v=spf1 record
                const auto toks = splitWhitespace(spf_records[0]);
                SpfFrame frame;
                frame.domain = domain;
                frame.is_include = is_include;
                frame.include_qualifier = include_qual;

                bool saw_redirect = false;
                bool saw_exp = false;
                for (std::size_t i = 1U; i < toks.size(); ++i) {
                    const std::string term(toks[i]);
                    const std::string low = core::toLowerAscii(term);
                    if (low.rfind("redirect=", 0) == 0U) {
                        if (saw_redirect) {
                            self->finish(core::AuthVerdict::PermError, "spf_duplicate_redirect");
                            return;
                        }
                        saw_redirect = true;
                        frame.redirect_domain = term.substr(9U);
                        if (frame.redirect_domain.empty()) {
                            self->finish(core::AuthVerdict::PermError, "spf_empty_redirect");
                            return;
                        }
                    } else if (low.rfind("exp=", 0) == 0U) {
                        if (saw_exp) {
                            self->finish(core::AuthVerdict::PermError, "spf_duplicate_exp");
                            return;
                        }
                        saw_exp = true;
                        if (self->opsec_mode == core::OpSecMode::Passive) {
                            self->finish(core::AuthVerdict::SkippedCanaryRisk, "passive_spf_exp_refused");
                            return;
                        }
                    } else {
                        // Unknown modifier (contains '=' without leading qualifier or mechanism colon)?
                        // RFC 7208 §6: unknown modifiers of form name=val are ignored if valid syntax
                        const std::size_t eq = low.find('=');
                        const std::size_t col = low.find(':');
                        const std::size_t sl = low.find('/');
                        if (eq != std::string::npos &&
                            (col == std::string::npos || eq < col) &&
                            (sl == std::string::npos || eq < sl) &&
                            term[0] != '+' && term[0] != '-' && term[0] != '~' && term[0] != '?') {
                            if (self->opsec_mode == core::OpSecMode::Passive && containsCanarySpfMacro(term)) {
                                self->finish(core::AuthVerdict::SkippedCanaryRisk, "passive_spf_macro_canary_refused");
                                return;
                            }
                            continue;
                        }
                        if (low == "all" || low == "+all" || low == "-all" || low == "~all" || low == "?all") {
                            frame.has_all = true;
                        }
                        frame.terms.push_back(term);
                    }
                }

                self->stack.push_back(std::move(frame));
                self->step();
            });
    }

    void completeCurrentFrame(core::AuthVerdict frame_verdict, std::string detail) {
        if (stack.empty()) {
            finish(frame_verdict, std::move(detail));
            return;
        }
        const SpfFrame done = std::move(stack.back());
        stack.pop_back();

        if (!done.is_include) {
            finish(frame_verdict, std::move(detail));
            return;
        }

        // RFC 7208 §5.2 include result handling:
        if (frame_verdict == core::AuthVerdict::Pass) {
            completeCurrentFrame(qualifierToVerdict(done.include_qualifier), "spf_include_matched");
        } else if (frame_verdict == core::AuthVerdict::Fail ||
                   frame_verdict == core::AuthVerdict::SoftFail ||
                   frame_verdict == core::AuthVerdict::Neutral) {
            // Did not match; continue parent frame!
            step();
        } else if (frame_verdict == core::AuthVerdict::TempError ||
                   frame_verdict == core::AuthVerdict::SkippedCanaryRisk) {
            finish(frame_verdict, std::move(detail));
        } else {
            // None or PermError inside include -> PermError
            finish(core::AuthVerdict::PermError, "spf_include_permerror");
        }
    }

    void resolveHostListForMatch(
        std::vector<std::string> hosts,
        std::size_t idx,
        uint8_t v4_len,
        uint8_t v6_len,
        char qualifier,
        std::string match_detail) {
        if (finished) {
            return;
        }
        if (idx >= hosts.size()) {
            step();
            return;
        }
        const std::string host = hosts[idx];
        const core::DnsRecordType qtype = is_ipv6 ? core::DnsRecordType::AAAA : core::DnsRecordType::A;
        auto self = shared_from_this();
        resolver.resolve(
            host,
            qtype,
            opsec_mode,
            [self, hosts = std::move(hosts), idx, v4_len, v6_len, qualifier, match_detail = std::move(match_detail)](
                core::DnsResponse resp) mutable {
                if (self->finished) {
                    return;
                }
                if (resp.status == core::DnsStatus::SkippedCanaryRisk) {
                    self->finish(core::AuthVerdict::SkippedCanaryRisk, "dns_resolver_canary_refused");
                    return;
                }
                if (resp.status == core::DnsStatus::Timeout || resp.status == core::DnsStatus::ServFail) {
                    self->finish(core::AuthVerdict::TempError, "spf_host_dns_temperror");
                    return;
                }
                if (resp.status == core::DnsStatus::NxDomain || resp.status == core::DnsStatus::NoData) {
                    if (!self->countVoidLookup(resp)) {
                        return;
                    }
                    self->resolveHostListForMatch(
                        std::move(hosts), idx + 1U, v4_len, v6_len, qualifier, std::move(match_detail));
                    return;
                }
                for (const auto& rec : resp.records) {
                    if (ipMatchesMaskedTarget(self->client_ip_bytes, rec.value, v4_len, v6_len)) {
                        self->completeCurrentFrame(qualifierToVerdict(qualifier), std::move(match_detail));
                        return;
                    }
                }
                self->resolveHostListForMatch(
                    std::move(hosts), idx + 1U, v4_len, v6_len, qualifier, std::move(match_detail));
            });
    }

    void step() {
        while (!finished && !stack.empty()) {
            auto& frame = stack.back();
            if (frame.term_idx >= frame.terms.size()) {
                // End of mechanisms: check redirect= if no 'all' was present
                if (!frame.has_all && !frame.redirect_domain.empty()) {
                    const std::string raw_redir = frame.redirect_domain;
                    const bool was_include = frame.is_include;
                    const char inc_qual = frame.include_qualifier;
                    const std::string cur_dom = frame.domain;
                    if (opsec_mode == core::OpSecMode::Passive && containsCanarySpfMacro(raw_redir)) {
                        finish(core::AuthVerdict::SkippedCanaryRisk, "passive_spf_macro_canary_refused");
                        return;
                    }
                    if (!countDnsLookup()) {
                        return;
                    }
                    const std::string redir_dom = normalizeDomain(
                        expandSpfMacros(raw_redir, client_ip, local_part, sender_full, cur_dom, helo_domain));
                    stack.pop_back();
                    fetchPolicyForDomain(redir_dom, was_include, inc_qual);
                    return;
                }
                completeCurrentFrame(core::AuthVerdict::Neutral, "spf_default_neutral");
                return;
            }

            const std::string term = frame.terms[frame.term_idx++];
            const std::string cur_dom = frame.domain;

            char qualifier = '+';
            std::string_view mech_view = term;
            if (!mech_view.empty() &&
                (mech_view.front() == '+' || mech_view.front() == '-' ||
                 mech_view.front() == '~' || mech_view.front() == '?')) {
                qualifier = mech_view.front();
                mech_view.remove_prefix(1);
            }

            if (opsec_mode == core::OpSecMode::Passive && containsCanarySpfMacro(mech_view)) {
                finish(core::AuthVerdict::SkippedCanaryRisk, "passive_spf_macro_canary_refused");
                return;
            }

            // Split mechanism name from optional :domain-spec and /cidr-spec
            std::size_t sep = mech_view.find_first_of(":/");
            const std::string name = core::toLowerAscii(
                sep == std::string_view::npos ? mech_view : mech_view.substr(0, sep));
            const std::string_view rest = (sep == std::string_view::npos) ? std::string_view{} : mech_view.substr(sep);

            if (name == "all") {
                if (!rest.empty()) {
                    finish(core::AuthVerdict::PermError, "spf_invalid_all_syntax");
                    return;
                }
                completeCurrentFrame(qualifierToVerdict(qualifier), "spf_all");
                return;
            }

            if (name == "ip4" || name == "ip6") {
                if (!rest.starts_with(":")) {
                    finish(core::AuthVerdict::PermError, "spf_invalid_ip_mechanism");
                    return;
                }
                const std::string_view spec = rest.substr(1U);
                const std::size_t slash = spec.find('/');
                const std::string_view addr_part = (slash == std::string_view::npos) ? spec : spec.substr(0, slash);
                std::vector<uint8_t> target_bytes;
                if (!net::CidrTrie::parseIp(addr_part, target_bytes)) {
                    finish(core::AuthVerdict::PermError, "spf_invalid_ip_literal");
                    return;
                }
                const bool expect_v6 = (name == "ip6");
                if ((expect_v6 && target_bytes.size() != 16U) || (!expect_v6 && target_bytes.size() != 4U)) {
                    finish(core::AuthVerdict::PermError, "spf_ip_family_syntax_mismatch");
                    return;
                }
                uint8_t plen = expect_v6 ? 128U : 32U;
                if (slash != std::string_view::npos) {
                    const std::string_view len_s = spec.substr(slash + 1U);
                    int v = -1;
                    const auto r = std::from_chars(len_s.data(), len_s.data() + len_s.size(), v);
                    if (r.ec != std::errc{} || r.ptr != len_s.data() + len_s.size() ||
                        v < 0 || v > static_cast<int>(plen)) {
                        finish(core::AuthVerdict::PermError, "spf_invalid_cidr_len");
                        return;
                    }
                    plen = static_cast<uint8_t>(v);
                }
                if (target_bytes.size() == client_ip_bytes.size() &&
                    net::CidrTrie::maskHostBits(client_ip_bytes, plen) ==
                        net::CidrTrie::maskHostBits(target_bytes, plen)) {
                    completeCurrentFrame(qualifierToVerdict(qualifier), "spf_" + name + "_matched");
                    return;
                }
                continue;
            }

            if (name == "exists") {
                if (opsec_mode == core::OpSecMode::Passive) {
                    finish(core::AuthVerdict::SkippedCanaryRisk, "passive_spf_exists_refused");
                    return;
                }
                if (!rest.starts_with(":") || rest.size() <= 1U) {
                    finish(core::AuthVerdict::PermError, "spf_invalid_exists_syntax");
                    return;
                }
                if (!countDnsLookup()) {
                    return;
                }
                const std::string target_dom = normalizeDomain(
                    expandSpfMacros(rest.substr(1U), client_ip, local_part, sender_full, cur_dom, helo_domain));
                auto self = shared_from_this();
                resolver.resolve(
                    target_dom,
                    core::DnsRecordType::A,
                    opsec_mode,
                    [self, qualifier](core::DnsResponse resp) {
                        if (self->finished) {
                            return;
                        }
                        if (resp.status == core::DnsStatus::Timeout || resp.status == core::DnsStatus::ServFail) {
                            self->finish(core::AuthVerdict::TempError, "spf_exists_temperror");
                            return;
                        }
                        if (resp.status == core::DnsStatus::Ok && !resp.records.empty()) {
                            self->completeCurrentFrame(qualifierToVerdict(qualifier), "spf_exists_matched");
                            return;
                        }
                        if (!self->countVoidLookup(resp)) {
                            return;
                        }
                        self->step();
                    });
                return;
            }

            if (name == "include") {
                if (!rest.starts_with(":") || rest.size() <= 1U) {
                    finish(core::AuthVerdict::PermError, "spf_invalid_include_syntax");
                    return;
                }
                if (!countDnsLookup()) {
                    return;
                }
                const std::string inc_dom = normalizeDomain(
                    expandSpfMacros(rest.substr(1U), client_ip, local_part, sender_full, cur_dom, helo_domain));
                fetchPolicyForDomain(inc_dom, true, qualifier);
                return;
            }

            if (name == "a" || name == "mx") {
                std::string target_dom = cur_dom;
                std::string_view cidr_part;
                if (rest.starts_with(":")) {
                    const std::string_view after_col = rest.substr(1U);
                    const std::size_t sl = after_col.find('/');
                    const std::string_view raw_dom = (sl == std::string_view::npos)
                        ? after_col
                        : after_col.substr(0, sl);
                    target_dom = normalizeDomain(
                        expandSpfMacros(raw_dom, client_ip, local_part, sender_full, cur_dom, helo_domain));
                    if (sl != std::string_view::npos) {
                        cidr_part = after_col.substr(sl);
                    }
                } else if (rest.starts_with("/")) {
                    cidr_part = rest;
                } else if (!rest.empty()) {
                    finish(core::AuthVerdict::PermError, "spf_invalid_" + name + "_syntax");
                    return;
                }

                uint8_t v4_len = 32U;
                uint8_t v6_len = 128U;
                if (!parseDualCidr(cidr_part, v4_len, v6_len) || target_dom.empty()) {
                    finish(core::AuthVerdict::PermError, "spf_invalid_dual_cidr");
                    return;
                }

                if (!countDnsLookup()) {
                    return;
                }

                if (name == "a") {
                    resolveHostListForMatch({target_dom}, 0U, v4_len, v6_len, qualifier, "spf_a_matched");
                    return;
                }

                // name == "mx"
                auto self = shared_from_this();
                resolver.resolve(
                    target_dom,
                    core::DnsRecordType::MX,
                    opsec_mode,
                    [self, v4_len, v6_len, qualifier](core::DnsResponse resp) {
                        if (self->finished) {
                            return;
                        }
                        if (resp.status == core::DnsStatus::SkippedCanaryRisk) {
                            self->finish(core::AuthVerdict::SkippedCanaryRisk, "dns_resolver_canary_refused");
                            return;
                        }
                        if (resp.status == core::DnsStatus::Timeout || resp.status == core::DnsStatus::ServFail) {
                            self->finish(core::AuthVerdict::TempError, "spf_mx_temperror");
                            return;
                        }
                        if (resp.status == core::DnsStatus::NxDomain || resp.status == core::DnsStatus::NoData ||
                            resp.records.empty()) {
                            if (!self->countVoidLookup(resp)) {
                                return;
                            }
                            self->step();
                            return;
                        }
                        std::vector<std::string> mx_hosts;
                        for (const auto& rec : resp.records) {
                            if (rec.type == core::DnsRecordType::MX) {
                                const std::string h = normalizeDomain(rec.value);
                                if (!h.empty() && h != ".") {
                                    mx_hosts.push_back(h);
                                }
                            }
                        }
                        if (mx_hosts.size() > kSpfMaxSubLookupsPerMech) {
                            // RFC 7208 §4.6.4: more than 10 MX names -> PermError
                            self->finish(core::AuthVerdict::PermError, "spf_mx_sublookup_limit_exceeded");
                            return;
                        }
                        self->resolveHostListForMatch(
                            std::move(mx_hosts), 0U, v4_len, v6_len, qualifier, "spf_mx_matched");
                    });
                return;
            }

            if (name == "ptr") {
                std::string target_dom = cur_dom;
                if (rest.starts_with(":")) {
                    target_dom = normalizeDomain(
                        expandSpfMacros(rest.substr(1U), client_ip, local_part, sender_full, cur_dom, helo_domain));
                } else if (!rest.empty()) {
                    finish(core::AuthVerdict::PermError, "spf_invalid_ptr_syntax");
                    return;
                }
                if (!countDnsLookup()) {
                    return;
                }
                const std::string ptr_name = buildReversePtrName(client_ip_bytes);
                auto self = shared_from_this();
                resolver.resolve(
                    ptr_name,
                    core::DnsRecordType::PTR,
                    opsec_mode,
                    [self, target_dom, qualifier](core::DnsResponse resp) {
                        if (self->finished) {
                            return;
                        }
                        if (resp.status == core::DnsStatus::Timeout || resp.status == core::DnsStatus::ServFail) {
                            self->finish(core::AuthVerdict::TempError, "spf_ptr_temperror");
                            return;
                        }
                        if (resp.status == core::DnsStatus::NxDomain || resp.status == core::DnsStatus::NoData ||
                            resp.records.empty()) {
                            if (!self->countVoidLookup(resp)) {
                                return;
                            }
                            self->step();
                            return;
                        }
                        std::vector<std::string> ptr_hosts;
                        for (const auto& rec : resp.records) {
                            if (rec.type == core::DnsRecordType::PTR) {
                                const std::string h = normalizeDomain(rec.value);
                                if (!h.empty()) {
                                    ptr_hosts.push_back(h);
                                }
                            }
                        }
                        if (ptr_hosts.size() > kSpfMaxSubLookupsPerMech) {
                            // RFC 7208 §4.6.4: cap PTR sub-lookups at 10 -> PermError
                            self->finish(core::AuthVerdict::PermError, "spf_ptr_sublookup_limit_exceeded");
                            return;
                        }
                        // Only forward-confirm PTR hosts matching target_dom (exact or subdomain)
                        std::vector<std::string> matching_hosts;
                        for (const auto& h : ptr_hosts) {
                            if (domainEqualsOrSubdomain(h, target_dom)) {
                                matching_hosts.push_back(h);
                            }
                        }
                        self->resolveHostListForMatch(
                            std::move(matching_hosts), 0U, 32U, 128U, qualifier, "spf_ptr_matched");
                    });
                return;
            }

            finish(core::AuthVerdict::PermError, "spf_unknown_mechanism_" + name);
            return;
        }
    }
};

// --- DMARC Record Parsing & Non-Blocking Async RFC 9989 DNS Tree Walk ---
struct ParsedDmarcRecord {
    bool valid = false;
    std::string p;
    std::string sp;
    std::string adkim = "r";
    std::string aspf = "r";
    std::string psd = "u"; // "y", "n", or "u" (unspecified)
};

ParsedDmarcRecord parseDmarcTxtRecord(std::string_view txt) {
    ParsedDmarcRecord out;
    const std::string_view trimmed = trimAscii(txt);
    if (!trimmed.starts_with("v=DMARC1")) {
        return out;
    }
    if (trimmed.size() > 8U && trimmed[8] != ';' && !isAsciiSpace(trimmed[8])) {
        return out;
    }

    bool has_p = false;
    std::size_t pos = 0;
    while (pos < trimmed.size()) {
        const std::size_t semi = trimmed.find(';', pos);
        const std::string_view item = trimAscii(
            semi == std::string_view::npos ? trimmed.substr(pos) : trimmed.substr(pos, semi - pos));
        if (!item.empty()) {
            const std::size_t eq = item.find('=');
            if (eq != std::string_view::npos && eq > 0U) {
                const std::string key = core::toLowerAscii(trimAscii(item.substr(0, eq)));
                const std::string val = core::toLowerAscii(trimAscii(item.substr(eq + 1U)));
                if (key == "p" && (val == "none" || val == "quarantine" || val == "reject")) {
                    out.p = val;
                    has_p = true;
                } else if (key == "sp" && (val == "none" || val == "quarantine" || val == "reject")) {
                    out.sp = val;
                } else if (key == "adkim" && (val == "r" || val == "s")) {
                    out.adkim = val;
                } else if (key == "aspf" && (val == "r" || val == "s")) {
                    out.aspf = val;
                } else if (key == "psd" && (val == "y" || val == "n" || val == "u")) {
                    out.psd = val;
                }
            }
        }
        if (semi == std::string_view::npos) {
            break;
        }
        pos = semi + 1U;
    }

    out.valid = has_p;
    return out;
}

struct DmarcMachine : public std::enable_shared_from_this<DmarcMachine> {
    DmarcEvalInput input;
    core::IDnsResolver& resolver;
    std::function<void(DmarcResult)> cb;

    std::string from_domain;
    std::vector<std::string> walk_candidates;
    std::size_t walk_idx = 0;
    bool skipped_canary_leaf = false;
    bool saw_temperror = false;

    bool found_policy = false;
    std::string policy_domain;
    ParsedDmarcRecord policy_rec;

    std::string highest_record_domain;
    std::string explicit_org_domain;
    std::vector<std::string> queried_domains;
    bool finished = false;

    DmarcMachine(DmarcEvalInput in, core::IDnsResolver& r, std::function<void(DmarcResult)> callback)
        : input(std::move(in)), resolver(r), cb(std::move(callback)) {}

    std::string computeOrgDomain(std::string_view dom) const {
        const std::string low = normalizeDomain(dom);
        if (low.empty()) {
            return {};
        }
        if (!explicit_org_domain.empty() && domainEqualsOrSubdomain(low, explicit_org_domain)) {
            return explicit_org_domain;
        }
        if (input.psl != nullptr) {
            const std::string reg = input.psl->registrableDomain(low, true);
            if (!reg.empty()) {
                return reg;
            }
        }
        return fallbackRegistrableDomain(low);
    }

    void finalize() {
        if (finished) {
            return;
        }
        finished = true;

        DmarcResult res;
        res.skipped_canary_leaf = skipped_canary_leaf;
        res.tree_walk_steps = static_cast<uint32_t>(queried_domains.size());
        res.queried_domains = std::move(queried_domains);

        // Determine Organizational Domain per RFC 9989 §4.10
        if (!explicit_org_domain.empty()) {
            res.organizational_domain = explicit_org_domain;
        } else if (!highest_record_domain.empty()) {
            res.organizational_domain = highest_record_domain;
        } else if (input.psl != nullptr) {
            res.organizational_domain = input.psl->registrableDomain(from_domain, true);
            if (res.organizational_domain.empty()) {
                res.organizational_domain = fallbackRegistrableDomain(from_domain);
            }
        } else {
            res.organizational_domain = fallbackRegistrableDomain(from_domain);
        }

        if (found_policy) {
            res.policy_domain = policy_domain;
            res.adkim = policy_rec.adkim;
            res.aspf = policy_rec.aspf;
            if (from_domain != policy_domain && !policy_rec.sp.empty()) {
                res.policy = policy_rec.sp;
            } else {
                res.policy = policy_rec.p;
            }
        } else {
            res.adkim = "r";
            res.aspf = "r";
        }

        // Evaluate SPF alignment (strict or relaxed against Organizational Domain)
        if (input.spf_result.verdict == core::AuthVerdict::Pass &&
            !input.spf_result.evaluated_domain.empty()) {
            const std::string spf_dom = normalizeDomain(input.spf_result.evaluated_domain);
            if (res.aspf == "s") {
                res.spf_aligned = (spf_dom == from_domain);
            } else {
                const std::string spf_org = domainEqualsOrSubdomain(spf_dom, res.organizational_domain)
                    ? res.organizational_domain
                    : computeOrgDomain(spf_dom);
                res.spf_aligned = (spf_org == res.organizational_domain);
            }
        }

        // Evaluate DKIM alignment (strict or relaxed; requires valid non-weak, non-test, non-tampered PASS + 'from' in h=)
        for (const auto& sig : input.dkim_sigs) {
            if (sig.verdict != core::AuthVerdict::Pass ||
                sig.weak_algorithm || sig.is_test_key || sig.body_length_tampered) {
                continue;
            }
            const bool has_from = std::find(
                sig.signed_headers_h.begin(), sig.signed_headers_h.end(), "from") !=
                sig.signed_headers_h.end();
            if (!has_from) {
                continue;
            }
            const std::string d_dom = normalizeDomain(sig.domain_d);
            if (d_dom.empty()) {
                continue;
            }
            if (res.adkim == "s") {
                if (d_dom == from_domain) {
                    res.dkim_aligned = true;
                    break;
                }
            } else {
                const std::string d_org = domainEqualsOrSubdomain(d_dom, res.organizational_domain)
                    ? res.organizational_domain
                    : computeOrgDomain(d_dom);
                if (d_org == res.organizational_domain) {
                    res.dkim_aligned = true;
                    break;
                }
            }
        }

        if (found_policy) {
            res.verdict = (res.spf_aligned || res.dkim_aligned)
                ? core::AuthVerdict::Pass
                : core::AuthVerdict::Fail;
            res.detail = (res.verdict == core::AuthVerdict::Pass)
                ? "dmarc_aligned_pass"
                : "dmarc_alignment_fail";
        } else if (saw_temperror) {
            res.verdict = core::AuthVerdict::TempError;
            res.detail = "dmarc_dns_temperror";
        } else {
            res.verdict = core::AuthVerdict::None;
            res.detail = "dmarc_no_record";
        }

        if (auto done = std::move(cb)) {
            done(std::move(res));
        }
    }

    // Finds the child domain 1 label below `psd_domain` along `from_domain`.
    std::string childBelowPsd(std::string_view psd_domain) const {
        const auto from_labels = splitLabels(from_domain);
        const auto psd_labels = splitLabels(psd_domain);
        if (from_labels.size() > psd_labels.size()) {
            const std::size_t child_start = from_labels.size() - psd_labels.size() - 1U;
            return joinLabels(from_labels, child_start);
        }
        return std::string(psd_domain);
    }

    void stepWalk() {
        if (finished) {
            return;
        }
        if (walk_idx >= walk_candidates.size() || queried_domains.size() >= kDmarcMaxTreeWalkSteps) {
            finalize();
            return;
        }

        const std::string cand = walk_candidates[walk_idx++];
        queried_domains.push_back(cand);
        const std::string qname = "_dmarc." + cand;

        auto self = shared_from_this();
        resolver.resolve(
            qname,
            core::DnsRecordType::TXT,
            input.opsec_mode,
            [self, cand](core::DnsResponse resp) {
                if (self->finished) {
                    return;
                }
                if (resp.status == core::DnsStatus::Timeout || resp.status == core::DnsStatus::ServFail) {
                    self->saw_temperror = true;
                    if (!self->found_policy) {
                        self->finalize();
                        return;
                    }
                    self->stepWalk();
                    return;
                }

                if (resp.status == core::DnsStatus::Ok) {
                    std::vector<ParsedDmarcRecord> valid_recs;
                    for (const auto& rec : resp.records) {
                        if (rec.type == core::DnsRecordType::TXT) {
                            auto parsed = parseDmarcTxtRecord(rec.value);
                            if (parsed.valid) {
                                valid_recs.push_back(std::move(parsed));
                            }
                        }
                    }

                    // RFC 7489 §6.6.3: discard if multiple v=DMARC1 records exist at same node
                    if (valid_recs.size() == 1U) {
                        const auto& rec = valid_recs[0];
                        // RFC 9989 §4.10: a psd=y record identifies a Public Suffix Domain boundary;
                        // it determines the Organizational Domain 1 label below it and does NOT
                        // become the organizational policy when the org domain itself has no record!
                        if (rec.psd == "y") {
                            self->explicit_org_domain = self->childBelowPsd(cand);
                            self->finalize();
                            return;
                        }
                        if (!self->found_policy) {
                            self->found_policy = true;
                            self->policy_domain = cand;
                            self->policy_rec = rec;
                        }
                        self->highest_record_domain = cand;

                        // RFC 9989 §4.10 stopping rule: psd=n explicitly marks organizational domain
                        if (rec.psd == "n") {
                            self->explicit_org_domain = cand;
                            self->finalize();
                            return;
                        }
                    }
                }

                self->stepWalk();
            });
    }
};

} // namespace

void evaluateSpfAsync(
    SpfEvalInput input,
    core::IDnsResolver& resolver,
    std::function<void(SpfResult)> cb) {
    auto machine = std::make_shared<SpfMachine>(resolver, std::move(cb));
    machine->opsec_mode = input.opsec_mode;
    machine->client_ip = std::string(trimAscii(input.injection_ip));
    machine->helo_domain = normalizeDomain(input.helo_domain);

    if (!net::CidrTrie::parseIp(machine->client_ip, machine->client_ip_bytes)) {
        machine->finish(core::AuthVerdict::None, "spf_invalid_injection_ip");
        return;
    }
    machine->is_ipv6 = (machine->client_ip_bytes.size() == 16U);

    // Strip angle brackets from Return-Path; null reverse-path "<>" falls back to HELO per RFC 7208 §2.4
    std::string_view rp = trimAscii(input.return_path_address);
    if (!rp.empty() && rp.front() == '<') {
        rp.remove_prefix(1);
    }
    if (!rp.empty() && rp.back() == '>') {
        rp.remove_suffix(1);
    }
    rp = trimAscii(rp);

    if (rp.empty()) {
        machine->used_helo_fallback = true;
        machine->top_domain = machine->helo_domain;
        machine->local_part = "postmaster";
        machine->sender_full = "postmaster@" + machine->top_domain;
    } else {
        const std::size_t at = rp.rfind('@');
        if (at == std::string_view::npos || at + 1U >= rp.size()) {
            machine->used_helo_fallback = true;
            machine->top_domain = machine->helo_domain;
            machine->local_part = "postmaster";
            machine->sender_full = "postmaster@" + machine->top_domain;
        } else {
            machine->local_part = core::toLowerAscii(rp.substr(0, at));
            machine->top_domain = normalizeDomain(rp.substr(at + 1U));
            machine->sender_full = machine->local_part + "@" + machine->top_domain;
        }
    }

    if (machine->top_domain.empty()) {
        machine->finish(core::AuthVerdict::None, "spf_missing_domain");
        return;
    }

    machine->fetchPolicyForDomain(machine->top_domain, false, '+');
}

void evaluateDmarcAsync(
    DmarcEvalInput input,
    core::IDnsResolver& resolver,
    std::function<void(DmarcResult)> cb) {
    // Reject duplicate / multi-mailbox From: immediately (never pass DMARC!)
    if (input.has_duplicate_or_multi_from) {
        DmarcResult res;
        res.verdict = core::AuthVerdict::Fail;
        res.rejected_duplicate_from = true;
        res.detail = "duplicate_or_multi_mailbox_from";
        cb(std::move(res));
        return;
    }

    const std::string from_dom = normalizeDomain(input.from_domain);
    const auto labels = splitLabels(from_dom);
    if (labels.size() < 2U) {
        DmarcResult res;
        res.verdict = core::AuthVerdict::None;
        res.detail = "invalid_from_domain";
        cb(std::move(res));
        return;
    }

    auto machine = std::make_shared<DmarcMachine>(std::move(input), resolver, std::move(cb));
    machine->from_domain = from_dom;

    // Build RFC 9989 §4.10 DNS Tree Walk candidate sequence:
    //   1. Exact from_domain
    //   2. If > 7 labels, jump to rightmost 7 labels, then strip 1 label at a time down to 2 labels
    //   3. Never query single-label TLD; cap total steps at kDmarcMaxTreeWalkSteps (8)
    std::vector<std::string> raw_candidates;
    raw_candidates.push_back(from_dom);

    std::size_t next_start = 1U;
    if (labels.size() > kDmarcTreeWalkTruncateLabels) {
        next_start = labels.size() - kDmarcTreeWalkTruncateLabels;
    }
    for (std::size_t start = next_start; start + 1U < labels.size(); ++start) {
        std::string cand = joinLabels(labels, start);
        if (cand != raw_candidates.back()) {
            raw_candidates.push_back(std::move(cand));
        }
    }

    // In Passive mode, skip canary leaf labels strictly below eTLD+1 before issuing DNS queries!
    std::string etld1;
    if (machine->input.psl != nullptr) {
        etld1 = machine->input.psl->registrableDomain(from_dom, true);
    }
    if (etld1.empty()) {
        etld1 = fallbackRegistrableDomain(from_dom);
    }

    for (const auto& cand : raw_candidates) {
        if (machine->walk_candidates.size() >= kDmarcMaxTreeWalkSteps) {
            break;
        }
        // Never walk up onto a known public suffix itself (e.g. za.com, uk.com, github.io):
        // applying a shared suffix's DMARC record misattributes third-party domains.
        if (machine->input.psl != nullptr && machine->input.psl->isPublicSuffix(cand, true)) {
            continue;
        }
        if (machine->input.opsec_mode == core::OpSecMode::Passive &&
            cand.size() > etld1.size() && domainEqualsOrSubdomain(cand, etld1)) {
            const std::string_view sub_prefix =
                std::string_view(cand).substr(0, cand.size() - etld1.size() - 1U);
            if (core::detectCanarySubdomain(sub_prefix, machine->input.user_identities).is_canary) {
                machine->skipped_canary_leaf = true;
                continue;
            }
        }
        machine->walk_candidates.push_back(cand);
    }

    machine->stepWalk();
}

} // namespace spamsheriff::forensics
