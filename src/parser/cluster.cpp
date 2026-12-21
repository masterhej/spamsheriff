#include "parser/cluster.h"

#include "core/sanitize.h"
#include "parser/url_extract.h"

#include <algorithm>
#include <array>
#include <bit>
#include <cctype>
#include <cstdint>
#include <iomanip>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace spamsheriff::parser {

namespace {

uint64_t splitMix64(uint64_t x) noexcept {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30U)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27U)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31U);
}

uint64_t hash64FnvMix(std::string_view data) noexcept {
    uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : data) {
        h ^= static_cast<uint64_t>(c);
        h *= 1099511628211ULL;
    }
    return splitMix64(h ^ static_cast<uint64_t>(data.size()));
}

bool isAsciiAlnum(unsigned char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

bool isAsciiAlpha(unsigned char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

bool iequalsAscii(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        unsigned char ca = static_cast<unsigned char>(a[i]);
        unsigned char cb = static_cast<unsigned char>(b[i]);
        if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb - 'A' + 'a');
        if (ca != cb) {
            return false;
        }
    }
    return true;
}

std::string stripHtmlForTextTokens(std::string_view input) {
    if (input.find('<') == std::string_view::npos) {
        return std::string(input);
    }
    std::string out;
    out.reserve(input.size());
    std::size_t pos = 0;
    const std::size_t n = input.size();
    while (pos < n) {
        const std::size_t lt = input.find('<', pos);
        if (lt == std::string_view::npos) {
            out.append(input.data() + pos, n - pos);
            break;
        }
        if (lt > pos) {
            out.append(input.data() + pos, lt - pos);
            out.push_back(' ');
        }
        pos = lt + 1U;
        if (pos >= n) {
            break;
        }
        if (pos + 2U < n && input[pos] == '!' && input[pos + 1U] == '-' && input[pos + 2U] == '-') {
            const std::size_t end_c = input.find("-->", pos + 3U);
            pos = (end_c == std::string_view::npos) ? n : (end_c + 3U);
            continue;
        }
        const std::size_t name_start = pos;
        while (pos < n && isAsciiAlpha(static_cast<unsigned char>(input[pos]))) {
            ++pos;
        }
        const std::string_view tag = input.substr(name_start, pos - name_start);
        const std::size_t gt = input.find('>', pos);
        pos = (gt == std::string_view::npos) ? n : (gt + 1U);

        if (iequalsAscii(tag, "script") || iequalsAscii(tag, "style")) {
            const std::string close_pat = "</" + core::toLowerAscii(tag);
            std::size_t close_pos = n;
            for (std::size_t i = pos; i + close_pat.size() <= n; ++i) {
                if (input[i] == '<' && input[i + 1U] == '/' &&
                    iequalsAscii(input.substr(i, close_pat.size()), close_pat)) {
                    close_pos = i;
                    break;
                }
            }
            if (close_pos < n) {
                const std::size_t end_gt = input.find('>', close_pos);
                pos = (end_gt == std::string_view::npos) ? n : (end_gt + 1U);
            } else {
                pos = n;
            }
        }
    }
    return out;
}

std::vector<std::string> tokenizeNormalized(std::string_view text) {
    const std::string stripped = decodeHtmlEntities(stripHtmlForTextTokens(text));
    std::vector<std::string> tokens;
    std::string cur;
    for (unsigned char ch : stripped) {
        if (isAsciiAlnum(ch)) {
            if (ch >= 'A' && ch <= 'Z') {
                cur.push_back(static_cast<char>(ch - 'A' + 'a'));
            } else {
                cur.push_back(static_cast<char>(ch));
            }
        } else if (!cur.empty()) {
            tokens.push_back(std::move(cur));
            cur.clear();
        }
    }
    if (!cur.empty()) {
        tokens.push_back(std::move(cur));
    }
    return tokens;
}

bool domainEndsWith(std::string_view dom, std::string_view suffix) noexcept {
    if (dom == suffix) {
        return true;
    }
    if (dom.size() > suffix.size()) {
        const std::size_t diff = dom.size() - suffix.size();
        return dom[diff - 1U] == '.' && dom.substr(diff) == suffix;
    }
    return false;
}

bool isSharedNsHost(std::string_view ns_lower) noexcept {
    static constexpr std::array<std::string_view, 16> kSharedNs = {
        "cloudflare.com",
        "domaincontrol.com",
        "registrar-servers.com",
        "googledomains.com",
        "google.com",
        "azure-dns.com",
        "azure-dns.net",
        "azure-dns.org",
        "azure-dns.info",
        "dnsimple.com",
        "nsone.net",
        "digitalocean.com",
        "linode.com",
        "hetzner.com",
        "namecheaphosting.com",
        "hostgator.com",
    };
    if (ns_lower.find("awsdns-") != std::string_view::npos) {
        return true;
    }
    for (const auto s : kSharedNs) {
        if (domainEndsWith(ns_lower, s)) {
            return true;
        }
    }
    return false;
}

bool isSharedNsSet(std::string_view ns_set_key) noexcept {
    if (ns_set_key.empty()) {
        return true;
    }
    std::size_t pos = 0;
    std::size_t total = 0;
    std::size_t shared = 0;
    while (pos <= ns_set_key.size()) {
        const std::size_t comma = ns_set_key.find(',', pos);
        const std::string_view tok = (comma == std::string_view::npos)
            ? ns_set_key.substr(pos)
            : ns_set_key.substr(pos, comma - pos);
        if (!tok.empty()) {
            ++total;
            if (isSharedNsHost(tok)) {
                ++shared;
            }
        }
        if (comma == std::string_view::npos) {
            break;
        }
        pos = comma + 1U;
    }
    return total == 0U || shared == total;
}

bool isValidStrongEspTenantKey(std::string_view key) noexcept {
    // Must be "<provider>:<non-empty-tenant-id>" — bare provider names like "sendgrid" are rejected!
    const std::size_t colon = key.find(':');
    if (colon == std::string_view::npos || colon == 0U || colon + 1U >= key.size()) {
        return false;
    }
    const std::string_view tenant = key.substr(colon + 1U);
    return tenant.size() >= 2U;
}

bool isMeaningfulPathTemplate(std::string_view tpl) noexcept {
    // Must include a non-shared domain + non-trivial path (at least 2 path segments or non-root static path)
    const std::size_t slash = tpl.find('/');
    if (slash == std::string_view::npos || slash == 0U) {
        return false;
    }
    const std::string dom = core::toLowerAscii(tpl.substr(0, slash));
    if (CampaignClusterer::isSharedInfrastructureDomain(dom)) {
        return false;
    }
    const std::string_view path = tpl.substr(slash);
    if (path == "/" || path == "/{id}" || path == "/{token}" || path == "/{uuid}") {
        return false;
    }
    return path.size() >= 3U;
}

std::string ipv4ToSlash24(std::string_view ip) {
    // Simple IPv4 a.b.c.d -> a.b.c.0/24 extractor
    std::size_t dots = 0;
    std::size_t last_dot = std::string_view::npos;
    for (std::size_t i = 0; i < ip.size(); ++i) {
        const char c = ip[i];
        if (c == '.') {
            ++dots;
            last_dot = i;
        } else if (c < '0' || c > '9') {
            return {};
        }
    }
    if (dots != 3U || last_dot == std::string_view::npos) {
        return {};
    }
    return std::string(ip.substr(0, last_dot)) + ".0/24";
}

std::string formatClusterId(uint64_t seq) {
    std::ostringstream oss;
    oss << "cmp-" << std::setw(6) << std::setfill('0') << seq;
    return oss.str();
}

} // namespace

uint64_t computeSimHash64(std::string_view text) {
    const auto tokens = tokenizeNormalized(text);
    if (tokens.empty()) {
        return 0ULL;
    }

    std::array<int64_t, 64> weights{};
    auto addShingle = [&](std::string_view shingle) {
        const uint64_t h = hash64FnvMix(shingle);
        for (std::size_t b = 0; b < 64U; ++b) {
            if ((h >> b) & 1ULL) {
                ++weights[b];
            } else {
                --weights[b];
            }
        }
    };

    constexpr std::size_t kShingleSize = 5U;
    if (tokens.size() >= kShingleSize) {
        for (std::size_t i = 0; i + kShingleSize <= tokens.size(); ++i) {
            std::string shingle = tokens[i];
            for (std::size_t k = 1U; k < kShingleSize; ++k) {
                shingle.push_back(' ');
                shingle.append(tokens[i + k]);
            }
            addShingle(shingle);
        }
    } else {
        for (const auto& t : tokens) {
            addShingle(t);
        }
    }

    uint64_t simhash = 0ULL;
    for (std::size_t b = 0; b < 64U; ++b) {
        if (weights[b] > 0) {
            simhash |= (1ULL << b);
        }
    }
    return simhash;
}

std::array<uint16_t, 4> simHashBands(uint64_t simhash) noexcept {
    return {
        static_cast<uint16_t>(simhash & 0xFFFFULL),
        static_cast<uint16_t>((simhash >> 16U) & 0xFFFFULL),
        static_cast<uint16_t>((simhash >> 32U) & 0xFFFFULL),
        static_cast<uint16_t>((simhash >> 48U) & 0xFFFFULL),
    };
}

uint32_t hammingDistance64(uint64_t a, uint64_t b) noexcept {
    return static_cast<uint32_t>(std::popcount(a ^ b));
}

uint64_t computeDomHash64(std::string_view html) {
    if (html.empty()) {
        return 0ULL;
    }

    uint64_t h = 14695981039346656037ULL;
    std::size_t tag_count = 0;
    std::size_t pos = 0;
    const std::size_t n = html.size();

    auto mixByte = [&](uint8_t b) noexcept {
        h ^= static_cast<uint64_t>(b);
        h *= 1099511628211ULL;
    };

    while (pos < n) {
        const std::size_t lt = html.find('<', pos);
        if (lt == std::string_view::npos) {
            break;
        }
        pos = lt + 1U;
        if (pos >= n) {
            break;
        }

        // Skip comments <!-- ... -->
        if (pos + 2U < n && html[pos] == '!' && html[pos + 1U] == '-' && html[pos + 2U] == '-') {
            const std::size_t end_c = html.find("-->", pos + 3U);
            pos = (end_c == std::string_view::npos) ? n : (end_c + 3U);
            continue;
        }
        // Skip declarations / processing instructions
        if (html[pos] == '!' || html[pos] == '?') {
            const std::size_t gt = html.find('>', pos);
            pos = (gt == std::string_view::npos) ? n : (gt + 1U);
            continue;
        }

        const bool is_close = (html[pos] == '/');
        if (is_close) {
            ++pos;
        }
        const std::size_t name_start = pos;
        while (pos < n && (isAsciiAlnum(static_cast<unsigned char>(html[pos])) ||
                           html[pos] == '-' || html[pos] == ':')) {
            ++pos;
        }
        if (pos == name_start || !isAsciiAlpha(static_cast<unsigned char>(html[name_start]))) {
            continue;
        }

        const std::string tag_lower = core::toLowerAscii(html.substr(name_start, pos - name_start));

        // Skip attributes cleanly (respecting quoted strings so '>' inside quotes doesn't break)
        char in_quote = 0;
        while (pos < n) {
            const char ch = html[pos++];
            if (in_quote != 0) {
                if (ch == in_quote) {
                    in_quote = 0;
                }
            } else {
                if (ch == '"' || ch == '\'') {
                    in_quote = ch;
                } else if (ch == '>') {
                    break;
                }
            }
        }

        mixByte(is_close ? '-' : '+');
        for (char c : tag_lower) {
            mixByte(static_cast<uint8_t>(c));
        }
        mixByte(';');
        ++tag_count;

        // Skip raw body of <script> and <style>
        if (!is_close && (tag_lower == "script" || tag_lower == "style")) {
            const std::string close_pat = "</" + tag_lower;
            std::size_t close_pos = n;
            for (std::size_t i = pos; i + close_pat.size() <= n; ++i) {
                if (html[i] == '<' && html[i + 1U] == '/' &&
                    iequalsAscii(html.substr(i, close_pat.size()), close_pat)) {
                    close_pos = i;
                    break;
                }
            }
            if (close_pos < n) {
                const std::size_t gt = html.find('>', close_pos);
                pos = (gt == std::string_view::npos) ? n : (gt + 1U);
            } else {
                pos = n;
            }
        }
    }

    if (tag_count < 2U) {
        return 0ULL;
    }
    const uint64_t final_hash = splitMix64(h ^ static_cast<uint64_t>(tag_count));
    return (final_hash == 0ULL) ? 1ULL : final_hash;
}

bool CampaignClusterer::isSharedInfrastructureDomain(std::string_view domain_lower) noexcept {
    if (domain_lower.empty()) {
        return true;
    }
    static constexpr std::array<std::string_view, 56> kShared = {
        // Shared ESPs
        "sendgrid.net", "sendgrid.com", "sendgrid.me", "sendgrid.info",
        "amazonses.com", "mailgun.org", "mailgun.net", "mailgun.com",
        "protection.outlook.com", "onmicrosoft.com", "gappssmtp.com",
        "mtasv.net", "postmarkapp.com", "sparkpostmail.com", "spmailtechnolo.com",
        "sendinblue.com", "brevo.com", "mailin.fr",
        "mcsv.net", "rsgsv.net", "mcdlv.net", "mandrillapp.com",
        "klaviyomail.com", "hubspotemail.net", "hs-send.com",
        "constantcontact.com", "ccsend.com",
        // Shared CDNs / Cloud / SaaS hosting roots
        "cloudflare.com", "cloudflare.net", "pages.dev", "workers.dev", "r2.dev",
        "amazonaws.com", "cloudfront.net", "googleapis.com", "google.com",
        "web.app", "firebaseapp.com", "windows.net", "azurestaticapps.net",
        "azurewebsites.net", "netlify.app", "netlify.com", "vercel.app",
        "github.io", "gitlab.io", "dropbox.com", "canva.com", "canva.site",
        "notion.site", "notion.so", "typeform.com", "jotform.com",
        "tally.so", "airtable.com",
        // Popular URL shorteners
        "bit.ly",
    };
    static constexpr std::array<std::string_view, 25> kSharedMore = {
        "bitly.com", "j.mp", "tinyurl.com", "rebrand.ly", "rb.gy", "cutt.ly",
        "t.co", "goo.gl", "ow.ly", "is.gd", "forms.gle",
        // Freemail
        "gmail.com", "googlemail.com", "yahoo.com", "ymail.com",
        "outlook.com", "hotmail.com", "live.com", "msn.com",
        "icloud.com", "aol.com", "proton.me", "protonmail.com",
        "zoho.com", "yandex.com",
    };

    for (const auto s : kShared) {
        if (domainEndsWith(domain_lower, s)) {
            return true;
        }
    }
    for (const auto s : kSharedMore) {
        if (domainEndsWith(domain_lower, s)) {
            return true;
        }
    }
    return false;
}

ClusterInput CampaignClusterer::buildInput(
    const core::ParsedMessage& msg,
    const std::vector<std::string>& verified_dkim_domains,
    const std::vector<std::string>& ns_hosts,
    std::string_view injection_ip,
    uint32_t origin_asn) {
    ClusterInput in;
    in.message_key = msg.sha256_hex;
    in.timestamp_utc = msg.header_date_utc;
    in.simhash64 = msg.simhash64;
    in.dom_hash64 = msg.dom_hash64;
    in.feedback_id = msg.feedback_id;
    in.verified_dkim_domains = verified_dkim_domains;
    in.origin_asn = origin_asn;
    if (!injection_ip.empty()) {
        in.injection_ip_slash24 = ipv4ToSlash24(injection_ip);
    }

    for (const auto& esp : msg.esp_matches) {
        if (!esp.is_compromised_host) {
            if (in.esp_provider_id.empty()) {
                in.esp_provider_id = esp.provider_id;
            }
            if (!esp.provider_id.empty() && !esp.tenant_id.empty()) {
                in.esp_tenant_keys.push_back(
                    core::toLowerAscii(esp.provider_id) + ":" + esp.tenant_id);
            }
        }
    }

    for (const auto& saas : msg.saas_matches) {
        if (saas.kind == "shortener") {
            in.shortener_domains.push_back(saas.provider_id);
        }
    }

    for (const auto& u : msg.urls) {
        if (u.is_benign || u.is_ip_literal) {
            continue;
        }
        const std::string etld = core::toLowerAscii(u.etld_plus_one);
        if (!etld.empty() && !isSharedInfrastructureDomain(etld)) {
            in.landing_etld_plus_one.push_back(etld);
            if (!u.path_template.empty() && u.path_template != "/") {
                in.url_path_templates.push_back(etld + u.path_template);
            }
        }
    }

    if (!ns_hosts.empty()) {
        std::vector<std::string> sorted_ns;
        sorted_ns.reserve(ns_hosts.size());
        for (const auto& ns : ns_hosts) {
            std::string lower = core::toLowerAscii(ns);
            if (!lower.empty() && lower.back() == '.') {
                lower.pop_back();
            }
            if (!lower.empty()) {
                sorted_ns.push_back(std::move(lower));
            }
        }
        std::sort(sorted_ns.begin(), sorted_ns.end());
        sorted_ns.erase(std::unique(sorted_ns.begin(), sorted_ns.end()), sorted_ns.end());
        for (std::size_t i = 0; i < sorted_ns.size(); ++i) {
            if (i > 0U) {
                in.ns_set_key.push_back(',');
            }
            in.ns_set_key.append(sorted_ns[i]);
        }
    }

    return in;
}

void CampaignClusterer::loadExistingCluster(
    const core::CampaignSummary& summary,
    const std::vector<std::pair<std::string, std::string>>& keys) {
    if (summary.cluster_id.empty()) {
        return;
    }
    ClusterNode node;
    node.summary = summary;
    if (node.summary.canonical_cluster_id.empty()) {
        node.summary.canonical_cluster_id = node.summary.cluster_id;
    }
    if (summary.simhash64 != 0ULL) {
        updateCentroidSimHash(node, summary.simhash64, std::max<int32_t>(1, summary.msg_count));
    }
    if (summary.dom_hash64 != 0ULL) {
        node.dom_hashes.insert(summary.dom_hash64);
    }

    const std::string cid = node.summary.cluster_id;
    const bool is_root = (node.summary.canonical_cluster_id == cid);

    for (const auto& [kind, val] : keys) {
        const std::string full = kind + ":" + val;
        if (kind == "ns_set") {
            if (!isSharedNsSet(val)) {
                node.ns_sets.insert(val);
                if (is_root) {
                    ns_index_[val].insert(cid);
                }
            }
        } else {
            node.strong_keys.insert(full);
            if (is_root) {
                strong_key_index_[full].insert(cid);
            }
        }
    }

    clusters_[cid] = std::move(node);

    if (is_root) {
        if (summary.simhash64 != 0ULL) {
            indexClusterSimHash(cid, summary.simhash64);
        }
        if (summary.dom_hash64 != 0ULL) {
            dom_index_[summary.dom_hash64].insert(cid);
        }
    }
}

std::string CampaignClusterer::resolveCanonicalClusterId(std::string_view cluster_id) const {
    std::string cur(cluster_id);
    std::size_t hops = 0;
    while (hops <= clusters_.size()) {
        const auto it = clusters_.find(cur);
        if (it == clusters_.end()) {
            return cur;
        }
        const std::string& next = it->second.summary.canonical_cluster_id;
        if (next.empty() || next == cur) {
            return cur;
        }
        cur = next;
        ++hops;
    }
    return cur;
}

std::string CampaignClusterer::resolveRootMutable(std::string_view cluster_id) {
    std::string root = resolveCanonicalClusterId(cluster_id);
    // Path compression for forwarding pointers
    std::string cur(cluster_id);
    std::size_t hops = 0;
    while (hops <= clusters_.size()) {
        const auto it = clusters_.find(cur);
        if (it == clusters_.end()) {
            break;
        }
        std::string& next = it->second.summary.canonical_cluster_id;
        if (next.empty() || next == cur) {
            break;
        }
        const std::string prev_next = next;
        next = root;
        cur = prev_next;
        ++hops;
    }
    return root;
}

void CampaignClusterer::indexClusterSimHash(const std::string& root_id, uint64_t simhash64) {
    if (simhash64 == 0ULL) {
        return;
    }
    const auto bands = simHashBands(simhash64);
    for (std::size_t b = 0; b < 4U; ++b) {
        lsh_bands_[b][bands[b]].insert(root_id);
    }
}

void CampaignClusterer::updateCentroidSimHash(ClusterNode& node, uint64_t simhash64, int32_t weight) {
    if (simhash64 == 0ULL) {
        return;
    }
    for (std::size_t b = 0; b < 64U; ++b) {
        node.simhash_votes[b] += ((simhash64 >> b) & 1ULL) ? weight : -weight;
    }
    node.simhash_samples += static_cast<uint64_t>(weight);
    uint64_t centroid = 0ULL;
    for (std::size_t b = 0; b < 64U; ++b) {
        if (node.simhash_votes[b] > 0) {
            centroid |= (1ULL << b);
        }
    }
    node.summary.simhash64 = centroid;
}

std::string CampaignClusterer::mergeClusters(const std::vector<std::string>& root_ids) {
    // Choose deterministic canonical survivor: smallest cluster_id (oldest cluster)
    std::string survivor = root_ids.front();
    for (const auto& id : root_ids) {
        if (id < survivor) {
            survivor = id;
        }
    }

    ClusterNode& dst = clusters_.at(survivor);
    for (const auto& id : root_ids) {
        if (id == survivor) {
            continue;
        }
        ClusterNode& src = clusters_.at(id);
        // Set merge-forwarding pointer (never delete src so historical IDs always resolve!)
        src.summary.canonical_cluster_id = survivor;

        dst.summary.msg_count += src.summary.msg_count;
        if (src.summary.first_seen > 0 &&
            (dst.summary.first_seen == 0 || src.summary.first_seen < dst.summary.first_seen)) {
            dst.summary.first_seen = src.summary.first_seen;
        }
        if (src.summary.last_seen > dst.summary.last_seen) {
            dst.summary.last_seen = src.summary.last_seen;
        }

        for (std::size_t b = 0; b < 64U; ++b) {
            dst.simhash_votes[b] += src.simhash_votes[b];
        }
        dst.simhash_samples += src.simhash_samples;
        if (dst.simhash_samples > 0U) {
            uint64_t centroid = 0ULL;
            for (std::size_t b = 0; b < 64U; ++b) {
                if (dst.simhash_votes[b] > 0) {
                    centroid |= (1ULL << b);
                }
            }
            dst.summary.simhash64 = centroid;
            indexClusterSimHash(survivor, centroid);
        }

        if (dst.summary.dom_hash64 == 0ULL && src.summary.dom_hash64 != 0ULL) {
            dst.summary.dom_hash64 = src.summary.dom_hash64;
        }
        for (uint64_t dh : src.dom_hashes) {
            dst.dom_hashes.insert(dh);
            dom_index_[dh].insert(survivor);
        }
        for (const auto& ns : src.ns_sets) {
            dst.ns_sets.insert(ns);
            ns_index_[ns].insert(survivor);
        }
        for (const auto& sk : src.strong_keys) {
            dst.strong_keys.insert(sk);
            strong_key_index_[sk].insert(survivor);
        }
        for (const auto& mk : src.member_keys) {
            dst.member_keys.insert(mk);
        }
    }

    return survivor;
}

ClusterAssignResult CampaignClusterer::addMessage(const ClusterInput& input) {
    ClusterAssignResult res;

    // 1. Collect sanitized strong keys (strictly filtered by anti-poisoning rules)
    std::vector<std::string> strong_keys;
    auto pushUniqueKey = [&](std::string key) {
        if (std::find(strong_keys.begin(), strong_keys.end(), key) == strong_keys.end()) {
            strong_keys.push_back(std::move(key));
        }
    };

    for (const auto& tk : input.esp_tenant_keys) {
        const std::string lower = core::toLowerAscii(tk);
        if (isValidStrongEspTenantKey(lower)) {
            pushUniqueKey("esp_tenant:" + lower);
        }
    }
    for (const auto& dkim_d : input.verified_dkim_domains) {
        const std::string lower = core::toLowerAscii(dkim_d);
        if (!lower.empty() && !isSharedInfrastructureDomain(lower)) {
            pushUniqueKey("dkim_d:" + lower);
        }
    }
    if (!input.feedback_id.empty() && input.feedback_id.size() >= 4U) {
        pushUniqueKey("feedback_id:" + core::toLowerAscii(input.feedback_id));
    }
    for (const auto& etld : input.landing_etld_plus_one) {
        const std::string lower = core::toLowerAscii(etld);
        if (!lower.empty() && !isSharedInfrastructureDomain(lower)) {
            pushUniqueKey("landing_etld:" + lower);
        }
    }
    for (const auto& tpl : input.url_path_templates) {
        const std::string lower = core::toLowerAscii(tpl);
        if (isMeaningfulPathTemplate(lower)) {
            pushUniqueKey("url_path_tpl:" + lower);
        }
    }

    const std::string clean_ns = core::toLowerAscii(input.ns_set_key);
    const bool usable_ns = !clean_ns.empty() && !isSharedNsSet(clean_ns);

    // 2. Match candidate canonical root clusters via strong keys
    std::unordered_set<std::string> strong_matched_roots;
    for (const auto& sk : strong_keys) {
        const auto it = strong_key_index_.find(sk);
        if (it == strong_key_index_.end()) {
            continue;
        }
        for (const auto& cid : it->second) {
            const std::string root = resolveRootMutable(cid);
            strong_matched_roots.insert(root);
            if (std::find(res.matched_keys.begin(), res.matched_keys.end(), sk) ==
                res.matched_keys.end()) {
                res.matched_keys.push_back(sk);
            }
        }
    }

    // 3. Match candidate canonical root clusters via weak keys (SimHash LSH, DOM hash, NS set)
    //    Requires >= 2 corroborating weak signals + centroid verification!
    std::unordered_set<std::string> weak_candidates;
    if (input.simhash64 != 0ULL) {
        const auto bands = simHashBands(input.simhash64);
        for (std::size_t b = 0; b < 4U; ++b) {
            const auto it = lsh_bands_[b].find(bands[b]);
            if (it != lsh_bands_[b].end()) {
                for (const auto& cid : it->second) {
                    weak_candidates.insert(resolveRootMutable(cid));
                }
            }
        }
    }
    if (input.dom_hash64 != 0ULL) {
        const auto it = dom_index_.find(input.dom_hash64);
        if (it != dom_index_.end()) {
            for (const auto& cid : it->second) {
                weak_candidates.insert(resolveRootMutable(cid));
            }
        }
    }
    if (usable_ns) {
        const auto it = ns_index_.find(clean_ns);
        if (it != ns_index_.end()) {
            for (const auto& cid : it->second) {
                weak_candidates.insert(resolveRootMutable(cid));
            }
        }
    }

    std::unordered_set<std::string> matched_roots = strong_matched_roots;
    for (const auto& root : weak_candidates) {
        if (matched_roots.find(root) != matched_roots.end()) {
            continue;
        }
        const auto cit = clusters_.find(root);
        if (cit == clusters_.end()) {
            continue;
        }
        const ClusterNode& node = cit->second;

        uint32_t weak_signals = 0;
        bool simhash_ok = false;
        bool dom_ok = false;
        bool ns_ok = false;

        if (input.simhash64 != 0ULL && node.summary.simhash64 != 0ULL) {
            if (hammingDistance64(input.simhash64, node.summary.simhash64) <= kMaxSimHashHamming) {
                simhash_ok = true;
                ++weak_signals;
            }
        }
        if (input.dom_hash64 != 0ULL &&
            node.dom_hashes.find(input.dom_hash64) != node.dom_hashes.end()) {
            dom_ok = true;
            ++weak_signals;
        }
        if (usable_ns && node.ns_sets.find(clean_ns) != node.ns_sets.end()) {
            ns_ok = true;
            ++weak_signals;
        }

        // Corroboration check: >= 1 corroborating key (i.e. >= 2 independent weak signals)
        if (weak_signals < 2U) {
            continue;
        }

        // Centroid anti-poisoning check: if both have SimHashes, reject wildly divergent bodies
        if (input.simhash64 != 0ULL && node.summary.simhash64 != 0ULL) {
            const uint32_t dist = hammingDistance64(input.simhash64, node.summary.simhash64);
            if (!simhash_ok && dist > kCentroidGuardMaxHamming) {
                continue;
            }
        }

        matched_roots.insert(root);
        if (simhash_ok) res.matched_keys.emplace_back("weak:simhash_lsh");
        if (dom_ok) res.matched_keys.emplace_back("weak:dom_skeleton");
        if (ns_ok) res.matched_keys.emplace_back("weak:ns_set");
    }

    // 4. Create new cluster or Union-Find merge matched roots
    std::string target_root;
    if (matched_roots.empty()) {
        target_root = formatClusterId(next_cluster_seq_++);
        while (clusters_.find(target_root) != clusters_.end()) {
            target_root = formatClusterId(next_cluster_seq_++);
        }
        ClusterNode node;
        node.summary.cluster_id = target_root;
        node.summary.canonical_cluster_id = target_root;
        node.summary.primary_key = !strong_keys.empty()
            ? strong_keys.front()
            : (input.simhash64 != 0ULL ? "weak:simhash" : "singleton");
        node.summary.first_seen = input.timestamp_utc;
        node.summary.last_seen = input.timestamp_utc;
        clusters_[target_root] = std::move(node);
        res.created_new = true;
    } else if (matched_roots.size() == 1U) {
        target_root = *matched_roots.begin();
    } else {
        std::vector<std::string> roots(matched_roots.begin(), matched_roots.end());
        std::sort(roots.begin(), roots.end());
        target_root = mergeClusters(roots);
        for (const auto& r : roots) {
            if (r != target_root) {
                res.merged_from_ids.push_back(r);
            }
        }
    }

    // 5. Update canonical cluster state and indices
    ClusterNode& target = clusters_.at(target_root);
    const bool new_member =
        input.message_key.empty() || target.member_keys.insert(input.message_key).second;
    if (new_member) {
        ++target.summary.msg_count;
    }
    if (input.timestamp_utc > 0) {
        if (target.summary.first_seen == 0 || input.timestamp_utc < target.summary.first_seen) {
            target.summary.first_seen = input.timestamp_utc;
        }
        if (input.timestamp_utc > target.summary.last_seen) {
            target.summary.last_seen = input.timestamp_utc;
        }
    }
    if (!strong_keys.empty() &&
        (target.summary.primary_key.empty() ||
         target.summary.primary_key == "singleton" ||
         target.summary.primary_key == "weak:simhash")) {
        target.summary.primary_key = strong_keys.front();
    }

    if (new_member && input.simhash64 != 0ULL) {
        updateCentroidSimHash(target, input.simhash64);
        indexClusterSimHash(target_root, input.simhash64);
        indexClusterSimHash(target_root, target.summary.simhash64);
    }
    if (input.dom_hash64 != 0ULL) {
        if (target.summary.dom_hash64 == 0ULL) {
            target.summary.dom_hash64 = input.dom_hash64;
        }
        target.dom_hashes.insert(input.dom_hash64);
        dom_index_[input.dom_hash64].insert(target_root);
    }
    if (usable_ns) {
        target.ns_sets.insert(clean_ns);
        ns_index_[clean_ns].insert(target_root);
    }
    for (const auto& sk : strong_keys) {
        target.strong_keys.insert(sk);
        strong_key_index_[sk].insert(target_root);
    }

    // 6. Track ASN snowshoe metadata (never used to merge unrelated clusters alone)
    if (input.origin_asn != 0U && !input.injection_ip_slash24.empty()) {
        auto& tracker = asn_trackers_[input.origin_asn];
        tracker.slash24s.insert(input.injection_ip_slash24);
        tracker.cluster_ids.insert(target_root);
    }

    res.cluster_id = target_root;
    res.canonical_cluster_id = target_root;
    return res;
}

std::optional<core::CampaignSummary> CampaignClusterer::getSummary(std::string_view cluster_id) const {
    const auto it = clusters_.find(std::string(cluster_id));
    if (it == clusters_.end()) {
        return std::nullopt;
    }
    core::CampaignSummary s = it->second.summary;
    s.canonical_cluster_id = resolveCanonicalClusterId(s.cluster_id);
    return s;
}

std::vector<core::CampaignSummary> CampaignClusterer::listCanonicalClusters() const {
    std::vector<core::CampaignSummary> out;
    for (const auto& [cid, node] : clusters_) {
        if (node.summary.canonical_cluster_id == cid) {
            out.push_back(node.summary);
        }
    }
    std::sort(out.begin(), out.end(), [](const auto& a, const auto& b) {
        return a.cluster_id < b.cluster_id;
    });
    return out;
}

std::vector<AsnSnowshoeEntry> CampaignClusterer::asnSnowshoeSummary() const {
    std::vector<AsnSnowshoeEntry> out;
    for (const auto& [asn, tracker] : asn_trackers_) {
        if (tracker.slash24s.size() < 2U) {
            continue;
        }
        AsnSnowshoeEntry entry;
        entry.asn = asn;
        entry.distinct_slash24_count = tracker.slash24s.size();
        entry.slash24_prefixes.assign(tracker.slash24s.begin(), tracker.slash24s.end());
        std::sort(entry.slash24_prefixes.begin(), entry.slash24_prefixes.end());

        std::unordered_set<std::string> resolved_clusters;
        for (const auto& cid : tracker.cluster_ids) {
            resolved_clusters.insert(resolveCanonicalClusterId(cid));
        }
        entry.canonical_cluster_ids.assign(resolved_clusters.begin(), resolved_clusters.end());
        std::sort(entry.canonical_cluster_ids.begin(), entry.canonical_cluster_ids.end());
        out.push_back(std::move(entry));
    }
    std::sort(out.begin(), out.end(), [](const auto& a, const auto& b) {
        return a.asn < b.asn;
    });
    return out;
}

} // namespace spamsheriff::parser
