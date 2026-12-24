#include "core/cases.h"
#include "core/sanitize.h"
#include "parser/mime_parser.h"
#include <algorithm>
#include <array>
#include <cctype>
#include <ctime>
#include <map>
#include <unordered_set>

namespace spamsheriff::cases {
std::string safeText(std::string_view s, size_t limit, bool multiline) {
    auto out = core::sanitizeUtf8(s.substr(0, limit));
    for (char& c : out) {
        if ((static_cast<unsigned char>(c) < 32 && !(multiline && c == '\n')) || c == 127) c = ' ';
    }
    return out;
}

std::string timestamp(int64_t at) {
    std::time_t t = static_cast<std::time_t>(at);
    std::tm utc{};
#ifdef _WIN32
    if (gmtime_s(&utc, &t)) return {};
#else
    if (!gmtime_r(&t, &utc)) return {};
#endif
    char buf[40]{};
    std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M UTC", &utc);
    return buf;
}

std::string Record::status() const {
    for (auto it = history.rbegin(); it != history.rend(); ++it) {
        if (it->action == Action::Note || it->action == Action::Submitted || it->action == Action::Reopened)
            continue;
        return labels[static_cast<size_t>(it->action)];
    }
    return submitted ? "Form submitted" : delivery;
}

bool Record::matches(std::string_view query) const {
    auto q = core::toLowerAscii(query);
    for (auto* value : {&provider, &address, &subject, &ip, &ticket, &campaign, &domains})
        if (core::toLowerAscii(*value).find(q) != std::string::npos) return true;
    return core::toLowerAscii(status()).find(q) != std::string::npos || q == "#" + std::to_string(message);
}

std::optional<Reply> parseReply(std::string_view raw) {
    parser::ParseOptions options;
    if (raw.empty() || raw.size() > options.limits.max_raw_bytes) return {};
    options.extract_urls = options.extract_pdf_links = options.run_esp_saas_rules = options.compute_hashes =
        false;
    const auto msg = parser::MimeParser().parse(raw, options);
    if (msg.headers.empty() || msg.from_address.empty()) return {};
    Reply r;
    r.sender = safeText(msg.from_address, 320);
    r.subject = safeText(msg.subject_utf8, 512);
    r.bounce = msg.is_bounce_ndr;
    r.fingerprint = core::sha256Hex(msg.message_id.empty() ? std::string(raw) : r.sender + "\n" + msg.message_id);
    for (const auto& h : msg.headers) {
        if (h.name_lower == "in-reply-to" || h.name_lower == "references" ||
            h.name_lower == "original-message-id")
            if (r.references.size() < 4096) r.references += " " + safeText(h.value_utf8, 2048);
    }
    for (const auto& part : msg.parts) {
        if (part.content_type == "message/delivery-status") r.bounce = true;
        if (part.is_attachment ||
            (part.content_type != "text/plain" && part.content_type != "message/delivery-status") ||
            part.body_span.offset > raw.size())
            continue;
        auto text = raw.substr(part.body_span.offset, std::min<size_t>(part.body_span.length, 32768));
        if (part.transfer_encoding == "base64") {
            if (auto data = core::base64Decode(text))
                r.excerpt += safeText(std::string(data->begin(), data->end()), 4096, true);
        } else if (part.transfer_encoding == "quoted-printable") {
            const auto data = parser::decodeQuotedPrintable(text, 4096);
            r.excerpt += safeText(std::string(data.begin(), data.end()), 4096, true);
        } else
            r.excerpt += safeText(text, 4096, true);
        if (r.excerpt.size() >= 4096) break;
    }
    // Delivery notices frequently return the report headers inside another MIME part.
    if (r.bounce) {
        auto pos = raw.find("<arf-");
        auto end = raw.find('>', pos);
        if (end != raw.npos && end - pos < 320)
            r.references += " " + safeText(raw.substr(pos, end - pos + 1), 321);
    }
    r.excerpt = safeText(r.excerpt, 4096, true);
    return r;
}

namespace {
std::string emailDomain(std::string_view addr) {
    const auto at = addr.rfind('@');
    if (at == std::string_view::npos || at + 1U >= addr.size()) return {};
    std::string dom = core::toLowerAscii(addr.substr(at + 1U));
    while (!dom.empty() && (dom.back() == '>' || dom.back() == ' ' || dom.back() == '.')) dom.pop_back();
    if (dom.find('/') != std::string::npos || dom.find('.') == std::string::npos) return {};
    return dom;
}

bool sameProviderDomainFamily(std::string_view a, std::string_view b) {
    if (a.empty() || b.empty()) return false;
    static constexpr std::array<std::string_view, 9> kGenericFreemail = {
        "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com",
        "yahoo.com", "icloud.com", "aol.com", "proton.me",
    };
    for (const auto f : kGenericFreemail) {
        if (a == f || b == f) return false;
    }
    auto isSubOrEq = [](std::string_view x, std::string_view y) {
        return x == y || (x.size() > y.size() && x[x.size() - y.size() - 1U] == '.' && x.ends_with(y));
    };
    if (isSubOrEq(a, b) || isSubOrEq(b, a)) return true;
    auto lastTwoLabels = [](std::string_view d) -> std::string_view {
        const auto dot2 = d.rfind('.');
        if (dot2 == std::string_view::npos || dot2 == 0U) return {};
        const auto dot1 = d.rfind('.', dot2 - 1U);
        return (dot1 == std::string_view::npos) ? d : d.substr(dot1 + 1U);
    };
    const auto a2 = lastTwoLabels(a);
    const auto b2 = lastTwoLabels(b);
    if (!a2.empty() && a2 == b2) {
        const auto dot = a2.find('.');
        const auto sld = (dot == std::string_view::npos) ? a2 : a2.substr(0, dot);
        if (sld != "co" && sld != "com" && sld != "org" && sld != "net" && sld != "gov" && sld != "edu") {
            return true;
        }
    }
    return false;
}

std::string normalizeReplySubject(std::string_view raw, bool* had_reply_marker = nullptr) {
    const std::string lower = core::toLowerAscii(raw);
    std::string collapsed;
    collapsed.reserve(lower.size());
    bool prev_ws = true;
    for (unsigned char c : lower) {
        if (std::isspace(c)) {
            if (!prev_ws) {
                collapsed.push_back(' ');
                prev_ws = true;
            }
        } else {
            collapsed.push_back(static_cast<char>(c));
            prev_ws = false;
        }
    }
    while (!collapsed.empty() && collapsed.back() == ' ') collapsed.pop_back();

    std::string_view v = collapsed;
    auto trimFront = [&]() {
        while (!v.empty() && v.front() == ' ') v.remove_prefix(1);
    };
    for (int iter = 0; iter < 8; ++iter) {
        trimFront();
        bool stripped = false;
        if (v.size() > 4U && v.starts_with("sir") && std::isdigit(static_cast<unsigned char>(v[3]))) {
            size_t i = 3;
            while (i < v.size() && std::isdigit(static_cast<unsigned char>(v[i]))) ++i;
            size_t j = i;
            while (j < v.size() && v[j] == ' ') ++j;
            if (j < v.size() && (v[j] == '-' || v[j] == ':')) {
                ++j;
                v.remove_prefix(j);
                if (had_reply_marker) *had_reply_marker = true;
                stripped = true;
                continue;
            }
        }
        if (!v.empty() && v.front() == '[') {
            const auto close = v.find(']');
            if (close != std::string_view::npos && close > 1U && close <= 40U) {
                v.remove_prefix(close + 1U);
                if (had_reply_marker) *had_reply_marker = true;
                stripped = true;
                continue;
            }
        }
        for (std::string_view pfx : {"re:", "fw:", "fwd:"}) {
            if (v.starts_with(pfx)) {
                v.remove_prefix(pfx.size());
                if (had_reply_marker) *had_reply_marker = true;
                stripped = true;
                break;
            }
        }
        if (!stripped) break;
    }
    trimFront();
    return std::string(v);
}
} // namespace

std::vector<int64_t> Reply::candidates(const std::vector<Record>& records) const {
    std::vector<int64_t> result;
    const auto text = core::toLowerAscii(subject + "\n" + excerpt);
    const auto token = [&](size_t i) {
        return i < text.size() && std::isalnum(static_cast<unsigned char>(text[i]));
    };
    const std::string sender_dom = emailDomain(sender);
    bool reply_has_marker = false;
    const std::string reply_norm_subj = normalizeReplySubject(subject, &reply_has_marker);

    for (const auto& r : records) {
        bool match = std::ranges::any_of(r.references, [&](const std::string& id) {
            return !id.empty() && references.find(id) != references.npos;
        });
        if (!match && r.ticket.size() >= 3) {
            const auto ticket = core::toLowerAscii(r.ticket);
            for (auto i = text.find(ticket); i != text.npos; i = text.find(ticket, i + 1)) {
                if ((!i || !token(i - 1)) && !token(i + ticket.size())) {
                    match = true;
                    break;
                }
            }
        }
        if (!match && reply_has_marker && reply_norm_subj.size() >= 6U && !sender_dom.empty() &&
            !r.subject.empty()) {
            const bool report_dispatched =
                r.sent > 0 || r.submitted || r.delivery == "ACCEPTED" || r.delivery == "QUEUED" ||
                r.delivery == "SENDING" || r.delivery == "DELIVERY_UNKNOWN";
            if (report_dispatched && sameProviderDomainFamily(sender_dom, emailDomain(r.address))) {
                const std::string rec_norm_subj = normalizeReplySubject(r.subject);
                if (rec_norm_subj.size() >= 6U) {
                    if (reply_norm_subj == rec_norm_subj ||
                        (reply_norm_subj.size() >= 35U && rec_norm_subj.starts_with(reply_norm_subj)) ||
                        (rec_norm_subj.size() >= 35U && reply_norm_subj.starts_with(rec_norm_subj))) {
                        match = true;
                    }
                }
            }
        }
        if (match) result.push_back(r.target);
    }
    return result;
}

Impact summarize(const std::vector<Record>& records, const std::vector<core::RowSummary>& mail, int64_t since) {
    Impact result;
    std::map<std::string, Provider> by_name;
    std::unordered_map<std::string, int64_t> first;
    for (const auto& r : records) {
        int64_t at = r.sent;
        int64_t responded = 0;
        for (const auto& event : r.history) {
            if (event.action == Action::Submitted && r.submitted && !at) at = event.at;
            if (event.action >= Action::Acknowledged && event.action <= Action::Resolved && !responded)
                responded = event.at;
        }
        const bool accepted = r.delivery == "ACCEPTED";
        const bool rejected = r.delivery == "REJECTED";
        if ((!accepted && !rejected && !r.submitted) || (at ? at : r.arrived) < since) continue;
        auto& p = by_name[r.provider];
        p.name = r.provider;
        p.accepted += accepted;
        p.rejected += rejected;
        p.forms += r.submitted;
        if (!accepted && !r.submitted) continue;
        ++p.reports;
        if (responded) {
            ++p.acknowledged;
            if (at && responded >= at) {
                p.response_seconds += responded - at;
                ++p.timed;
            }
        } else if (r.status() != "Closed")
            ++p.pending;
        if (r.status() == "Resolved")
            ++p.resolved;
        else if (r.status() != "Closed")
            ++p.open;
        if (!r.campaign.empty() && at) {
            auto& earliest = first[r.campaign];
            if (!earliest || at < earliest) earliest = at;
        }
    }
    for (auto& [_, p] : by_name)
        result.providers.push_back(std::move(p));
    std::stable_sort(result.providers.begin(), result.providers.end(), [](auto& a, auto& b) {
        return a.accepted + a.forms + a.rejected > b.accepted + b.forms + b.rejected;
    });
    std::unordered_set<std::string> recurring;
    for (const auto& row : mail) {
        auto it = first.find(row.cluster_id);
        if (it != first.end() && row.arrived_at > it->second && row.state != core::MessageState::Ignored) {
            recurring.insert(row.cluster_id);
            ++result.repeated;
        }
    }
    result.campaigns = first.size();
    result.recurring = recurring.size();
    return result;
}
} // namespace spamsheriff::cases
