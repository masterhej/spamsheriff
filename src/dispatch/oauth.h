#pragma once
#include "core/sanitize.h"
#include "core/types.h"
#include "core/vault.h"
#include <charconv>
#include <ctime>

namespace spamsheriff::dispatch::oauth {
// Only the desktop sign-in helper writes this record, inside the existing encrypted vault.
// A changed profile must never fall back to sending a token as a password.
inline constexpr std::string_view marker = "\x01SpamSheriff-OAuth2\n";

inline bool validField(std::string_view value) {
    return !value.empty() &&
           value.find_first_not_of(
               "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'*+-/=?^_{}|~.@:") ==
               value.npos;
}

inline std::optional<core::ProfileRecord> profile(std::string_view provider, std::string_view address,
                                                  core::ProfileKind kind) {
    if ((provider != "google" && provider != "microsoft") || address.size() > 320 || !validField(address) ||
        address.find('@') == address.npos)
        return {};
    bool smtp = kind == core::ProfileKind::Smtp;
    core::ProfileRecord p;
    p.username = address;
    p.kind = kind;
    p.label = "OAuth / " + p.username;
    p.port = smtp ? 587 : 993;
    p.tls_mode = smtp ? core::TlsMode::StartTls : core::TlsMode::ImplicitTls;
    if (provider == "google")
        p.host = smtp ? "smtp.gmail.com" : "imap.gmail.com";
    else
        p.host = smtp ? "smtp.office365.com" : "outlook.office365.com";
    return p;
}

inline std::string encode(const core::ProfileRecord& p, std::string_view secret,
                          int64_t now = std::time(nullptr)) {
    if (!secret.starts_with(marker)) return {};
    secret.remove_prefix(marker.size());
    auto line = [&] {
        auto n = secret.find('\n');
        if (n == secret.npos) return std::string_view{};
        auto s = secret.substr(0, n);
        secret.remove_prefix(n + 1);
        return s;
    };
    auto provider = line(), mail = line(), expiry = line();
    auto expected = profile(provider, mail, p.kind);
    int64_t until = 0;
    if (expiry.empty() || !expected || p.host != expected->host || p.port != expected->port ||
        p.tls_mode != expected->tls_mode || p.username != mail || !validField(secret))
        return {};
    auto r = std::from_chars(expiry.data(), expiry.data() + expiry.size(), until);
    if (r.ec != std::errc{} || r.ptr != expiry.data() + expiry.size() || until <= now) return {};
    std::string raw = "user=" + p.username + "\1auth=Bearer ";
    raw.append(secret).append("\1\1");
    auto sasl = core::base64Encode({reinterpret_cast<const uint8_t*>(raw.data()), raw.size()});
    core::cleanseString(raw);
    return sasl;
}
} // namespace spamsheriff::dispatch::oauth
