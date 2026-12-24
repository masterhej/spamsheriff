#pragma once

#include "core/types.h"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace spamsheriff::dispatch {

// Normalizes bare LF and bare CR to CRLF and strips NUL bytes.
[[nodiscard]] std::string normalizeToCrlfNoNul(std::string_view input);

// RFC 5321 §4.5.2 dot-stuffing helper: normalizes bare LF/CR to CRLF, strips NULs,
// prefixes any line starting with '.' with an extra '.' (blocking "\r\n.\r\n" smuggling),
// and appends the final "\r\n.\r\n" DATA terminator.
[[nodiscard]] std::string dotStuffSmtpData(std::string_view rfc5322_message);

// Strips CR, LF, and NUL, and encodes non-ASCII header values using RFC 2047 UTF-8 Base64.
[[nodiscard]] std::string encodeRfc2047HeaderValue(std::string_view utf8_value);

// Defangs http:// -> hxxp://, https:// -> hxxps:// and obfuscates host dots as [.].
[[nodiscard]] std::string defangUrl(std::string_view url);

// Formats a UTC Unix epoch timestamp as RFC 5322 IMF-fixdate ("Day, DD Mon YYYY HH:MM:SS +0000").
[[nodiscard]] std::string formatRfc5322UtcDate(int64_t epoch_seconds);

// Generates a cryptographically random MIME boundary verified not to collide with content.
[[nodiscard]] std::string generateRandomBoundary(std::string_view avoided_content);

// Scans a message for RFC 5321/5322 transport hazards (lines > 998 octets, NUL bytes, 8-bit octets).
struct WireInspectResult {
    bool has_overlong_lines = false;
    bool has_nul_bytes = false;
    bool has_8bit_octets = false;
    bool has_bare_lf_or_cr = false;
};

[[nodiscard]] WireInspectResult inspectWireSafety(std::string_view data) noexcept;

struct MungeResult {
    core::MungeMode effective_mode = core::MungeMode::StrictPrivacy;
    std::string munged_message;
    std::string munged_headers_only;
    std::unordered_set<std::string> protected_signed_headers;
    bool auto_selected_strict = false;
    bool pii_in_signed_region = false;
    bool has_overlong_lines = false;
    bool has_nul_bytes = false;
    bool has_8bit_octets = false;
    bool has_bare_lf_or_cr = false;
    std::size_t redactions_applied = 0;
};

// Dual-mode privacy munger:
//   - DKIM-Safe: computes the union of h= across all valid DKIM & ARC signatures,
//     redacts user_identities from all unsigned PII-bearing headers, and keeps
//     signed headers and body byte-exact.
//   - Strict Privacy (auto-selected when no valid DKIM exists): decodes
//     base64/quoted-printable text/* & text/html MIME parts, scrubs raw, URL-encoded,
//     HTML-entity, base64/base64url, MD5/SHA1/SHA256 forms of user_identities and VERP
//     tracking tokens, preserves ESP tenant/queue IDs, re-encodes cleanly to 7-bit safe
//     MIME, and appends RFC 6590 X-SpamSheriff-Redacted.
class PrivacyMunger {
public:
    [[nodiscard]] static bool hasValidDkimOrArc(const core::AuthSummary& auth) noexcept;

    [[nodiscard]] static std::unordered_set<std::string> computeSignedHeaderUnion(
        const core::AuthSummary& auth,
        std::string_view raw_email = {});

    [[nodiscard]] static std::string redactTextIdentities(
        std::string_view text,
        const std::vector<core::UserIdentityRecord>& identities,
        std::size_t* redaction_count = nullptr);

    [[nodiscard]] static MungeResult munge(
        std::string_view raw_email,
        const core::AuthSummary& auth,
        const std::vector<core::UserIdentityRecord>& identities,
        std::optional<core::MungeMode> requested_mode = std::nullopt);
};

struct DigestSample {
    std::string message_sha256;
    int64_t arrival_time_utc = 0;
    std::string source_ip;
    std::string queue_id;
    std::string subject_utf8;
};

// Other operators contribute only a stage name, never a contact, account or URL.
struct ReportChain {
    bool enabled = false;
    bool delivery_notice = false;
    bool trusted_ingress = false;
    std::size_t link_hosts = 0;
    std::vector<core::TargetRole> roles;
};

struct ArfRequest {
    ReportChain chain;
    std::string reporter_from;
    std::string abuse_to;
    std::string reporting_mta;
    std::string feedback_type = "abuse";
    std::string message_id;
    int64_t report_time_utc = 0;
    int64_t arrival_time_utc = 0;
    std::string source_ip;
    uint32_t source_asn = 0;
    std::string target_host_ip;
    std::vector<std::string> target_host_ips;
    std::string queue_id;
    std::string esp_account_ref;
    std::string original_mail_from;
    std::string original_rcpt_to;
    std::string authentication_results;
    std::string reported_domain;
    std::vector<std::string> reported_domains;
    std::string reported_resource;
    std::vector<std::string> reported_uris;
    std::string target_operator;
    core::TargetRole target_role = core::TargetRole::OriginNetwork;
    std::string action_requested; // Empty selects the request for this operator's role.
    uint32_t incident_count = 1;
    std::vector<DigestSample> digest_samples;
    std::string raw_original_email;
    core::AuthSummary auth;
    std::vector<core::UserIdentityRecord> user_identities;
    std::optional<core::MungeMode> requested_munge_mode;
    bool relay_supports_8bitmime = true;
    bool force_headers_only = false;
};

struct ArfBuildResult {
    bool ok = false;
    std::string error;
    std::string arf_message_id;
    std::string boundary;
    std::string rfc5322_message;
    std::string part1_brief;
    std::string part2_feedback_report;
    std::string part3_payload;
    std::string part3_content_type;
    std::string original_sha256;
    core::MungeMode effective_munge_mode = core::MungeMode::StrictPrivacy;
    bool used_headers_only_fallback = false;
    std::string fallback_reason;
    bool requires_8bitmime = false;
    bool pii_in_signed_region = false;
};

class ArfBuilder {
public:
    [[nodiscard]] static ArfBuildResult build(const ArfRequest& req);
};

// 3-tier Cooldown & Campaign Digest Coalescer:
//   - Per-(contact, campaign)/24h: up to K=3 individual ARFs + 1 valid single-Part-3 Digest
//   - Per-(contact, resource)/72h: suppresses unchanged re-reports
//   - Global per-contact/24h: hard cap <= 5 total dispatches across all campaigns
class CooldownCoalescer {
public:
    static constexpr uint32_t kMaxIndividualPerCampaign24h = 3U;
    static constexpr uint32_t kMaxDigestPerCampaign24h = 1U;
    static constexpr int64_t kCampaignWindowSec = 24LL * 3600LL;
    static constexpr int64_t kResourceDedupWindowSec = 72LL * 3600LL;
    static constexpr uint32_t kGlobalContactCap24h = 5U;

    enum class Action {
        SendIndividual,
        CoalesceIntoDigest,
        Suppress,
    };

    enum class Reason {
        None,
        ResourceDedup72h,
        GlobalContactCap24h,
        CampaignDigestPending,
        CampaignDigestAlreadySent,
    };

    struct Decision {
        Action action = Action::Suppress;
        Reason reason = Reason::None;
        uint32_t queued_digest_count = 0;
    };

    struct PendingDigest {
        std::string abuse_contact;
        std::string campaign_id;
        std::vector<DigestSample> samples;
    };

    [[nodiscard]] Decision evaluateAndRecord(
        std::string_view abuse_contact,
        std::string_view campaign_id,
        std::string_view resource_key,
        std::string_view evidence_hash,
        int64_t now_utc,
        std::optional<DigestSample> sample = std::nullopt);

    [[nodiscard]] std::optional<PendingDigest> takeDigestToSend(
        std::string_view abuse_contact,
        std::string_view campaign_id,
        int64_t now_utc);

    void seedDispatched(
        std::string_view abuse_contact,
        std::string_view campaign_id,
        std::string_view resource_key,
        std::string_view evidence_hash,
        int64_t dispatched_utc,
        bool is_digest,
        int64_t now_utc);

    [[nodiscard]] uint32_t globalCountLast24h(
        std::string_view abuse_contact,
        int64_t now_utc) const;

private:
    struct ResourceRecord {
        std::string evidence_hash;
        int64_t last_reported_utc = 0;
    };

    struct CampaignState {
        std::vector<int64_t> individual_timestamps;
        std::vector<int64_t> digest_timestamps;
        std::vector<DigestSample> pending_samples;
    };

    static void pruneOld(std::vector<int64_t>& ts, int64_t cutoff);

    std::unordered_map<std::string, std::vector<int64_t>> contact_global_ts_;
    std::unordered_map<std::string, CampaignState> campaign_states_;
    std::unordered_map<std::string, ResourceRecord> resource_states_;
};

struct AbuseFormField {
    std::string key;
    std::string label;
    std::string value;
};

struct AbuseForm {
    std::string description;
    std::vector<AbuseFormField> fields;
    std::string redacted_email;
};

// Generates copyable operator dossiers and launches ONLY curated https:// portals
// through the platform URL launcher without constructing a shell command.
class WebformDossierExporter {
public:
    using SpawnFn = std::function<int(const std::vector<std::string>& argv)>;

    [[nodiscard]] static std::vector<std::string> loadCuratedPortalUrls(
        const std::filesystem::path& abuse_routing_json_path = {},
        const std::filesystem::path& saas_patterns_json_path = {});

    [[nodiscard]] static bool isAllowedCuratedPortalUrl(
        std::string_view url,
        const std::vector<std::string>& curated_urls);

    [[nodiscard]] static std::string buildDossierText(const ArfRequest& req);
    [[nodiscard]] static AbuseForm buildForm(const ArfRequest& req);

    [[nodiscard]] static bool openCuratedPortal(
        std::string_view url,
        const std::vector<std::string>& curated_urls,
        std::string* error = nullptr,
        SpawnFn spawn_override = nullptr);
};

} // namespace spamsheriff::dispatch
