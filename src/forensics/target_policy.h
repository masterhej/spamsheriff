#pragma once

#include "core/interfaces.h"
#include "core/types.h"
#include "forensics/received_chain.h"

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace spamsheriff::forensics {

inline constexpr int64_t kEvidenceFreshnessMaxSeconds = 48 * 3600; // 48 hours
inline constexpr uint32_t kCampaignIndividualCapPer24h = 3U;
inline constexpr uint32_t kGlobalContactCapPer24h = 5U;

// Bitmask constants stored in core::TargetRecord::eligibility_flags
namespace EligibilityFlags {
inline constexpr uint64_t kGate1_ConfirmedSpam = 1ULL << 0;
inline constexpr uint64_t kGate2_FreshEvidence = 1ULL << 1;
inline constexpr uint64_t kGate3_ConvergentClassAB = 1ULL << 2;
inline constexpr uint64_t kGate4_IndependentOperator = 1ULL << 3;
inline constexpr uint64_t kGate5_ValidatedContact = 1ULL << 4;
inline constexpr uint64_t kGate6_AntiListwash = 1ULL << 5;
inline constexpr uint64_t kGate7_AntiJoeJob = 1ULL << 6;
inline constexpr uint64_t kGate8_AntiSelfReport = 1ULL << 7;
inline constexpr uint64_t kGate9_IcannAndPrivacy = 1ULL << 8;
inline constexpr uint64_t kGate10_SuppressionCooldownHash = 1ULL << 9;
inline constexpr uint64_t kAllTenGatesMask = (1ULL << 10) - 1ULL;

inline constexpr uint64_t kFlagCompromisedRemediationOnly = 1ULL << 16;
inline constexpr uint64_t kFlagCdnCloaked = 1ULL << 17;
inline constexpr uint64_t kFlagStrictPrivacyMungeRequired = 1ULL << 18;
inline constexpr uint64_t kFlagAutoSendAllowed = 1ULL << 19;
inline constexpr uint64_t kFlagDigestMode = 1ULL << 20;
inline constexpr uint64_t kFlagVerifiedOperatorExempt = 1ULL << 21;
inline constexpr uint64_t kFlagProviderReview = 1ULL << 22;
} // namespace EligibilityFlags

enum class AttributionSource {
    InjectionIp,
    EspHeaderOrFeedbackId,
    CompromisedHostMarker,
    FromDomain,
    ReplyToDomain,
    ReturnPathDomain,
    DkimDomain,
    PayloadUrlDomain,
    SaasResource,
    UntrustedReceivedHop,
};

struct MxValidationInfo {
    bool checked = false;
    core::DnsStatus status = core::DnsStatus::Ok;
    bool is_null_mx = false;
    std::vector<std::string> mx_hosts;
    std::vector<std::string> mx_ips;
};

struct CooldownSnapshot {
    std::unordered_set<std::string> suppressed_contacts_or_domains;
    uint32_t sent_for_contact_campaign_24h = 0;
    bool digest_already_sent_for_contact_campaign_24h = false;
    bool unchanged_contact_resource_sent_72h = false;
    uint32_t sent_global_for_contact_24h = 0;
};

struct CandidateTargetInput {
    core::TargetRole role = core::TargetRole::OriginNetwork;
    AttributionSource attribution_source = AttributionSource::InjectionIp;
    std::string resource_value; // IP, domain, URL, or ESP/SaaS resource identifier
    std::string operator_name;
    uint32_t resource_asn = 0;
    std::string user_override_contact;
    std::optional<core::WhodisResult> whodis;
    std::string fallback_contact;
    core::ContactKind preferred_contact_kind = core::ContactKind::EmailArf;
    std::string webform_url;
    MxValidationInfo contact_mx;
    bool is_compromised_host = false;
    bool provider_network_verified = false;
    bool is_cdn_cloaked = false;
    CooldownSnapshot cooldown;
    std::string expected_frozen_evidence_sha256;
};

struct PolicyEvaluationInput {
    const core::ParsedMessage* message = nullptr;
    ReceivedChainResult received_chain;
    core::AuthSummary auth;
    core::IngestOriginTrust ingest_origin_trust = core::IngestOriginTrust::UserConfirmed;
    int64_t evaluation_time_utc = 0;
    bool manual_stale_override = false;
    // Explicit reviewer assessment. Parser warnings are not an assessment of all linked domains.
    bool is_phishing_or_malware = false;
    std::vector<core::MailhostRecord> mailhosts;
    std::vector<core::UserIdentityRecord> user_identities;
    std::optional<core::ProfileRecord> active_smtp_profile;
    bool user_requested_auto_send = false;
    core::MungeMode requested_munge_mode = core::MungeMode::DkimSafe;
    bool require_dkim_preservation = false;
    bool user_pii_in_dkim_signed_region = false;
    std::string campaign_cluster_id;
    const core::IPslLookup* psl = nullptr;
};

struct AutoSendLockStatus {
    bool allowed = false;
    bool has_direct_ingress_mailhost = false;
    bool has_verified_canary = false;
    std::vector<std::string> lock_reasons;
};

struct EvaluatedTarget {
    core::TargetRecord record;
    bool eligible = false;
    bool auto_send_allowed = false;
    core::MungeMode effective_munge_mode = core::MungeMode::StrictPrivacy;
    std::vector<std::string> why_eligible;
    std::vector<std::string> why_held;
    std::vector<std::string> what_disclosed;
};

struct PolicyEvaluationOutput {
    AutoSendLockStatus auto_send_lock;
    std::vector<EvaluatedTarget> targets;
};

struct VerifiedOperatorEntry {
    std::string name;
    std::string role;
    std::string abuse_email;
    std::vector<std::string> domains;
    std::vector<uint32_t> asns;
    std::vector<uint32_t> network_asns;
    std::string webform_url;
    bool prefers_arf = true;
    bool webform_only = false;
    std::vector<std::string> legacy_contacts;
    std::string report_guidance;
    bool deduplicate_urls = false;
    bool review_required = false;
    std::string source_url;
    std::string last_verified;
};

// 10-Point Hard Eligibility Gate & 3-Class Evidence Provenance Policy Engine.
class TargetPolicyEngine {
public:
    TargetPolicyEngine() = default;

    [[nodiscard]] bool loadDefaults(std::string* error = nullptr);
    [[nodiscard]] bool loadAbuseRoutingFile(
        const std::filesystem::path& path,
        std::string* error = nullptr);
    [[nodiscard]] bool loadAbuseRoutingJson(
        std::string_view json_text,
        std::string* error = nullptr);
    [[nodiscard]] bool loadBenignDomainsFile(
        const std::filesystem::path& path,
        std::string* error = nullptr);
    void loadBenignDomainsString(std::string_view content);

    [[nodiscard]] const auto& operators() const noexcept { return verified_operators_; }
    [[nodiscard]] const auto& manualChannels() const noexcept { return manual_channels_; }
    [[nodiscard]] std::size_t verifiedOperatorCount() const noexcept { return verified_operators_.size(); }
    [[nodiscard]] std::size_t benignDomainCount() const noexcept { return benign_domains_.size(); }

    [[nodiscard]] bool isCdnAsn(uint32_t asn) const noexcept;
    [[nodiscard]] bool isCdnOperator(
        std::string_view contact_email,
        std::string_view domain,
        uint32_t asn,
        std::string_view org_name = {}) const;
    [[nodiscard]] bool isRegistrarParkingIp(std::string_view ip) const;
    [[nodiscard]] bool isFreemailDomain(std::string_view domain) const;
    [[nodiscard]] bool isBenignDomain(std::string_view domain) const;
    [[nodiscard]] bool isPrivacyProxyContact(std::string_view contact_or_domain) const;
    [[nodiscard]] bool isDisallowedAbuseLocal(std::string_view email) const;
    [[nodiscard]] std::string canonicalAbuseEmail(std::string_view email) const;
    [[nodiscard]] std::vector<std::pair<std::string, std::string>> webformReplacements() const;
    // Resource suffixes can identify a platform, but do not authenticate a customer mailbox.
    [[nodiscard]] const VerifiedOperatorEntry* findVerifiedContact(std::string_view contact) const;
    [[nodiscard]] const VerifiedOperatorEntry* findVerifiedOperator(
        std::string_view contact_email,
        std::string_view domain,
        uint32_t asn) const;
    [[nodiscard]] const VerifiedOperatorEntry* findVerifiedOperatorByOrgName(
        std::string_view org_name) const;
    [[nodiscard]] bool isNetworkCorroborated(
        const VerifiedOperatorEntry* provider,
        const VerifiedOperatorEntry* network,
        uint32_t asn) const noexcept;

    // Evaluates the Fail-Closed Auto-Send Lock:
    // locked OFF unless >= 1 DirectIngress mailhost AND active SMTP profile canary_verified_at > 0.
    [[nodiscard]] static AutoSendLockStatus evaluateAutoSendLock(
        const std::vector<core::MailhostRecord>& mailhosts,
        const std::optional<core::ProfileRecord>& active_smtp_profile);

    // Computes deterministic SHA-256 over frozen evidence fields for Gate 10 snapshot integrity.
    [[nodiscard]] static std::string computeFrozenEvidenceSha256(
        const PolicyEvaluationInput& input,
        const CandidateTargetInput& candidate,
        std::string_view resolved_contact);

    // Evaluates a single candidate target through all 10 hard eligibility gates.
    [[nodiscard]] EvaluatedTarget evaluateCandidate(
        const PolicyEvaluationInput& input,
        const CandidateTargetInput& candidate) const;

    // Evaluates a batch of candidates with shared Auto-Send Lock evaluation.
    [[nodiscard]] PolicyEvaluationOutput evaluateAll(
        const PolicyEvaluationInput& input,
        const std::vector<CandidateTargetInput>& candidates) const;

private:
    std::vector<VerifiedOperatorEntry> verified_operators_;
    // Reference information only. Excluded from contact resolution and the auto-send policy.
    std::vector<VerifiedOperatorEntry> manual_channels_;
    std::unordered_set<uint32_t> cdn_asns_;
    std::vector<std::string> registrar_parking_cidrs_;
    std::unordered_set<std::string> freemail_domains_;
    std::vector<std::string> privacy_proxy_patterns_;
    std::unordered_set<std::string> disallowed_abuse_locals_;
    std::unordered_set<std::string> benign_domains_;
};

} // namespace spamsheriff::forensics
