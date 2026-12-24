#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace spamsheriff::core {

enum class OpSecMode {
    Passive = 0,
    Active = 1,
};

enum class IngestSource {
    FileDrop,
    Paste,
    FilePicker,
    WatchFolder,
    ImapPull,
    Cli,
};

enum class IngestOriginTrust {
    UserConfirmed,
    CuratedFolder,
    UncuratedJunk,
};

enum class MessageState {
    Ingested,
    Parsing,
    Enriching,
    Analyzed,
    Held,
    Approved,
    Queued,
    Sending,
    Reported,
    Failed,
    Ignored,
};

// Milestones, not byte counts. Only a final SMTP result can mark a report accepted.
enum class ReportStage {
    Preparing, Queued, Connecting, Envelope, Recipient, Transmitting, AwaitingReply,
    Accepted, Deferred, Rejected, Unconfirmed, Skipped, Stopped,
};

enum class TrustClass {
    TrustedIngress,
    TrustedForwarder,
    InjectionBoundary,
    UntrustedBelowBoundary,
};

enum class EvidenceClass {
    ClassA_TrustedIngress,
    ClassB_CryptoOrAuthoritative,
    ClassC_Unauthenticated,
};

enum class AuthVerdict {
    None,
    Pass,
    Fail,
    SoftFail,
    Neutral,
    TempError,
    PermError,
    SkippedCanaryRisk,
};

enum class DnsRecordType {
    A,
    AAAA,
    PTR,
    TXT,
    MX,
    NS,
    SOA,
    CNAME,
};

enum class DnsStatus {
    Ok,
    NxDomain,
    NoData,
    Timeout,
    ServFail,
    Refused,
    FormatError,
    SkippedCanaryRisk,
    Cancelled,
};

enum class DnsblStatus {
    NotListed,
    Listed,
    RefusedError,
    Timeout,
    Error,
};

enum class ArtifactKind {
    IpAddress,
    Domain,
    Url,
    EmailAddress,
    EspTenant,
    SaasResource,
    Hash,
    Phone,
    AttachmentUri,
};

enum class TargetRole {
    OriginNetwork,
    OriginAsn,
    EspOperator,
    CompromisedHost,
    Registrar,
    AuthoritativeDns,
    HostingProvider,
    CdnOperator,
    UrlShortener,
    SaasBackend,
};

enum class ContactKind {
    EmailArf,
    EmailPlain,
    WebformDossier,
};

enum class DecisionState {
    Draft,
    ReviewHold,
    Approved,
    Queued,
    Sending,
    Accepted,
    Deferred,
    Rejected,
    DeliveryUnknown,
    Suppressed,
    Skipped,
};

enum class MungeMode {
    DkimSafe,
    StrictPrivacy,
};

enum class MailhostKind {
    DirectIngress,
    TrustedForwarder,
};

enum class ProfileKind {
    Smtp,
    Imap,
};

enum class TlsMode {
    ImplicitTls,
    StartTls,
};

enum class CidrBlockType {
    Assigned,
    Allocated,
    Lir,
    RwhoisReferred,
    Unknown,
};

// Enum string conversions for SQLite and JSON serialization
[[nodiscard]] constexpr std::string_view toString(OpSecMode v) noexcept {
    switch (v) {
        case OpSecMode::Passive: return "passive";
        case OpSecMode::Active: return "active";
    }
    return "passive";
}

[[nodiscard]] constexpr std::string_view toString(IngestSource v) noexcept {
    switch (v) {
        case IngestSource::FileDrop: return "file_drop";
        case IngestSource::Paste: return "paste";
        case IngestSource::FilePicker: return "file_picker";
        case IngestSource::WatchFolder: return "watch_folder";
        case IngestSource::ImapPull: return "imap_pull";
        case IngestSource::Cli: return "cli";
    }
    return "cli";
}

[[nodiscard]] constexpr std::string_view toString(IngestOriginTrust v) noexcept {
    switch (v) {
        case IngestOriginTrust::UserConfirmed: return "user_confirmed";
        case IngestOriginTrust::CuratedFolder: return "curated_folder";
        case IngestOriginTrust::UncuratedJunk: return "uncurated_junk";
    }
    return "uncurated_junk";
}

[[nodiscard]] constexpr std::string_view toString(MessageState v) noexcept {
    switch (v) {
        case MessageState::Ingested: return "INGESTED";
        case MessageState::Parsing: return "PARSING";
        case MessageState::Enriching: return "ENRICHING";
        case MessageState::Analyzed: return "ANALYZED";
        case MessageState::Held: return "HELD";
        case MessageState::Approved: return "APPROVED";
        case MessageState::Queued: return "QUEUED";
        case MessageState::Sending: return "SENDING";
        case MessageState::Reported: return "REPORTED";
        case MessageState::Ignored: return "IGNORED";
        case MessageState::Failed: return "FAILED";
    }
    return "INGESTED";
}

[[nodiscard]] constexpr std::string_view toString(TrustClass v) noexcept {
    switch (v) {
        case TrustClass::TrustedIngress: return "TRUSTED_INGRESS";
        case TrustClass::TrustedForwarder: return "TRUSTED_FORWARDER";
        case TrustClass::InjectionBoundary: return "INJECTION_BOUNDARY";
        case TrustClass::UntrustedBelowBoundary: return "UNTRUSTED_BELOW_BOUNDARY";
    }
    return "UNTRUSTED_BELOW_BOUNDARY";
}

[[nodiscard]] constexpr std::string_view toString(EvidenceClass v) noexcept {
    switch (v) {
        case EvidenceClass::ClassA_TrustedIngress: return "CLASS_A";
        case EvidenceClass::ClassB_CryptoOrAuthoritative: return "CLASS_B";
        case EvidenceClass::ClassC_Unauthenticated: return "CLASS_C";
    }
    return "CLASS_C";
}

[[nodiscard]] constexpr std::string_view toString(AuthVerdict v) noexcept {
    switch (v) {
        case AuthVerdict::None: return "none";
        case AuthVerdict::Pass: return "pass";
        case AuthVerdict::Fail: return "fail";
        case AuthVerdict::SoftFail: return "softfail";
        case AuthVerdict::Neutral: return "neutral";
        case AuthVerdict::TempError: return "temperror";
        case AuthVerdict::PermError: return "permerror";
        case AuthVerdict::SkippedCanaryRisk: return "skipped_canary_risk";
    }
    return "none";
}

[[nodiscard]] constexpr std::string_view toString(ArtifactKind v) noexcept {
    switch (v) {
        case ArtifactKind::IpAddress: return "ip";
        case ArtifactKind::Domain: return "domain";
        case ArtifactKind::Url: return "url";
        case ArtifactKind::EmailAddress: return "email";
        case ArtifactKind::EspTenant: return "esp_tenant";
        case ArtifactKind::SaasResource: return "saas_resource";
        case ArtifactKind::Hash: return "hash";
        case ArtifactKind::Phone: return "phone";
        case ArtifactKind::AttachmentUri: return "attachment_uri";
    }
    return "domain";
}

[[nodiscard]] constexpr std::string_view toString(TargetRole v) noexcept {
    switch (v) {
        case TargetRole::OriginNetwork: return "origin_network";
        case TargetRole::OriginAsn: return "origin_asn";
        case TargetRole::EspOperator: return "esp_operator";
        case TargetRole::CompromisedHost: return "compromised_host";
        case TargetRole::Registrar: return "registrar";
        case TargetRole::AuthoritativeDns: return "authoritative_dns";
        case TargetRole::HostingProvider: return "hosting_provider";
        case TargetRole::CdnOperator: return "cdn_operator";
        case TargetRole::UrlShortener: return "url_shortener";
        case TargetRole::SaasBackend: return "saas_backend";
    }
    return "origin_network";
}

[[nodiscard]] constexpr std::string_view toString(ContactKind v) noexcept {
    switch (v) {
        case ContactKind::EmailArf: return "email_arf";
        case ContactKind::EmailPlain: return "email_plain";
        case ContactKind::WebformDossier: return "webform_dossier";
    }
    return "email_arf";
}

[[nodiscard]] constexpr std::string_view toString(DecisionState v) noexcept {
    switch (v) {
        case DecisionState::Draft: return "DRAFT";
        case DecisionState::ReviewHold: return "REVIEW_HOLD";
        case DecisionState::Approved: return "APPROVED";
        case DecisionState::Queued: return "QUEUED";
        case DecisionState::Sending: return "SENDING";
        case DecisionState::Accepted: return "ACCEPTED";
        case DecisionState::Deferred: return "DEFERRED";
        case DecisionState::Rejected: return "REJECTED";
        case DecisionState::DeliveryUnknown: return "DELIVERY_UNKNOWN";
        case DecisionState::Suppressed: return "SUPPRESSED";
        case DecisionState::Skipped: return "SKIPPED";
    }
    return "DRAFT";
}

[[nodiscard]] constexpr std::string_view toString(MailhostKind v) noexcept {
    switch (v) {
        case MailhostKind::DirectIngress: return "direct_ingress";
        case MailhostKind::TrustedForwarder: return "trusted_forwarder";
    }
    return "direct_ingress";
}

[[nodiscard]] constexpr std::string_view toString(ProfileKind v) noexcept {
    switch (v) {
        case ProfileKind::Smtp: return "smtp";
        case ProfileKind::Imap: return "imap";
    }
    return "smtp";
}

[[nodiscard]] constexpr std::string_view toString(TlsMode v) noexcept {
    switch (v) {
        case TlsMode::ImplicitTls: return "implicit_tls";
        case TlsMode::StartTls: return "starttls";
    }
    return "starttls";
}

[[nodiscard]] constexpr std::string_view toString(CidrBlockType v) noexcept {
    switch (v) {
        case CidrBlockType::Assigned: return "assigned";
        case CidrBlockType::Allocated: return "allocated";
        case CidrBlockType::Lir: return "lir";
        case CidrBlockType::RwhoisReferred: return "rwhois_referred";
        case CidrBlockType::Unknown: return "unknown";
    }
    return "unknown";
}

// Zero-copy byte span into immutable raw email buffer
struct ByteSpan {
    std::size_t offset = 0;
    std::size_t length = 0;

    [[nodiscard]] constexpr bool empty() const noexcept { return length == 0; }
};

struct HeaderSpan {
    std::string name_lower;
    ByteSpan raw_span;
    ByteSpan name_span;
    ByteSpan value_span;
    std::string value_utf8;
    uint32_t header_index = 0;
};

struct MimePartInfo {
    int32_t parent_index = -1;
    int32_t first_child = -1;
    int32_t next_sibling = -1;
    uint32_t depth = 0;
    ByteSpan header_span;
    ByteSpan body_span;
    ByteSpan boundary_span;
    std::string content_type;
    std::string charset;
    std::string transfer_encoding;
    std::string content_disposition;
    std::string filename_utf8;
    bool is_attachment = false;
    bool has_inline_image = false;
};

struct ExtractedUrl {
    std::string raw_url;
    std::string canonical_url;
    std::string host_ascii;
    std::string etld_plus_one;
    std::string path_template;
    std::string source_context;
    bool is_homoglyph = false;
    bool is_canary = false;
    bool is_benign = false;
    bool is_ip_literal = false;
};

struct EspMatch {
    std::string provider_id;
    std::string provider_name;
    std::string tenant_id;
    std::string campaign_or_msg_id;
    std::string abuse_email;
    std::string webform_url;
    bool is_compromised_host = false;
    std::string evidence_header;
};

struct SaasMatch {
    std::string provider_id;
    std::string kind;
    std::string resource_id;
    std::string url;
    std::string abuse_email;
    std::string webform_url;
};

struct ReceivedHop {
    uint32_t hop_index = 0;
    std::string from_ip;
    std::string helo;
    std::string rdns;
    std::string by_host;
    int64_t timestamp_utc = 0;
    std::string queue_id;
    TrustClass trust_class = TrustClass::UntrustedBelowBoundary;
    std::vector<std::string> anomaly_flags;
    std::string raw_line_utf8;
};

struct DkimSignatureInfo {
    std::string domain_d;
    std::string selector_s;
    std::string algorithm_a;
    std::string canonicalization_c;
    std::vector<std::string> signed_headers_h;
    int64_t body_length_l = -1;
    int64_t timestamp_t = 0;
    int64_t expiration_x = 0;
    std::string body_hash_b64;
    std::string signature_b64;
    AuthVerdict verdict = AuthVerdict::None;
    std::string detail;
    bool body_length_tampered = false;
    bool is_test_key = false;
    bool weak_algorithm = false;
};

struct ArcSetInfo {
    uint32_t instance_i = 0;
    std::string cv;
    std::string seal_domain_d;
    std::string seal_selector_s;
    AuthVerdict verdict = AuthVerdict::None;
    std::string detail;
};

struct AuthSummary {
    AuthVerdict spf_verdict = AuthVerdict::None;
    std::string spf_domain;
    std::string spf_detail;
    AuthVerdict dkim_verdict = AuthVerdict::None;
    std::vector<DkimSignatureInfo> dkim_sigs;
    AuthVerdict arc_verdict = AuthVerdict::None;
    std::vector<ArcSetInfo> arc_sets;
    bool arc_trusted_forwarder = false;
    AuthVerdict dmarc_verdict = AuthVerdict::None;
    std::string dmarc_policy;
    std::string dmarc_domain;
    bool dmarc_spf_aligned = false;
    bool dmarc_dkim_aligned = false;
    std::vector<std::string> union_signed_headers;
};

struct ParsedMessage {
    std::string sha256_hex;
    std::size_t raw_size = 0;
    std::vector<HeaderSpan> headers;
    std::vector<MimePartInfo> parts;
    std::string subject_utf8;
    std::string from_raw_utf8;
    std::string from_address;
    std::string from_domain;
    bool has_duplicate_or_multi_from = false;
    std::string reply_to_address;
    std::string reply_to_domain;
    std::string return_path_address;
    std::string return_path_domain;
    std::string recipient_domain;
    std::string message_id;
    std::string feedback_id;
    int64_t header_date_utc = 0;
    std::vector<ReceivedHop> received_hops;
    std::vector<ExtractedUrl> urls;
    std::vector<std::string> dropbox_emails;
    std::vector<EspMatch> esp_matches;
    std::vector<SaasMatch> saas_matches;
    std::vector<std::string> parser_warnings;
    uint64_t simhash64 = 0;
    uint64_t dom_hash64 = 0;
    bool is_bounce_ndr = false;
    bool has_forwarder_markers = false;
    bool has_overlong_lines = false;
    bool has_nul_bytes = false;
    bool has_8bit_octets = false;
};

struct DnsRecord {
    DnsRecordType type = DnsRecordType::A;
    std::string name;
    std::string value;
    uint32_t ttl = 0;
    uint16_t priority = 0;
};

struct DnsResponse {
    DnsStatus status = DnsStatus::Ok;
    std::vector<DnsRecord> records;
    std::string error_message;
};

struct DnsblResult {
    std::string provider;
    std::string query_target;
    DnsblStatus status = DnsblStatus::NotListed;
    std::vector<std::string> return_codes;
    std::string txt_reason;
};

struct WhodisEntity {
    std::string handle;
    std::string name;
    std::vector<std::string> roles;
    std::vector<std::string> emails;
};

struct WhodisResult {
    std::string target;
    bool ok = false;
    std::string error;
    std::string source_protocol;
    std::string rir;
    std::string cidr;
    CidrBlockType block_type = CidrBlockType::Unknown;
    uint32_t asn = 0;
    std::string org_name;
    std::string registrar_name;
    std::vector<WhodisEntity> entities;
    std::vector<std::string> abuse_emails;
    std::vector<std::string> name_servers;
    std::string raw_json;
    int64_t fetched_at = 0;
};

struct CidrCacheEntry {
    std::vector<uint8_t> prefix_bytes; // 4 bytes (IPv4) or 16 bytes (IPv6), host bits zeroed
    uint8_t prefix_len = 0;
    uint32_t asn = 0;
    std::string rir;
    CidrBlockType block_type = CidrBlockType::Unknown;
    std::string org_name;
    std::vector<std::string> abuse_emails;
    int64_t fetched_at = 0;
    int64_t ttl_s = 0;
};

struct IntelCacheEntry {
    std::string cache_key;
    std::string source;
    std::string payload_json;
    std::vector<uint8_t> raw_zblob;
    int64_t fetched_at = 0;
    int64_t ttl_s = 0;
};

struct ArtifactRecord {
    int64_t id = 0;
    int64_t msg_id = 0;
    ArtifactKind kind = ArtifactKind::Domain;
    std::string canonical_value;
    std::string raw_value;
    EvidenceClass provenance_class = EvidenceClass::ClassC_Unauthenticated;
    std::string provenance_detail;
};

struct TargetRecord {
    int64_t id = 0;
    int64_t msg_id = 0;
    std::string cluster_id;
    TargetRole role = TargetRole::OriginNetwork;
    std::string operator_name;
    std::string abuse_contact;
    ContactKind contact_kind = ContactKind::EmailArf;
    EvidenceClass evidence_class = EvidenceClass::ClassC_Unauthenticated;
    double confidence = 0.0;
    uint64_t eligibility_flags = 0;
    std::string reasons_json = "[]";
    DecisionState decision_state = DecisionState::Draft;
    std::string frozen_evidence_sha256;
    bool form_submitted = false;
};

struct OutboxDispatchRecord {
    int64_t id = 0;
    int64_t target_id = 0;
    int64_t profile_id = 0;
    std::string arf_message_id;
    std::string dedup_key;
    DecisionState state = DecisionState::Queued;
    int32_t attempts = 0;
    int32_t last_smtp_code = 0;
    std::string redacted_transcript;
    int64_t created_at = 0;
    int64_t sent_at = 0;
};

struct CampaignSummary {
    std::string cluster_id;
    std::string canonical_cluster_id;
    uint64_t simhash64 = 0;
    uint64_t dom_hash64 = 0;
    std::string primary_key;
    int64_t first_seen = 0;
    int64_t last_seen = 0;
    int32_t msg_count = 0;
};

struct MailhostRecord {
    int64_t id = 0;
    MailhostKind kind = MailhostKind::DirectIngress;
    std::string label;
    std::vector<std::string> trusted_domains;
    std::vector<std::string> trusted_cidrs;
    std::vector<uint32_t> trusted_asns;
    std::vector<std::string> authserv_ids;
    int64_t calibrated_at = 0;
};

struct UserIdentityRecord {
    int64_t id = 0;
    std::string email_lower;
    std::vector<std::string> aliases;
    std::string display_name;
};

struct ProfileRecord {
    int64_t id = 0;
    ProfileKind kind = ProfileKind::Smtp;
    std::string label;
    std::string host;
    uint16_t port = 587;
    TlsMode tls_mode = TlsMode::StartTls;
    std::string username;
    std::string secret_ref;
    std::string rate_preset = "consumer";
    int64_t canary_verified_at = 0;
};

struct ImapCursorRecord {
    int64_t profile_id = 0;
    std::string folder_name;
    uint32_t uidvalidity = 0;
    uint32_t last_uid = 0;
    bool manual_curated_flag = false;
};

struct MessageRecord {
    int64_t id = 0;
    std::string sha256;
    std::string blob_sha256;
    IngestSource ingest_source = IngestSource::FileDrop;
    IngestOriginTrust ingest_origin_trust = IngestOriginTrust::UserConfirmed;
    MessageState state = MessageState::Ingested;
    std::string cluster_id;
    int64_t arrived_at = 0;
    std::string subject_utf8;
    std::string injection_ip;
    std::string auth_json = "{}";
    std::string evidence_hash;
    bool archived = false;
};

// A provider shortcut contains no message body or report fields. Resolve the
// evidence from the target ID only when the operator opens that specific form.
struct ReportFormLink {
    int64_t msg_id;
    int64_t target_id;
    std::string provider;
    std::string url;
    bool rejected;
    bool operator==(const ReportFormLink&) const = default;
};

struct RowSummary {
    int64_t msg_id = 0;
    std::string cluster_id;
    int64_t arrived_at = 0;
    std::string subject_utf8;
    std::string from_domain;
    std::string injection_ip;
    uint32_t origin_asn = 0;
    MessageState state = MessageState::Ingested;
    uint32_t target_count = 0;
    uint32_t portal_count = 0;
    uint32_t submitted_count = 0;
    uint32_t approved_count = 0;
    uint32_t held_count = 0;
    uint32_t sent_count = 0;
    uint32_t sending_count = 0;
    uint32_t failed_count = 0;
    bool has_dkim_pass = false;
    bool has_spf_pass = false;
    std::string from_address;
    bool archived = false;
    std::vector<ReportFormLink> forms;
};

struct MessageDetail {
    MessageRecord message;
    std::vector<ReceivedHop> hops;
    std::vector<ArtifactRecord> artifacts;
    std::vector<TargetRecord> targets;
    AuthSummary auth;
    CampaignSummary campaign;
    std::string sanitized_raw_preview;
    std::string arf_preview;
    std::string redacted_transcript;
};

} // namespace spamsheriff::core
