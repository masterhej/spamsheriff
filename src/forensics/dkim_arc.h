#pragma once

#include "core/interfaces.h"
#include "core/types.h"
#include "forensics/received_chain.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace spamsheriff::forensics {

inline constexpr std::size_t kMaxDkimSignaturesPerMessage = 5U;
inline constexpr uint32_t kMaxArcInstances = 50U;
inline constexpr int kMinRsaKeyBits = 1024;
inline constexpr int kMaxRsaKeyBits = 4096;

struct DkimKeyQuery {
    std::string selector;
    std::string domain;
    std::string qname; // lowercase "<selector>._domainkey.<domain>"
};

struct PrehashedDkimSig {
    core::DkimSignatureInfo info;
    std::string qname;
    std::string canonical_header_input; // Exact bytes to verify with public key
    bool has_from_in_h = false;
    bool body_hash_matched = false;
    bool skipped_canary_risk = false;
    bool syntax_error = false;
    std::string syntax_error_detail;
};

struct PrehashedArcSet {
    uint32_t instance_i = 0;
    std::string cv;
    // ARC-Authentication-Results (AAR)
    std::string aar_value_utf8;
    uint32_t aar_header_index = 0;
    // ARC-Message-Signature (AMS)
    std::string ams_domain_d;
    std::string ams_selector_s;
    std::string ams_algorithm_a;
    std::string ams_qname;
    std::vector<std::string> ams_signed_headers_h;
    int64_t ams_timestamp_t = 0;
    int64_t ams_expiration_x = 0;
    int64_t ams_body_length_l = -1;
    bool ams_body_length_tampered = false;
    bool ams_body_hash_matched = false;
    std::string ams_signature_b64;
    std::string ams_canonical_header_input;
    bool ams_skipped_canary_risk = false;
    bool ams_syntax_error = false;
    std::string ams_syntax_error_detail;
    // ARC-Seal (AS)
    std::string as_domain_d;
    std::string as_selector_s;
    std::string as_algorithm_a;
    std::string as_qname;
    int64_t as_timestamp_t = 0;
    std::string as_signature_b64;
    std::string as_canonical_seal_input;
    bool as_has_forbidden_h_tag = false;
    bool as_skipped_canary_risk = false;
    bool as_syntax_error = false;
    std::string as_syntax_error_detail;
};

struct PrehashedAuthData {
    std::vector<PrehashedDkimSig> dkim_sigs;
    std::vector<PrehashedArcSet> arc_sets;
    bool arc_present = false;
    bool arc_structure_valid = false;
    std::string arc_structure_error;
    std::vector<DkimKeyQuery> dns_queries;
    std::vector<std::string> warnings;
};

using DkimKeyMap = std::unordered_map<std::string, core::DnsResponse>;

struct DkimArcVerifyResult {
    core::AuthVerdict dkim_verdict = core::AuthVerdict::None;
    std::vector<core::DkimSignatureInfo> dkim_sigs;
    core::AuthVerdict arc_verdict = core::AuthVerdict::None;
    std::vector<core::ArcSetInfo> arc_sets;
    bool arc_trusted_forwarder = false;
    std::optional<TrustedAuthResults> trusted_arc_aar;
    std::vector<std::string> union_signed_headers;
    std::vector<std::string> anomalies;
};

// Canonicalization helpers exposed for deterministic unit verification & reuse.
[[nodiscard]] std::string canonicalizeBodySimple(std::string_view raw_body);
[[nodiscard]] std::string canonicalizeBodyRelaxed(std::string_view raw_body);
[[nodiscard]] std::string canonicalizeHeaderSimple(std::string_view raw_header, bool append_crlf);
[[nodiscard]] std::string canonicalizeHeaderRelaxed(std::string_view raw_header, bool append_crlf);

// Phase A (Pure CPU): parses up to 5 DKIM-Signature headers and up to 50 ARC sets,
// computes canonical body hashes & header signing inputs, validates ARC structural rules,
// and emits deduplicated DNS TXT key queries (suppressing canary selectors/d= in Passive mode).
[[nodiscard]] PrehashedAuthData prehashDkimAndArc(
    std::string_view raw_bytes,
    const core::ParsedMessage& msg,
    core::OpSecMode opsec_mode = core::OpSecMode::Passive,
    const core::IPslLookup* psl = nullptr,
    const std::vector<std::string>& user_identities = {});

// Phase B (Non-blocking Async): resolves all emitted DKIM/ARC public key TXT records
// in parallel via core::IDnsResolver without blocking any caller thread.
void fetchDkimArcKeysAsync(
    const PrehashedAuthData& prehashed,
    core::OpSecMode opsec_mode,
    core::IDnsResolver& resolver,
    std::function<void(DkimKeyMap)> cb);

// Phase C (Pure CPU): verifies DKIM & RFC 8617 §5 ARC signatures using OpenSSL EVP
// against fetched TXT keys, validates x= against trusted_arrival_date_utc (never now()),
// rejects rsa-sha1/empty p=/t=y/>4096-bit RSA/l=-tampered from Class B, computes
// union_signed_headers, and elevates ARC ONLY when sealing d= is in mailhosts(TrustedForwarder).
[[nodiscard]] DkimArcVerifyResult verifyDkimAndArcCrypto(
    const PrehashedAuthData& prehashed,
    const DkimKeyMap& fetched_keys,
    int64_t trusted_arrival_date_utc,
    const std::vector<core::MailhostRecord>& mailhosts);

} // namespace spamsheriff::forensics
