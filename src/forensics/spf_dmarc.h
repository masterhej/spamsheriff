#pragma once

#include "core/interfaces.h"
#include "core/types.h"

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace spamsheriff::forensics {

inline constexpr uint32_t kSpfMaxDnsLookups = 10U;
inline constexpr uint32_t kSpfMaxVoidLookups = 2U;
inline constexpr uint32_t kSpfMaxSubLookupsPerMech = 10U;
inline constexpr uint32_t kDmarcMaxTreeWalkSteps = 8U;
inline constexpr std::size_t kDmarcTreeWalkTruncateLabels = 7U;

struct SpfEvalInput {
    std::string injection_ip;
    std::string return_path_address; // Empty or "<>" triggers RFC 7208 §2.4 HELO fallback
    std::string helo_domain;
    core::OpSecMode opsec_mode = core::OpSecMode::Passive;
};

struct SpfResult {
    core::AuthVerdict verdict = core::AuthVerdict::None;
    std::string evaluated_domain;
    bool used_helo_fallback = false;
    uint32_t dns_lookup_count = 0;
    uint32_t void_lookup_count = 0;
    std::string detail;
};

struct DmarcEvalInput {
    std::string from_domain;
    bool has_duplicate_or_multi_from = false;
    SpfResult spf_result;
    std::vector<core::DkimSignatureInfo> dkim_sigs;
    core::OpSecMode opsec_mode = core::OpSecMode::Passive;
    const core::IPslLookup* psl = nullptr;
    std::vector<std::string> user_identities;
};

struct DmarcResult {
    core::AuthVerdict verdict = core::AuthVerdict::None;
    std::string policy;                 // effective p= or sp= ("none", "quarantine", "reject")
    std::string policy_domain;          // domain where the effective v=DMARC1 record was found
    std::string organizational_domain;  // resolved via RFC 9989 Tree Walk (or PSL fallback)
    std::string adkim = "r";
    std::string aspf = "r";
    bool spf_aligned = false;
    bool dkim_aligned = false;
    bool rejected_duplicate_from = false;
    bool skipped_canary_leaf = false;
    uint32_t tree_walk_steps = 0;
    std::vector<std::string> queried_domains;
    std::string detail;
};

// Non-blocking async Phase B SPF (RFC 7208) state machine driving core::IDnsResolver.
// Never blocks the caller thread; invokes `cb` upon completion.
void evaluateSpfAsync(
    SpfEvalInput input,
    core::IDnsResolver& resolver,
    std::function<void(SpfResult)> cb);

// Non-blocking async Phase B DMARC (RFC 7489 / RFC 9989 DNS Tree Walk) state machine
// driving core::IDnsResolver. Never blocks the caller thread; invokes `cb` upon completion.
void evaluateDmarcAsync(
    DmarcEvalInput input,
    core::IDnsResolver& resolver,
    std::function<void(DmarcResult)> cb);

} // namespace spamsheriff::forensics
