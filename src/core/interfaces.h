#pragma once

#include "core/types.h"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace spamsheriff::core {

struct PslResult {
    std::string public_suffix;
    std::string registrable_domain;
    std::string subdomain_prefix;
    bool is_icann = false;
    bool is_private = false;
    bool matched_rule = false;
};

class IPslLookup {
public:
    virtual ~IPslLookup() = default;

    [[nodiscard]] virtual PslResult lookup(
        std::string_view domain_ascii,
        bool include_private = true) const = 0;

    [[nodiscard]] virtual std::string registrableDomain(
        std::string_view domain_ascii,
        bool include_private = true) const = 0;

    [[nodiscard]] virtual bool isPublicSuffix(
        std::string_view domain_ascii,
        bool include_private = true) const = 0;
};

using DnsCallback = std::function<void(DnsResponse)>;
using DnsblCallback = std::function<void(DnsblResult)>;

class IDnsResolver {
public:
    virtual ~IDnsResolver() = default;

    virtual void resolve(
        std::string name,
        DnsRecordType type,
        OpSecMode mode,
        DnsCallback cb) = 0;

    virtual void queryDnsbl(
        std::string provider,
        std::string target,
        OpSecMode mode,
        DnsblCallback cb) = 0;

    virtual void cancelAll() = 0;
};

using WhodisBatchCallback = std::function<void(std::vector<WhodisResult>)>;

class IWhodisClient {
public:
    virtual ~IWhodisClient() = default;

    virtual uint64_t lookupRegistration(
        std::vector<std::string> targets,
        OpSecMode mode,
        WhodisBatchCallback cb) = 0;

    virtual uint64_t runOperation(
        std::string operation,
        std::vector<std::string> targets,
        OpSecMode mode,
        WhodisBatchCallback cb) = 0;

    virtual void cancelRun(uint64_t run_handle) = 0;

    [[nodiscard]] virtual bool isAvailable() const = 0;
};

class IEvidenceEnricher {
public:
    virtual ~IEvidenceEnricher() = default;

    [[nodiscard]] virtual std::string_view name() const noexcept = 0;

    virtual void enrich(
        const ParsedMessage& msg,
        OpSecMode mode,
        std::function<void(std::vector<ArtifactRecord>)> cb) = 0;
};

struct DispatchPayload {
    TargetRecord target;
    std::string subject_utf8;
    std::string body_rfc5322;
    std::string arf_message_id;
    std::string dedup_key;
    MungeMode munge_mode = MungeMode::StrictPrivacy;
};

struct DispatchOutcome {
    DecisionState final_state = DecisionState::Deferred;
    int32_t status_code = 0;
    std::string enhanced_code;
    std::string redacted_transcript;
    std::string error_detail;
};

class IAbuseChannel {
public:
    virtual ~IAbuseChannel() = default;

    [[nodiscard]] virtual std::string_view channelName() const noexcept = 0;

    virtual void dispatch(
        const DispatchPayload& payload,
        std::function<void(DispatchOutcome)> cb) = 0;
};

struct SmtpAuthResult {
    bool ok = false;
    std::string mechanism;
    std::string initial_response_b64;
    std::string error;
};

class ISmtpAuth {
public:
    virtual ~ISmtpAuth() = default;

    [[nodiscard]] virtual std::string_view mechanismName() const noexcept = 0;

    [[nodiscard]] virtual SmtpAuthResult buildInitialResponse(
        std::string_view username,
        std::string_view secret) const = 0;

    [[nodiscard]] virtual std::optional<std::string> handleChallenge(
        std::string_view server_challenge_b64,
        std::string_view username,
        std::string_view secret) const = 0;
};

struct EngineStatus {
    uint32_t queued_messages = 0;
    uint32_t analyzing_messages = 0;
    uint32_t dns_in_flight = 0;
    uint32_t whodis_active_runs = 0;
    double whodis_cache_hit_ratio = 0.0;
    OpSecMode opsec_mode = OpSecMode::Passive;
    bool auto_send_enabled = false;
    bool canary_verified = false;
};

class IEngineFacade {
public:
    virtual ~IEngineFacade() = default;

    virtual void ingestFiles(std::vector<std::filesystem::path> paths, IngestSource source) = 0;
    virtual void ingestRawBytes(std::string raw_bytes, IngestSource source) = 0;
    virtual void setOpSecMode(OpSecMode mode) = 0;
    virtual void approveTarget(int64_t target_id) = 0;
    virtual void holdTarget(int64_t target_id, std::string reason) = 0;
    virtual void suppressContact(
        std::string contact_or_domain,
        std::string kind,
        std::string reason) = 0;
    virtual void sendApprovedBatch(int64_t smtp_profile_id, bool dry_run) = 0;

    [[nodiscard]] virtual std::vector<RowSummary> listRowSummaries() const = 0;
    [[nodiscard]] virtual std::optional<MessageDetail> getMessageDetail(int64_t msg_id) const = 0;
    [[nodiscard]] virtual EngineStatus status() const = 0;

    virtual void shutdown() = 0;
};

} // namespace spamsheriff::core
