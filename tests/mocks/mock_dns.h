#pragma once

#include "core/interfaces.h"
#include "core/sanitize.h"
#include "core/types.h"

#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace spamsheriff::test {

// Deterministic offline IDnsResolver for unit & corpus testing.
// Supports both immediate synchronous callback delivery and deferred async queue mode
// (to verify non-blocking Phase B state machines without network I/O or blocking threads).
class MockDnsResolver final : public core::IDnsResolver {
public:
    struct RecordedQuery {
        std::string name;
        core::DnsRecordType type = core::DnsRecordType::A;
        core::OpSecMode mode = core::OpSecMode::Passive;
    };

    void setDeferred(bool deferred) {
        std::lock_guard<std::mutex> lock(mu_);
        deferred_ = deferred;
    }

    void clear() {
        std::lock_guard<std::mutex> lock(mu_);
        responses_.clear();
        dnsbl_responses_.clear();
        query_log_.clear();
        pending_.clear();
    }

    void clearQueryLog() {
        std::lock_guard<std::mutex> lock(mu_);
        query_log_.clear();
    }

    void addRecord(
        std::string_view name,
        core::DnsRecordType type,
        std::string value,
        uint32_t ttl = 300U,
        uint16_t priority = 10U) {
        std::lock_guard<std::mutex> lock(mu_);
        const std::string key = makeKey(name, type);
        auto& resp = responses_[key];
        resp.status = core::DnsStatus::Ok;
        core::DnsRecord rec;
        rec.type = type;
        rec.name = normalizeName(name);
        rec.value = std::move(value);
        rec.ttl = ttl;
        rec.priority = priority;
        resp.records.push_back(std::move(rec));
    }

    void addTxt(std::string_view name, std::string value, uint32_t ttl = 300U) {
        addRecord(name, core::DnsRecordType::TXT, std::move(value), ttl, 0U);
    }

    void addA(std::string_view name, std::string ipv4, uint32_t ttl = 300U) {
        addRecord(name, core::DnsRecordType::A, std::move(ipv4), ttl, 0U);
    }

    void addAaaa(std::string_view name, std::string ipv6, uint32_t ttl = 300U) {
        addRecord(name, core::DnsRecordType::AAAA, std::move(ipv6), ttl, 0U);
    }

    void addMx(std::string_view name, std::string exchange, uint16_t priority = 10U, uint32_t ttl = 300U) {
        addRecord(name, core::DnsRecordType::MX, std::move(exchange), ttl, priority);
    }

    void addPtr(std::string_view name, std::string target, uint32_t ttl = 300U) {
        addRecord(name, core::DnsRecordType::PTR, std::move(target), ttl, 0U);
    }

    void setStatus(std::string_view name, core::DnsRecordType type, core::DnsStatus status) {
        std::lock_guard<std::mutex> lock(mu_);
        core::DnsResponse resp;
        resp.status = status;
        responses_[makeKey(name, type)] = std::move(resp);
    }

    void setDnsblResult(std::string_view provider, std::string_view target, core::DnsblResult res) {
        std::lock_guard<std::mutex> lock(mu_);
        dnsbl_responses_[core::toLowerAscii(provider) + "|" + core::toLowerAscii(target)] = std::move(res);
    }

    void resolve(
        std::string name,
        core::DnsRecordType type,
        core::OpSecMode mode,
        core::DnsCallback cb) override {
        core::DnsResponse resp;
        bool defer = false;
        {
            std::lock_guard<std::mutex> lock(mu_);
            const std::string norm = normalizeName(name);
            query_log_.push_back(RecordedQuery{norm, type, mode});
            const auto it = responses_.find(makeKey(norm, type));
            if (it != responses_.end()) {
                resp = it->second;
            } else {
                resp.status = core::DnsStatus::NxDomain;
            }
            defer = deferred_;
            if (defer) {
                pending_.push_back([callback = std::move(cb), r = std::move(resp)]() mutable {
                    if (callback) {
                        callback(std::move(r));
                    }
                });
                return;
            }
        }
        if (cb) {
            cb(std::move(resp));
        }
    }

    void queryDnsbl(
        std::string provider,
        std::string target,
        core::OpSecMode mode,
        core::DnsblCallback cb) override {
        (void)mode;
        core::DnsblResult res;
        res.provider = provider;
        res.query_target = target;
        res.status = core::DnsblStatus::NotListed;
        bool defer = false;
        {
            std::lock_guard<std::mutex> lock(mu_);
            const std::string key = core::toLowerAscii(provider) + "|" + core::toLowerAscii(target);
            if (const auto it = dnsbl_responses_.find(key); it != dnsbl_responses_.end()) {
                res = it->second;
            }
            defer = deferred_;
            if (defer) {
                pending_.push_back([callback = std::move(cb), r = std::move(res)]() mutable {
                    if (callback) {
                        callback(std::move(r));
                    }
                });
                return;
            }
        }
        if (cb) {
            cb(std::move(res));
        }
    }

    void cancelAll() override {
        std::lock_guard<std::mutex> lock(mu_);
        pending_.clear();
    }

    bool drainOne() {
        std::function<void()> task;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (pending_.empty()) {
                return false;
            }
            task = std::move(pending_.front());
            pending_.pop_front();
        }
        task();
        return true;
    }

    std::size_t drainAll(std::size_t max_steps = 10000U) {
        std::size_t count = 0;
        while (count < max_steps && drainOne()) {
            ++count;
        }
        return count;
    }

    [[nodiscard]] std::vector<RecordedQuery> queryLog() const {
        std::lock_guard<std::mutex> lock(mu_);
        return query_log_;
    }

    [[nodiscard]] bool queriedContaining(std::string_view substr_lower) const {
        std::lock_guard<std::mutex> lock(mu_);
        for (const auto& q : query_log_) {
            if (q.name.find(substr_lower) != std::string::npos) {
                return true;
            }
        }
        return false;
    }

private:
    static std::string normalizeName(std::string_view name) {
        std::string s = core::toLowerAscii(name);
        while (!s.empty() && s.back() == '.') {
            s.pop_back();
        }
        return s;
    }

    static std::string makeKey(std::string_view name, core::DnsRecordType type) {
        return normalizeName(name) + "|" + std::to_string(static_cast<int>(type));
    }

    mutable std::mutex mu_;
    bool deferred_ = false;
    std::unordered_map<std::string, core::DnsResponse> responses_;
    std::unordered_map<std::string, core::DnsblResult> dnsbl_responses_;
    std::vector<RecordedQuery> query_log_;
    std::deque<std::function<void()>> pending_;
};

} // namespace spamsheriff::test
