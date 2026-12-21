#pragma once

#include "net/cidr_trie.h"
#include "net/dns_ares.h"

#include <memory>
#include <utility>

namespace spamsheriff::dispatch::detail {

// Called on NetReactor. Keep DNS off the blocking system resolver and collect
// both families before the caller chooses a connection address.
class AddressLookup {
public:
    using Addresses = std::vector<std::string>;
    using Callback = std::function<void(Addresses)>;

    void resolve(net::NetReactor& reactor, const std::string& host, Callback done) {
        std::vector<uint8_t> literal;
        if (net::CidrTrie::parseIp(host, literal)) {
            done({net::CidrTrie::formatIp(literal)});
            return;
        }
        if (!resolver_) resolver_ = std::make_unique<net::DnsAresClient>(reactor);
        struct Answers {
            unsigned remaining = 2;
            Addresses v4, v6;
        };
        auto answers = std::make_shared<Answers>();
        for (auto type : {core::DnsRecordType::A, core::DnsRecordType::AAAA}) {
            resolver_->resolve(host, type, core::OpSecMode::Active,
                [answers, done, type](core::DnsResponse response) {
                    auto& ips = type == core::DnsRecordType::A ? answers->v4 : answers->v6;
                    if (response.status == core::DnsStatus::Ok) {
                        for (const auto& record : response.records) {
                            if (record.type == type) ips.push_back(record.value);
                        }
                    }
                    if (--answers->remaining == 0) {
                        auto& all = answers->v4;
                        all.insert(all.end(), answers->v6.begin(), answers->v6.end());
                        done(std::move(all));
                    }
                });
        }
    }

private:
    std::unique_ptr<net::DnsAresClient> resolver_;
};

} // namespace spamsheriff::dispatch::detail
