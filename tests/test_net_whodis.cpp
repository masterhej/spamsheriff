#include "core/paths.h"
#include "core/psl.h"
#include "core/sanitize.h"
#include "net/child_process.h"
#include "net/cidr_trie.h"
#include "net/dns_ares.h"
#include "net/platform_socket.h"
#include "net/reactor.h"
#include "net/whodis_client.h"
#include "store/db.h"
#include "test_platform.h"

#include <nuski/core/json.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cctype>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <future>
#include <iostream>
#include <iterator>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

using namespace std::chrono_literals;
namespace net = spamsheriff::net;
namespace test = spamsheriff::test;
using ScopedEnv = test::ScopedEnvVar;

std::atomic<int> g_failures{0};

void checkImpl(bool cond, const char* expr, int line) {
    if (!cond) {
        std::cerr << "[FAIL] line " << line << ": " << expr << "\n";
        ++g_failures;
    }
}

#define CHECK(expr) checkImpl(static_cast<bool>(expr), #expr, __LINE__)

struct TempDir {
    std::filesystem::path path;

    explicit TempDir(const std::string& tag) {
        static std::atomic<uint64_t> seq{0};
        path = std::filesystem::temp_directory_path() /
               ("spamsheriff_net_test_" + tag + "_" + std::to_string(test::currentPid()) + "_" +
                std::to_string(seq.fetch_add(1, std::memory_order_relaxed)));
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
        std::filesystem::create_directories(path, ec);
    }

    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

template <typename Pred>
bool waitFor(Pred&& pred, std::chrono::milliseconds timeout = 5s) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) {
            return true;
        }
        std::this_thread::sleep_for(1ms);
    }
    return pred();
}

uint16_t readBe16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8U) | p[1]);
}

void appendBe16(std::vector<uint8_t>& out, uint16_t value) {
    out.push_back(static_cast<uint8_t>(value >> 8U));
    out.push_back(static_cast<uint8_t>(value & 0xffU));
}

void appendBe32(std::vector<uint8_t>& out, uint32_t value) {
    out.push_back(static_cast<uint8_t>(value >> 24U));
    out.push_back(static_cast<uint8_t>((value >> 16U) & 0xffU));
    out.push_back(static_cast<uint8_t>((value >> 8U) & 0xffU));
    out.push_back(static_cast<uint8_t>(value & 0xffU));
}

void appendDnsName(std::vector<uint8_t>& out, const std::string& name) {
    if (name.empty() || name == ".") {
        out.push_back(0);
        return;
    }
    size_t start = 0;
    while (start < name.size()) {
        const size_t dot = name.find('.', start);
        const size_t end = dot == std::string::npos ? name.size() : dot;
        const size_t len = end - start;
        if (len == 0 || len > 63) {
            out.clear();
            out.push_back(0);
            return;
        }
        out.push_back(static_cast<uint8_t>(len));
        for (size_t i = start; i < end; ++i) {
            out.push_back(static_cast<uint8_t>(name[i]));
        }
        if (dot == std::string::npos) {
            break;
        }
        start = dot + 1;
    }
    out.push_back(0);
}

struct FakeDnsAnswer {
    uint16_t type = 1;
    std::string value;
    uint32_t ttl = 30;
    uint16_t priority = 0;
};

class FakeDnsServer {
public:
    FakeDnsServer() {
        udp_thread_ = std::thread([this]() { udpLoop(); });
        tcp_thread_ = std::thread([this]() { tcpLoop(); });
    }

    ~FakeDnsServer() {
        stopping_.store(true, std::memory_order_release);
        if (udp_thread_.joinable()) {
            udp_thread_.join();
        }
        if (tcp_thread_.joinable()) {
            tcp_thread_.join();
        }
    }

    [[nodiscard]] uint16_t port() const noexcept { return udp_.port(); }

    void addAnswer(std::string name, uint16_t type, std::string value, uint32_t ttl = 30, uint16_t priority = 0) {
        if (!name.empty() && name.back() == '.') {
            name.pop_back();
        }
        std::lock_guard<std::mutex> lock(mu_);
        FakeDnsAnswer answer;
        answer.type = type;
        answer.value = std::move(value);
        answer.ttl = ttl;
        answer.priority = priority;
        answers_[spamsheriff::core::toLowerAscii(name)].push_back(std::move(answer));
    }

    void addUdpSilentNoData(std::string name) {
        if (!name.empty() && name.back() == '.') {
            name.pop_back();
        }
        std::lock_guard<std::mutex> lock(mu_);
        udp_silent_nodata_.insert(spamsheriff::core::toLowerAscii(name));
    }

    [[nodiscard]] int tcpQueryCount(const std::string& key) const {
        std::lock_guard<std::mutex> lock(mu_);
        const auto it = tcp_query_counts_.find(key);
        return it == tcp_query_counts_.end() ? 0 : it->second;
    }

    [[nodiscard]] int queryCount(const std::string& key) const {
        std::lock_guard<std::mutex> lock(mu_);
        const auto it = query_counts_.find(key);
        return it == query_counts_.end() ? 0 : it->second;
    }

    [[nodiscard]] int observedEdnsPayload() const {
        return observed_edns_payload_.load(std::memory_order_acquire);
    }

private:
    static bool parseQuestionName(const std::vector<uint8_t>& packet, size_t& offset, std::string& name) {
        name.clear();
        for (;;) {
            if (offset >= packet.size()) {
                return false;
            }
            const uint8_t len = packet[offset++];
            if (len == 0) {
                return true;
            }
            if ((len & 0xc0U) != 0 || len > 63U || offset + len > packet.size()) {
                return false;
            }
            if (!name.empty()) {
                name.push_back('.');
            }
            for (uint8_t i = 0; i < len; ++i) {
                name.push_back(static_cast<char>(std::tolower(packet[offset + i])));
            }
            offset += len;
            if (name.size() > 253U) {
                return false;
            }
        }
    }

    std::vector<uint8_t> buildResponse(const std::vector<uint8_t>& query, bool tcp) {
        std::vector<uint8_t> empty;
        if (query.size() < 12U) {
            return empty;
        }
        size_t offset = 12;
        std::string qname;
        if (!parseQuestionName(query, offset, qname) || offset + 4U > query.size()) {
            return empty;
        }
        const size_t question_end = offset + 4U;
        const uint16_t qtype = readBe16(query.data() + offset);
        const uint16_t qclass = readBe16(query.data() + offset + 2U);
        const uint16_t arcount = readBe16(query.data() + 10U);
        if (qclass != 1U) {
            return empty;
        }

        if (arcount > 0U && question_end + 11U <= query.size()) {
            size_t pos = question_end;
            if (query[pos] == 0U) {
                ++pos;
                const uint16_t type = readBe16(query.data() + pos);
                const uint16_t udp_size = readBe16(query.data() + pos + 2U);
                if (type == 41U) {
                    observed_edns_payload_.store(udp_size, std::memory_order_release);
                }
            }
        }

        const std::string count_key = qname + "/" + std::to_string(qtype);
        std::vector<FakeDnsAnswer> answers;
        bool simulate_udp_nodata = false;
        {
            std::lock_guard<std::mutex> lock(mu_);
            ++query_counts_[count_key];
            if (tcp) {
                ++tcp_query_counts_[count_key];
            } else if (udp_silent_nodata_.count(qname) > 0U) {
                simulate_udp_nodata = true;
            }
            if (!simulate_udp_nodata) {
                const auto it = answers_.find(qname);
                if (it != answers_.end()) {
                    for (const auto& answer : it->second) {
                        if (answer.type == qtype) {
                            answers.push_back(answer);
                        }
                    }
                    if (answers.empty() && qtype != 5U) {
                        for (const auto& answer : it->second) {
                            if (answer.type == 5U) {
                                answers.push_back(answer);
                            }
                        }
                    }
                }
            }
        }

        std::vector<uint8_t> response;
        response.reserve(512U + answers.size() * 64U);
        response.insert(response.end(), query.begin(), query.begin() + 12);
        response[2] = static_cast<uint8_t>(0x80U | (query[2] & 0x01U));
        response[3] = static_cast<uint8_t>(0x80U | ((!simulate_udp_nodata && answers.empty()) ? 3U : 0U));
        response[6] = 0;
        response[7] = 0;
        response[10] = 0;
        response[11] = 0;
        response.insert(response.end(), query.begin() + 12, query.begin() + static_cast<std::ptrdiff_t>(question_end));

        std::vector<uint8_t> answer_bytes;
        for (const auto& answer : answers) {
            answer_bytes.push_back(0xc0);
            answer_bytes.push_back(0x0c);
            appendBe16(answer_bytes, answer.type);
            appendBe16(answer_bytes, 1);
            appendBe32(answer_bytes, answer.ttl);
            std::vector<uint8_t> rdata;
            if (answer.type == 1U) {
                uint8_t bytes[4]{};
                if (net::parseIpv4Address(answer.value, bytes)) {
                    rdata.insert(rdata.end(), bytes, bytes + 4U);
                }
            } else if (answer.type == 28U) {
                uint8_t bytes[16]{};
                if (net::parseIpv6Address(answer.value, bytes)) {
                    rdata.insert(rdata.end(), bytes, bytes + 16U);
                }
            } else if (answer.type == 16U) {
                size_t pos = 0;
                while (pos < answer.value.size()) {
                    const size_t len = std::min<size_t>(255U, answer.value.size() - pos);
                    rdata.push_back(static_cast<uint8_t>(len));
                    for (size_t i = 0; i < len; ++i) {
                        rdata.push_back(static_cast<uint8_t>(answer.value[pos + i]));
                    }
                    pos += len;
                }
            } else if (answer.type == 15U) {
                appendBe16(rdata, answer.priority);
                appendDnsName(rdata, answer.value);
            } else if (answer.type == 2U || answer.type == 5U || answer.type == 12U) {
                appendDnsName(rdata, answer.value);
            }
            appendBe16(answer_bytes, static_cast<uint16_t>(rdata.size()));
            answer_bytes.insert(answer_bytes.end(), rdata.begin(), rdata.end());
        }

        const bool truncate = !tcp && !answer_bytes.empty() && response.size() + answer_bytes.size() > 512U;
        if (truncate) {
            response[2] = static_cast<uint8_t>(response[2] | 0x02U);
            response[7] = 0;
            return response;
        }

        response[7] = static_cast<uint8_t>(answers.size());
        response.insert(response.end(), answer_bytes.begin(), answer_bytes.end());
        return response;
    }

    void udpLoop() {
        udp_.serveUdp(stopping_, [this](const auto& query) { return buildResponse(query, false); });
    }

    bool readExact(net::NativeSocket fd, uint8_t* out, size_t len) const {
        while (len && !stopping_) {
            int error = 0;
            const int n = net::recvSocketBytes(fd, out, len, &error);
            if (n < 0 && test::LoopbackDnsSocket::retry(error)) {
                continue;
            }
            if (n <= 0) {
                return false;
            }
            out += n;
            len -= static_cast<size_t>(n);
        }
        return len == 0;
    }

    bool sendAll(net::NativeSocket fd, const uint8_t* bytes, size_t len) const {
        while (len && !stopping_) {
            int error = 0;
            const int n = net::sendSocketBytes(fd, bytes, len, &error);
            if (n < 0 && test::LoopbackDnsSocket::retry(error)) {
                continue;
            }
            if (n <= 0) {
                return false;
            }
            bytes += n;
            len -= static_cast<size_t>(n);
        }
        return len == 0;
    }

    void tcpLoop() {
        tcp_.serveTcp(stopping_, [this](net::NativeSocket client) {
            for (;;) {
                uint8_t lenbuf[2] = {};
                if (!readExact(client, lenbuf, sizeof(lenbuf))) {
                    break;
                }
                const uint16_t len = readBe16(lenbuf);
                if (len == 0U || len > 8192U) {
                    break;
                }
                std::vector<uint8_t> query(len);
                if (!readExact(client, query.data(), query.size())) {
                    break;
                }
                const auto response = buildResponse(query, true);
                if (response.empty()) {
                    continue;
                }
                uint8_t outlen[2] = {
                    static_cast<uint8_t>(response.size() >> 8U),
                    static_cast<uint8_t>(response.size() & 0xffU),
                };
                if (!sendAll(client, outlen, sizeof(outlen)) ||
                    !sendAll(client, response.data(), response.size())) {
                    break;
                }
            }
        });
    }

    test::LoopbackDnsSocket udp_;
    test::LoopbackDnsSocket tcp_{udp_.port()};
    std::atomic<bool> stopping_{false};
    std::thread udp_thread_;
    std::thread tcp_thread_;
    mutable std::mutex mu_;
    std::unordered_map<std::string, std::vector<FakeDnsAnswer>> answers_;
    std::unordered_map<std::string, int> query_counts_;
    std::unordered_map<std::string, int> tcp_query_counts_;
    std::unordered_set<std::string> udp_silent_nodata_;
    std::atomic<int> observed_edns_payload_{0};
};

void testChildProcess() {
    net::ChildProcessOptions opts;
    opts.executable = test::stringToUtf8Path(test::pythonExecutable());
    opts.search_path = true;
    const std::string argument = "space \"quoted\" \\ trailing\\";
    const std::string value = "caf\xc3\xa9";
    ScopedEnv inherited("CHILD_UNSET", "remove");
    opts.env_unset = {"CHILD_UNSET"};
    opts.env_overrides = {{"CHILD_VALUE", value}};
    opts.args = {"-u", "-c",
        "import os,sys\n"
        "assert 'CHILD_UNSET' not in os.environ\n"
        "sys.stdout.buffer.write((sys.argv[1]+os.environ['CHILD_VALUE']).encode('utf8'))\n"
        "sys.stderr.buffer.write(b'e'*131072)\n"
        "sys.stdout.buffer.write(sys.stdin.buffer.read())\n"
        "sys.exit(7)", argument};
    net::ChildProcessResult result;
    const std::string binary("x\0\r\ny", 5);
    CHECK(net::ChildProcess::runAndCapture(opts, binary, 1024, 5, 5s, &result));
    CHECK(result.exit_code == 7);
    CHECK(result.stdout_data == argument + value + binary);
    CHECK(!result.stdout_truncated);
    CHECK(result.stderr_truncated && result.stderr_data == "eeeee");

    opts.args = {"-u", "-c", "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())"};
    const std::string bulk(2U * 1024U * 1024U, 'x');
    CHECK(net::ChildProcess::runAndCapture(opts, bulk, 3, 0, 5s, &result));
    CHECK(result.exit_code == 0 && result.stdout_data == "xxx" && result.stdout_truncated);
    CHECK(!result.stderr_truncated && result.stderr_data.empty());

    std::string output;
    std::promise<int> exited;
    auto exit_code = exited.get_future();
    net::ChildProcess child;
    CHECK(child.start(opts, [&](std::string_view bytes) { output.append(bytes); }, {},
                      [&](int code) { exited.set_value(code); }));
    CHECK(child.isRunning() && child.pid() > 0);
    CHECK(!child.start(opts, {}, {}, {}));
    CHECK(child.writeStdin(binary));
    net::ChildProcess moved(std::move(child));
    CHECK(!child.isRunning() && child.pid() == -1);
    CHECK(moved.writeStdin("tail"));
    moved.closeStdin();
    CHECK(!moved.writeStdin("closed"));
    CHECK(exit_code.wait_for(5s) == std::future_status::ready);
    if (exit_code.wait_for(0s) == std::future_status::ready) {
        CHECK(exit_code.get() == 0);
        CHECK(output == binary + "tail");
    }
    opts.args = {"-c", "import time; time.sleep(30)"};
    CHECK(!net::ChildProcess::runAndCapture(opts, {}, 0, 0, 50ms, &result));
    CHECK(result.timed_out && !result.error.empty());
    std::atomic<int> exits{0};
    CHECK(moved.start(opts, {}, {}, [&](int) { ++exits; }));
    moved.terminateGraceful(25);
    CHECK(!moved.isRunning() && exits == 1);
    moved.killNow();
    CHECK(exits == 1);
    CHECK(moved.start(opts, {}, {}, {}));
    moved.cancelAsync();
    CHECK(!moved.isRunning() && !moved.writeStdin("x"));

    opts.terminate_on_stdout_close = true;
    opts.args = {"-c", "import os,time; os.close(1); time.sleep(30)"};
    CHECK(net::ChildProcess::runAndCapture(opts, {}, 0, 0, 5s, &result));
    CHECK(result.exit_code != 0 && !result.timed_out);

    opts.args = {binary};
    CHECK(!net::ChildProcess::runAndCapture(opts, {}, 1, 1, 1s, &result));
    CHECK(!result.error.empty() && !result.timed_out);
    opts.args.clear();
    opts.executable.clear();
    CHECK(!moved.start(opts, {}, {}, {}));
    CHECK(!net::ChildProcess::runAndCapture(opts, {}, 0, 0, 1s, nullptr));
}

void testReactor() {
    spamsheriff::core::initProcessRuntime();
#ifdef _WIN32
    // Winsock may retain process-wide handles on the first socket creation.
    net::NativeSocket warmup[2] = {net::kInvalidSocket, net::kInvalidSocket};
    CHECK(net::createSocketPair(warmup, true));
    net::closeSocket(warmup[0]);
    net::closeSocket(warmup[1]);
#endif
    const size_t fds_before = test::openDescriptorCount();
    {
        spamsheriff::net::NetReactor reactor;
        CHECK(reactor.isRunning());

        net::NativeSocket sockets[2] = {net::kInvalidSocket, net::kInvalidSocket};
        const bool opened = net::createSocketPair(sockets, true);
        CHECK(opened);
        if (!opened) {
            return;
        }
        std::atomic<int> callbacks{0};
        std::atomic<bool> on_reactor{false};
        std::atomic<bool> timer_fired{false};

        std::atomic<uint64_t> watch{0};
        watch = reactor.addWatch(sockets[0], spamsheriff::net::NetReactor::kEventRead,
            [&](net::NativeSocket fd, short) {
                on_reactor = reactor.isReactorThread();
                uint8_t byte = 0;
                CHECK(net::recvSocketBytes(fd, &byte, 1) == 1);
                ++callbacks;
                // Deliberately mutate watches and post reentrantly inside the callback.
                reactor.updateWatch(watch, 0);
                reactor.removeWatch(watch);
                (void)reactor.callAfter(5ms, [&]() { timer_fired = true; });
            });
        CHECK(watch != 0U);
        int error = 0;
        const auto sent = net::sendSocketBytes(sockets[1], "x", 1, &error);
        CHECK(sent == 1);
        if (sent == 1) {
            CHECK(waitFor([&]() { return callbacks.load() == 1; }));
            CHECK(on_reactor.load());
            CHECK(waitFor([&]() { return timer_fired.load(); }));
        } else {
            std::cerr << "Socket pair send failed: " << net::socketErrorMessage(error) << "\n";
        }
        reactor.stop();
        net::closeSocket(sockets[0]);
        net::closeSocket(sockets[1]);
    }
    CHECK(test::openDescriptorCount() == fds_before);
}

void testCidrTrie() {
    using spamsheriff::core::CidrBlockType;
    using spamsheriff::net::CidrTrie;

    TempDir temp("cidr");
    spamsheriff::store::Store store;
    std::string err;
    CHECK(store.open(temp.path, &err));

    CidrTrie trie(&store);
    CHECK(trie.insertAuthoritativeBlock(
        "203.0.113.77/24", CidrBlockType::Assigned, 64501, "arin", "Assigned Org", {"abuse@example.test"}, 100, 200));
    auto exact = trie.lookup("203.0.113.99");
    CHECK(exact.has_value());
    CHECK(exact && exact->prefix_len == 24U);
    CHECK(exact && exact->prefix_bytes == std::vector<uint8_t>({203, 0, 113, 0}));

    // Allocated parent /22 is narrowed to the target-containing /24.
    CHECK(trie.insertAuthoritativeBlock(
        "198.51.100.0/22", CidrBlockType::Allocated, 64502, "ripencc", "Parent Org", {"parent@example.test"}, 100, 200, "198.51.100.77"));
    auto clamped = trie.lookup("198.51.100.77");
    CHECK(clamped.has_value());
    CHECK(clamped && clamped->prefix_len == 24U);
    CHECK(clamped && clamped->prefix_bytes == std::vector<uint8_t>({198, 51, 100, 0}));
    CHECK(!trie.lookup("198.51.101.77").has_value());

    // More specific assigned blocks win longest-prefix-match.
    CHECK(trie.insertAuthoritativeBlock(
        "198.51.100.128/25", CidrBlockType::Assigned, 64503, "ripencc", "Customer", {"customer@example.test"}, 100, 200));
    auto lpm = trie.lookup("198.51.100.200");
    CHECK(lpm.has_value());
    CHECK(lpm && lpm->prefix_len == 25U);
    CHECK(lpm && lpm->org_name == "Customer");

    // IPv6 allocated parent /32 clamps to a target-containing /48.
    CHECK(trie.insertAuthoritativeBlock(
        "2001:db8::/32", CidrBlockType::Lir, 64504, "apnic", "V6 Parent", {"v6@example.test"}, 100, 200, "2001:db8:abcd::99"));
    auto v6 = trie.lookup("2001:db8:abcd::99");
    CHECK(v6.has_value());
    CHECK(v6 && v6->prefix_len == 48U);
    CHECK(!trie.lookup("2001:db8:ffff::1").has_value());

    // RWhois referrals follow the same clamping rule; unknown/non-authoritative types are rejected.
    CHECK(trie.insertAuthoritativeBlock(
        "192.0.2.0/24", CidrBlockType::RwhoisReferred, 0, "arin", "RWhois", {}, 1, 1));
    CHECK(!trie.insertAuthoritativeBlock(
        "192.0.2.0/24", CidrBlockType::Unknown, 0, "cymru", "Not authoritative", {}, 1, 1));

    // Write-through synchronization with cache.db uses zero-masked host bits.
    const auto stored = store.getCidrCache({198, 51, 100, 255}, 24);
    CHECK(stored.has_value());
    CHECK(stored && stored->prefix_bytes == std::vector<uint8_t>({198, 51, 100, 0}));

    CidrTrie hydrated;
    CHECK(hydrated.loadFromStore(store, &err));
    CHECK(hydrated.lookup("203.0.113.10").has_value());
    CHECK(hydrated.lookup("2001:db8:abcd::99").has_value());
    store.close();
}

void testDnsStaticsAndCanary() {
    using spamsheriff::core::DnsblStatus;
    using spamsheriff::net::DnsAresClient;

    CHECK(DnsAresClient::classifyDnsblAnswers("zen.spamhaus.org", {"127.0.0.2"}) == DnsblStatus::Listed);
    CHECK(DnsAresClient::classifyDnsblAnswers("zen.spamhaus.org", {"127.0.0.2", "127.255.255.254"}) == DnsblStatus::RefusedError);
    CHECK(DnsAresClient::classifyDnsblAnswers("multi.uribl.com", {"127.0.0.2"}) == DnsblStatus::Listed);
    CHECK(DnsAresClient::classifyDnsblAnswers("multi.uribl.com", {"127.0.0.1"}) == DnsblStatus::RefusedError);
    CHECK(DnsAresClient::classifyDnsblAnswers("multi.uribl.com", {"192.0.2.1"}) == DnsblStatus::NotListed);

    const auto asn = DnsAresClient::parseCymruAsnTxt("15169 | 8.8.8.0/24 | US | arin | 2023-01-01");
    CHECK(asn.has_value() && *asn == 15169U);
    CHECK(!DnsAresClient::parseCymruAsnTxt("not an asn").has_value());

    spamsheriff::core::DnsResponse mx;
    spamsheriff::core::DnsRecord rec;
    rec.type = spamsheriff::core::DnsRecordType::MX;
    rec.priority = 0;
    rec.value = ".";
    mx.records.push_back(rec);
    CHECK(DnsAresClient::isNullMx(mx));
    mx.records[0].value = "mail.example.test";
    CHECK(!DnsAresClient::isNullMx(mx));

    CHECK(DnsAresClient::reverseIpv4ForDns("192.0.2.1") == "1.2.0.192");
    CHECK(DnsAresClient::reverseIpv6ForDns("2001:db8::1") ==
          "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2");
    CHECK(DnsAresClient::buildCymruQueryName("192.0.2.1") == "1.2.0.192.origin.asn.cymru.com");
    CHECK(DnsAresClient::buildDnsblQueryName("zen.spamhaus.org", "192.0.2.1") == "1.2.0.192.zen.spamhaus.org");

    const auto psl_path = spamsheriff::core::resolveAssetPath("public_suffix_list.dat");
    CHECK(psl_path.has_value());
    spamsheriff::core::PslLookup psl;
    CHECK(psl_path && psl.loadFromFile(*psl_path));

    spamsheriff::net::NetReactor reactor;
    spamsheriff::net::DnsAresOptions opts;
    opts.servers = {"127.0.0.1:9"};
    opts.psl = &psl;
    spamsheriff::net::DnsAresClient dns(reactor, opts);
    CHECK(waitFor([&]() { return dns.channelReadyForTest(); }));
    CHECK(dns.ednsPayloadSizeForTest() >= 1232);
    CHECK(dns.tcpFallbackEnabledForTest());
    CHECK(dns.noSearchEnabledForTest());

    auto promise = std::make_shared<std::promise<spamsheriff::core::DnsResponse>>();
    auto future = promise->get_future();
    dns.resolve("averylongrandomtoken1234567890abcdef.example.com", spamsheriff::core::DnsRecordType::A,
        spamsheriff::core::OpSecMode::Passive,
        [promise](spamsheriff::core::DnsResponse response) { promise->set_value(std::move(response)); });
    CHECK(future.wait_for(2s) == std::future_status::ready);
    if (future.wait_for(0s) == std::future_status::ready) {
        CHECK(future.get().status == spamsheriff::core::DnsStatus::SkippedCanaryRisk);
    }
}

void testDnsAresOfflineServer() {
    FakeDnsServer server;
    server.addAnswer("www.example.test", 1, "192.0.2.10", 30);
    server.addAnswer("nullmx.example.test", 15, ".", 30, 0);
    server.addAnswer("8.8.8.8.origin.asn.cymru.com", 16, "15169 | 8.8.8.0/24 | US | arin | 2023-01-01", 30);
    server.addAnswer("1.2.0.192.zen.spamhaus.org", 1, "127.255.255.254", 30);
    server.addAnswer("large.example.test", 16, std::string(900, 'x'), 30);

    TempDir temp("dnscache");
    spamsheriff::store::Store store;
    std::string err;
    CHECK(store.open(temp.path, &err));

    spamsheriff::net::NetReactor reactor;
    spamsheriff::net::DnsAresOptions opts;
    opts.servers = {"127.0.0.1:" + std::to_string(server.port())};
    opts.timeout_ms = 500;
    opts.tries = 1;
    opts.store = &store;
    spamsheriff::net::DnsAresClient dns(reactor, opts);
    CHECK(waitFor([&]() { return dns.channelReadyForTest(); }));

    auto wait_response = [&](const std::string& name, spamsheriff::core::DnsRecordType type) {
        auto promise = std::make_shared<std::promise<spamsheriff::core::DnsResponse>>();
        auto future = promise->get_future();
        dns.resolve(name, type, spamsheriff::core::OpSecMode::Active,
            [promise](spamsheriff::core::DnsResponse response) { promise->set_value(std::move(response)); });
        if (future.wait_for(4s) != std::future_status::ready) {
            return spamsheriff::core::DnsResponse{};
        }
        return future.get();
    };

    // Duplicate in-flight requests are coalesced into one wire query.
    auto p1 = std::make_shared<std::promise<spamsheriff::core::DnsResponse>>();
    auto p2 = std::make_shared<std::promise<spamsheriff::core::DnsResponse>>();
    auto f1 = p1->get_future();
    auto f2 = p2->get_future();
    dns.resolve("www.example.test", spamsheriff::core::DnsRecordType::A, spamsheriff::core::OpSecMode::Active,
        [p1](spamsheriff::core::DnsResponse r) { p1->set_value(std::move(r)); });
    dns.resolve("www.example.test", spamsheriff::core::DnsRecordType::A, spamsheriff::core::OpSecMode::Active,
        [p2](spamsheriff::core::DnsResponse r) { p2->set_value(std::move(r)); });
    CHECK(f1.wait_for(4s) == std::future_status::ready);
    CHECK(f2.wait_for(4s) == std::future_status::ready);
    if (f1.wait_for(0s) == std::future_status::ready) {
        const auto r = f1.get();
        CHECK(r.status == spamsheriff::core::DnsStatus::Ok);
        CHECK(!r.records.empty() && r.records[0].value == "192.0.2.10");
    }
    CHECK(server.queryCount("www.example.test/1") == 1);

    // Positive cache hit: no second wire query.
    const auto cached = wait_response("www.example.test", spamsheriff::core::DnsRecordType::A);
    CHECK(cached.status == spamsheriff::core::DnsStatus::Ok);
    CHECK(server.queryCount("www.example.test/1") == 1);
    CHECK(server.observedEdnsPayload() >= 1232);

    // RFC 7505 Null MX is parsed from the actual c-ares path.
    const auto mx = wait_response("nullmx.example.test", spamsheriff::core::DnsRecordType::MX);
    CHECK(spamsheriff::net::DnsAresClient::isNullMx(mx));

    // Team Cymru TXT is parsed from the actual TXT response.
    auto asn_promise = std::make_shared<std::promise<std::optional<uint32_t>>>();
    auto asn_future = asn_promise->get_future();
    dns.queryBgpAsn("8.8.8.8", spamsheriff::core::OpSecMode::Active,
        [asn_promise](std::optional<uint32_t> asn, spamsheriff::core::DnsResponse) { asn_promise->set_value(asn); });
    CHECK(asn_future.wait_for(4s) == std::future_status::ready);
    if (asn_future.wait_for(0s) == std::future_status::ready) {
        const auto asn = asn_future.get();
        CHECK(asn.has_value() && *asn == 15169U);
    }

    // Spamhaus refusal code is never classified as a listing.
    auto bl_promise = std::make_shared<std::promise<spamsheriff::core::DnsblResult>>();
    auto bl_future = bl_promise->get_future();
    dns.queryDnsbl("zen.spamhaus.org", "192.0.2.1", spamsheriff::core::OpSecMode::Active,
        [bl_promise](spamsheriff::core::DnsblResult r) { bl_promise->set_value(std::move(r)); });
    CHECK(bl_future.wait_for(4s) == std::future_status::ready);
    if (bl_future.wait_for(0s) == std::future_status::ready) {
        CHECK(bl_future.get().status == spamsheriff::core::DnsblStatus::RefusedError);
    }

    // Oversized TXT truncates on UDP and succeeds through automatic TCP fallback.
    const auto large = wait_response("large.example.test", spamsheriff::core::DnsRecordType::TXT);
    CHECK(large.status == spamsheriff::core::DnsStatus::Ok);
    bool found_large = false;
    for (const auto& record : large.records) {
        if (record.type == spamsheriff::core::DnsRecordType::TXT && record.value.size() == 900U) {
            found_large = true;
        }
    }
    CHECK(found_large);
    store.close();
}

spamsheriff::net::WhodisClientOptions mockOptions(const std::filesystem::path& state_dir = {}) {
    spamsheriff::net::WhodisClientOptions options;
    options.engine_path = test::stringToUtf8Path(test::pythonExecutable());
    options.cli_path = test::pythonExecutable();
    options.engine_prefix_args = {"-u", SPAMSHERIFF_MOCK_WHODIS_ENGINE};
    options.cli_prefix_args = options.engine_prefix_args;
    options.max_frame_bytes = 1024U * 1024U;
    options.hello_timeout = 2s;
    options.timeout_ms = 3000;
    (void)state_dir;
    return options;
}

using BatchPromise = std::promise<std::vector<spamsheriff::core::WhodisResult>>;

std::shared_ptr<BatchPromise> makeBatchPromise() {
    return std::make_shared<BatchPromise>();
}

void testWhodisProcessLifecycle() {
    using spamsheriff::core::OpSecMode;
    net::NetReactor reactor;
    auto options = mockOptions();
    options.engine_prefix_args = {"-u", "-c", "import time; time.sleep(30)"};
    options.hello_timeout = 50ms;
    options.enable_cli_fallback = false;
    {
        net::WhodisClient client(reactor, options);
        CHECK(waitFor([&] { return client.transportStateForTest() == net::WhodisTransportState::Unavailable; }));
        CHECK(client.engineSpawnCountForTest() == 2U);
        auto promise = makeBatchPromise();
        auto future = promise->get_future();
        client.lookupRegistration({"late.test"}, OpSecMode::Passive,
            [promise](auto results) { promise->set_value(std::move(results)); });
        CHECK(future.wait_for(2s) == std::future_status::ready);
        if (future.wait_for(0s) == std::future_status::ready) {
            const auto results = future.get();
            CHECK(results.size() == 1 && !results.front().ok);
        }
    }

    TempDir temp("cli_cancel");
    options.engine_path = temp.path / "missing-engine";
    options.enable_cli_fallback = true;
    options.cli_prefix_args = options.engine_prefix_args;
    options.max_concurrent_runs = 1;
    options.max_batch_targets = 1;
    {
        net::WhodisClient client(reactor, options);
        auto promise = makeBatchPromise();
        auto future = promise->get_future();
        const auto handle = client.lookupRegistration({"first.test", "second.test"}, OpSecMode::Passive,
            [promise](auto results) { promise->set_value(std::move(results)); });
        CHECK(waitFor([&] { return client.activeRunCountForTest() == 1 && client.queuedRunCountForTest() == 1; }));
        client.cancelRun(handle);
        CHECK(future.wait_for(2s) == std::future_status::ready);
        if (future.wait_for(0s) == std::future_status::ready) {
            const auto results = future.get();
            CHECK(results.size() == 2 && results[0].error == "cancelled" && results[1].error == "cancelled");
        }
        CHECK(client.activeRunCountForTest() == 0 && client.queuedRunCountForTest() == 0);
    }
    options.cli_prefix_args = {"-u", "-c", "import time; print('x'*100000); time.sleep(30)"};
    options.max_frame_bytes = 128;
    {
        auto promise = makeBatchPromise();
        auto future = promise->get_future();
        auto client = std::make_unique<net::WhodisClient>(reactor, options);
        client->lookupRegistration({"oversize.test"}, OpSecMode::Passive,
            [promise, &client, &reactor](auto results) {
                CHECK(reactor.isReactorThread());
                client.reset();
                promise->set_value(std::move(results));
            });
        CHECK(future.wait_for(3s) == std::future_status::ready);
        if (future.wait_for(0s) == std::future_status::ready) {
            const auto results = future.get();
            CHECK(results.size() == 1 && results[0].error.find("oversized") != std::string::npos);
        }
    }
    CHECK(waitFor([&] { return reactor.timerCountForTest() == 0; }));
}

void testWhodisShutdownDuringReactorDrain() {
    net::NetReactor reactor;
    auto options = mockOptions();
    options.engine_prefix_args = {"-u", "-c", "import time; time.sleep(30)"};
    options.hello_timeout = 30s;
    auto client = std::make_unique<net::WhodisClient>(reactor, options);
    std::atomic<int> completions{0};
    client->lookupRegistration({"shutdown.test"}, spamsheriff::core::OpSecMode::Passive,
        [&](auto results) {
            CHECK(!reactor.isRunning());
            CHECK(results.size() == 1 && results.front().error == "whodis client shut down");
            ++completions;
        });
    CHECK(waitFor([&] { return client->queuedRunCountForTest() == 1; }));

    // Hold the loop inside a task while stop() disables further posts.
    std::promise<void> entered, release;
    reactor.post([&] {
        entered.set_value();
        CHECK(release.get_future().wait_for(5s) == std::future_status::ready);
    });
    entered.get_future().wait();
    auto stopping = std::async(std::launch::async, [&] { reactor.stop(); });
    CHECK(waitFor([&] {
        auto token = std::make_shared<int>();
        reactor.post([token] {});
        return token.use_count() == 1;
    }, 2s));
    CHECK(reactor.isRunning());
    std::promise<void> destroying;
    auto teardown = std::async(std::launch::async, [&] {
        destroying.set_value();
        client.reset();
    });
    destroying.get_future().wait();
    CHECK(teardown.wait_for(50ms) == std::future_status::timeout);
    release.set_value();
    stopping.get();
    teardown.get();
    CHECK(completions == 1);
}

void testWhodisBatchingFragmentationAndExtraction() {
    TempDir temp("whodis_batch");
    const auto log_path = temp.path / "mock.log";
    ScopedEnv fragment("MOCK_WHODIS_FRAGMENT", "1");
    ScopedEnv out_of_order("MOCK_WHODIS_OUT_OF_ORDER", "1");
    ScopedEnv stderr_noise("MOCK_WHODIS_STDERR", "1");
    ScopedEnv log_env("MOCK_WHODIS_LOG_FILE", test::utf8PathToString(log_path));
    ScopedEnv delay("MOCK_WHODIS_RUN_DELAY", "0.04");

    spamsheriff::net::NetReactor reactor;
    auto options = mockOptions();
    spamsheriff::net::CidrTrie trie;
    options.cidr_trie = &trie;
    spamsheriff::net::WhodisClient client(reactor, options);
    CHECK(waitFor([&]() { return client.isAvailable(); }, 4s));
    CHECK(client.transportStateForTest() == spamsheriff::net::WhodisTransportState::EngineReady);

    std::vector<std::string> targets;
    for (int i = 0; i < 200; ++i) {
        targets.push_back("target" + std::to_string(i) + ".test");
    }
    targets[0] = "198.51.100.77";

    auto promise = makeBatchPromise();
    auto future = promise->get_future();
    std::atomic<size_t> max_active{0};
    std::atomic<bool> done{false};
    std::thread monitor([&]() {
        while (!done.load(std::memory_order_acquire)) {
            max_active.store(std::max(max_active.load(), client.activeRunCountForTest()), std::memory_order_release);
            std::this_thread::sleep_for(1ms);
        }
    });

    client.lookupRegistration(targets, spamsheriff::core::OpSecMode::Passive,
        [promise](std::vector<spamsheriff::core::WhodisResult> results) { promise->set_value(std::move(results)); });
    CHECK(future.wait_for(12s) == std::future_status::ready);
    done.store(true, std::memory_order_release);
    monitor.join();
    if (future.wait_for(0s) != std::future_status::ready) {
        return;
    }
    const auto results = future.get();
    CHECK(results.size() == 200U);
    CHECK(std::all_of(results.begin(), results.end(), [](const auto& r) { return r.ok; }));
    CHECK(max_active.load() <= 4U);
    CHECK(max_active.load() > 0U);

    const auto& first = results[0];
    CHECK(first.target == "198.51.100.77");
    CHECK(first.cidr == "198.51.100.0/22");
    CHECK(first.block_type == spamsheriff::core::CidrBlockType::Allocated);
    CHECK(first.asn == 64500U);
    CHECK(std::find(first.abuse_emails.begin(), first.abuse_emails.end(), "abuse@example-operator.test") != first.abuse_emails.end());
    CHECK(std::find(first.abuse_emails.begin(), first.abuse_emails.end(), "raw-abuse@example-operator.test") != first.abuse_emails.end());
    CHECK(std::find(first.abuse_emails.begin(), first.abuse_emails.end(), "fallback-abuse@example-operator.test") != first.abuse_emails.end());

    const auto trie_hit = trie.lookup("198.51.100.77");
    CHECK(trie_hit.has_value());
    CHECK(trie_hit && trie_hit->prefix_len == 24U);
    CHECK(!client.stderrTailForTest().empty());

    std::ifstream log_file(log_path);
    std::string line;
    size_t started = 0;
    bool target_count_ok = true;
    while (std::getline(log_file, line)) {
        const auto parsed = nuski::core::JsonValue::parse(line);
        if (!parsed) {
            continue;
        }
        const auto* object = parsed->getIf<nuski::core::JsonValue::Object>();
        if (object == nullptr) {
            continue;
        }
        const auto event = object->find("event");
        const auto count = object->find("target_count");
        if (event != object->end() && count != object->end()) {
            if (const auto* event_text = event->second.getIf<std::string>();
                event_text != nullptr && *event_text == "start") {
                if (const auto* n = count->second.getIf<int64_t>()) {
                    ++started;
                    target_count_ok = target_count_ok && *n > 0 && *n <= 64;
                }
            }
        }
    }
    CHECK(started == 4U);
    CHECK(target_count_ok);
}

void testWhodisOversizePassiveAndCancel() {
    TempDir temp("whodis_protocol_edges");
    ScopedEnv oversized("MOCK_WHODIS_OVERSIZED", "1");
    ScopedEnv padding("MOCK_WHODIS_OVERSIZE_BYTES", "5000");
    ScopedEnv fragment("MOCK_WHODIS_FRAGMENT", nullptr);
    ScopedEnv out_of_order("MOCK_WHODIS_OUT_OF_ORDER", nullptr);
    ScopedEnv delay("MOCK_WHODIS_RUN_DELAY", "0.02");

    spamsheriff::net::NetReactor reactor;
    auto options = mockOptions();
    options.max_frame_bytes = 4096;
    options.enable_cli_fallback = false;
    spamsheriff::net::WhodisClient client(reactor, options);
    CHECK(waitFor([&]() { return client.isAvailable(); }, 4s));

    auto promise = makeBatchPromise();
    auto future = promise->get_future();
    client.lookupRegistration({"oversized.test"}, spamsheriff::core::OpSecMode::Passive,
        [promise](std::vector<spamsheriff::core::WhodisResult> results) { promise->set_value(std::move(results)); });
    CHECK(future.wait_for(8s) == std::future_status::ready);
    if (future.wait_for(0s) == std::future_status::ready) {
        const auto results = future.get();
        CHECK(results.size() == 1U);
        CHECK(!results[0].ok);
    }
    CHECK(waitFor([&]() { return client.engineRestartCountForTest() == 1U; }, 3s));

    // Passive mode rejects active network-probing operations without sending them.
    for (const char* operation : {"diagnose", "investigate"}) {
        auto p = makeBatchPromise();
        auto f = p->get_future();
        const auto handle = client.runOperation(operation, {"example.test"}, spamsheriff::core::OpSecMode::Passive,
            [p](std::vector<spamsheriff::core::WhodisResult> results) { p->set_value(std::move(results)); });
        CHECK(handle != 0U);
        CHECK(f.wait_for(2s) == std::future_status::ready);
        if (f.wait_for(0s) == std::future_status::ready) {
            const auto results = f.get();
            CHECK(results.size() == 1U);
            CHECK(!results[0].ok);
            CHECK(results[0].error.find("passive") != std::string::npos);
        }
    }
}

void testWhodisCancelAndCrashRestart() {
    TempDir temp("whodis_crash");
    const auto log_path = temp.path / "mock-cancel.log";
    ScopedEnv oversized("MOCK_WHODIS_OVERSIZED", nullptr);
    ScopedEnv fragment("MOCK_WHODIS_FRAGMENT", nullptr);
    ScopedEnv out_of_order("MOCK_WHODIS_OUT_OF_ORDER", nullptr);
    ScopedEnv log_env("MOCK_WHODIS_LOG_FILE", test::utf8PathToString(log_path));
    ScopedEnv delay("MOCK_WHODIS_RUN_DELAY", "0.20");
    const auto state_path = temp.path / "crash-state.txt";
    ScopedEnv state_env("MOCK_WHODIS_STATE_FILE", test::utf8PathToString(state_path));

    spamsheriff::net::NetReactor reactor;
    auto options = mockOptions();
    options.enable_cli_fallback = false;
    spamsheriff::net::WhodisClient client(reactor, options);
    CHECK(waitFor([&]() { return client.isAvailable(); }, 4s));

    auto cancel_promise = makeBatchPromise();
    auto cancel_future = cancel_promise->get_future();
    const auto handle = client.lookupRegistration({"cancel-target.test"}, spamsheriff::core::OpSecMode::Passive,
        [cancel_promise](std::vector<spamsheriff::core::WhodisResult> results) { cancel_promise->set_value(std::move(results)); });
    CHECK(waitFor([&]() { return client.activeRunCountForTest() > 0U; }, 2s));
    client.cancelRun(handle);
    CHECK(cancel_future.wait_for(4s) == std::future_status::ready);
    if (cancel_future.wait_for(0s) == std::future_status::ready) {
        const auto results = cancel_future.get();
        CHECK(results.size() == 1U);
        CHECK(!results[0].ok);
    }
    CHECK(waitFor([&]() {
        std::ifstream ifs(log_path);
        std::string content((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        return content.find("\"event\":\"cancel\"") != std::string::npos;
    }, 2s));

    // A mid-request crash is retried exactly once through a new generation. The
    // mock's state file makes only the first engine instance crash.
    auto crash_promise = makeBatchPromise();
    auto crash_future = crash_promise->get_future();
    const auto generation_before = client.generationForTest();
    client.lookupRegistration({"crash-once.test"}, spamsheriff::core::OpSecMode::Passive,
        [crash_promise](std::vector<spamsheriff::core::WhodisResult> results) { crash_promise->set_value(std::move(results)); });
    CHECK(crash_future.wait_for(10s) == std::future_status::ready);
    if (crash_future.wait_for(0s) == std::future_status::ready) {
        const auto results = crash_future.get();
        CHECK(results.size() == 1U);
        CHECK(results[0].ok);
    }
    CHECK(client.engineRestartCountForTest() == 1U);
    CHECK(client.engineSpawnCountForTest() >= 2U);
    CHECK(client.generationForTest() > generation_before);
}

void testWhodisCliFallback() {
    TempDir temp("whodis_cli");
    ScopedEnv fragment("MOCK_WHODIS_FRAGMENT", nullptr);
    ScopedEnv out_of_order("MOCK_WHODIS_OUT_OF_ORDER", nullptr);
    ScopedEnv oversized("MOCK_WHODIS_OVERSIZED", nullptr);

    spamsheriff::net::NetReactor reactor;
    auto options = mockOptions();
    options.engine_path = temp.path / "missing-whodis-engine";
    spamsheriff::net::WhodisClient client(reactor, options);
    CHECK(waitFor([&]() { return client.transportStateForTest() == spamsheriff::net::WhodisTransportState::CliFallback; }, 5s));
    CHECK(client.isAvailable());

    auto promise = makeBatchPromise();
    auto future = promise->get_future();
    client.lookupRegistration({"assigned.test"}, spamsheriff::core::OpSecMode::Passive,
        [promise](std::vector<spamsheriff::core::WhodisResult> results) { promise->set_value(std::move(results)); });
    CHECK(future.wait_for(5s) == std::future_status::ready);
    if (future.wait_for(0s) == std::future_status::ready) {
        const auto results = future.get();
        CHECK(results.size() == 1U);
        CHECK(results[0].ok);
        CHECK(std::find(results[0].abuse_emails.begin(), results[0].abuse_emails.end(), "abuse@example-operator.test") != results[0].abuse_emails.end());
    }
    CHECK(client.engineRestartCountForTest() == 1U);
    CHECK(client.cliSpawnCountForTest() >= 1U);

    const auto cli_before = client.cliSpawnCountForTest();
    auto bad_promise = makeBatchPromise();
    auto bad_future = bad_promise->get_future();
    client.lookupRegistration({"-leading-option"}, spamsheriff::core::OpSecMode::Passive,
        [bad_promise](std::vector<spamsheriff::core::WhodisResult> results) { bad_promise->set_value(std::move(results)); });
    CHECK(bad_future.wait_for(2s) == std::future_status::ready);
    if (bad_future.wait_for(0s) == std::future_status::ready) {
        const auto results = bad_future.get();
        CHECK(results.size() == 1U);
        CHECK(!results[0].ok);
        CHECK(results[0].error.find("beginning with '-'") != std::string::npos);
    }
    CHECK(client.cliSpawnCountForTest() == cli_before);
}

void testReviewRegressions() {
    // 1. Reordered batch items must match by input name, never corrupting CidrTrie.
    {
        ScopedEnv rev("MOCK_WHODIS_REVERSE_TARGETS", "1");
        ScopedEnv frag("MOCK_WHODIS_FRAGMENT", nullptr);
        ScopedEnv ooo("MOCK_WHODIS_OUT_OF_ORDER", nullptr);
        ScopedEnv ov("MOCK_WHODIS_OVERSIZED", nullptr);
        spamsheriff::net::NetReactor reactor;
        spamsheriff::net::CidrTrie trie;
        auto options = mockOptions();
        options.cidr_trie = &trie;
        spamsheriff::net::WhodisClient client(reactor, options);
        CHECK(waitFor([&]() { return client.isAvailable(); }, 4s));

        auto p = makeBatchPromise();
        auto f = p->get_future();
        client.lookupRegistration({"198.51.100.77", "example.test"}, spamsheriff::core::OpSecMode::Passive,
            [p](std::vector<spamsheriff::core::WhodisResult> results) { p->set_value(std::move(results)); });
        CHECK(f.wait_for(5s) == std::future_status::ready);
        if (f.wait_for(0s) == std::future_status::ready) {
            const auto results = f.get();
            CHECK(results.size() == 2U);
            CHECK(results[0].target == "198.51.100.77");
            CHECK(results[0].cidr == "198.51.100.0/22");
            CHECK(results[1].target == "example.test");
            CHECK(results[1].cidr.empty());
        }
    }

    // 2. Unusable c-ares channel must immediately invoke callbacks with ServFail (never hang).
    {
        spamsheriff::net::NetReactor reactor;
        spamsheriff::net::DnsAresOptions dns_opts;
        dns_opts.servers = {"not-a-valid-ip-address:::"};
        spamsheriff::net::DnsAresClient dns(reactor, dns_opts);
        auto p = std::make_shared<std::promise<spamsheriff::core::DnsResponse>>();
        auto f = p->get_future();
        dns.resolve("example.test", spamsheriff::core::DnsRecordType::A, spamsheriff::core::OpSecMode::Passive,
            [p](spamsheriff::core::DnsResponse resp) { p->set_value(std::move(resp)); });
        CHECK(f.wait_for(3s) == std::future_status::ready);
        if (f.wait_for(0s) == std::future_status::ready) {
            const auto resp = f.get();
            CHECK(resp.status == spamsheriff::core::DnsStatus::ServFail);
        }
    }
}

void testWhodisNestedRdapEntities() {
    TempDir temp("whodis_nested_rdap");
    const auto mock_script = temp.path / "nested_rdap_engine.py";
    {
        std::ofstream ofs(mock_script, std::ios::binary);
        ofs << R"PY(#!/usr/bin/env python3
import json
import sys

def make_deep_nested(depth):
    if depth == 0:
        return [{
            "handle": "TOO-DEEP",
            "name": "Beyond Max Depth",
            "roles": ["abuse"],
            "email": "too-deep@overflow.example",
        }]
    return [{
        "handle": f"WRAP-{depth}",
        "name": f"Wrapper {depth}",
        "roles": ["administrative"],
        "entities": make_deep_nested(depth - 1),
    }]

def build_item(target):
    if target == "198.51.100.42":
        obj = {
            "kind": "ip",
            "handle": "NET-198-51-100-0-1",
            "name": "VPS-BHS6",
            "cidr": ["198.51.100.0/24"],
            "asn": "AS16276",
            "registry": "arin",
            "network_type": "DIRECT ALLOCATION",
            "entities": [
                {
                    "handle": "HO-2",
                    "name": "OVH Hosting, Inc.",
                    "roles": ["registrant"],
                    "email": "registrant-only@ovh-registrant.example",
                    "entities": [
                        {
                            "handle": "NOC-OVH",
                            "name": "OVH NOC",
                            "roles": ["noc"],
                            "email": "noc@ovh.net",
                        },
                        {
                            "handle": "ABUSE-OVH",
                            "name": "OVH Abuse",
                            "roles": ["abuse"],
                            "email": "abuse@ovh.ca",
                        },
                        {
                            "handle": "TECH-NOISE",
                            "name": "General Contact",
                            "roles": ["technical"],
                            "email": "info@ovh-noise.example",
                        },
                    ],
                },
                {
                    "handle": "BARE-REG",
                    "name": "Bare Customer",
                    "roles": ["registrant"],
                    "email": "abuse@bare-registrant.example",
                },
            ],
        }
)PY";
        ofs << R"PY(    elif target == "203.0.113.55":
        obj = {
            "kind": "ip",
            "handle": "NET-203-0-113-0-1",
            "name": "INMOT-1",
            "cidr": ["203.0.113.0/24"],
            "asn": 54641,
            "registry": "arin",
            "network_type": "DIRECT ASSIGNMENT",
            "entities": [
                {
                    "handle": "IMH-17",
                    "name": "InMotion Hosting, Inc.",
                    "roles": ["registrant"],
                    "entities": [
                        {
                            "handle": "ABUSE-IMH",
                            "name": "InMotion Abuse",
                            "roles": ["abuse"],
                            "email": "abuse@inmotionhosting.com",
                        }
                    ],
                }
            ],
        }
    elif target == "nested-domain.example":
        obj = {
            "kind": "domain",
            "handle": "DOM-1",
            "name": "nested-domain.example",
            "registrar": "",
            "entities": [
                {
                    "handle": "3862",
                    "name": "Spaceship, Inc.",
                    "roles": ["registrar"],
                    "entities": [
                        {
                            "handle": "ABUSE-SPACESHIP",
                            "name": "Spaceship Abuse",
                            "roles": ["abuse"],
                            "email": "abuse@spaceship.com",
                        }
                    ],
                },
                {
                    "handle": "REGISTRANT-1",
                    "name": "Synthetic Spammer Registrant",
                    "roles": ["registrant"],
                    "email": "abuse@spammer-owner.example",
                },
                *make_deep_nested(9),
            ],
        }
    elif target == "198.51.100.77":
        # Schema-v5 stripped object.entities (no nested entities[]) with full raw RFC 7483 RDAP JSON
        # inside raw_sources[].content, including nested vcardArray emails + depth overflow.
        def make_raw_deep(depth):
            node = {
                "objectClassName": "entity",
                "handle": f"RAW-DEPTH-{depth + 1}",
                "roles": ["abuse"],
                "vcardArray": ["vcard", [["fn", {}, "text", f"Raw Depth {depth + 1}"], ["email", {}, "text", "too-deep-raw@overflow.example"]]],
            }
            for d in range(depth, 0, -1):
                node = {
                    "objectClassName": "entity",
                    "handle": f"RAW-DEPTH-{d}",
                    "roles": ["registrant"],
                    "entities": [node],
                }
            return [node]

        obj = {
            "kind": "ip",
            "handle": "NET-198-51-100-77",
            "name": "RAWV5-BLK",
            "cidr": ["198.51.100.0/24"],
            "asn": 64599,
            "registry": "arin",
            "entities": [
                {
                    "handle": "ORG-RAW-1",
                    "name": "Raw RDAP Hosting Corp",
                    "roles": ["registrant"],
                }
            ],
        }
        raw_rdap_doc = {
            "objectClassName": "ip network",
            "handle": "NET-198-51-100-77",
            "entities": [
                {
                    "objectClassName": "entity",
                    "handle": "ORG-RAW-1",
                    "roles": ["registrant"],
                    "vcardArray": ["vcard", [["fn", {}, "text", "Raw RDAP Hosting Corp"], ["email", {}, "text", "abuse@raw-bare-registrant.example"]]],
                    "entities": [
                        {
                            "objectClassName": "entity",
                            "handle": "NOC-RAW-1",
                            "roles": ["noc"],
                            "vcardArray": ["vcard", [["fn", {}, "text", "Raw NOC"], ["email", {}, "text", "noc@raw-rdap-isp.example"]]],
                        },
                        {
                            "objectClassName": "entity",
                            "handle": "ABUSE-RAW-1",
                            "roles": ["abuse"],
                            "vcardArray": ["vcard", [["fn", {}, "text", "Raw Abuse"], ["email", {}, "text", "abuse@raw-rdap-isp.example"]]],
                        },
                        {
                            "objectClassName": "entity",
                            "handle": "TECH-RAW-NOISE",
                            "roles": ["technical"],
                            "vcardArray": ["vcard", [["fn", {}, "text", "Raw Tech"], ["email", {}, "text", "info@raw-noise.example"]]],
                        },
                    ],
                },
                *make_raw_deep(9),
            ],
        }
        return {
            "input": target,
            "report": {
                "schema_version": 5,
                "operation": "registration",
                "registration": {
                    "route": {"protocol": "rdap", "endpoint": "mock://rdap"},
                    "object": obj,
                },
                "errors": [],
            },
            "raw_sources": [
                {
                    "protocol": "rdap",
                    "endpoint": "mock://rdap/ip/198.51.100.77",
                    "content": json.dumps(raw_rdap_doc),
                }
            ],
        }
    else:
        obj = {"kind": "domain", "name": target, "entities": []}
    return {
        "input": target,
        "report": {
            "schema_version": 5,
            "operation": "registration",
            "registration": {
                "route": {"protocol": "rdap", "endpoint": "mock://rdap"},
                "object": obj,
            },
            "errors": [],
        },
        "raw_sources": [],
    }

for line in sys.stdin:
    req = json.loads(line)
    req_id = req.get("id")
    method = req.get("method", "")
    if method == "hello":
        resp = {"jsonrpc": "2.0", "id": req_id, "result": {"protocol_version": 5}}
    elif method == "run":
        targets = (req.get("params") or {}).get("targets", [])
        resp = {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"token": "nested", "items": [build_item(t) for t in targets]},
        }
    else:
        resp = {"jsonrpc": "2.0", "id": req_id, "result": {}}
    sys.stdout.buffer.write((json.dumps(resp) + "\n").encode("utf-8"))
    sys.stdout.buffer.flush()
)PY";
    }

    spamsheriff::net::NetReactor reactor;
    auto options = mockOptions();
    options.engine_prefix_args = {"-u", test::utf8PathToString(mock_script)};
    options.enable_cli_fallback = false;
    spamsheriff::net::WhodisClient client(reactor, options);
    CHECK(waitFor([&]() { return client.isAvailable(); }, 4s));

    auto promise = makeBatchPromise();
    auto future = promise->get_future();
    client.lookupRegistration(
        {"198.51.100.42", "203.0.113.55", "nested-domain.example", "198.51.100.77"},
        spamsheriff::core::OpSecMode::Passive,
        [promise](std::vector<spamsheriff::core::WhodisResult> results) {
            promise->set_value(std::move(results));
        });
    CHECK(future.wait_for(5s) == std::future_status::ready);
    if (future.wait_for(0s) != std::future_status::ready) {
        return;
    }

    const auto results = future.get();
    CHECK(results.size() == 4U);
    if (results.size() != 4U) {
        return;
    }

    // 1. ARIN IP: OVH Hosting, Inc. nested abuse@ovh.ca + noc@ovh.net; readable org_name beats "VPS-BHS6"
    const auto& ovh = results[0];
    CHECK(ovh.ok);
    CHECK(ovh.org_name == "OVH Hosting, Inc.");
    CHECK(std::find(ovh.abuse_emails.begin(), ovh.abuse_emails.end(), "abuse@ovh.ca") != ovh.abuse_emails.end());
    CHECK(std::find(ovh.abuse_emails.begin(), ovh.abuse_emails.end(), "noc@ovh.net") != ovh.abuse_emails.end());
    // Explicit abuse role precedes noc/technical role
    CHECK(!ovh.abuse_emails.empty() && ovh.abuse_emails.front() == "abuse@ovh.ca");
    // Bare registrant emails and non-abuse-local technical emails MUST NOT be extracted
    CHECK(std::find(ovh.abuse_emails.begin(), ovh.abuse_emails.end(), "registrant-only@ovh-registrant.example") == ovh.abuse_emails.end());
    CHECK(std::find(ovh.abuse_emails.begin(), ovh.abuse_emails.end(), "abuse@bare-registrant.example") == ovh.abuse_emails.end());
    CHECK(std::find(ovh.abuse_emails.begin(), ovh.abuse_emails.end(), "info@ovh-noise.example") == ovh.abuse_emails.end());
    CHECK(ovh.entities.size() == 5U);

    // 2. ARIN IP: InMotion Hosting, Inc. beats "INMOT-1"
    const auto& imh = results[1];
    CHECK(imh.ok);
    CHECK(imh.org_name == "InMotion Hosting, Inc.");
    CHECK(std::find(imh.abuse_emails.begin(), imh.abuse_emails.end(), "abuse@inmotionhosting.com") != imh.abuse_emails.end());

    // 3. Domain: Spaceship, Inc. fills empty registrar_name and extracts nested abuse@spaceship.com,
    // while ignoring bare registrant email and stopping recursion past max depth 8.
    const auto& dom = results[2];
    CHECK(dom.ok);
    CHECK(dom.registrar_name == "Spaceship, Inc.");
    CHECK(std::find(dom.abuse_emails.begin(), dom.abuse_emails.end(), "abuse@spaceship.com") != dom.abuse_emails.end());
    CHECK(std::find(dom.abuse_emails.begin(), dom.abuse_emails.end(), "abuse@spammer-owner.example") == dom.abuse_emails.end());
    CHECK(std::find(dom.abuse_emails.begin(), dom.abuse_emails.end(), "too-deep@overflow.example") == dom.abuse_emails.end());

    // 4. Schema-v5 raw RFC 7483 RDAP fallback (raw_sources[].content vcardArray):
    //    extracts nested abuse@raw-rdap-isp.example first, secondary noc@raw-rdap-isp.example,
    //    rejects bare registrant email, non-abuse technical email, and depth > 8 overflow.
    const auto& raw_v5 = results[3];
    CHECK(raw_v5.ok);
    CHECK(raw_v5.org_name == "Raw RDAP Hosting Corp");
    CHECK(!raw_v5.abuse_emails.empty() && raw_v5.abuse_emails.front() == "abuse@raw-rdap-isp.example");
    CHECK(std::find(raw_v5.abuse_emails.begin(), raw_v5.abuse_emails.end(), "noc@raw-rdap-isp.example") != raw_v5.abuse_emails.end());
    CHECK(std::find(raw_v5.abuse_emails.begin(), raw_v5.abuse_emails.end(), "abuse@raw-bare-registrant.example") == raw_v5.abuse_emails.end());
    CHECK(std::find(raw_v5.abuse_emails.begin(), raw_v5.abuse_emails.end(), "info@raw-noise.example") == raw_v5.abuse_emails.end());
    CHECK(std::find(raw_v5.abuse_emails.begin(), raw_v5.abuse_emails.end(), "too-deep-raw@overflow.example") == raw_v5.abuse_emails.end());
}

void testWhodisProtocolV6AndStreamingItem() {
    TempDir temp("whodis_v6");
    const auto mock_script = temp.path / "v6_engine.py";
    {
        std::ofstream ofs(mock_script, std::ios::binary);
        ofs << R"PY(#!/usr/bin/env python3
import json
import sys

def build_item(target):
    if target == "198.51.100.88":
        obj = {
            "kind": "ip",
            "handle": "NET-198-51-100-88",
            "name": "Synthetic Net V6",
            "cidr": ["198.51.100.0/24"],
            "asn": 64512,
            "registry": "arin",
            "network_type": "DIRECT ASSIGNMENT",
            "entities": [
                {
                    "handle": "ABUSE-V6",
                    "name": "V6 Abuse",
                    "roles": ["abuse"],
                    "email": "abuse@v6-net.example",
                }
            ],
        }
    else:
        obj = {
            "kind": "domain",
            "handle": "DOM-V6",
            "name": target,
            "registrar": "Synthetic V6 Registrar",
            "entities": [
                {
                    "handle": "ABUSE-DOM-V6",
                    "name": "V6 Domain Abuse",
                    "roles": ["abuse"],
                    "email": "abuse@v6-demo.example",
                }
            ],
        }
    return {
        "input": target,
        "report": {
            "schema_version": 6,
            "operation": "registration",
            "registration": {
                "route": {"protocol": "rdap", "endpoint": "mock://rdap"},
                "object": obj,
            },
            "errors": [],
        },
        "raw_sources": [],
    }

for line in sys.stdin:
    req = json.loads(line)
    req_id = req.get("id")
    method = req.get("method", "")
    if method == "hello":
        resp = {"jsonrpc": "2.0", "id": req_id, "result": {"protocol_version": 6}}
        sys.stdout.buffer.write((json.dumps(resp) + "\n").encode("utf-8"))
        sys.stdout.buffer.flush()
    elif method == "run":
        targets = (req.get("params") or {}).get("targets", [])
        items = [build_item(t) for t in targets]
        for idx, item in enumerate(items):
            progress = {
                "jsonrpc": "2.0",
                "method": "progress",
                "params": {"completed": idx + 1, "total": len(items)},
            }
            streamed = {
                "jsonrpc": "2.0",
                "method": "item",
                "params": {"request_id": req_id, "item": item},
            }
            sys.stdout.buffer.write((json.dumps(progress) + "\n").encode("utf-8"))
            sys.stdout.buffer.write((json.dumps(streamed) + "\n").encode("utf-8"))
            sys.stdout.buffer.flush()
        resp = {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"token": "v6-stream", "items": items},
        }
        sys.stdout.buffer.write((json.dumps(resp) + "\n").encode("utf-8"))
        sys.stdout.buffer.flush()
    else:
        resp = {"jsonrpc": "2.0", "id": req_id, "result": {}}
        sys.stdout.buffer.write((json.dumps(resp) + "\n").encode("utf-8"))
        sys.stdout.buffer.flush()
)PY";
    }

    spamsheriff::net::NetReactor reactor;
    auto options = mockOptions();
    options.engine_prefix_args = {"-u", test::utf8PathToString(mock_script)};
    options.enable_cli_fallback = false;
    spamsheriff::net::WhodisClient client(reactor, options);
    CHECK(waitFor([&]() { return client.isAvailable(); }, 4s));
    CHECK(client.transportStateForTest() == spamsheriff::net::WhodisTransportState::EngineReady);
    CHECK(client.engineRestartCountForTest() == 0U);

    auto promise = makeBatchPromise();
    auto future = promise->get_future();
    client.lookupRegistration({"v6-demo.example", "198.51.100.88"}, spamsheriff::core::OpSecMode::Passive,
        [promise](std::vector<spamsheriff::core::WhodisResult> results) { promise->set_value(std::move(results)); });
    CHECK(future.wait_for(5s) == std::future_status::ready);
    if (future.wait_for(0s) != std::future_status::ready) {
        return;
    }
    const auto results = future.get();
    CHECK(results.size() == 2U);
    if (results.size() == 2U) {
        CHECK(results[0].ok);
        CHECK(results[0].target == "v6-demo.example");
        CHECK(results[0].registrar_name == "Synthetic V6 Registrar");
        CHECK(std::find(results[0].abuse_emails.begin(), results[0].abuse_emails.end(), "abuse@v6-demo.example") != results[0].abuse_emails.end());

        CHECK(results[1].ok);
        CHECK(results[1].target == "198.51.100.88");
        CHECK(results[1].asn == 64512U);
        CHECK(std::find(results[1].abuse_emails.begin(), results[1].abuse_emails.end(), "abuse@v6-net.example") != results[1].abuse_emails.end());
    }
    CHECK(client.engineRestartCountForTest() == 0U);
}

void testWhodisCliPartialFailure() {
    TempDir temp("whodis_cli_partial");
    const auto cli_script = temp.path / "partial_cli.py";
    {
        std::ofstream ofs(cli_script, std::ios::binary);
        ofs << R"PY(#!/usr/bin/env python3
import json
import sys

args = sys.argv[1:]
targets = args[args.index("--") + 1:] if "--" in args else []

items = []
for t in reversed(targets):
    if t == "good-batch.example" or t == "good-only.example":
        items.append({
            "input": t,
            "report": {
                "schema_version": 6,
                "operation": "registration",
                "registration": {
                    "route": {"protocol": "rdap", "endpoint": "mock://rdap"},
                    "object": {
                        "kind": "domain",
                        "handle": "DOM-GOOD",
                        "name": t,
                        "registrar": "Synthetic Partial Registrar",
                        "entities": [
                            {
                                "handle": "ABUSE-GOOD",
                                "name": "Good Abuse",
                                "roles": ["abuse"],
                                "email": "abuse@good-batch.example",
                            }
                        ],
                    },
                },
                "errors": [],
            },
            "raw_sources": [],
        })
    elif t == "bad-batch.example":
        items.append({
            "input": t,
            "report": {
                "schema_version": 6,
                "operation": "registration",
                "errors": [{"message": "unsupported TLD lookup error"}],
            },
            "raw_sources": [],
        })
    # "omitted-batch.example" is intentionally omitted from items.

sys.stdout.buffer.write((json.dumps({"items": items}) + "\n").encode("utf-8"))
sys.stdout.buffer.flush()
sys.stderr.write("one or more targets failed\n")
sys.stderr.flush()
sys.exit(1)
)PY";
    }

    spamsheriff::net::NetReactor reactor;
    auto options = mockOptions();
    options.engine_path = temp.path / "missing-whodis-engine";
    options.cli_prefix_args = {"-u", test::utf8PathToString(cli_script)};
    options.enable_cli_fallback = true;
    spamsheriff::net::WhodisClient client(reactor, options);
    CHECK(waitFor([&]() { return client.transportStateForTest() == spamsheriff::net::WhodisTransportState::CliFallback; }, 5s));

    // Case 1: CLI exits 1 with 1 valid domain + 1 error domain (reversed order in JSON)
    {
        auto promise = makeBatchPromise();
        auto future = promise->get_future();
        client.lookupRegistration({"good-batch.example", "bad-batch.example"}, spamsheriff::core::OpSecMode::Passive,
            [promise](std::vector<spamsheriff::core::WhodisResult> results) { promise->set_value(std::move(results)); });
        CHECK(future.wait_for(5s) == std::future_status::ready);
        if (future.wait_for(0s) == std::future_status::ready) {
            const auto results = future.get();
            CHECK(results.size() == 2U);
            if (results.size() == 2U) {
                CHECK(results[0].target == "good-batch.example");
                CHECK(results[0].ok);
                CHECK(results[0].registrar_name == "Synthetic Partial Registrar");
                CHECK(std::find(results[0].abuse_emails.begin(), results[0].abuse_emails.end(), "abuse@good-batch.example") != results[0].abuse_emails.end());

                CHECK(results[1].target == "bad-batch.example");
                CHECK(!results[1].ok);
                CHECK(results[1].error.find("unsupported TLD") != std::string::npos);
            }
        }
    }

    // Case 2: CLI exits 1 with 1 valid domain + 1 omitted domain
    {
        auto promise = makeBatchPromise();
        auto future = promise->get_future();
        client.lookupRegistration({"good-only.example", "omitted-batch.example"}, spamsheriff::core::OpSecMode::Passive,
            [promise](std::vector<spamsheriff::core::WhodisResult> results) { promise->set_value(std::move(results)); });
        CHECK(future.wait_for(5s) == std::future_status::ready);
        if (future.wait_for(0s) == std::future_status::ready) {
            const auto results = future.get();
            CHECK(results.size() == 2U);
            if (results.size() == 2U) {
                CHECK(results[0].target == "good-only.example");
                CHECK(results[0].ok);
                CHECK(results[1].target == "omitted-batch.example");
                CHECK(!results[1].ok);
                CHECK(!results[1].error.empty());
            }
        }
    }
}

void testDnsAresSplitCnameChaseAndLoop() {
    FakeDnsServer server;
    const std::string dkim_qname = "selector1._domainkey.m365-demo.example";
    const std::string dkim_cname_target = "selector1-demo._domainkey.ab12cd34ef56gh78ij.d-v1.dkim.mail.example";
    const std::string dkim_txt = "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A";

    // Query 1 returns ONLY CNAME; Query 2 returns TXT at the high-entropy provider CNAME target.
    server.addAnswer(dkim_qname, 5, dkim_cname_target, 30);
    server.addAnswer(dkim_cname_target, 16, dkim_txt, 30);

    // Passive identity-leak CNAME target must be blocked before hitting DNS.
    server.addAnswer("selector2._domainkey.m365-demo.example", 5, "recipient.tracker.example", 30);
    server.addAnswer("recipient.tracker.example", 16, "v=DKIM1; k=rsa; p=LEAKED", 30);

    // CNAME loop: loop-a -> loop-b -> loop-a must terminate cleanly without hanging.
    server.addAnswer("loop-a.cname-demo.example", 5, "loop-b.cname-demo.example", 30);
    server.addAnswer("loop-b.cname-demo.example", 5, "loop-a.cname-demo.example", 30);

    // Multi-hop CNAME chase for A record.
    server.addAnswer("alias1.cname-demo.example", 5, "alias2.cname-demo.example", 30);
    server.addAnswer("alias2.cname-demo.example", 5, "host.cname-demo.example", 30);
    server.addAnswer("host.cname-demo.example", 1, "203.0.113.44", 30);

    const auto psl_path = spamsheriff::core::resolveAssetPath("public_suffix_list.dat");
    CHECK(psl_path.has_value());
    spamsheriff::core::PslLookup psl;
    CHECK(psl_path && psl.loadFromFile(*psl_path));

    TempDir temp("dnscname");
    spamsheriff::store::Store store;
    std::string err;
    CHECK(store.open(temp.path, &err));

    spamsheriff::net::NetReactor reactor;
    spamsheriff::net::DnsAresOptions opts;
    opts.servers = {"127.0.0.1:" + std::to_string(server.port())};
    opts.timeout_ms = 500;
    opts.tries = 1;
    opts.store = &store;
    opts.psl = &psl;
    opts.user_identities = {"recipient@victim.example"};
    spamsheriff::net::DnsAresClient dns(reactor, opts);
    CHECK(waitFor([&]() { return dns.channelReadyForTest(); }));

    auto wait_response = [&](const std::string& name, spamsheriff::core::DnsRecordType type, spamsheriff::core::OpSecMode mode) {
        auto promise = std::make_shared<std::promise<spamsheriff::core::DnsResponse>>();
        auto future = promise->get_future();
        dns.resolve(name, type, mode,
            [promise](spamsheriff::core::DnsResponse response) { promise->set_value(std::move(response)); });
        CHECK(future.wait_for(4s) == std::future_status::ready);
        if (future.wait_for(0s) != std::future_status::ready) {
            return spamsheriff::core::DnsResponse{};
        }
        return future.get();
    };

    // Confirm the CNAME target itself would be considered high-entropy by canary detection,
    // yet Passive CNAME chasing still succeeds because the initial query passed and no user identity leaked.
    CHECK(spamsheriff::core::detectCanaryDomain(dkim_cname_target, psl, opts.user_identities).is_canary);

    const auto chased = wait_response(dkim_qname, spamsheriff::core::DnsRecordType::TXT, spamsheriff::core::OpSecMode::Passive);
    CHECK(chased.status == spamsheriff::core::DnsStatus::Ok);
    bool found_dkim_txt = false;
    for (const auto& rec : chased.records) {
        if (rec.type == spamsheriff::core::DnsRecordType::TXT && rec.value == dkim_txt) {
            found_dkim_txt = true;
        }
    }
    CHECK(found_dkim_txt);
    CHECK(server.queryCount(dkim_qname + "/16") == 1);
    CHECK(server.queryCount(dkim_cname_target + "/16") == 1);

    // Chased result is cached under the original query key (no second wire query).
    const auto cached_chased = wait_response(dkim_qname, spamsheriff::core::DnsRecordType::TXT, spamsheriff::core::OpSecMode::Passive);
    CHECK(cached_chased.status == spamsheriff::core::DnsStatus::Ok);
    CHECK(server.queryCount(dkim_qname + "/16") == 1);
    CHECK(server.queryCount(dkim_cname_target + "/16") == 1);

    // Passive mode still blocks a CNAME target containing a user_identities derivative.
    const auto identity_blocked = wait_response(
        "selector2._domainkey.m365-demo.example",
        spamsheriff::core::DnsRecordType::TXT,
        spamsheriff::core::OpSecMode::Passive);
    CHECK(identity_blocked.status == spamsheriff::core::DnsStatus::SkippedCanaryRisk);
    CHECK(server.queryCount("recipient.tracker.example/16") == 0);

    // Multi-hop A chase succeeds.
    const auto chased_a = wait_response("alias1.cname-demo.example", spamsheriff::core::DnsRecordType::A, spamsheriff::core::OpSecMode::Passive);
    CHECK(chased_a.status == spamsheriff::core::DnsStatus::Ok);
    bool found_ip = false;
    for (const auto& rec : chased_a.records) {
        if (rec.type == spamsheriff::core::DnsRecordType::A && rec.value == "203.0.113.44") {
            found_ip = true;
        }
    }
    CHECK(found_ip);

    // CNAME loop terminates cleanly without hanging and produces no TXT record.
    const auto looped = wait_response("loop-a.cname-demo.example", spamsheriff::core::DnsRecordType::TXT, spamsheriff::core::OpSecMode::Passive);
    bool loop_has_txt = false;
    for (const auto& rec : looped.records) {
        if (rec.type == spamsheriff::core::DnsRecordType::TXT) {
            loop_has_txt = true;
        }
    }
    CHECK(!loop_has_txt);
    CHECK(server.queryCount("loop-a.cname-demo.example/16") == 1);
    CHECK(server.queryCount("loop-b.cname-demo.example/16") == 1);

    store.close();
}

void testCanaryYyyymmddDateExemption() {
    const auto psl_path = spamsheriff::core::resolveAssetPath("public_suffix_list.dat");
    CHECK(psl_path.has_value());
    spamsheriff::core::PslLookup psl;
    CHECK(psl_path && psl.loadFromFile(*psl_path));

    // Valid YYYYMMDD dates (including leap-year Feb 29) are NOT canary.
    CHECK(!spamsheriff::core::detectCanarySubdomain("20260707").is_canary);
    CHECK(!spamsheriff::core::detectCanarySubdomain("20230601").is_canary);
    CHECK(!spamsheriff::core::detectCanarySubdomain("20240229").is_canary);
    CHECK(!spamsheriff::core::detectCanaryDomain("20260707._domainkey.sender.example", psl).is_canary);
    CHECK(!spamsheriff::core::detectCanaryDomain("20230601._domainkey.sender.example", psl).is_canary);
    CHECK(!spamsheriff::core::detectCanaryDomain("tenant-co.20260707.gappssmtp.example", psl).is_canary);

    // Random 8+ digit subscriber IDs and invalid calendar dates MUST still be flagged as canary.
    CHECK(spamsheriff::core::detectCanarySubdomain("84920173").is_canary);
    CHECK(spamsheriff::core::detectCanarySubdomain("12345678").is_canary);
    CHECK(spamsheriff::core::detectCanarySubdomain("99999999").is_canary);
    CHECK(spamsheriff::core::detectCanarySubdomain("20261301").is_canary);
    CHECK(spamsheriff::core::detectCanarySubdomain("20261345").is_canary);
    CHECK(spamsheriff::core::detectCanarySubdomain("20250229").is_canary);
    CHECK(spamsheriff::core::detectCanaryDomain("84920173._domainkey.sender.example", psl).is_canary);
    CHECK(spamsheriff::core::detectCanaryDomain("12345678.tracker.example", psl).is_canary);
    CHECK(spamsheriff::core::detectCanaryDomain("20261301.tracker.example", psl).is_canary);

    // user_identities matches MUST still trigger canary detection even alongside a valid YYYYMMDD label.
    const std::vector<std::string> identities = {"tenant-co@victim.example", "alice@recipient.example"};
    const auto id_match_1 = spamsheriff::core::detectCanaryDomain("tenant-co.20260707.gappssmtp.example", psl, identities);
    CHECK(id_match_1.is_canary);
    CHECK(std::find(id_match_1.reasons.begin(), id_match_1.reasons.end(), "user_identity_match") != id_match_1.reasons.end());

    const auto id_match_2 = spamsheriff::core::detectCanaryDomain("alice.20260707.sender.example", psl, identities);
    CHECK(id_match_2.is_canary);
    CHECK(std::find(id_match_2.reasons.begin(), id_match_2.reasons.end(), "user_identity_match") != id_match_2.reasons.end());
}

void testDnsAresUdpSilentNoDataTcpFallback() {
    FakeDnsServer server;
    const std::string big_dkim_txt =
        "v=DKIM1; k=rsa; p=" + std::string(392U, 'M');

    // Direct DKIM query silently dropped (NOERROR ANCOUNT=0 without TC) on UDP, full key on TCP
    const std::string direct_qname = "selector1._domainkey.silent-drop.example";
    server.addAnswer(direct_qname, 16, big_dkim_txt, 60);
    server.addUdpSilentNoData(direct_qname);

    // Split-CNAME DKIM query where hop-2 TXT target is silently dropped on UDP, full key on TCP
    const std::string cname_qname = "selector1._domainkey.m365-tenant.example";
    const std::string cname_target = "selector1-m365-tenant-example._domainkey.dkim-provider.example";
    server.addAnswer(cname_qname, 5, cname_target, 60);
    server.addAnswer(cname_target, 16, big_dkim_txt, 60);
    server.addUdpSilentNoData(cname_target);

    spamsheriff::net::NetReactor reactor;
    spamsheriff::net::DnsAresOptions opts;
    opts.servers = {"127.0.0.1:" + std::to_string(server.port())};
    opts.timeout_ms = 500;
    opts.tries = 1;
    opts.tcp_fallback = true;
    spamsheriff::net::DnsAresClient dns(reactor, opts);
    CHECK(waitFor([&]() { return dns.channelReadyForTest(); }));

    auto wait_txt = [&](const std::string& name) {
        auto promise = std::make_shared<std::promise<spamsheriff::core::DnsResponse>>();
        auto future = promise->get_future();
        dns.resolve(name, spamsheriff::core::DnsRecordType::TXT, spamsheriff::core::OpSecMode::Passive,
            [promise](spamsheriff::core::DnsResponse response) { promise->set_value(std::move(response)); });
        CHECK(future.wait_for(4s) == std::future_status::ready);
        if (future.wait_for(0s) != std::future_status::ready) {
            return spamsheriff::core::DnsResponse{};
        }
        return future.get();
    };

    const auto r1 = wait_txt(direct_qname);
    CHECK(r1.status == spamsheriff::core::DnsStatus::Ok);
    bool got_r1 = false;
    for (const auto& rec : r1.records) {
        if (rec.type == spamsheriff::core::DnsRecordType::TXT && rec.value == big_dkim_txt) {
            got_r1 = true;
        }
    }
    CHECK(got_r1);
    CHECK(server.tcpQueryCount(direct_qname + "/16") == 1);

    const auto r2 = wait_txt(cname_qname);
    CHECK(r2.status == spamsheriff::core::DnsStatus::Ok);
    bool got_r2 = false;
    for (const auto& rec : r2.records) {
        if (rec.type == spamsheriff::core::DnsRecordType::TXT && rec.value == big_dkim_txt) {
            got_r2 = true;
        }
    }
    CHECK(got_r2);
    CHECK(server.tcpQueryCount(cname_target + "/16") == 1);
}

} // namespace

int main() {
    testReactor();
    testChildProcess();
    testWhodisProcessLifecycle();
    testWhodisShutdownDuringReactorDrain();
    testCidrTrie();
    testDnsStaticsAndCanary();
    testWhodisBatchingFragmentationAndExtraction();
    testWhodisOversizePassiveAndCancel();
    testWhodisCancelAndCrashRestart();
    testWhodisCliFallback();
    testReviewRegressions();
    testWhodisNestedRdapEntities();
    testWhodisProtocolV6AndStreamingItem();
    testWhodisCliPartialFailure();
    testDnsAresOfflineServer();
    testDnsAresSplitCnameChaseAndLoop();
    testCanaryYyyymmddDateExemption();
    testDnsAresUdpSilentNoDataTcpFallback();

    if (g_failures != 0) {
        std::cerr << g_failures << " test assertion(s) failed\n";
        return 1;
    }
    std::cout << "test_net_whodis: all tests passed\n";
    return 0;
}
