#include "net/dns_ares.h"

#include "core/paths.h"
#include "core/sanitize.h"
#include "net/cidr_trie.h"
#include "net/platform_socket.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#endif

#include <ares.h>
#include <nuski/core/json.h>

#ifndef _WIN32
#include <sys/time.h>
#endif

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cctype>
#include <deque>
#include <future>
#include <limits>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>

namespace spamsheriff::net {
namespace {

using nuski::core::JsonValue;

bool initAresLibrary() {
    core::initProcessRuntime();
    static const int status = ::ares_library_init(ARES_LIB_INIT_ALL);
    return status == ARES_SUCCESS;
}

std::string_view trimView(std::string_view value) noexcept {
    while (!value.empty() && std::isspace(static_cast<unsigned char>(value.front())) != 0) {
        value.remove_prefix(1);
    }
    while (!value.empty() && std::isspace(static_cast<unsigned char>(value.back())) != 0) {
        value.remove_suffix(1);
    }
    return value;
}

std::string trimTrailingDot(std::string value) {
    while (!value.empty() && value.back() == '.') {
        value.pop_back();
    }
    return value;
}

int64_t unixNow() {
    return std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

const JsonValue::Object* objectOf(const JsonValue& value) {
    return value.getIf<JsonValue::Object>();
}

const JsonValue::Array* arrayOf(const JsonValue& value) {
    return value.getIf<JsonValue::Array>();
}

const JsonValue* memberOf(const JsonValue::Object* object, std::string_view key) {
    if (object == nullptr) {
        return nullptr;
    }
    const auto it = object->find(std::string(key));
    return it == object->end() ? nullptr : &it->second;
}

std::string stringMember(const JsonValue::Object* object, std::string_view key) {
    const JsonValue* value = memberOf(object, key);
    if (value == nullptr) {
        return {};
    }
    if (const auto* text = value->getIf<std::string>()) {
        return *text;
    }
    return {};
}

int64_t intMember(const JsonValue::Object* object, std::string_view key, int64_t fallback = 0) {
    const JsonValue* value = memberOf(object, key);
    if (value == nullptr) {
        return fallback;
    }
    if (const auto* number = value->getIf<int64_t>()) {
        return *number;
    }
    return fallback;
}

int dnsTypeToAres(core::DnsRecordType type) {
    switch (type) {
        case core::DnsRecordType::A: return ARES_REC_TYPE_A;
        case core::DnsRecordType::AAAA: return ARES_REC_TYPE_AAAA;
        case core::DnsRecordType::PTR: return ARES_REC_TYPE_PTR;
        case core::DnsRecordType::TXT: return ARES_REC_TYPE_TXT;
        case core::DnsRecordType::MX: return ARES_REC_TYPE_MX;
        case core::DnsRecordType::NS: return ARES_REC_TYPE_NS;
        case core::DnsRecordType::SOA: return ARES_REC_TYPE_SOA;
        case core::DnsRecordType::CNAME: return ARES_REC_TYPE_CNAME;
    }
    return ARES_REC_TYPE_A;
}

core::DnsRecordType aresTypeToCore(int type) {
    switch (type) {
        case ARES_REC_TYPE_A: return core::DnsRecordType::A;
        case ARES_REC_TYPE_AAAA: return core::DnsRecordType::AAAA;
        case ARES_REC_TYPE_PTR: return core::DnsRecordType::PTR;
        case ARES_REC_TYPE_TXT: return core::DnsRecordType::TXT;
        case ARES_REC_TYPE_MX: return core::DnsRecordType::MX;
        case ARES_REC_TYPE_NS: return core::DnsRecordType::NS;
        case ARES_REC_TYPE_SOA: return core::DnsRecordType::SOA;
        case ARES_REC_TYPE_CNAME: return core::DnsRecordType::CNAME;
        default: return core::DnsRecordType::A;
    }
}

int dnsTypeCode(core::DnsRecordType type) {
    return static_cast<int>(type);
}

core::DnsRecordType dnsTypeFromCode(int64_t code) {
    switch (static_cast<core::DnsRecordType>(code)) {
        case core::DnsRecordType::A: return core::DnsRecordType::A;
        case core::DnsRecordType::AAAA: return core::DnsRecordType::AAAA;
        case core::DnsRecordType::PTR: return core::DnsRecordType::PTR;
        case core::DnsRecordType::TXT: return core::DnsRecordType::TXT;
        case core::DnsRecordType::MX: return core::DnsRecordType::MX;
        case core::DnsRecordType::NS: return core::DnsRecordType::NS;
        case core::DnsRecordType::SOA: return core::DnsRecordType::SOA;
        case core::DnsRecordType::CNAME: return core::DnsRecordType::CNAME;
    }
    return core::DnsRecordType::A;
}

core::DnsStatus statusFromAres(ares_status_t status, const ares_dns_record_t* dnsrec) {
    if (dnsrec != nullptr &&
        (status == ARES_SUCCESS ||
         (status == ARES_ENODATA && ::ares_dns_record_rr_cnt(dnsrec, ARES_SECTION_ANSWER) > 0U))) {
        switch (::ares_dns_record_get_rcode(dnsrec)) {
            case ARES_RCODE_NOERROR: return core::DnsStatus::Ok;
            case ARES_RCODE_NXDOMAIN: return core::DnsStatus::NxDomain;
            case ARES_RCODE_SERVFAIL: return core::DnsStatus::ServFail;
            case ARES_RCODE_REFUSED: return core::DnsStatus::Refused;
            case ARES_RCODE_FORMERR: return core::DnsStatus::FormatError;
            default: return core::DnsStatus::Refused;
        }
    }

    switch (status) {
        case ARES_SUCCESS: return core::DnsStatus::Ok;
        case ARES_ENODATA: return core::DnsStatus::NoData;
        case ARES_ENOTFOUND: return core::DnsStatus::NxDomain;
        case ARES_ESERVFAIL: return core::DnsStatus::ServFail;
        case ARES_EREFUSED: return core::DnsStatus::Refused;
        case ARES_EFORMERR:
        case ARES_EBADQUERY:
        case ARES_EBADNAME:
        case ARES_EBADRESP: return core::DnsStatus::FormatError;
        case ARES_ETIMEOUT:
        case ARES_ECONNREFUSED:
        case ARES_ENOSERVER: return core::DnsStatus::Timeout;
        case ARES_ECANCELLED:
        case ARES_EDESTRUCTION: return core::DnsStatus::Cancelled;
        default: return core::DnsStatus::FormatError;
    }
}

core::DnsResponse parseDnsRecord(ares_status_t status, const ares_dns_record_t* dnsrec) {
    core::DnsResponse response;
    response.status = statusFromAres(status, dnsrec);
    if (status != ARES_SUCCESS) {
        response.error_message = ::ares_strerror(static_cast<int>(status));
    }

    if (dnsrec == nullptr) {
        return response;
    }

    const size_t count = ::ares_dns_record_rr_cnt(dnsrec, ARES_SECTION_ANSWER);
    for (size_t i = 0; i < count; ++i) {
        const ares_dns_rr_t* rr = ::ares_dns_record_rr_get_const(dnsrec, ARES_SECTION_ANSWER, i);
        if (rr == nullptr) {
            continue;
        }
        const int rr_type = static_cast<int>(::ares_dns_rr_get_type(rr));
        core::DnsRecord out;
        out.type = aresTypeToCore(rr_type);
        out.name = core::sanitizeUtf8(::ares_dns_rr_get_name(rr) != nullptr ? ::ares_dns_rr_get_name(rr) : "");
        out.ttl = ::ares_dns_rr_get_ttl(rr);

        bool supported = true;
        switch (rr_type) {
            case ARES_REC_TYPE_A: {
                const in_addr* addr = ::ares_dns_rr_get_addr(rr, ARES_RR_A_ADDR);
                out.value = formatIpv4Address(reinterpret_cast<const uint8_t*>(addr));
                supported = !out.value.empty();
                break;
            }
            case ARES_REC_TYPE_AAAA: {
                const ares_in6_addr* addr = ::ares_dns_rr_get_addr6(rr, ARES_RR_AAAA_ADDR);
                out.value = formatIpv6Address(reinterpret_cast<const uint8_t*>(addr));
                supported = !out.value.empty();
                break;
            }
            case ARES_REC_TYPE_PTR: {
                const char* value = ::ares_dns_rr_get_str(rr, ARES_RR_PTR_DNAME);
                out.value = core::sanitizeUtf8(value != nullptr ? value : "");
                break;
            }
            case ARES_REC_TYPE_NS: {
                const char* value = ::ares_dns_rr_get_str(rr, ARES_RR_NS_NSDNAME);
                out.value = core::sanitizeUtf8(value != nullptr ? value : "");
                break;
            }
            case ARES_REC_TYPE_CNAME: {
                const char* value = ::ares_dns_rr_get_str(rr, ARES_RR_CNAME_CNAME);
                out.value = core::sanitizeUtf8(value != nullptr ? value : "");
                break;
            }
            case ARES_REC_TYPE_MX: {
                const char* value = ::ares_dns_rr_get_str(rr, ARES_RR_MX_EXCHANGE);
                out.priority = ::ares_dns_rr_get_u16(rr, ARES_RR_MX_PREFERENCE);
                out.value = core::sanitizeUtf8(value != nullptr ? value : "");
                break;
            }
            case ARES_REC_TYPE_TXT: {
                const size_t parts = ::ares_dns_rr_get_abin_cnt(rr, ARES_RR_TXT_DATA);
                std::string joined;
                for (size_t part = 0; part < parts; ++part) {
                    size_t len = 0;
                    const unsigned char* data = ::ares_dns_rr_get_abin(rr, ARES_RR_TXT_DATA, part, &len);
                    if (data != nullptr && len > 0U) {
                        joined.append(reinterpret_cast<const char*>(data), len);
                    }
                }
                out.value = core::sanitizeUtf8(joined);
                break;
            }
            case ARES_REC_TYPE_SOA: {
                const char* mname = ::ares_dns_rr_get_str(rr, ARES_RR_SOA_MNAME);
                const char* rname = ::ares_dns_rr_get_str(rr, ARES_RR_SOA_RNAME);
                out.value = core::sanitizeUtf8(
                    std::string(mname != nullptr ? mname : "") + " " + (rname != nullptr ? rname : ""));
                break;
            }
            default:
                supported = false;
                break;
        }

        if (supported) {
            response.records.push_back(std::move(out));
        }
    }

    if (response.status == core::DnsStatus::Ok && response.records.empty()) {
        response.status = core::DnsStatus::NoData;
    }
    return response;
}

JsonValue responseToJson(const core::DnsResponse& response) {
    JsonValue::Array records;
    for (const auto& record : response.records) {
        JsonValue::Object object;
        object.emplace("type", JsonValue(static_cast<int64_t>(dnsTypeCode(record.type))));
        object.emplace("name", JsonValue(core::sanitizeUtf8(record.name)));
        object.emplace("value", JsonValue(core::sanitizeUtf8(record.value)));
        object.emplace("ttl", JsonValue(static_cast<int64_t>(record.ttl)));
        object.emplace("priority", JsonValue(static_cast<int64_t>(record.priority)));
        records.emplace_back(std::move(object));
    }
    JsonValue::Object root;
    root.emplace("status", JsonValue(static_cast<int64_t>(response.status)));
    root.emplace("records", JsonValue(std::move(records)));
    return JsonValue(std::move(root));
}

std::optional<core::DnsResponse> responseFromJson(std::string_view payload) {
    const auto parsed = JsonValue::parse(payload);
    if (!parsed.has_value()) {
        return std::nullopt;
    }
    const auto* root = objectOf(*parsed);
    if (root == nullptr) {
        return std::nullopt;
    }
    core::DnsResponse response;
    response.status = static_cast<core::DnsStatus>(intMember(root, "status", static_cast<int64_t>(core::DnsStatus::FormatError)));
    const auto* records_value = memberOf(root, "records");
    if (const auto* records = records_value != nullptr ? arrayOf(*records_value) : nullptr) {
        for (const auto& item : *records) {
            const auto* object = objectOf(item);
            if (object == nullptr) {
                continue;
            }
            core::DnsRecord record;
            record.type = dnsTypeFromCode(intMember(object, "type"));
            record.name = stringMember(object, "name");
            record.value = stringMember(object, "value");
            record.ttl = static_cast<uint32_t>(std::max<int64_t>(0, intMember(object, "ttl")));
            record.priority = static_cast<uint16_t>(std::max<int64_t>(0, intMember(object, "priority")));
            response.records.push_back(std::move(record));
        }
    }
    return response;
}

} // namespace

struct DnsAresClient::Impl : std::enable_shared_from_this<DnsAresClient::Impl> {
    static constexpr uint8_t kMaxCnameChaseDepth = 4U;

    struct Query {
        std::string key;
        std::string name;
        std::string current_name;
        core::DnsRecordType type = core::DnsRecordType::A;
        core::OpSecMode mode = core::OpSecMode::Passive;
        uint8_t cname_depth = 0;
        bool tried_tcp = false;
        std::optional<core::DnsResponse> udp_fallback_response;
        std::vector<std::string> visited_names;
        std::vector<core::DnsRecord> accumulated_cnames;
        std::vector<core::DnsCallback> callbacks;
    };

    struct QueryContext {
        std::shared_ptr<Impl> owner;
        std::string key;
    };

    struct SocketWatch {
        NetReactor::WatchId watch_id = 0;
        short events = 0;
        bool is_tcp_channel = false;
    };

    NetReactor& reactor;
    DnsAresOptions options;
    ares_channel_t* channel = nullptr;
    ares_channel_t* tcp_channel = nullptr;
    bool closing = false;
    std::atomic<bool> shutdown_started{false};
    std::atomic<bool> channel_ready{false};
    std::atomic<bool> channel_init_failed{false};
    std::atomic<size_t> active_count{0};
    std::atomic<size_t> queued_count{0};
    std::unordered_map<ares_socket_t, SocketWatch> sockets;
    std::deque<std::shared_ptr<Query>> queued;
    std::unordered_map<std::string, std::shared_ptr<Query>> requests;
    NetReactor::TimerId processing_timer = 0;

    explicit Impl(NetReactor& reactor_ref, DnsAresOptions opts)
        : reactor(reactor_ref), options(std::move(opts)) {
        options.edns_payload_size = std::max(1232, options.edns_payload_size);
        if (options.max_in_flight == 0U) {
            options.max_in_flight = 1U;
        }
        options.max_in_flight = std::min<size_t>(options.max_in_flight, 128U);
    }

    ~Impl() {
        shutdownOnReactor();
    }

    void initialize() {
        if (closing) {
            return;
        }
        if (!initAresLibrary()) {
            channel_init_failed.store(true, std::memory_order_release);
            failAllQueued("c-ares library initialization failed");
            return;
        }

        ares_options ares_opts{};
        ares_opts.flags = ARES_FLAG_EDNS | ARES_FLAG_NOSEARCH;
        if (!options.tcp_fallback) {
            ares_opts.flags |= ARES_FLAG_IGNTC;
        }
        ares_opts.timeout = options.timeout_ms;
        ares_opts.tries = options.tries;
        ares_opts.ndots = 0;
        ares_opts.ednspsz = options.edns_payload_size;
        ares_opts.sock_state_cb = &Impl::socketStateCallback;
        ares_opts.sock_state_cb_data = this;
        ares_opts.udp_max_queries = static_cast<int>(std::min<size_t>(options.max_in_flight, 128U));

        const int mask = ARES_OPT_FLAGS | ARES_OPT_TIMEOUTMS | ARES_OPT_TRIES |
                         ARES_OPT_NDOTS | ARES_OPT_SOCK_STATE_CB | ARES_OPT_EDNSPSZ |
                         ARES_OPT_UDP_MAX_QUERIES;
        ares_channel_t* created = nullptr;
        const int rc = ::ares_init_options(&created, &ares_opts, mask);
        if (rc != ARES_SUCCESS || created == nullptr) {
            channel_ready.store(false, std::memory_order_release);
            channel_init_failed.store(true, std::memory_order_release);
            failAllQueued("c-ares channel initialization failed");
            return;
        }
        channel = created;

        bool servers_ok = true;
        std::string servers_csv;
        if (!options.servers.empty()) {
            for (const auto& server : options.servers) {
                if (!servers_csv.empty()) {
                    servers_csv.push_back(',');
                }
                servers_csv += server;
            }
            servers_ok = ::ares_set_servers_ports_csv(channel, servers_csv.c_str()) == ARES_SUCCESS;
        }

        if (servers_ok && options.tcp_fallback) {
            ares_options tcp_opts{};
            tcp_opts.flags = ARES_FLAG_EDNS | ARES_FLAG_NOSEARCH | ARES_FLAG_USEVC;
            tcp_opts.timeout = options.timeout_ms;
            tcp_opts.tries = 1;
            tcp_opts.ndots = 0;
            tcp_opts.ednspsz = options.edns_payload_size;
            tcp_opts.sock_state_cb = &Impl::tcpSocketStateCallback;
            tcp_opts.sock_state_cb_data = this;

            const int tcp_mask = ARES_OPT_FLAGS | ARES_OPT_TIMEOUTMS | ARES_OPT_TRIES |
                                 ARES_OPT_NDOTS | ARES_OPT_SOCK_STATE_CB | ARES_OPT_EDNSPSZ;
            ares_channel_t* created_tcp = nullptr;
            if (::ares_init_options(&created_tcp, &tcp_opts, tcp_mask) == ARES_SUCCESS &&
                created_tcp != nullptr) {
                if (!servers_csv.empty() &&
                    ::ares_set_servers_ports_csv(created_tcp, servers_csv.c_str()) != ARES_SUCCESS) {
                    ::ares_destroy(created_tcp);
                } else {
                    tcp_channel = created_tcp;
                }
            }
        }

        channel_ready.store(servers_ok, std::memory_order_release);
        if (!servers_ok) {
            channel_init_failed.store(true, std::memory_order_release);
            failAllQueued("c-ares server configuration failed");
            return;
        }
        scheduleAresProcessing();
        pumpQueue();
    }

    void failAllQueued(const std::string& reason) {
        auto pending = std::move(queued);
        queued.clear();
        queued_count.store(0, std::memory_order_release);
        core::DnsResponse response;
        response.status = core::DnsStatus::ServFail;
        response.error_message = reason;
        for (const auto& query : pending) {
            requests.erase(query->key);
            completeQuery(query, response);
        }
    }

    void shutdownOnReactor() {
        if (shutdown_started.exchange(true, std::memory_order_acq_rel)) {
            return;
        }
        closing = true;
        if (processing_timer != 0) {
            reactor.cancelTimer(processing_timer);
            processing_timer = 0;
        }
        channel_ready.store(false, std::memory_order_release);

        auto pending = std::move(queued);
        queued.clear();
        queued_count.store(0, std::memory_order_release);
        for (const auto& query : pending) {
            requests.erase(query->key);
            completeQuery(query, cancelledResponse());
        }

        if (tcp_channel != nullptr) {
            ::ares_destroy(tcp_channel);
            tcp_channel = nullptr;
        }
        if (channel != nullptr) {
            ::ares_destroy(channel);
            channel = nullptr;
        }
        for (const auto& entry : sockets) {
            reactor.removeWatch(entry.second.watch_id);
        }
        sockets.clear();
        active_count.store(0, std::memory_order_release);
    }

    static core::DnsResponse cancelledResponse() {
        core::DnsResponse response;
        response.status = core::DnsStatus::Cancelled;
        response.error_message = "cancelled";
        return response;
    }

    static void socketStateCallback(void* data, ares_socket_t socket_fd, int readable, int writable) {
        auto* impl = static_cast<Impl*>(data);
        if (impl == nullptr) {
            return;
        }
        impl->onSocketState(socket_fd, readable != 0, writable != 0, false);
    }

    static void tcpSocketStateCallback(void* data, ares_socket_t socket_fd, int readable, int writable) {
        auto* impl = static_cast<Impl*>(data);
        if (impl == nullptr) {
            return;
        }
        impl->onSocketState(socket_fd, readable != 0, writable != 0, true);
    }

    void onSocketState(ares_socket_t socket_fd, bool readable, bool writable, bool is_tcp_channel) {
        short events = 0;
        if (readable) {
            events = static_cast<short>(events | NetReactor::kEventRead);
        }
        if (writable) {
            events = static_cast<short>(events | NetReactor::kEventWrite);
        }

        auto it = sockets.find(socket_fd);
        if (events == 0) {
            if (it != sockets.end()) {
                const NetReactor::WatchId id = it->second.watch_id;
                sockets.erase(it);
                reactor.removeWatch(id);
            }
            return;
        }

        if (it == sockets.end()) {
            std::weak_ptr<Impl> weak;
            try {
                weak = shared_from_this();
            } catch (...) {
                return;
            }
            const NetReactor::WatchId id =
                reactor.addWatch(socket_fd, events, [weak](NativeSocket fd, short revents) {
                    if (auto owner = weak.lock()) {
                        owner->processSocket(fd, revents);
                    }
                });
            SocketWatch watch;
            watch.watch_id = id;
            watch.events = events;
            watch.is_tcp_channel = is_tcp_channel;
            sockets.emplace(socket_fd, watch);
            return;
        }

        it->second.is_tcp_channel = is_tcp_channel;
        if (it->second.events != events) {
            it->second.events = events;
            reactor.updateWatch(it->second.watch_id, events);
        }
    }

    void processSocket(ares_socket_t socket_fd, short revents) {
        if (closing) {
            return;
        }
        auto it = sockets.find(socket_fd);
        if (it == sockets.end()) {
            return;
        }
        ares_channel_t* target_channel = it->second.is_tcp_channel ? tcp_channel : channel;
        if (target_channel == nullptr) {
            return;
        }
        unsigned int flags = 0;
        if ((revents & NetReactor::kEventRead) != 0) {
            flags |= ARES_FD_EVENT_READ;
        }
        if ((revents & NetReactor::kEventWrite) != 0) {
            flags |= ARES_FD_EVENT_WRITE;
        }
        ares_fd_events_t event{};
        event.fd = socket_fd;
        event.events = flags;
        (void)::ares_process_fds(target_channel, &event, 1U, ARES_PROCESS_FLAG_NONE);
        scheduleAresProcessing();
    }

    void scheduleAresProcessing() {
        if (closing || (channel == nullptr && tcp_channel == nullptr)) {
            return;
        }
        if (processing_timer != 0) {
            reactor.cancelTimer(processing_timer);
            processing_timer = 0;
        }
        if (active_count.load(std::memory_order_acquire) == 0) {
            return;
        }
        int64_t best_micros = std::numeric_limits<int64_t>::max();
        auto considerChannel = [&](ares_channel_t* ch) {
            if (ch == nullptr) {
                return;
            }
            timeval max_tv{};
            max_tv.tv_sec = 0;
            max_tv.tv_usec = 100000;
            timeval tv{};
            const timeval* selected = ::ares_timeout(ch, &max_tv, &tv);
            if (selected != nullptr) {
                const int64_t micros =
                    static_cast<int64_t>(selected->tv_sec) * 1000000LL + selected->tv_usec;
                best_micros = std::min(best_micros, micros);
            }
        };
        considerChannel(channel);
        considerChannel(tcp_channel);
        if (best_micros == std::numeric_limits<int64_t>::max()) {
            return;
        }
        const int64_t micros = std::clamp<int64_t>(best_micros, 1000, 100000);
        const auto delay = std::chrono::milliseconds((micros + 999) / 1000);
        processing_timer = reactor.callAfter(delay, [weak = weak_from_this()]() {
            auto owner = weak.lock();
            if (!owner || owner->closing) {
                return;
            }
            owner->processing_timer = 0;
            if (owner->channel != nullptr) {
                (void)::ares_process_fds(owner->channel, nullptr, 0U, ARES_PROCESS_FLAG_NONE);
            }
            if (owner->tcp_channel != nullptr) {
                (void)::ares_process_fds(owner->tcp_channel, nullptr, 0U, ARES_PROCESS_FLAG_NONE);
            }
            owner->scheduleAresProcessing();
        });
    }

    static void queryCallback(void* arg, ares_status_t status, size_t, const ares_dns_record_t* dnsrec) {
        std::unique_ptr<QueryContext> context(static_cast<QueryContext*>(arg));
        if (!context || !context->owner) {
            return;
        }
        auto owner = context->owner;
        owner->onAresComplete(context->key, status, dnsrec);
    }

    std::string cacheKey(std::string_view name, core::DnsRecordType type) const {
        return "dns:" + std::to_string(dnsTypeCode(type)) + ":" + core::toLowerAscii(trimTrailingDot(std::string(name)));
    }

    std::optional<core::DnsResponse> readCache(const std::string& key) {
        if (options.store == nullptr || !options.store->isOpen()) {
            return std::nullopt;
        }
        const auto entry = options.store->getIntelCache(key);
        if (!entry.has_value()) {
            return std::nullopt;
        }
        const int64_t now = unixNow();
        if (entry->ttl_s < 0 || entry->fetched_at + entry->ttl_s <= now) {
            return std::nullopt;
        }
        return responseFromJson(entry->payload_json);
    }

    void writeCache(const std::string& key, const core::DnsResponse& response) {
        if (options.store == nullptr || !options.store->isOpen()) {
            return;
        }
        int64_t ttl = 0;
        if (response.status == core::DnsStatus::Ok && !response.records.empty()) {
            uint32_t minimum = std::numeric_limits<uint32_t>::max();
            for (const auto& record : response.records) {
                if (record.ttl > 0U) {
                    minimum = std::min(minimum, record.ttl);
                }
            }
            ttl = minimum == std::numeric_limits<uint32_t>::max() ? 60 : static_cast<int64_t>(minimum);
            ttl = std::clamp<int64_t>(ttl, 1, 3600);
        } else if (response.status == core::DnsStatus::NxDomain || response.status == core::DnsStatus::NoData) {
            ttl = 15 * 60;
        } else if (response.status == core::DnsStatus::Timeout ||
                   response.status == core::DnsStatus::ServFail ||
                   response.status == core::DnsStatus::Refused) {
            ttl = 60;
        } else {
            return;
        }

        core::IntelCacheEntry entry;
        entry.cache_key = key;
        entry.source = "dns";
        entry.payload_json = responseToJson(response).serialize();
        entry.fetched_at = unixNow();
        entry.ttl_s = ttl;
        std::string error;
        (void)options.store->putIntelCache(entry, &error);
    }

    void deliver(core::DnsCallback cb, core::DnsResponse response) {
        if (cb) {
            cb(std::move(response));
        }
    }

    static bool isChaseableType(core::DnsRecordType type) noexcept {
        return type == core::DnsRecordType::A ||
               type == core::DnsRecordType::AAAA ||
               type == core::DnsRecordType::TXT ||
               type == core::DnsRecordType::MX;
    }

    bool suppressesCanary(const std::string& name, core::OpSecMode mode) const {
        if (mode != core::OpSecMode::Passive || options.psl == nullptr) {
            return false;
        }
        const auto check = core::detectCanaryDomain(name, *options.psl, options.user_identities);
        return check.is_canary;
    }

    bool cnameTargetLeaksIdentity(const std::string& cname_target, core::OpSecMode mode) const {
        if (mode != core::OpSecMode::Passive || options.user_identities.empty()) {
            return false;
        }
        const auto check = core::detectCanarySubdomain(cname_target, options.user_identities);
        return std::find(check.reasons.begin(), check.reasons.end(), "user_identity_match") != check.reasons.end();
    }

    void startResolve(
        std::string name,
        core::DnsRecordType type,
        core::OpSecMode mode,
        core::DnsCallback cb) {
        name = trimTrailingDot(core::toLowerAscii(core::sanitizeUtf8(trimView(name))));
        if (name.empty()) {
            core::DnsResponse response;
            response.status = core::DnsStatus::FormatError;
            response.error_message = "empty DNS name";
            deliver(std::move(cb), std::move(response));
            return;
        }

        if (suppressesCanary(name, mode)) {
            core::DnsResponse response;
            response.status = core::DnsStatus::SkippedCanaryRisk;
            response.error_message = "passive canary-risk subdomain suppressed";
            deliver(std::move(cb), std::move(response));
            return;
        }

        const std::string key = cacheKey(name, type);
        if (const auto cached = readCache(key)) {
            deliver(std::move(cb), *cached);
            return;
        }

        if (channel_init_failed.load(std::memory_order_acquire) || closing) {
            core::DnsResponse response;
            response.status = closing ? core::DnsStatus::Cancelled : core::DnsStatus::ServFail;
            response.error_message = closing ? "cancelled" : "c-ares channel unavailable";
            deliver(std::move(cb), std::move(response));
            return;
        }

        auto existing = requests.find(key);
        if (existing != requests.end()) {
            existing->second->callbacks.push_back(std::move(cb));
            return;
        }

        auto query = std::make_shared<Query>();
        query->key = key;
        query->name = name;
        query->current_name = name;
        query->type = type;
        query->mode = mode;
        query->visited_names.push_back(name);
        query->callbacks.push_back(std::move(cb));
        requests.emplace(key, query);
        queued.push_back(std::move(query));
        queued_count.store(queued.size(), std::memory_order_release);
        pumpQueue();
    }

    void pumpQueue() {
        if (closing || channel == nullptr || !channel_ready.load(std::memory_order_acquire)) {
            return;
        }
        while (!queued.empty() && active_count.load(std::memory_order_acquire) < options.max_in_flight) {
            auto query = queued.front();
            queued.pop_front();
            queued_count.store(queued.size(), std::memory_order_release);
            issueQuery(std::move(query));
        }
    }

    void issueQuery(const std::shared_ptr<Query>& query, bool use_tcp = false) {
        ares_channel_t* target_channel = use_tcp ? tcp_channel : channel;
        if (!query || closing || target_channel == nullptr) {
            return;
        }
        auto context = std::make_unique<QueryContext>();
        context->owner = shared_from_this();
        context->key = query->key;
        const ares_status_t rc = ::ares_query_dnsrec(
            target_channel,
            query->current_name.c_str(),
            ARES_CLASS_IN,
            static_cast<ares_dns_rec_type_t>(dnsTypeToAres(query->type)),
            &Impl::queryCallback,
            context.get(),
            nullptr);
        if (rc == ARES_EFORMERR) {
            requests.erase(query->key);
            core::DnsResponse response;
            response.status = statusFromAres(rc, nullptr);
            response.error_message = ::ares_strerror(static_cast<int>(rc));
            completeQuery(query, std::move(response));
            return;
        }
        // c-ares 1.34 documents that submission errors other than API misuse
        // are also delivered through the completion callback.
        (void)context.release();
        active_count.fetch_add(1, std::memory_order_acq_rel);
        scheduleAresProcessing();
    }

    void onAresComplete(const std::string& key, ares_status_t status, const ares_dns_record_t* dnsrec) {
        active_count.store(active_count.load(std::memory_order_acquire) > 0U ?
            active_count.load(std::memory_order_acquire) - 1U : 0U,
            std::memory_order_release);
        auto it = requests.find(key);
        if (it == requests.end()) {
            pumpQueue();
            return;
        }
        auto query = it->second;
        core::DnsResponse response = parseDnsRecord(status, dnsrec);

        if (!closing && channel != nullptr &&
            isChaseableType(query->type) &&
            response.status == core::DnsStatus::Ok) {
            bool has_requested_type = false;
            std::vector<std::string> step_targets;
            for (const auto& record : response.records) {
                if (record.type == query->type) {
                    has_requested_type = true;
                    break;
                }
                if (record.type == core::DnsRecordType::CNAME && !record.value.empty()) {
                    const std::string target = trimTrailingDot(
                        core::toLowerAscii(core::sanitizeUtf8(trimView(record.value))));
                    if (!target.empty()) {
                        step_targets.push_back(target);
                    }
                }
            }

            if (!has_requested_type && !step_targets.empty() && query->cname_depth < kMaxCnameChaseDepth) {
                const std::string& next_target = step_targets.back();
                const bool already_visited =
                    std::find(query->visited_names.begin(), query->visited_names.end(), next_target) !=
                    query->visited_names.end();
                if (!already_visited) {
                    if (cnameTargetLeaksIdentity(next_target, query->mode)) {
                        requests.erase(it);
                        core::DnsResponse blocked;
                        blocked.status = core::DnsStatus::SkippedCanaryRisk;
                        blocked.error_message = "passive canary-risk CNAME target suppressed";
                        completeQuery(query, std::move(blocked));
                        return;
                    }
                    for (const auto& record : response.records) {
                        if (record.type == core::DnsRecordType::CNAME) {
                            query->accumulated_cnames.push_back(record);
                        }
                    }
                    for (const auto& target : step_targets) {
                        if (std::find(query->visited_names.begin(), query->visited_names.end(), target) ==
                            query->visited_names.end()) {
                            query->visited_names.push_back(target);
                        }
                    }
                    query->current_name = next_target;
                    ++query->cname_depth;
                    queued.push_front(query);
                    queued_count.store(queued.size(), std::memory_order_release);
                    pumpQueue();
                    return;
                }
            }
        }

        // Middlebox / stub-resolver TCP retry: some firewalls and local resolvers drop large
        // (>512-byte) 2048-bit DKIM TXT responses over UDP as empty NOERROR without TC=1.
        // Retry once over TCP (ARES_FLAG_USEVC) before accepting NoData on DKIM or CNAME-chased TXT.
        if (!closing && tcp_channel != nullptr && options.tcp_fallback &&
            query->type == core::DnsRecordType::TXT && !query->tried_tcp &&
            response.status == core::DnsStatus::NoData &&
            (!query->accumulated_cnames.empty() ||
             query->current_name.find("._domainkey.") != std::string::npos)) {
            query->tried_tcp = true;
            query->udp_fallback_response = std::move(response);
            issueQuery(query, /*use_tcp=*/true);
            return;
        }

        if (query->tried_tcp && query->udp_fallback_response.has_value() &&
            !(response.status == core::DnsStatus::Ok && !response.records.empty())) {
            response = std::move(*query->udp_fallback_response);
            query->udp_fallback_response.reset();
        }

        if (!query->accumulated_cnames.empty() && response.status == core::DnsStatus::Ok) {
            std::vector<core::DnsRecord> merged;
            merged.reserve(query->accumulated_cnames.size() + response.records.size());
            merged.insert(merged.end(), query->accumulated_cnames.begin(), query->accumulated_cnames.end());
            merged.insert(merged.end(), response.records.begin(), response.records.end());
            response.records = std::move(merged);
        }

        requests.erase(it);
        completeQuery(query, std::move(response));
    }

    void completeQuery(const std::shared_ptr<Query>& query, core::DnsResponse response) {
        if (!query) {
            return;
        }
        if (response.status != core::DnsStatus::Cancelled) {
            writeCache(query->key, response);
        }
        pumpQueue();
        for (auto& cb : query->callbacks) {
            if (cb) {
                cb(response);
            }
        }
    }

    void cancelAllOnReactor() {
        auto pending = std::move(queued);
        queued.clear();
        queued_count.store(0, std::memory_order_release);
        for (const auto& query : pending) {
            requests.erase(query->key);
            completeQuery(query, cancelledResponse());
        }
        if (tcp_channel != nullptr) {
            ::ares_cancel(tcp_channel);
        }
        if (channel != nullptr) {
            ::ares_cancel(channel);
        }
    }
};

DnsAresClient::DnsAresClient(NetReactor& reactor, DnsAresOptions options)
    : impl_(std::make_shared<Impl>(reactor, std::move(options))) {
    auto impl = impl_;
    impl_->reactor.post([impl]() { impl->initialize(); });
}

DnsAresClient::~DnsAresClient() {
    auto impl = impl_;
    if (!impl) {
        return;
    }
    if (impl->reactor.isReactorThread() || !impl->reactor.isRunning()) {
        impl->shutdownOnReactor();
        return;
    }
    auto done = std::make_shared<std::promise<void>>();
    std::future<void> future = done->get_future();
    impl->reactor.post([impl, done]() {
        impl->shutdownOnReactor();
        done->set_value();
    });
    future.wait();
}

void DnsAresClient::resolve(
    std::string name,
    core::DnsRecordType type,
    core::OpSecMode mode,
    core::DnsCallback cb) {
    auto impl = impl_;
    impl->reactor.post([impl, name = std::move(name), type, mode, cb = std::move(cb)]() mutable {
        impl->startResolve(std::move(name), type, mode, std::move(cb));
    });
}

void DnsAresClient::queryDnsbl(
    std::string provider,
    std::string target,
    core::OpSecMode mode,
    core::DnsblCallback cb) {
    auto impl = impl_;
    impl->reactor.post([impl, provider = std::move(provider), target = std::move(target), mode, cb = std::move(cb)]() mutable {
        core::DnsblResult result;
        result.provider = provider;
        result.query_target = target;

        const std::string clean_target = trimTrailingDot(core::toLowerAscii(core::sanitizeUtf8(trimView(target))));
        std::vector<uint8_t> ip_bytes;
        if (mode == core::OpSecMode::Passive && impl->options.psl != nullptr &&
            !CidrTrie::parseIp(clean_target, ip_bytes, nullptr)) {
            const auto canary = core::detectCanaryDomain(clean_target, *impl->options.psl, impl->options.user_identities);
            if (canary.is_canary) {
                result.status = core::DnsblStatus::Error;
                result.txt_reason = "passive canary-risk subdomain suppressed";
                if (cb) {
                    cb(std::move(result));
                }
                return;
            }
        }

        const std::string query = buildDnsblQueryName(provider, clean_target);
        impl->startResolve(query, core::DnsRecordType::A, mode,
            [provider, target = std::move(target), cb = std::move(cb)](core::DnsResponse response) mutable {
                core::DnsblResult out;
                out.provider = provider;
                out.query_target = target;
                if (response.status == core::DnsStatus::Ok) {
                    for (const auto& record : response.records) {
                        if (record.type == core::DnsRecordType::A) {
                            out.return_codes.push_back(record.value);
                        }
                    }
                    out.status = classifyDnsblAnswers(provider, out.return_codes);
                } else if (response.status == core::DnsStatus::NxDomain || response.status == core::DnsStatus::NoData) {
                    out.status = core::DnsblStatus::NotListed;
                } else if (response.status == core::DnsStatus::Timeout) {
                    out.status = core::DnsblStatus::Timeout;
                } else {
                    out.status = core::DnsblStatus::Error;
                    out.txt_reason = response.error_message;
                }
                if (cb) {
                    cb(std::move(out));
                }
            });
    });
}

void DnsAresClient::cancelAll() {
    auto impl = impl_;
    impl->reactor.post([impl]() { impl->cancelAllOnReactor(); });
}

void DnsAresClient::queryBgpAsn(
    std::string ip,
    core::OpSecMode mode,
    std::function<void(std::optional<uint32_t>, core::DnsResponse)> cb) {
    auto impl = impl_;
    impl->reactor.post([impl, ip = std::move(ip), mode, cb = std::move(cb)]() mutable {
        const std::string query = buildCymruQueryName(ip);
        impl->startResolve(query, core::DnsRecordType::TXT, mode,
            [cb = std::move(cb)](core::DnsResponse response) mutable {
                std::optional<uint32_t> asn;
                for (const auto& record : response.records) {
                    if (record.type == core::DnsRecordType::TXT) {
                        asn = parseCymruAsnTxt(record.value);
                        if (asn.has_value()) {
                            break;
                        }
                    }
                }
                if (cb) {
                    cb(asn, std::move(response));
                }
            });
    });
}

core::DnsblStatus DnsAresClient::classifyDnsblAnswers(
    std::string_view provider,
    const std::vector<std::string>& ipv4_answers) {
    const std::string provider_lower = core::toLowerAscii(provider);
    const bool spamhaus = provider_lower.find("spamhaus") != std::string::npos;
    const bool uribl = provider_lower.find("uribl") != std::string::npos;
    bool listed = false;

    for (const auto& answer : ipv4_answers) {
        uint8_t octets[4] = {};
        if (!parseIpv4Address(answer, octets)) {
            continue;
        }
        if (spamhaus && octets[0] == 127U && octets[1] == 255U && octets[2] == 255U) {
            return core::DnsblStatus::RefusedError;
        }
        if (uribl && octets[0] == 127U && octets[1] == 0U && octets[2] == 0U && octets[3] == 1U) {
            return core::DnsblStatus::RefusedError;
        }
        if (octets[0] == 127U) {
            if (spamhaus) {
                if (octets[1] == 0U && octets[2] == 0U && octets[3] >= 2U && octets[3] <= 11U) {
                    listed = true;
                }
            } else if (uribl) {
                if (octets[1] == 0U && octets[2] == 0U && octets[3] >= 2U && octets[3] <= 14U) {
                    listed = true;
                }
            } else {
                listed = true;
            }
        }
    }
    return listed ? core::DnsblStatus::Listed : core::DnsblStatus::NotListed;
}

std::optional<uint32_t> DnsAresClient::parseCymruAsnTxt(std::string_view txt) noexcept {
    std::string_view first = trimView(txt);
    const size_t pipe = first.find('|');
    if (pipe != std::string_view::npos) {
        first = trimView(first.substr(0, pipe));
    } else {
        const size_t space = first.find_first_of(" \t");
        if (space != std::string_view::npos) {
            first = trimView(first.substr(0, space));
        }
    }
    if (first.size() >= 2U && (first[0] == 'A' || first[0] == 'a') && (first[1] == 'S' || first[1] == 's')) {
        first.remove_prefix(2U);
    }
    if (first.empty() || !std::all_of(first.begin(), first.end(), [](unsigned char c) {
            return std::isdigit(c) != 0;
        })) {
        return std::nullopt;
    }
    uint64_t value = 0;
    for (const char c : first) {
        value = value * 10U + static_cast<uint64_t>(c - '0');
        if (value > std::numeric_limits<uint32_t>::max()) {
            return std::nullopt;
        }
    }
    return static_cast<uint32_t>(value);
}

bool DnsAresClient::isNullMx(const core::DnsResponse& response) {
    if (response.status != core::DnsStatus::Ok) {
        return false;
    }
    size_t mx_count = 0;
    bool null_mx = false;
    for (const auto& record : response.records) {
        if (record.type != core::DnsRecordType::MX) {
            continue;
        }
        ++mx_count;
        const std::string exchange = trimTrailingDot(core::toLowerAscii(trimView(record.value)));
        null_mx = record.priority == 0U && (exchange.empty() || exchange == ".");
    }
    return mx_count == 1U && null_mx;
}

std::string DnsAresClient::reverseIpv4ForDns(std::string_view ipv4) {
    uint8_t octets[4] = {};
    if (!parseIpv4Address(ipv4, octets)) {
        return {};
    }
    return std::to_string(octets[3]) + "." + std::to_string(octets[2]) + "." +
           std::to_string(octets[1]) + "." + std::to_string(octets[0]);
}

std::string DnsAresClient::reverseIpv6ForDns(std::string_view ipv6) {
    uint8_t addr[16]{};
    if (!parseIpv6Address(ipv6, addr)) {
        return {};
    }
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(64U);
    for (int byte = 15; byte >= 0; --byte) {
        const uint8_t value = addr[byte];
        if (!out.empty()) {
            out.push_back('.');
        }
        out.push_back(kHex[value & 0x0FU]);
        out.push_back('.');
        out.push_back(kHex[(value >> 4U) & 0x0FU]);
    }
    return out;
}

std::string DnsAresClient::buildDnsblQueryName(std::string_view provider, std::string_view target) {
    std::string clean_provider = trimTrailingDot(core::toLowerAscii(core::sanitizeUtf8(trimView(provider))));
    std::string clean_target = trimTrailingDot(core::toLowerAscii(core::sanitizeUtf8(trimView(target))));
    if (clean_provider.empty() || clean_target.empty()) {
        return {};
    }
    std::string reversed = reverseIpv4ForDns(clean_target);
    if (reversed.empty()) {
        reversed = reverseIpv6ForDns(clean_target);
    }
    if (!reversed.empty()) {
        return reversed + "." + clean_provider;
    }
    return clean_target + "." + clean_provider;
}

std::string DnsAresClient::buildCymruQueryName(std::string_view ip) {
    const std::string clean_ip = trimTrailingDot(core::toLowerAscii(core::sanitizeUtf8(trimView(ip))));
    if (const std::string reversed = reverseIpv4ForDns(clean_ip); !reversed.empty()) {
        return reversed + ".origin.asn.cymru.com";
    }
    if (const std::string reversed = reverseIpv6ForDns(clean_ip); !reversed.empty()) {
        return reversed + ".origin6.asn.cymru.com";
    }
    return {};
}

size_t DnsAresClient::inFlightCountForTest() const noexcept {
    return impl_ ? impl_->active_count.load(std::memory_order_acquire) : 0U;
}

size_t DnsAresClient::queuedCountForTest() const noexcept {
    return impl_ ? impl_->queued_count.load(std::memory_order_acquire) : 0U;
}

int DnsAresClient::ednsPayloadSizeForTest() const noexcept {
    return impl_ ? impl_->options.edns_payload_size : 0;
}

bool DnsAresClient::tcpFallbackEnabledForTest() const noexcept {
    return impl_ ? impl_->options.tcp_fallback : false;
}

bool DnsAresClient::noSearchEnabledForTest() const noexcept {
    return true;
}

bool DnsAresClient::channelReadyForTest() const noexcept {
    return impl_ && impl_->channel_ready.load(std::memory_order_acquire);
}

} // namespace spamsheriff::net
