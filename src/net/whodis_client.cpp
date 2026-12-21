#include "net/whodis_client.h"

#include "core/paths.h"
#include "core/sanitize.h"
#include "net/child_process.h"

#include <nuski/core/json.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cctype>
#include <condition_variable>
#include <deque>
#include <future>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace spamsheriff::net {
namespace {

using nuski::core::JsonValue;

std::string_view trimView(std::string_view value) noexcept {
    while (!value.empty() && std::isspace(static_cast<unsigned char>(value.front())) != 0) {
        value.remove_prefix(1);
    }
    while (!value.empty() && std::isspace(static_cast<unsigned char>(value.back())) != 0) {
        value.remove_suffix(1);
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

const JsonValue::Object* objectMember(const JsonValue::Object* object, std::string_view key) {
    const JsonValue* value = memberOf(object, key);
    return value != nullptr ? objectOf(*value) : nullptr;
}

const JsonValue::Array* arrayMember(const JsonValue::Object* object, std::string_view key) {
    const JsonValue* value = memberOf(object, key);
    return value != nullptr ? arrayOf(*value) : nullptr;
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

std::vector<std::string> stringArrayMember(const JsonValue::Object* object, std::string_view key) {
    std::vector<std::string> out;
    const auto* array = arrayMember(object, key);
    if (array == nullptr) {
        return out;
    }
    for (const auto& item : *array) {
        if (const auto* text = item.getIf<std::string>()) {
            out.push_back(core::sanitizeUtf8(*text));
        }
    }
    return out;
}

std::string jsonIdToString(const JsonValue* value) {
    if (value == nullptr) {
        return {};
    }
    if (const auto* text = value->getIf<std::string>()) {
        return *text;
    }
    if (const auto* number = value->getIf<int64_t>()) {
        return std::to_string(*number);
    }
    return {};
}

void pushUnique(std::vector<std::string>& values, const std::string& candidate) {
    const std::string clean = core::sanitizeUtf8(trimView(candidate));
    if (clean.empty()) {
        return;
    }
    if (std::find(values.begin(), values.end(), clean) == values.end()) {
        values.push_back(clean);
    }
}

bool looksLikeEmail(std::string_view value) {
    const size_t at = value.find('@');
    return at != std::string_view::npos && at > 0U && at + 3U < value.size() &&
           value.find('.', at) != std::string_view::npos;
}

bool isAbuseEmailLocalPart(std::string_view mail) {
    const std::size_t at = mail.find('@');
    if (at == std::string_view::npos || at == 0U) {
        return false;
    }
    const std::string lp = core::toLowerAscii(mail.substr(0, at));
    return lp == "abuse" || lp == "security" || lp == "cert" ||
           lp == "soc" || lp == "noc" || lp == "trust" ||
           lp == "spam" || lp == "compliance" || lp == "fraud" ||
           lp == "domainabuse" || lp == "registrar-abuse" ||
           lp == "trust-and-safety" ||
           lp.rfind("abuse-", 0) == 0U ||
           lp.rfind("abuse.", 0) == 0U ||
           lp.rfind("abuse_", 0) == 0U;
}

// Parses raw RFC 7483 RDAP JSON (including nested entities[].entities[] and vcardArray)
// so schema-v5 flattened outputs still recover every authoritative RIR/registrar abuse email.
void extractRawRdapEntities(const std::string& content, core::WhodisResult& out) {
    const std::string_view trimmed = trimView(content);
    if (trimmed.empty() || trimmed.front() != '{') {
        return;
    }
    const auto parsed = JsonValue::parse(trimmed);
    if (!parsed.has_value()) {
        return;
    }
    const auto* root = objectOf(*parsed);
    if (root == nullptr) {
        return;
    }
    const auto* top_entities = arrayMember(root, "entities");
    if (top_entities == nullptr) {
        return;
    }

    constexpr std::size_t kMaxRdapDepth = 8U;
    std::vector<std::string> operator_abuse_emails;

    auto walk = [&](auto&& self, const JsonValue::Array& entities, std::size_t depth) -> void {
        if (depth > kMaxRdapDepth) {
            return;
        }
        for (const auto& ev : entities) {
            const auto* eo = objectOf(ev);
            if (eo == nullptr) {
                continue;
            }
            core::WhodisEntity entity;
            entity.handle = stringMember(eo, "handle");
            entity.roles = stringArrayMember(eo, "roles");

            // RFC 7483 jCard: ["vcard", [ ["version", {}, "text", "4.0"], ["fn", {}, "text", "..."], ["email", {}, "text", "..."] ]]
            if (const auto* vcard = arrayMember(eo, "vcardArray");
                vcard != nullptr && vcard->size() >= 2U) {
                if (const auto* props = (*vcard)[1].getIf<JsonValue::Array>(); props != nullptr) {
                    for (const auto& prop_val : *props) {
                        const auto* prop = prop_val.getIf<JsonValue::Array>();
                        if (prop == nullptr || prop->size() < 4U) {
                            continue;
                        }
                        const auto* pname = (*prop)[0].getIf<std::string>();
                        const auto* pval = (*prop)[3].getIf<std::string>();
                        if (pname == nullptr || pval == nullptr || pval->empty()) {
                            continue;
                        }
                        const std::string pn_low = core::toLowerAscii(*pname);
                        if (pn_low == "fn" && entity.name.empty()) {
                            entity.name = *pval;
                        } else if (pn_low == "email" && looksLikeEmail(*pval)) {
                            pushUnique(entity.emails, *pval);
                        }
                    }
                }
            }

            bool abuse_role = false;
            bool operator_contact_role = false;
            for (const auto& role : entity.roles) {
                const std::string rl = core::toLowerAscii(role);
                if (rl == "abuse" || rl.find("abuse") != std::string::npos) {
                    abuse_role = true;
                }
                if (rl == "registrar" || rl == "noc" || rl == "technical" ||
                    rl == "sponsor" || rl == "network") {
                    operator_contact_role = true;
                }
            }

            if (abuse_role && !entity.emails.empty()) {
                for (const auto& mail : entity.emails) {
                    pushUnique(out.abuse_emails, mail);
                }
                out.entities.push_back(entity);
            } else if (operator_contact_role && !entity.emails.empty()) {
                bool added_any = false;
                for (const auto& mail : entity.emails) {
                    if (isAbuseEmailLocalPart(mail)) {
                        pushUnique(operator_abuse_emails, mail);
                        added_any = true;
                    }
                }
                if (added_any) {
                    out.entities.push_back(entity);
                }
            }

            if (const auto* nested = arrayMember(eo, "entities")) {
                self(self, *nested, depth + 1U);
            }
        }
    };

    walk(walk, *top_entities, 0U);
    for (const auto& mail : operator_abuse_emails) {
        pushUnique(out.abuse_emails, mail);
    }
}

void extractAbuseFallbacks(const std::string& content, std::vector<std::string>& abuse_emails) {
    static constexpr std::string_view kLabels[] = {
        "orgabuseemail",
        "abuse-mailbox",
        "registrar abuse contact email",
    };
    const std::string lower = core::toLowerAscii(content);
    size_t line_start = 0;
    while (line_start <= content.size()) {
        const size_t line_end = content.find('\n', line_start);
        const size_t end = line_end == std::string::npos ? content.size() : line_end;
        const std::string_view line(content.data() + line_start, end - line_start);
        const std::string lower_line = core::toLowerAscii(trimView(line));
        for (const std::string_view label : kLabels) {
            const size_t pos = lower_line.find(label);
            if (pos == std::string::npos) {
                continue;
            }
            std::string_view tail = line.substr(std::min(line.size(), pos + label.size()));
            tail = trimView(tail);
            if (!tail.empty() && (tail.front() == ':' || tail.front() == '=')) {
                tail.remove_prefix(1);
            }
            tail = trimView(tail);
            size_t finish = 0;
            while (finish < tail.size() &&
                   (std::isalnum(static_cast<unsigned char>(tail[finish])) != 0 ||
                    tail[finish] == '@' || tail[finish] == '.' || tail[finish] == '-' ||
                    tail[finish] == '_' || tail[finish] == '+')) {
                ++finish;
            }
            const std::string candidate(tail.substr(0, finish));
            if (looksLikeEmail(candidate)) {
                pushUnique(abuse_emails, candidate);
            }
        }
        if (line_end == std::string::npos) {
            break;
        }
        line_start = line_end + 1U;
    }
}

uint32_t parseAsn(std::string value) {
    value = core::toLowerAscii(trimView(value));
    if (value.rfind("as", 0) == 0) {
        value.erase(0, 2);
    }
    if (value.empty() || !std::all_of(value.begin(), value.end(), [](unsigned char c) {
            return std::isdigit(c) != 0;
        })) {
        return 0;
    }
    try {
        return static_cast<uint32_t>(std::stoul(value));
    } catch (...) {
        return 0;
    }
}

std::string normalizedOperation(std::string operation) {
    operation = core::toLowerAscii(trimView(operation));
    if (operation == "dns.inventory") {
        return "dns_inventory";
    }
    return operation;
}

bool passiveOperationAllowed(std::string_view operation) {
    const std::string op = normalizedOperation(std::string(operation));
    return op == "registration" || op == "dns_inventory";
}

void appendTail(std::string& tail, std::string_view bytes) {
    constexpr size_t limit = 64U * 1024U;
    tail.append(bytes);
    if (tail.size() > limit) {
        tail.erase(0, tail.size() - limit);
    }
}

} // namespace

struct WhodisClient::Impl : std::enable_shared_from_this<WhodisClient::Impl> {
    struct UserRun {
        uint64_t handle = 0;
        uint64_t generation = 0;
        std::string operation;
        core::OpSecMode mode = core::OpSecMode::Passive;
        core::WhodisBatchCallback callback;
        std::vector<core::WhodisResult> results;
        std::vector<bool> terminal;
        size_t remaining_targets = 0;
        bool callback_done = false;
    };

    struct Chunk {
        uint64_t id = 0;
        uint64_t run_handle = 0;
        uint64_t generation = 0;
        std::vector<std::pair<size_t, std::string>> targets;
        std::string rpc_id;
        bool active = false;
        bool cli = false;
        bool terminal = false;
    };

    enum class Event { Stdout, Stderr, Exit };

    // Bound pending posts per child. Only pipe workers wait for space. Closing
    // the gate also fences the last post before the reactor can be destroyed.
    struct Delivery {
        std::mutex mutex;
        std::condition_variable space;
        size_t pending = 0;
        bool closed = false;
    };

    struct Process {
        ChildProcess child;
        std::shared_ptr<Delivery> delivery = std::make_shared<Delivery>();

        ~Process() {
            {
                std::lock_guard lock(delivery->mutex);
                delivery->closed = true;
            }
            delivery->space.notify_all();
            child.cancelAsync();
        }
    };

    struct CliJob {
        Process process;
        std::string output;
        std::string error_output;
    };

    NetReactor& reactor;
    WhodisClientOptions options;

    std::atomic<int> state{static_cast<int>(WhodisTransportState::Starting)};
    std::atomic<bool> available{false};
    std::atomic<size_t> active_count{0};
    std::atomic<size_t> queued_count{0};
    std::atomic<uint32_t> restart_count{0};
    std::atomic<uint32_t> engine_spawn_count{0};
    std::atomic<uint32_t> cli_spawn_count{0};
    std::atomic<uint64_t> generation{1};
    std::atomic<uint64_t> next_handle{1};
    std::atomic<bool> shutdown_started{false};

    bool closing = false;
    bool handling_engine_failure = false;
    uint64_t next_chunk_id = 1;
    uint64_t next_rpc_seq = 1;

    std::unique_ptr<Process> engine;
    NetReactor::TimerId hello_timer = 0;
    std::string stdout_buffer;
    std::string stderr_tail;
    std::set<std::string> pending_rpcs;
    std::unordered_map<std::string, uint64_t> rpc_to_chunk;

    std::unordered_map<uint64_t, std::shared_ptr<UserRun>> runs;
    std::unordered_map<uint64_t, std::shared_ptr<Chunk>> chunks;
    std::deque<std::shared_ptr<Chunk>> queued_chunks;
    std::unordered_map<uint64_t, std::shared_ptr<CliJob>> cli_jobs;

    explicit Impl(NetReactor& reactor_ref, WhodisClientOptions opts)
        : reactor(reactor_ref), options(std::move(opts)) {
        core::initProcessRuntime();
        if (options.max_frame_bytes == 0U) {
            options.max_frame_bytes = 16U * 1024U * 1024U;
        }
        options.max_batch_targets = std::clamp<size_t>(options.max_batch_targets, 1U, 64U);
        options.max_concurrent_runs = std::clamp<size_t>(options.max_concurrent_runs, 1U, 4U);
        if (options.engine_path.empty()) {
            if (const auto resolved = core::resolveWhodisEnginePath()) {
                options.engine_path = *resolved;
            }
        }
    }

    ~Impl() {
        shutdownOnReactor();
    }

    [[nodiscard]] WhodisTransportState transportState() const noexcept {
        return static_cast<WhodisTransportState>(state.load(std::memory_order_acquire));
    }

    void setState(WhodisTransportState next) {
        state.store(static_cast<int>(next), std::memory_order_release);
    }

    void initialize() {
        if (!options.auto_start) {
            return;
        }
        startEngineOrFallback();
    }

    void startEngineOrFallback() {
        if (closing) {
            return;
        }
        if (!options.engine_path.empty()) {
            spawnEngine();
            return;
        }
        enterCliFallback("whodis-gui-engine is not available");
    }

    std::weak_ptr<Impl> weakSelf() {
        return std::weak_ptr<Impl>(shared_from_this());
    }

    bool launch(Process& process, const ChildProcessOptions& opts, uint64_t chunk_id, std::string& error) {
        const auto post = [weak = weakSelf(), gate = process.delivery, gen = generation.load(), chunk_id,
                           target = &reactor](Event type, std::string_view data, int code = 0) {
            std::unique_lock lock(gate->mutex);
            gate->space.wait(lock, [&] { return gate->closed || gate->pending < 32U; });
            if (gate->closed) {
                return;
            }
            ++gate->pending;
            target->post([weak, gate, gen, chunk_id, type, bytes = std::string(data), code] {
                {
                    std::lock_guard guard(gate->mutex);
                    --gate->pending;
                    if (gate->closed) {
                        return;
                    }
                }
                gate->space.notify_one();
                auto self = weak.lock();
                if (!self || self->closing || self->generation.load() != gen) {
                    return;
                }
                if (chunk_id != 0) {
                    self->onCliEvent(chunk_id, type, bytes, code);
                } else if (type == Event::Stdout) {
                    self->onEngineOutput(bytes, gen);
                } else if (type == Event::Stderr) {
                    appendTail(self->stderr_tail, bytes);
                } else {
                    self->handleEngineFailure("whodis engine exited");
                }
            });
        };
        return process.child.start(opts,
            [post](std::string_view bytes) { post(Event::Stdout, bytes); },
            [post](std::string_view bytes) { post(Event::Stderr, bytes); },
            [post](int code) { post(Event::Exit, {}, code); }, &error);
    }

    void closeEngine() {
        if (hello_timer != 0) {
            reactor.cancelTimer(std::exchange(hello_timer, 0));
        }
        engine.reset();
        stdout_buffer.clear();
        pending_rpcs.clear();
        rpc_to_chunk.clear();
    }

    void spawnEngine() {
        if (closing) {
            return;
        }
        ChildProcessOptions opts;
        opts.executable = options.engine_path;
        opts.args = options.engine_prefix_args;
        opts.terminate_on_stdout_close = true;
        opts.search_path = !opts.executable.has_parent_path();
        engine = std::make_unique<Process>();
        engine_spawn_count.fetch_add(1, std::memory_order_relaxed);
        std::string error;
        if (!launch(*engine, opts, 0, error)) {
            handleEngineFailure("failed to spawn whodis-gui-engine: " + error);
            return;
        }
        setState(WhodisTransportState::EngineHandshaking);
        available.store(false, std::memory_order_release);
        scheduleHelloTimeout(generation.load());
        sendRpc(allocRpcId("hello"), "hello", JsonValue(JsonValue::Object{}));
    }

    std::string allocRpcId(std::string_view kind) {
        return "g" + std::to_string(generation.load(std::memory_order_acquire)) + "-" +
               std::string(kind) + "-" + std::to_string(next_rpc_seq++);
    }

    void scheduleHelloTimeout(uint64_t gen) {
        std::weak_ptr<Impl> weak = weakSelf();
        hello_timer = reactor.callAfter(options.hello_timeout, [weak, gen]() {
            if (auto self = weak.lock()) {
                if (!self->closing && self->generation.load() == gen &&
                    self->transportState() == WhodisTransportState::EngineHandshaking) {
                    self->hello_timer = 0;
                    self->handleEngineFailure("timed out waiting for whodis protocol v5/v6 hello");
                }
            }
        });
    }

    void sendRpc(const std::string& id, std::string_view method, const JsonValue& params) {
        JsonValue::Object root;
        root.emplace("jsonrpc", JsonValue("2.0"));
        root.emplace("id", JsonValue(core::sanitizeUtf8(id)));
        root.emplace("method", JsonValue(std::string(method)));
        root.emplace("params", params);
        if (method != "cancel") {
            pending_rpcs.insert(id);
        }
        std::string frame;
        try {
            frame = JsonValue(std::move(root)).serialize();
        } catch (...) {
            handleEngineFailure("failed to serialize whodis request");
            return;
        }
        frame.push_back('\n');
        if (!engine || !engine->child.writeStdin(frame)) {
            handleEngineFailure("whodis input closed or full");
        }
    }

    void onEngineOutput(std::string_view bytes, uint64_t gen) {
        while (!bytes.empty()) {
            const size_t newline = bytes.find('\n');
            stdout_buffer.append(bytes.substr(0, newline));
            const bool cr = !stdout_buffer.empty() && stdout_buffer.back() == '\r';
            if (stdout_buffer.size() - (cr ? 1U : 0U) > options.max_frame_bytes) {
                handleEngineFailure("oversized NDJSON frame from whodis engine");
                return;
            }
            if (newline == std::string_view::npos) {
                return;
            }
            bytes.remove_prefix(newline + 1U);
            if (cr) {
                stdout_buffer.pop_back();
            }
            if (!stdout_buffer.empty()) {
                const std::string frame = std::exchange(stdout_buffer, {});
                handleEngineFrame(frame);
                if (closing || generation.load() != gen) {
                    return;
                }
            }
        }
    }

    void handleEngineFrame(const std::string& frame) {
        const auto parsed = JsonValue::parse(frame);
        if (!parsed.has_value()) {
            handleEngineFailure("invalid JSON frame from whodis engine");
            return;
        }
        const auto* root = objectOf(*parsed);
        if (root == nullptr) {
            handleEngineFailure("non-object JSON frame from whodis engine");
            return;
        }

        const std::string method = stringMember(root, "method");
        if (method == "progress" || method == "item") {
            return;
        }
        const std::string id = jsonIdToString(memberOf(root, "id"));
        if (id.empty() || pending_rpcs.find(id) == pending_rpcs.end()) {
            return; // stale response from an older generation or unsolicited frame
        }
        pending_rpcs.erase(id);

        const JsonValue* error_value = memberOf(root, "error");
        const JsonValue* result_value = memberOf(root, "result");
        if (id.find("-hello-") != std::string::npos) {
            const auto* result = result_value != nullptr ? objectOf(*result_value) : nullptr;
            const int64_t protocol_version = result != nullptr ? intMember(result, "protocol_version", -1) : -1;
            if (error_value != nullptr || result == nullptr ||
                (protocol_version != 5 && protocol_version != 6)) {
                handleEngineFailure("whodis hello did not confirm protocol_version 5 or 6");
                return;
            }
            reactor.cancelTimer(std::exchange(hello_timer, 0));
            setState(WhodisTransportState::EngineReady);
            available.store(true, std::memory_order_release);
            pumpQueue();
            return;
        }

        auto rpc_it = rpc_to_chunk.find(id);
        if (rpc_it == rpc_to_chunk.end()) {
            return;
        }
        const uint64_t chunk_id = rpc_it->second;
        rpc_to_chunk.erase(rpc_it);
        auto chunk_it = chunks.find(chunk_id);
        if (chunk_it == chunks.end()) {
            return;
        }
        auto chunk = chunk_it->second;
        if (!chunk->active || chunk->generation != generation.load(std::memory_order_acquire)) {
            return;
        }

        decrementActiveRuns();
        chunk->active = false;
        chunk->terminal = true;

        if (error_value != nullptr) {
            const auto* error_object = objectOf(*error_value);
            const std::string message = stringMember(error_object, "message").empty()
                ? "whodis JSON-RPC error"
                : stringMember(error_object, "message");
            finishChunkWithError(chunk, message);
        } else {
            finishChunkFromRunResult(chunk, result_value);
        }
        pumpQueue();
    }

    void finishChunkFromRunResult(const std::shared_ptr<Chunk>& chunk, const JsonValue* result_value) {
        std::vector<core::WhodisResult> parsed_results(chunk->targets.size());
        std::vector<bool> matched(chunk->targets.size(), false);
        std::unordered_map<std::string, std::deque<size_t>> by_target;
        for (size_t i = 0; i < chunk->targets.size(); ++i) {
            by_target[core::toLowerAscii(trimView(chunk->targets[i].second))].push_back(i);
        }

        const auto* result = result_value != nullptr ? objectOf(*result_value) : nullptr;
        const auto* items = result != nullptr ? arrayMember(result, "items") : nullptr;
        if (items != nullptr) {
            for (size_t i = 0; i < items->size(); ++i) {
                const auto* item_object = objectOf((*items)[i]);
                if (item_object == nullptr) {
                    continue;
                }
                const std::string raw_input = stringMember(item_object, "input");
                const std::string norm_input = core::toLowerAscii(trimView(raw_input));
                std::optional<size_t> slot;
                if (!norm_input.empty()) {
                    auto it = by_target.find(norm_input);
                    if (it != by_target.end() && !it->second.empty()) {
                        slot = it->second.front();
                        it->second.pop_front();
                    }
                } else if (i < chunk->targets.size() && !matched[i]) {
                    slot = i;
                }
                if (slot.has_value()) {
                    parsed_results[*slot] = parseRunItem(*item_object, chunk->targets[*slot].second);
                    matched[*slot] = true;
                }
            }
        }
        for (size_t i = 0; i < chunk->targets.size(); ++i) {
            if (!matched[i]) {
                core::WhodisResult missing;
                missing.target = chunk->targets[i].second;
                missing.error = "whodis response omitted target result";
                missing.fetched_at = unixNow();
                parsed_results[i] = std::move(missing);
            }
        }
        finishChunkWithResults(chunk, parsed_results);
    }

    core::WhodisResult parseRunItem(const JsonValue::Object& item, const std::string& fallback_target) {
        core::WhodisResult out;
        out.target = stringMember(&item, "input");
        if (out.target.empty()) {
            out.target = fallback_target;
        }
        out.fetched_at = unixNow();

        const auto* report = objectMember(&item, "report");
        const auto* registration = report != nullptr ? objectMember(report, "registration") : nullptr;
        const auto* route = registration != nullptr ? objectMember(registration, "route") : nullptr;
        const auto* object = registration != nullptr ? objectMember(registration, "object") : nullptr;

        if (route != nullptr) {
            out.source_protocol = stringMember(route, "protocol");
        }
        if (object != nullptr) {
            const std::string kind = core::toLowerAscii(stringMember(object, "kind"));
            const bool is_ip_kind = (kind == "ip" || kind == "ipnetwork" || kind == "ip_network");
            out.registrar_name = stringMember(object, "registrar");
            out.rir = stringMember(object, "registry");
            out.org_name = stringMember(object, "name");
            if (out.org_name.empty()) {
                out.org_name = stringMember(object, "organization");
            }
            const auto* cidr_array = arrayMember(object, "cidr");
            if (cidr_array != nullptr) {
                for (const auto& cidr_value : *cidr_array) {
                    if (const auto* cidr = cidr_value.getIf<std::string>(); cidr != nullptr && !cidr->empty()) {
                        out.cidr = *cidr;
                        break;
                    }
                }
            }
            std::string network_type = stringMember(object, "networktype");
            if (network_type.empty()) {
                network_type = stringMember(object, "network_type");
            }
            out.block_type = CidrTrie::blockTypeFromNetworkType(network_type);
            out.asn = parseAsn(stringMember(object, "asn"));
            if (out.asn == 0U) {
                const int64_t numeric_asn = intMember(object, "asn", 0);
                if (numeric_asn > 0 && numeric_asn <= 0xffffffffLL) {
                    out.asn = static_cast<uint32_t>(numeric_asn);
                }
            }
            out.name_servers = stringArrayMember(object, "nameservers");

            auto isAbuseLocalPart = [](std::string_view mail) {
                const std::size_t at = mail.find('@');
                if (at == std::string_view::npos || at == 0U) {
                    return false;
                }
                const std::string lp = core::toLowerAscii(mail.substr(0, at));
                return lp == "abuse" || lp == "security" || lp == "cert" ||
                       lp == "soc" || lp == "noc" || lp == "trust" ||
                       lp == "spam" || lp == "compliance" || lp == "fraud" ||
                       lp == "domainabuse" || lp == "registrar-abuse" ||
                       lp == "trust-and-safety" ||
                       lp.rfind("abuse-", 0) == 0U ||
                       lp.rfind("abuse.", 0) == 0U ||
                       lp.rfind("abuse_", 0) == 0U;
            };

            constexpr std::size_t kMaxEntityDepth = 8U;
            std::vector<std::string> operator_abuse_emails;
            bool org_name_from_entity = false;

            auto walkEntities = [&](auto&& self, const JsonValue::Array& entities, std::size_t depth) -> void {
                if (depth > kMaxEntityDepth) {
                    return;
                }
                for (const auto& entity_value : entities) {
                    const auto* entity_object = objectOf(entity_value);
                    if (entity_object == nullptr) {
                        continue;
                    }
                    core::WhodisEntity entity;
                    entity.handle = stringMember(entity_object, "handle");
                    entity.name = stringMember(entity_object, "name");
                    if (entity.name.empty()) {
                        entity.name = stringMember(entity_object, "organization");
                    }
                    entity.roles = stringArrayMember(entity_object, "roles");
                    const std::string email = stringMember(entity_object, "email");
                    if (!email.empty()) {
                        pushUnique(entity.emails, email);
                    }
                    for (const auto& extra_email : stringArrayMember(entity_object, "emails")) {
                        pushUnique(entity.emails, extra_email);
                    }

                    bool abuse_role = false;
                    bool operator_contact_role = false;
                    bool is_org_role = false;
                    bool is_registrar_role = false;
                    for (const auto& role : entity.roles) {
                        const std::string role_lower = core::toLowerAscii(role);
                        if (role_lower.find("abuse") != std::string::npos) {
                            abuse_role = true;
                        }
                        if (role_lower == "registrar" || role_lower == "noc" ||
                            role_lower == "technical" || role_lower == "sponsor" ||
                            role_lower == "network") {
                            operator_contact_role = true;
                        }
                        if (role_lower == "registrant" || role_lower == "organization" ||
                            role_lower == "network") {
                            is_org_role = true;
                        }
                        if (role_lower == "registrar") {
                            is_registrar_role = true;
                        }
                    }

                    if (abuse_role) {
                        for (const auto& mail : entity.emails) {
                            pushUnique(out.abuse_emails, mail);
                        }
                    } else if (operator_contact_role) {
                        for (const auto& mail : entity.emails) {
                            if (isAbuseLocalPart(mail)) {
                                pushUnique(operator_abuse_emails, mail);
                            }
                        }
                    }

                    if (depth == 0U && is_ip_kind && is_org_role && !entity.name.empty() &&
                        !org_name_from_entity) {
                        const bool entity_name_is_handle =
                            !entity.handle.empty() &&
                            core::toLowerAscii(entity.name) == core::toLowerAscii(entity.handle);
                        if (out.org_name.empty() || !entity_name_is_handle) {
                            out.org_name = entity.name;
                            org_name_from_entity = true;
                        }
                    }

                    if (depth == 0U && kind == "domain" && is_registrar_role &&
                        out.registrar_name.empty() && !entity.name.empty()) {
                        out.registrar_name = entity.name;
                    }

                    out.entities.push_back(std::move(entity));

                    if (const auto* nested_entities = arrayMember(entity_object, "entities")) {
                        self(self, *nested_entities, depth + 1U);
                    }
                }
            };

            if (const auto* entities = arrayMember(object, "entities")) {
                walkEntities(walkEntities, *entities, 0U);
            }
            for (const auto& mail : operator_abuse_emails) {
                pushUnique(out.abuse_emails, mail);
            }
        }

        std::vector<std::string> errors;
        if (const auto* error_array = report != nullptr ? arrayMember(report, "errors") : nullptr) {
            for (const auto& error_item : *error_array) {
                const auto* error_object = objectOf(error_item);
                if (error_object == nullptr) {
                    continue;
                }
                std::string message = stringMember(error_object, "message");
                if (!message.empty()) {
                    errors.push_back(message);
                }
            }
        }
        for (size_t i = 0; i < errors.size(); ++i) {
            if (i != 0U) {
                out.error += "; ";
            }
            out.error += errors[i];
        }
        out.ok = out.error.empty() && object != nullptr;

        if (const auto* raw_sources = arrayMember(&item, "raw_sources")) {
            for (const auto& raw_value : *raw_sources) {
                const auto* raw = objectOf(raw_value);
                if (raw == nullptr) {
                    continue;
                }
                if (out.source_protocol.empty()) {
                    out.source_protocol = stringMember(raw, "protocol");
                }
                if (out.rir.empty()) {
                    out.rir = stringMember(raw, "authority");
                }
                const std::string raw_content = stringMember(raw, "content");
                extractRawRdapEntities(raw_content, out);
                extractAbuseFallbacks(raw_content, out.abuse_emails);
            }
        }

        try {
            out.raw_json = JsonValue(item).serialize();
        } catch (...) {
            out.raw_json.clear();
        }
        return out;
    }

    void finishChunkWithError(const std::shared_ptr<Chunk>& chunk, const std::string& message) {
        std::vector<core::WhodisResult> results;
        results.reserve(chunk->targets.size());
        for (const auto& [index, target] : chunk->targets) {
            (void)index;
            core::WhodisResult result;
            result.target = target;
            result.error = message;
            result.fetched_at = unixNow();
            results.push_back(std::move(result));
        }
        finishChunkWithResults(chunk, results);
    }

    void finishChunkWithResults(
        const std::shared_ptr<Chunk>& chunk,
        const std::vector<core::WhodisResult>& chunk_results) {
        auto run_it = runs.find(chunk->run_handle);
        if (run_it == runs.end()) {
            chunks.erase(chunk->id);
            return;
        }
        auto run = run_it->second;
        for (size_t i = 0; i < chunk->targets.size() && i < chunk_results.size(); ++i) {
            const size_t result_index = chunk->targets[i].first;
            if (result_index >= run->results.size() || run->terminal[result_index]) {
                continue;
            }
            core::WhodisResult result = chunk_results[i];
            result.target = chunk->targets[i].second;
            run->results[result_index] = result;
            run->terminal[result_index] = true;
            if (run->remaining_targets > 0U) {
                --run->remaining_targets;
            }
            if (result.ok) {
                ingestAuthoritativeResult(result);
                writeWhodisCache(run->operation, chunk->targets[i].second, result);
            }
        }
        chunks.erase(chunk->id);
        maybeFinishRun(run);
    }

    void ingestAuthoritativeResult(const core::WhodisResult& result) {
        if (options.cidr_trie != nullptr && !result.cidr.empty()) {
            std::vector<uint8_t> target_bytes;
            std::string error;
            if (CidrTrie::parseIp(result.target, target_bytes, nullptr)) {
                (void)options.cidr_trie->insertWhodisResult(result, result.target, &error);
            } else {
                (void)options.cidr_trie->insertWhodisResult(result, {}, &error);
            }
        }
    }

    std::string whodisCacheKey(std::string_view operation, std::string_view target) const {
        return "whodis:" + normalizedOperation(std::string(operation)) + ":" +
               core::toLowerAscii(trimView(target));
    }

    void writeWhodisCache(std::string_view operation, std::string_view target, const core::WhodisResult& result) {
        if (options.store == nullptr || !options.store->isOpen() || result.raw_json.empty()) {
            return;
        }
        std::vector<uint8_t> ip_bytes;
        const bool ip_target = CidrTrie::parseIp(target, ip_bytes, nullptr);
        core::IntelCacheEntry entry;
        entry.cache_key = whodisCacheKey(operation, target);
        entry.source = "whodis";
        entry.payload_json = result.raw_json;
        entry.fetched_at = unixNow();
        entry.ttl_s = ip_target || !result.cidr.empty() || result.asn != 0U
            ? 7LL * 24LL * 60LL * 60LL
            : 24LL * 60LL * 60LL;
        std::string error;
        (void)options.store->putIntelCache(entry, &error);
    }

    std::optional<core::WhodisResult> readWhodisCache(std::string_view operation, std::string_view target) {
        if (options.store == nullptr || !options.store->isOpen()) {
            return std::nullopt;
        }
        const auto entry = options.store->getIntelCache(whodisCacheKey(operation, target));
        if (!entry.has_value() || entry->fetched_at + entry->ttl_s <= unixNow()) {
            return std::nullopt;
        }
        const auto parsed = JsonValue::parse(entry->payload_json);
        if (!parsed.has_value()) {
            return std::nullopt;
        }
        const auto* object = objectOf(*parsed);
        if (object == nullptr) {
            return std::nullopt;
        }
        auto result = parseRunItem(*object, std::string(target));
        result.target = std::string(target);
        return result;
    }

    void maybeFinishRun(const std::shared_ptr<UserRun>& run) {
        if (!run || run->callback_done || run->remaining_targets != 0U) {
            return;
        }
        run->callback_done = true;
        auto callback = std::move(run->callback);
        auto results = std::move(run->results);
        runs.erase(run->handle);
        if (callback) {
            callback(std::move(results));
        }
    }

    void submitRun(
        uint64_t handle,
        std::string operation,
        std::vector<std::string> targets,
        core::OpSecMode mode,
        core::WhodisBatchCallback cb) {
        operation = normalizedOperation(operation);
        auto run = std::make_shared<UserRun>();
        run->handle = handle;
        run->generation = generation.load(std::memory_order_acquire);
        run->operation = operation;
        run->mode = mode;
        run->callback = std::move(cb);
        run->results.resize(targets.size());
        run->terminal.assign(targets.size(), false);
        run->remaining_targets = targets.size();
        for (size_t i = 0; i < targets.size(); ++i) {
            run->results[i].target = targets[i];
        }
        runs.emplace(handle, run);

        const bool unavailable = !options.auto_start || transportState() == WhodisTransportState::Unavailable;
        std::vector<std::pair<size_t, std::string>> misses;
        for (size_t i = 0; i < targets.size(); ++i) {
            if (auto cached = closing ? std::nullopt : readWhodisCache(operation, targets[i])) {
                run->results[i] = std::move(*cached);
                run->results[i].target = targets[i];
                run->terminal[i] = true;
                --run->remaining_targets;
            } else if (closing || unavailable) {
                run->results[i].error = closing ? "whodis client shut down" : "whodis transport unavailable";
                run->results[i].fetched_at = unixNow();
                run->terminal[i] = true;
                --run->remaining_targets;
            } else {
                misses.emplace_back(i, std::move(targets[i]));
            }
        }

        if (run->remaining_targets == 0) {
            maybeFinishRun(run);
            return;
        }

        const size_t batch_size = std::max<size_t>(1U, options.max_batch_targets);
        for (size_t offset = 0; offset < misses.size(); offset += batch_size) {
            auto chunk = std::make_shared<Chunk>();
            chunk->id = next_chunk_id++;
            chunk->run_handle = handle;
            chunk->generation = generation.load(std::memory_order_acquire);
            const size_t end = std::min(misses.size(), offset + batch_size);
            for (size_t i = offset; i < end; ++i) {
                chunk->targets.push_back(std::move(misses[i]));
            }
            chunks.emplace(chunk->id, chunk);
            queued_chunks.push_back(chunk);
        }
        queued_count.store(queued_chunks.size(), std::memory_order_release);
        pumpQueue();
    }

    void pumpQueue() {
        if (closing) {
            return;
        }
        while (!queued_chunks.empty() && active_count.load(std::memory_order_acquire) < options.max_concurrent_runs) {
            const auto state_now = transportState();
            if (state_now != WhodisTransportState::EngineReady && state_now != WhodisTransportState::CliFallback) {
                break;
            }
            auto chunk = queued_chunks.front();
            queued_chunks.pop_front();
            queued_count.store(queued_chunks.size(), std::memory_order_release);
            if (state_now == WhodisTransportState::EngineReady) {
                sendEngineRun(chunk);
            } else {
                startCliChunk(chunk);
            }
        }
    }

    void incrementActiveRuns() {
        active_count.fetch_add(1, std::memory_order_acq_rel);
    }

    void decrementActiveRuns() {
        size_t current = active_count.load(std::memory_order_acquire);
        while (current != 0U &&
               !active_count.compare_exchange_weak(current, current - 1U, std::memory_order_acq_rel)) {
        }
    }

    void sendEngineRun(const std::shared_ptr<Chunk>& chunk) {
        if (!chunk || chunk->terminal) {
            return;
        }
        JsonValue::Array targets;
        for (const auto& [index, target] : chunk->targets) {
            (void)index;
            targets.emplace_back(core::sanitizeUtf8(target));
        }
        auto run_it = runs.find(chunk->run_handle);
        const std::string operation = run_it != runs.end() ? run_it->second->operation : "registration";

        JsonValue::Object params;
        params.emplace("targets", JsonValue(std::move(targets)));
        params.emplace("operation", JsonValue(operation));
        params.emplace("fallback", JsonValue("any-error"));
        params.emplace("workers", JsonValue(static_cast<int64_t>(options.workers)));
        params.emplace("timeout_ms", JsonValue(static_cast<int64_t>(options.timeout_ms)));

        chunk->rpc_id = allocRpcId("run");
        chunk->active = true;
        chunk->cli = false;
        chunk->generation = generation.load(std::memory_order_acquire);
        rpc_to_chunk.emplace(chunk->rpc_id, chunk->id);
        incrementActiveRuns();
        sendRpc(chunk->rpc_id, "run", JsonValue(std::move(params)));
    }

    void enterCliFallback(const std::string&) {
        if (!options.enable_cli_fallback || options.cli_path.empty()) {
            setState(WhodisTransportState::Unavailable);
            available.store(false, std::memory_order_release);
            failAllQueuedAndActive("whodis transport unavailable");
            return;
        }
        setState(WhodisTransportState::CliFallback);
        available.store(true, std::memory_order_release);
        pumpQueue();
    }

    void startCliChunk(const std::shared_ptr<Chunk>& chunk) {
        if (!chunk || chunk->terminal) {
            return;
        }
        for (const auto& [index, target] : chunk->targets) {
            (void)index;
            if (!target.empty() && target.front() == '-') {
                chunk->terminal = true;
                finishChunkWithError(chunk, "unsafe whodis CLI target beginning with '-' rejected");
                return;
            }
        }

        auto run_it = runs.find(chunk->run_handle);
        const std::string operation = run_it != runs.end() ? run_it->second->operation : "registration";

        auto args = options.cli_prefix_args;
        if (operation == "dns_inventory") {
            args.emplace_back("dns");
            args.emplace_back("inventory");
            args.emplace_back("-f");
            args.emplace_back("json");
        } else {
            args.emplace_back("--json");
            args.emplace_back("--try-both");
        }
        args.emplace_back("--timeout");
        args.emplace_back(std::to_string(options.timeout_ms) + "ms");
        args.emplace_back("--");
        for (const auto& [index, target] : chunk->targets) {
            (void)index;
            args.push_back(target);
        }

        ChildProcessOptions opts;
        try {
            opts.executable = core::utf8ToPath(options.cli_path);
        } catch (const std::system_error&) {
            chunk->terminal = true;
            finishChunkWithError(chunk, "invalid whodis CLI path");
            return;
        }
        opts.search_path = !opts.executable.has_parent_path();
        opts.args = std::move(args);
        auto job = std::make_shared<CliJob>();
        std::string error;
        if (!launch(job->process, opts, chunk->id, error)) {
            chunk->terminal = true;
            finishChunkWithError(chunk, "failed to spawn whodis CLI: " + error);
            return;
        }
        job->process.child.closeStdin();
        cli_jobs.emplace(chunk->id, job);
        chunk->generation = generation.load();
        chunk->active = true;
        chunk->cli = true;
        incrementActiveRuns();
        cli_spawn_count.fetch_add(1, std::memory_order_relaxed);
    }

    void onCliEvent(uint64_t chunk_id, Event type, std::string_view bytes, int code) {
        auto it = cli_jobs.find(chunk_id);
        if (it == cli_jobs.end()) {
            return;
        }
        auto& job = *it->second;
        if (type == Event::Stderr) {
            appendTail(job.error_output, bytes);
        } else if (type == Event::Exit) {
            finishCliJob(chunk_id, code);
        } else if (bytes.size() > options.max_frame_bytes - job.output.size()) {
            finishCliJob(chunk_id, -1, "oversized whodis CLI output");
        } else {
            job.output.append(bytes);
        }
    }

    void finishCliJob(uint64_t chunk_id, int code, const std::string& failure = {}) {
        auto job_it = cli_jobs.find(chunk_id);
        auto chunk_it = chunks.find(chunk_id);
        if (job_it == cli_jobs.end() || chunk_it == chunks.end()) {
            return;
        }
        auto job = job_it->second;
        auto chunk = chunk_it->second;
        cli_jobs.erase(job_it);
        decrementActiveRuns();
        chunk->active = false;
        chunk->terminal = true;

        std::vector<core::WhodisResult> results;
        if (!failure.empty()) {
            job.reset();
            finishChunkWithError(chunk, failure);
            pumpQueue();
            return;
        }
        if (!job->output.empty()) {
            results = parseCliOutput(job->output, *chunk);
        }
        if (results.empty()) {
            std::string message = "whodis CLI failed";
            if (code != 0) {
                message += " with exit status " + std::to_string(code);
            }
            if (!job->error_output.empty()) {
                message += ": " + job->error_output;
            }
            finishChunkWithError(chunk, message);
        } else {
            finishChunkWithResults(chunk, results);
        }
        pumpQueue();
    }

    std::vector<core::WhodisResult> parseCliOutput(const std::string& output, const Chunk& chunk) {
        const std::string text(trimView(output));
        if (text.empty()) {
            return {};
        }

        std::vector<core::WhodisResult> parsed_results(chunk.targets.size());
        std::vector<bool> matched(chunk.targets.size(), false);
        std::unordered_map<std::string, std::deque<size_t>> by_target;
        for (size_t i = 0; i < chunk.targets.size(); ++i) {
            by_target[core::toLowerAscii(trimView(chunk.targets[i].second))].push_back(i);
        }
        size_t matched_count = 0;

        auto assign_slot = [&](std::string_view raw_input, size_t fallback_index) -> std::optional<size_t> {
            const std::string norm_input = core::toLowerAscii(trimView(raw_input));
            if (!norm_input.empty()) {
                auto it = by_target.find(norm_input);
                if (it != by_target.end()) {
                    while (!it->second.empty() && matched[it->second.front()]) {
                        it->second.pop_front();
                    }
                    if (!it->second.empty()) {
                        const size_t slot = it->second.front();
                        it->second.pop_front();
                        return slot;
                    }
                }
                return std::nullopt;
            }
            if (fallback_index < chunk.targets.size() && !matched[fallback_index]) {
                return fallback_index;
            }
            return std::nullopt;
        };

        auto parse_cli_item = [&](const JsonValue::Object& item, size_t fallback_index) -> bool {
            const std::string raw_input = stringMember(&item, "input");
            const auto slot = assign_slot(raw_input, fallback_index);
            if (!slot.has_value()) {
                return false;
            }
            const std::string& fallback_target = chunk.targets[*slot].second;
            if (objectMember(&item, "report") != nullptr) {
                auto res = parseRunItem(item, fallback_target);
                if (res.error.empty()) {
                    const std::string top_err = stringMember(&item, "error");
                    if (!top_err.empty()) {
                        res.error = top_err;
                        res.ok = false;
                    }
                }
                parsed_results[*slot] = std::move(res);
            } else if (const auto* lookup = objectMember(&item, "result")) {
                JsonValue::Object report;
                report.emplace("operation", JsonValue("registration"));
                report.emplace("registration", JsonValue(*lookup));
                JsonValue::Object pseudo;
                pseudo.emplace("input", JsonValue(raw_input.empty() ? fallback_target : raw_input));
                pseudo.emplace("report", JsonValue(std::move(report)));
                if (const auto* raw_sources = memberOf(&item, "raw_sources")) {
                    pseudo.emplace("raw_sources", *raw_sources);
                }
                parsed_results[*slot] = parseRunItem(pseudo, fallback_target);
            } else if (objectMember(&item, "registration") != nullptr) {
                JsonValue::Object pseudo;
                pseudo.emplace("input", JsonValue(raw_input.empty() ? fallback_target : raw_input));
                pseudo.emplace("report", JsonValue(item));
                parsed_results[*slot] = parseRunItem(pseudo, fallback_target);
            } else {
                std::string err_msg = stringMember(&item, "error");
                if (err_msg.empty()) {
                    if (const auto* err_obj = objectMember(&item, "error")) {
                        err_msg = stringMember(err_obj, "message");
                    }
                }
                if (err_msg.empty() && raw_input.empty()) {
                    return false;
                }
                core::WhodisResult failed;
                failed.target = fallback_target;
                failed.ok = false;
                failed.error = err_msg.empty() ? "whodis CLI item failed" : err_msg;
                failed.fetched_at = unixNow();
                parsed_results[*slot] = std::move(failed);
            }
            matched[*slot] = true;
            ++matched_count;
            return true;
        };

        if (const auto parsed = JsonValue::parse(text); parsed.has_value()) {
            if (const auto* root = objectOf(*parsed)) {
                if (const auto* engine_items = arrayMember(root, "items")) {
                    for (size_t i = 0; i < engine_items->size(); ++i) {
                        if (const auto* item = objectOf((*engine_items)[i])) {
                            (void)parse_cli_item(*item, i);
                        }
                    }
                } else if (const auto* reports = arrayMember(root, "reports")) {
                    for (size_t i = 0; i < reports->size(); ++i) {
                        const auto* report_value = objectOf((*reports)[i]);
                        if (report_value == nullptr) {
                            continue;
                        }
                        const std::string raw_input = stringMember(report_value, "input");
                        const auto slot = assign_slot(raw_input, i);
                        if (!slot.has_value()) {
                            continue;
                        }
                        JsonValue::Object pseudo;
                        pseudo.emplace("input", JsonValue(chunk.targets[*slot].second));
                        pseudo.emplace("report", JsonValue(*report_value));
                        parsed_results[*slot] = parseRunItem(pseudo, chunk.targets[*slot].second);
                        matched[*slot] = true;
                        ++matched_count;
                    }
                } else if (objectMember(root, "registration") != nullptr) {
                    const std::string raw_input = stringMember(root, "input");
                    const auto slot = assign_slot(raw_input, 0U);
                    if (slot.has_value()) {
                        JsonValue::Object pseudo;
                        pseudo.emplace("input", JsonValue(chunk.targets[*slot].second));
                        pseudo.emplace("report", JsonValue(*root));
                        parsed_results[*slot] = parseRunItem(pseudo, chunk.targets[*slot].second);
                        matched[*slot] = true;
                        ++matched_count;
                    }
                }
            } else if (const auto* root_array = arrayOf(*parsed)) {
                for (size_t i = 0; i < root_array->size(); ++i) {
                    if (const auto* item = objectOf((*root_array)[i])) {
                        (void)parse_cli_item(*item, i);
                    }
                }
            }
        }

        if (matched_count == 0U) {
            std::string_view rest(text);
            size_t line_index = 0;
            while (!rest.empty()) {
                const size_t newline = rest.find('\n');
                const std::string_view line = trimView(rest.substr(0, newline));
                if (!line.empty()) {
                    if (const auto parsed_line = JsonValue::parse(line); parsed_line.has_value()) {
                        if (const auto* object = objectOf(*parsed_line)) {
                            if (objectMember(object, "report") != nullptr ||
                                objectMember(object, "registration") != nullptr ||
                                objectMember(object, "result") != nullptr ||
                                (!stringMember(object, "input").empty() && !stringMember(object, "error").empty())) {
                                (void)parse_cli_item(*object, line_index);
                                ++line_index;
                            }
                        }
                    }
                }
                if (newline == std::string_view::npos) {
                    break;
                }
                rest.remove_prefix(newline + 1U);
            }
        }

        if (matched_count == 0U) {
            return {};
        }

        for (size_t i = 0; i < chunk.targets.size(); ++i) {
            if (!matched[i]) {
                core::WhodisResult missing;
                missing.target = chunk.targets[i].second;
                missing.error = "whodis CLI output omitted target result";
                missing.fetched_at = unixNow();
                parsed_results[i] = std::move(missing);
            }
        }
        return parsed_results;
    }

    void cancelRunOnReactor(uint64_t handle) {
        if (!runs.contains(handle)) {
            return;
        }

        std::vector<std::shared_ptr<Chunk>> cancelled;
        std::erase_if(queued_chunks, [&](const auto& chunk) {
            if (chunk->run_handle != handle) {
                return false;
            }
            cancelled.push_back(chunk);
            return true;
        });
        queued_count.store(queued_chunks.size(), std::memory_order_release);

        // Collect before invoking any callbacks, which can destroy the client.
        std::vector<std::string> requests;
        for (const auto& [id, chunk] : chunks) {
            if (chunk->run_handle != handle || !chunk->active || chunk->terminal) {
                continue;
            }
            if (chunk->cli) {
                cli_jobs.erase(id);
            } else {
                requests.push_back(chunk->rpc_id);
                rpc_to_chunk.erase(chunk->rpc_id);
                pending_rpcs.erase(chunk->rpc_id);
            }
            // Do not require a second run response after a cancel acknowledgement.
            chunk->active = false;
            decrementActiveRuns();
            cancelled.push_back(chunk);
        }
        const auto gen = generation.load();
        for (const auto& id : requests) {
            if (closing || gen != generation.load()) {
                break;
            }
            JsonValue::Object params;
            params.emplace("request_id", JsonValue(id));
            sendRpc(allocRpcId("cancel"), "cancel", JsonValue(std::move(params)));
        }
        for (const auto& chunk : cancelled) {
            if (!chunk->terminal) {
                chunk->terminal = true;
                finishChunkWithError(chunk, "cancelled");
            }
        }
        pumpQueue();
    }

    void handleEngineFailure(const std::string& reason) {
        if (closing || handling_engine_failure) {
            return;
        }
        handling_engine_failure = true;
        available.store(false, std::memory_order_release);

        std::vector<std::shared_ptr<Chunk>> retry;
        for (auto& [chunk_id, chunk] : chunks) {
            (void)chunk_id;
            if (chunk->active && !chunk->cli && !chunk->terminal) {
                chunk->active = false;
                chunk->rpc_id.clear();
                decrementActiveRuns();
                retry.push_back(chunk);
            }
        }
        for (auto it = retry.rbegin(); it != retry.rend(); ++it) {
            queued_chunks.push_front(*it);
        }
        queued_count.store(queued_chunks.size(), std::memory_order_release);
        generation.fetch_add(1, std::memory_order_acq_rel);
        closeEngine();

        const uint32_t restarts = restart_count.load(std::memory_order_acquire);
        if (restarts == 0U) {
            restart_count.fetch_add(1, std::memory_order_acq_rel);
            handling_engine_failure = false;
            spawnEngine();
        } else {
            handling_engine_failure = false;
            enterCliFallback(reason);
        }
    }

    void failAllQueuedAndActive(const std::string& message) {
        std::vector<std::shared_ptr<Chunk>> all;
        queued_chunks.clear();
        for (auto& [chunk_id, chunk] : chunks) {
            (void)chunk_id;
            if (!chunk->terminal) {
                all.push_back(chunk);
            }
        }
        queued_count.store(0, std::memory_order_release);
        for (const auto& chunk : all) {
            if (!chunk->terminal) {
                chunk->terminal = true;
                if (chunk->active) {
                    decrementActiveRuns();
                    chunk->active = false;
                }
                finishChunkWithError(chunk, message);
            }
        }
    }

    void shutdownOnReactor() {
        if (shutdown_started.exchange(true, std::memory_order_acq_rel)) {
            return;
        }
        closing = true;
        available.store(false, std::memory_order_release);
        setState(WhodisTransportState::Stopped);

        closeEngine();
        cli_jobs.clear();

        // Complete outstanding callers deterministically instead of leaving
        // callbacks owned by a destroyed client forever.
        failAllQueuedAndActive("whodis client shut down");
    }
};

WhodisClient::WhodisClient(NetReactor& reactor, WhodisClientOptions options)
    : impl_(std::make_shared<Impl>(reactor, std::move(options))) {
    auto impl = impl_;
    impl_->reactor.post([impl]() { impl->initialize(); });
}

WhodisClient::~WhodisClient() {
    auto impl = impl_;
    if (!impl) {
        return;
    }
    if (impl->reactor.isReactorThread() || !impl->reactor.isRunning()) {
        impl->shutdownOnReactor();
    } else {
        auto done = std::make_shared<std::promise<void>>();
        std::future<void> future = done->get_future();
        impl->reactor.post([impl, done]() {
            impl->shutdownOnReactor();
            done->set_value();
        });
        done.reset();
        try {
            future.get();
        } catch (const std::future_error&) {
            // stop() can reject the post while the loop still owns protocol state.
            // Only the non-reactor destructor may wait for that final drain.
            while (impl->reactor.isRunning()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
            impl->shutdownOnReactor();
        }
    }
}

uint64_t WhodisClient::lookupRegistration(
    std::vector<std::string> targets,
    core::OpSecMode mode,
    core::WhodisBatchCallback cb) {
    return runOperation("registration", std::move(targets), mode, std::move(cb));
}

uint64_t WhodisClient::runOperation(
    std::string operation,
    std::vector<std::string> targets,
    core::OpSecMode mode,
    core::WhodisBatchCallback cb) {
    auto impl = impl_;
    const uint64_t handle = impl->next_handle.fetch_add(1, std::memory_order_relaxed);

    if (mode == core::OpSecMode::Passive && !passiveOperationAllowed(operation)) {
        impl->reactor.post([operation, targets = std::move(targets), cb = std::move(cb)]() mutable {
            std::vector<core::WhodisResult> results;
            results.reserve(targets.size());
            for (auto& target : targets) {
                core::WhodisResult result;
                result.target = target;
                result.error = "operation '" + operation + "' is forbidden in passive OpSec mode";
                result.fetched_at = unixNow();
                results.push_back(std::move(result));
            }
            if (cb) {
                cb(std::move(results));
            }
        });
        return handle;
    }

    if (targets.empty()) {
        impl->reactor.post([cb = std::move(cb)]() mutable {
            if (cb) {
                cb({});
            }
        });
        return handle;
    }

    impl->reactor.post([impl, handle, operation = std::move(operation), targets = std::move(targets), mode, cb = std::move(cb)]() mutable {
        impl->submitRun(handle, std::move(operation), std::move(targets), mode, std::move(cb));
    });
    return handle;
}

void WhodisClient::cancelRun(uint64_t run_handle) {
    auto impl = impl_;
    impl->reactor.post([impl, run_handle]() { impl->cancelRunOnReactor(run_handle); });
}

bool WhodisClient::isAvailable() const {
    return impl_ && impl_->available.load(std::memory_order_acquire);
}

WhodisTransportState WhodisClient::transportStateForTest() const noexcept {
    return impl_ ? impl_->transportState() : WhodisTransportState::Stopped;
}

size_t WhodisClient::activeRunCountForTest() const noexcept {
    return impl_ ? impl_->active_count.load(std::memory_order_acquire) : 0U;
}

size_t WhodisClient::queuedRunCountForTest() const noexcept {
    return impl_ ? impl_->queued_count.load(std::memory_order_acquire) : 0U;
}

uint32_t WhodisClient::engineRestartCountForTest() const noexcept {
    return impl_ ? impl_->restart_count.load(std::memory_order_acquire) : 0U;
}

uint32_t WhodisClient::engineSpawnCountForTest() const noexcept {
    return impl_ ? impl_->engine_spawn_count.load(std::memory_order_acquire) : 0U;
}

uint32_t WhodisClient::cliSpawnCountForTest() const noexcept {
    return impl_ ? impl_->cli_spawn_count.load(std::memory_order_acquire) : 0U;
}

uint64_t WhodisClient::generationForTest() const noexcept {
    return impl_ ? impl_->generation.load(std::memory_order_acquire) : 0U;
}

std::string WhodisClient::stderrTailForTest() const {
    if (!impl_) {
        return {};
    }
    auto impl = impl_;
    if (impl->reactor.isReactorThread() || !impl->reactor.isRunning()) {
        return impl->stderr_tail;
    }
    auto done = std::make_shared<std::promise<std::string>>();
    std::future<std::string> future = done->get_future();
    impl->reactor.post([impl, done]() { done->set_value(impl->stderr_tail); });
    done.reset();
    try {
        return future.get();
    } catch (const std::future_error&) {
        return {};
    }
}

} // namespace spamsheriff::net
