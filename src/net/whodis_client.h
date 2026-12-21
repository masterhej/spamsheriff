#pragma once

#include "core/interfaces.h"
#include "core/types.h"
#include "net/cidr_trie.h"
#include "net/reactor.h"
#include "store/db.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

namespace spamsheriff::net {

enum class WhodisTransportState {
    Starting,
    EngineHandshaking,
    EngineReady,
    CliFallback,
    Unavailable,
    Stopped,
};

struct WhodisClientOptions {
    std::filesystem::path engine_path; // empty: use core::resolveWhodisEnginePath()
#ifdef _WIN32
    std::string cli_path = "whodis.exe";
#else
    std::string cli_path = "whodis";
#endif
    store::Store* store = nullptr;
    CidrTrie* cidr_trie = nullptr;
    size_t max_frame_bytes = 16U * 1024U * 1024U;
    size_t max_batch_targets = 64;
    size_t max_concurrent_runs = 4;
    uint32_t workers = 8;
    uint32_t timeout_ms = 15000;
    std::chrono::milliseconds hello_timeout{15000};
    bool enable_cli_fallback = true;
    bool auto_start = true;
    std::vector<std::string> engine_prefix_args;
    std::vector<std::string> cli_prefix_args;
};

// Persistent, non-blocking whodis-gui-engine JSON-RPC 2.0 protocol-v5 client.
// ChildProcess owns pipe I/O. NetReactor serializes all protocol state changes.
class WhodisClient final : public core::IWhodisClient {
public:
    WhodisClient(NetReactor& reactor, WhodisClientOptions options = {});
    ~WhodisClient() override;

    WhodisClient(const WhodisClient&) = delete;
    WhodisClient& operator=(const WhodisClient&) = delete;

    uint64_t lookupRegistration(
        std::vector<std::string> targets,
        core::OpSecMode mode,
        core::WhodisBatchCallback cb) override;

    uint64_t runOperation(
        std::string operation,
        std::vector<std::string> targets,
        core::OpSecMode mode,
        core::WhodisBatchCallback cb) override;

    void cancelRun(uint64_t run_handle) override;

    [[nodiscard]] bool isAvailable() const override;

    // Narrow status/introspection surface used by the engine status facade and tests.
    [[nodiscard]] WhodisTransportState transportStateForTest() const noexcept;
    [[nodiscard]] size_t activeRunCountForTest() const noexcept;
    [[nodiscard]] size_t queuedRunCountForTest() const noexcept;
    [[nodiscard]] uint32_t engineRestartCountForTest() const noexcept;
    [[nodiscard]] uint32_t engineSpawnCountForTest() const noexcept;
    [[nodiscard]] uint32_t cliSpawnCountForTest() const noexcept;
    [[nodiscard]] uint64_t generationForTest() const noexcept;
    [[nodiscard]] std::string stderrTailForTest() const;

private:
    struct Impl;
    std::shared_ptr<Impl> impl_;
};

} // namespace spamsheriff::net
