#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <list>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>

namespace spamsheriff::store {

struct BlobStoreStats {
    std::size_t current_cache_bytes = 0;
    std::size_t max_cache_bytes = 0;
    std::size_t cached_entries = 0;
    uint64_t cache_hits = 0;
    uint64_t cache_misses = 0;
    uint64_t cache_evictions = 0;
};

// Atomic zlib-compressed content-addressed blob storage:
//   - Enforces owner-only directories and files
//   - Flushes a temporary file before atomic publication
//   - Bounds RAM LRU cache to 16 MiB by default
class BlobStore {
public:
    static constexpr std::size_t kDefaultMaxCacheBytes = 16U * 1024U * 1024U;
    static constexpr std::size_t kDefaultMaxBlobBytes = 25U * 1024U * 1024U;

    explicit BlobStore(
        std::filesystem::path root_dir,
        std::size_t max_cache_bytes = kDefaultMaxCacheBytes,
        std::size_t max_blob_bytes = kDefaultMaxBlobBytes);

    [[nodiscard]] bool init(std::string* error = nullptr);

    // Stores raw_bytes content-addressed by its SHA-256 hex digest.
    // Returns the 64-character lowercase SHA-256 hex key on success.
    [[nodiscard]] std::optional<std::string> put(
        std::string_view raw_bytes,
        std::string* error = nullptr);

    // Retrieves raw_bytes by its 64-character lowercase SHA-256 hex key.
    [[nodiscard]] std::optional<std::string> get(
        std::string_view sha256_hex,
        std::string* error = nullptr);

    [[nodiscard]] bool exists(std::string_view sha256_hex) const;

    [[nodiscard]] std::optional<std::filesystem::path> blobPath(
        std::string_view sha256_hex) const;

    void clearCache();

    [[nodiscard]] BlobStoreStats stats() const;

private:
    struct CacheEntry {
        std::string key;
        std::string value;
    };

    static bool isValidSha256Hex(std::string_view key) noexcept;
    void cachePutLocked(const std::string& key, const std::string& value);

    std::filesystem::path root_dir_;
    std::filesystem::path blobs_dir_;
    std::size_t max_cache_bytes_;
    std::size_t max_blob_bytes_;

    mutable std::mutex cache_mu_;
    std::list<CacheEntry> lru_list_;
    std::unordered_map<std::string, std::list<CacheEntry>::iterator> lru_map_;
    std::size_t current_cache_bytes_ = 0;
    uint64_t cache_hits_ = 0;
    uint64_t cache_misses_ = 0;
    uint64_t cache_evictions_ = 0;
};

} // namespace spamsheriff::store
