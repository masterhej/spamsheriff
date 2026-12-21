#include "store/blob_store.h"

#include "core/paths.h"
#include "core/platform_file.h"
#include "core/sanitize.h"

#include <zlib.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <utility>
#include <vector>

namespace spamsheriff::store {

namespace {

constexpr std::array<uint8_t, 4> kMagic = {'S', 'K', 'Z', '1'};
constexpr std::size_t kHeaderBytes = 12U; // 4B magic + 8B little-endian raw length
constexpr std::size_t kMaxPayload = std::min<std::size_t>(
    std::numeric_limits<uLong>::max(),
    std::numeric_limits<std::size_t>::max() - kHeaderBytes);

// On Windows x64 zlib lengths are 32-bit. compressBound itself can also
// wrap when the input is close to the maximum representable uLong.
std::optional<std::size_t> compressedBound(std::size_t size) {
    if (!std::in_range<uLong>(size)) {
        return std::nullopt;
    }
    const auto bound = compressBound(static_cast<uLong>(size));
    if (bound < size || bound > kMaxPayload) {
        return std::nullopt;
    }
    return static_cast<std::size_t>(bound);
}

void encodeU64Le(uint64_t v, uint8_t* out) noexcept {
    for (int i = 0; i < 8; ++i) {
        out[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFFU);
    }
}

uint64_t decodeU64Le(const uint8_t* in) noexcept {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        v |= static_cast<uint64_t>(in[i]) << (i * 8);
    }
    return v;
}

bool readAndVerifyBlob(
    const std::filesystem::path& path,
    std::string_view expected_sha256,
    std::size_t max_blob_bytes,
    std::string& out_raw,
    std::string* error) {
    const auto bound = compressedBound(max_blob_bytes).value_or(kMaxPayload);
    const auto max_disk_bytes = kHeaderBytes + std::min(bound, kMaxPayload - 64U) + 64U;
    std::string framed;
    if (!core::readSecureFileBounded(path, max_disk_bytes, true, &framed, error)) {
        return false;
    }
    if (framed.size() < kHeaderBytes) {
        if (error != nullptr) {
            *error = "blob truncated";
        }
        return false;
    }

    if (std::memcmp(framed.data(), kMagic.data(), kMagic.size()) != 0) {
        if (error != nullptr) {
            *error = "corrupted blob header magic";
        }
        return false;
    }

    const auto* data = reinterpret_cast<const uint8_t*>(framed.data());
    const uint64_t expected_size = decodeU64Le(data + 4U);
    if (expected_size > max_blob_bytes || !std::in_range<uLongf>(expected_size) ||
        expected_size > out_raw.max_size()) {
        if (error != nullptr) {
            *error = "blob uncompressed size exceeds limit";
        }
        return false;
    }

    std::string raw(static_cast<std::size_t>(expected_size), '\0');
    uLongf dest_len = static_cast<uLongf>(expected_size);
    Bytef empty_dummy = 0;
    Bytef* dest_ptr = raw.empty() ? &empty_dummy : reinterpret_cast<Bytef*>(raw.data());

    const int zrc = uncompress(
        dest_ptr, &dest_len, data + kHeaderBytes, static_cast<uLong>(framed.size() - kHeaderBytes));
    if (zrc != Z_OK || static_cast<uint64_t>(dest_len) != expected_size) {
        if (error != nullptr) {
            *error = "zlib uncompress failed or length mismatch";
        }
        return false;
    }

    if (core::sha256Hex(raw) != expected_sha256) {
        if (error != nullptr) {
            *error = "blob SHA-256 integrity verification failed";
        }
        return false;
    }

    out_raw = std::move(raw);
    return true;
}

} // namespace

BlobStore::BlobStore(
    std::filesystem::path root_dir,
    std::size_t max_cache_bytes,
    std::size_t max_blob_bytes)
    : root_dir_(std::move(root_dir)),
      blobs_dir_(root_dir_ / "blobs"),
      max_cache_bytes_(max_cache_bytes),
      max_blob_bytes_(max_blob_bytes) {}

bool BlobStore::isValidSha256Hex(std::string_view key) noexcept {
    if (key.size() != 64U) {
        return false;
    }
    for (char c : key) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!ok) {
            return false;
        }
    }
    return true;
}

bool BlobStore::init(std::string* error) {
    if (!core::ensureSecureDir(root_dir_, 0700U)) {
        if (error != nullptr) {
            *error = "failed to create/secure blob root dir: " + core::pathToUtf8(root_dir_);
        }
        return false;
    }
    if (!core::ensureSecureDir(blobs_dir_, 0700U)) {
        if (error != nullptr) {
            *error = "failed to create/secure blobs dir: " + core::pathToUtf8(blobs_dir_);
        }
        return false;
    }
    return true;
}

std::optional<std::filesystem::path> BlobStore::blobPath(std::string_view sha256_hex) const {
    if (!isValidSha256Hex(sha256_hex)) {
        return std::nullopt;
    }
    const std::string shard(sha256_hex.substr(0, 2));
    return blobs_dir_ / shard / (std::string(sha256_hex) + ".zblob");
}

bool BlobStore::exists(std::string_view sha256_hex) const {
    const auto path = blobPath(sha256_hex);
    if (!path.has_value()) {
        return false;
    }
    return core::verifySecureFilePermissions(*path);
}

void BlobStore::cachePutLocked(const std::string& key, const std::string& value) {
    if (value.size() > max_cache_bytes_) {
        return;
    }

    if (auto it = lru_map_.find(key); it != lru_map_.end()) {
        current_cache_bytes_ -= it->second->value.size();
        it->second->value = value;
        current_cache_bytes_ += value.size();
        lru_list_.splice(lru_list_.begin(), lru_list_, it->second);
    } else {
        lru_list_.push_front(CacheEntry{key, value});
        lru_map_.emplace(key, lru_list_.begin());
        current_cache_bytes_ += value.size();
    }

    while (current_cache_bytes_ > max_cache_bytes_ && !lru_list_.empty()) {
        const auto& victim = lru_list_.back();
        current_cache_bytes_ -= victim.value.size();
        lru_map_.erase(victim.key);
        lru_list_.pop_back();
        ++cache_evictions_;
    }
}

std::optional<std::string> BlobStore::put(std::string_view raw_bytes, std::string* error) {
    const auto bound = compressedBound(raw_bytes.size());
    if (raw_bytes.size() > max_blob_bytes_ || !bound) {
        if (error != nullptr) {
            *error = "blob exceeds maximum allowed size";
        }
        return std::nullopt;
    }

    const std::string sha256 = core::sha256Hex(raw_bytes);
    const auto final_path_opt = blobPath(sha256);
    if (!final_path_opt.has_value()) {
        if (error != nullptr) {
            *error = "internal error computing blob path";
        }
        return std::nullopt;
    }
    const std::filesystem::path& final_path = *final_path_opt;
    const std::filesystem::path shard_dir = final_path.parent_path();

    if (!core::ensureSecureDir(shard_dir, 0700U)) {
        if (error != nullptr) {
            *error = "failed to secure blob shard directory: " + core::pathToUtf8(shard_dir);
        }
        return std::nullopt;
    }

    // Serialize verification and replacement, including a failed sync's
    // rollback, without leaving a lock file per message.
    core::NativeFileLock writer;
    const auto lock_path = shard_dir / ".write.lock";
    if (!writer.acquire(lock_path, true, error)) {
        return std::nullopt;
    }
    // An existing match cannot expand beyond the input we are storing.
    std::string existing_raw;
    if (!readAndVerifyBlob(final_path, sha256, raw_bytes.size(), existing_raw, nullptr) ||
        existing_raw != raw_bytes) {
        const uLong src_len = static_cast<uLong>(raw_bytes.size());
        uLongf dest_len = static_cast<uLongf>(*bound);
        std::vector<uint8_t> framed(kHeaderBytes + *bound);
        std::memcpy(framed.data(), kMagic.data(), kMagic.size());
        encodeU64Le(static_cast<uint64_t>(raw_bytes.size()), framed.data() + 4U);

        const Bytef empty_dummy = 0;
        const Bytef* src_ptr = raw_bytes.empty()
            ? &empty_dummy
            : reinterpret_cast<const Bytef*>(raw_bytes.data());

        const int zrc = compress2(
            framed.data() + kHeaderBytes,
            &dest_len,
            src_ptr,
            src_len,
            Z_DEFAULT_COMPRESSION);
        if (zrc != Z_OK) {
            if (error != nullptr) {
                *error = "zlib compress2 failed";
            }
            return std::nullopt;
        }
        framed.resize(kHeaderBytes + static_cast<std::size_t>(dest_len));

        if (!writer.verifyPathIdentity(lock_path, error) ||
            !core::writeFileAtomicallySecure(final_path, framed, true, error)) {
            return std::nullopt;
        }
    }

    {
        std::lock_guard<std::mutex> lk(cache_mu_);
        cachePutLocked(sha256, std::string(raw_bytes));
    }

    return sha256;
}

std::optional<std::string> BlobStore::get(std::string_view sha256_hex, std::string* error) {
    if (!isValidSha256Hex(sha256_hex)) {
        if (error != nullptr) {
            *error = "invalid sha256 key";
        }
        return std::nullopt;
    }

    const std::string key(sha256_hex);
    {
        std::lock_guard<std::mutex> lk(cache_mu_);
        if (auto it = lru_map_.find(key); it != lru_map_.end()) {
            lru_list_.splice(lru_list_.begin(), lru_list_, it->second);
            ++cache_hits_;
            return it->second->value;
        }
        ++cache_misses_;
    }

    const auto path_opt = blobPath(key);
    if (!path_opt.has_value()) {
        return std::nullopt;
    }

    std::string raw;
    if (!readAndVerifyBlob(*path_opt, key, max_blob_bytes_, raw, error)) {
        return std::nullopt;
    }

    {
        std::lock_guard<std::mutex> lk(cache_mu_);
        cachePutLocked(key, raw);
    }

    return raw;
}

void BlobStore::clearCache() {
    std::lock_guard<std::mutex> lk(cache_mu_);
    lru_map_.clear();
    lru_list_.clear();
    current_cache_bytes_ = 0;
}

BlobStoreStats BlobStore::stats() const {
    std::lock_guard<std::mutex> lk(cache_mu_);
    return BlobStoreStats{
        current_cache_bytes_,
        max_cache_bytes_,
        lru_list_.size(),
        cache_hits_,
        cache_misses_,
        cache_evictions_,
    };
}

} // namespace spamsheriff::store
