#include "store/blob_store.h"

#include "core/paths.h"
#include "core/sanitize.h"

#include <zlib.h>

#include <array>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>
#include <vector>

namespace spamsheriff::store {

namespace {

constexpr std::array<uint8_t, 4> kMagic = {'S', 'K', 'Z', '1'};
constexpr std::size_t kHeaderBytes = 12U; // 4B magic + 8B little-endian raw length
std::atomic<uint64_t> g_blob_tmp_seq{0};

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

bool writeAllFd(int fd, const uint8_t* data, std::size_t len) noexcept {
    std::size_t written = 0;
    while (written < len) {
        const ssize_t n = ::write(fd, data + written, len - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        written += static_cast<std::size_t>(n);
    }
    return true;
}

bool readAllFd(int fd, std::size_t max_bytes, std::vector<uint8_t>& out) {
    out.clear();
    std::array<uint8_t, 16384> chunk{};
    for (;;) {
        const ssize_t n = ::read(fd, chunk.data(), chunk.size());
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return true;
        }
        if (out.size() + static_cast<std::size_t>(n) > max_bytes) {
            return false;
        }
        out.insert(out.end(), chunk.begin(), chunk.begin() + n);
    }
}

bool readAndVerifyBlobFd(
    int fd,
    std::string_view expected_sha256,
    std::size_t max_blob_bytes,
    std::string* out_raw,
    std::string* error) {
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        if (error != nullptr) {
            *error = "blob is not a regular file";
        }
        return false;
    }

    std::vector<uint8_t> framed;
    const std::size_t max_disk_bytes =
        kHeaderBytes + static_cast<std::size_t>(compressBound(static_cast<uLong>(max_blob_bytes))) + 64U;
    if (!readAllFd(fd, max_disk_bytes, framed) || framed.size() < kHeaderBytes) {
        if (error != nullptr) {
            *error = "failed reading blob or blob truncated";
        }
        return false;
    }

    if (std::memcmp(framed.data(), kMagic.data(), kMagic.size()) != 0) {
        if (error != nullptr) {
            *error = "corrupted blob header magic";
        }
        return false;
    }

    const uint64_t expected_size = decodeU64Le(framed.data() + 4U);
    if (expected_size > max_blob_bytes) {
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
        dest_ptr,
        &dest_len,
        framed.data() + kHeaderBytes,
        static_cast<uLong>(framed.size() - kHeaderBytes));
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

    if (out_raw != nullptr) {
        *out_raw = std::move(raw);
    }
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
            *error = "failed to create/secure blob root dir: " + root_dir_.string();
        }
        return false;
    }
    if (!core::ensureSecureDir(blobs_dir_, 0700U)) {
        if (error != nullptr) {
            *error = "failed to create/secure blobs dir: " + blobs_dir_.string();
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
    std::error_code ec;
    return std::filesystem::is_regular_file(*path, ec) && !ec;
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
    if (raw_bytes.size() > max_blob_bytes_) {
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
            *error = "failed to secure blob shard directory: " + shard_dir.string();
        }
        return std::nullopt;
    }

    bool needs_write = true;
    {
        const int existing_fd = ::open(final_path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (existing_fd >= 0) {
            struct stat st{};
            std::string existing_raw;
            if (::fstat(existing_fd, &st) == 0 &&
                S_ISREG(st.st_mode) &&
                readAndVerifyBlobFd(existing_fd, sha256, max_blob_bytes_, &existing_raw, nullptr) &&
                existing_raw == raw_bytes) {
                if ((st.st_mode & 0777U) == 0600U ||
                    ::fchmod(existing_fd, static_cast<mode_t>(0600)) == 0) {
                    needs_write = false;
                }
            }
            ::close(existing_fd);
        }
    }

    if (needs_write) {
        const uLong src_len = static_cast<uLong>(raw_bytes.size());
        uLongf dest_len = compressBound(src_len);
        std::vector<uint8_t> framed(kHeaderBytes + static_cast<std::size_t>(dest_len));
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

        const uint64_t seq = g_blob_tmp_seq.fetch_add(1, std::memory_order_relaxed);
        const std::filesystem::path tmp_path =
            shard_dir / (".tmp." + sha256 + "." + std::to_string(::getpid()) + "." + std::to_string(seq));

        const int fd = ::open(
            tmp_path.c_str(),
            O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC,
            static_cast<mode_t>(0600));
        if (fd < 0) {
            if (error != nullptr) {
                *error = "failed to create temp blob file: " + std::string(std::strerror(errno));
            }
            return std::nullopt;
        }

        bool ok = (::fchmod(fd, static_cast<mode_t>(0600)) == 0) &&
                  writeAllFd(fd, framed.data(), framed.size()) &&
                  (::fsync(fd) == 0);
        const int close_rc = ::close(fd);
        ok = ok && (close_rc == 0);

        if (!ok) {
            ::unlink(tmp_path.c_str());
            if (error != nullptr) {
                *error = "failed writing/fsyncing temp blob file";
            }
            return std::nullopt;
        }

        if (::rename(tmp_path.c_str(), final_path.c_str()) != 0) {
            ::unlink(tmp_path.c_str());
            if (error != nullptr) {
                *error = "failed atomically renaming blob file";
            }
            return std::nullopt;
        }

        const int dir_fd = ::open(shard_dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dir_fd >= 0) {
            (void)::fsync(dir_fd);
            ::close(dir_fd);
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

    const int fd = ::open(path_opt->c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        if (error != nullptr) {
            *error = "blob not found: " + key;
        }
        return std::nullopt;
    }

    std::string raw;
    const bool valid = readAndVerifyBlobFd(fd, key, max_blob_bytes_, &raw, error);
    ::close(fd);
    if (!valid) {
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
