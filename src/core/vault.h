#pragma once

#include <array>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace spamsheriff::core {

// RAII wrapper for sensitive strings backed by guaranteed heap storage (std::vector<char>,
// avoiding std::string SSO stack residual copies) and scrubbed with OPENSSL_cleanse on
// destruction, clear(), and move operations.
class SecureString {
public:
    SecureString() = default;
    explicit SecureString(std::vector<char> bytes) noexcept;
    explicit SecureString(std::string_view value);
    ~SecureString();

    SecureString(const SecureString&) = delete;
    SecureString& operator=(const SecureString&) = delete;

    SecureString(SecureString&& other) noexcept;
    SecureString& operator=(SecureString&& other) noexcept;

    [[nodiscard]] std::string_view view() const noexcept {
        return buf_.empty() ? std::string_view{} : std::string_view(buf_.data(), buf_.size());
    }
    [[nodiscard]] const char* data() const noexcept { return buf_.data(); }
    [[nodiscard]] bool empty() const noexcept { return buf_.empty(); }
    [[nodiscard]] std::size_t size() const noexcept { return buf_.size(); }

    void clear() noexcept;

private:
    std::vector<char> buf_;
};

namespace detail {

using OpenDirFn = int (*)(const char* path, int flags);
using FsyncDirFn = int (*)(int fd);

// Test seam for simulating parent-directory open()/fsync() failures in readOrCreateSecretFile().
class ScopedDirSyncHooks {
public:
    ScopedDirSyncHooks(OpenDirFn open_fn, FsyncDirFn fsync_fn) noexcept;
    ~ScopedDirSyncHooks();

    ScopedDirSyncHooks(const ScopedDirSyncHooks&) = delete;
    ScopedDirSyncHooks& operator=(const ScopedDirSyncHooks&) = delete;

private:
    OpenDirFn prev_open_ = nullptr;
    FsyncDirFn prev_fsync_ = nullptr;
};

} // namespace detail

// Wipes buffers using OPENSSL_cleanse and clears them.
void cleanseString(std::string& s) noexcept;
void cleanseBuffer(std::vector<char>& buf) noexcept;

// OpenSSL AES-256-GCM credential vault:
//   - 96-bit RAND_bytes IV
//   - 128-bit GCM authentication tag
//   - AAD bound strictly to (profile_id, field_name)
//   - Key derivation via EVP_PBE_scrypt passphrase, 0600 random keyfile, or session-ephemeral key
//   - OPENSSL_cleanse applied to key and temporary plaintext buffers
class SecretVault {
public:
    static constexpr std::size_t kKeyBytes = 32;
    static constexpr std::size_t kSaltBytes = 32;
    static constexpr std::size_t kIvBytes = 12;
    static constexpr std::size_t kTagBytes = 16;

    enum class KeyMode {
        Locked,
        PassphraseScrypt,
        Keyfile,
        SessionEphemeral,
    };

    SecretVault() = default;
    ~SecretVault();

    SecretVault(const SecretVault&) = delete;
    SecretVault& operator=(const SecretVault&) = delete;

    // Derives a 256-bit key via EVP_PBE_scrypt from passphrase and salt.
    [[nodiscard]] bool unlockWithPassphrase(
        std::string_view passphrase,
        std::span<const uint8_t> salt,
        uint64_t scrypt_n = 16384,
        uint64_t scrypt_r = 8,
        uint64_t scrypt_p = 1,
        std::string* error = nullptr);

    // Loads or atomically creates a 0600 salt file, then derives the vault key via EVP_PBE_scrypt.
    [[nodiscard]] bool unlockWithPassphraseFile(
        const std::filesystem::path& salt_file,
        std::string_view passphrase,
        uint64_t scrypt_n = 16384,
        uint64_t scrypt_r = 8,
        uint64_t scrypt_p = 1,
        std::string* error = nullptr);

    // Loads a 0600 32-byte random keyfile (rejecting overly permissive modes) or atomically creates one.
    [[nodiscard]] bool unlockWithKeyfile(
        const std::filesystem::path& keyfile_path,
        bool create_if_missing = true,
        std::string* error = nullptr);

    // Generates a 256-bit session-only ephemeral key in RAM (never persisted).
    [[nodiscard]] bool unlockEphemeral(std::string* error = nullptr);

    // Cleanses key material and locks the vault.
    void lock() noexcept;

    [[nodiscard]] bool isUnlocked() const noexcept { return unlocked_; }
    [[nodiscard]] KeyMode mode() const noexcept { return mode_; }

    // Encrypts plaintext using AES-256-GCM with AAD bound to (profile_id, field_name).
    // Returns base64-encoded envelope: [1B version=2][12B IV][16B GCM tag][ciphertext].
    [[nodiscard]] std::optional<std::string> encrypt(
        int64_t profile_id,
        std::string_view field_name,
        std::string_view plaintext,
        std::string* error = nullptr) const;

    // Decrypts and authenticates v1 and v2 envelopes.
    // Rejects any tampered IV, tag, ciphertext, or mismatched (profile_id, field_name) AAD.
    [[nodiscard]] std::optional<SecureString> decrypt(
        int64_t profile_id,
        std::string_view field_name,
        std::string_view ciphertext_b64,
        std::string* error = nullptr) const;

private:
    static std::string buildAad(uint8_t version, int64_t profile_id, std::string_view field_name);

    std::array<uint8_t, kKeyBytes> key_{};
    bool unlocked_ = false;
    KeyMode mode_ = KeyMode::Locked;
};

} // namespace spamsheriff::core
