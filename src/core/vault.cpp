#include "core/vault.h"

#include "core/paths.h"
#include "core/platform_file.h"
#include "core/sanitize.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <cstring>
#include <limits>
#include <system_error>
#include <utility>
#include <vector>

namespace spamsheriff::core {

namespace {

constexpr uint8_t kLegacyEnvelopeVersion = 1;
constexpr uint8_t kEnvelopeVersion = 2;
constexpr std::size_t kMaxPlaintextBytes = 16U * 1024U * 1024U;

bool readOrCreateSecretFile(
    const std::filesystem::path& path,
    std::span<uint8_t> secret_buf,
    bool create_if_missing,
    std::string* error) {
    const auto parent = path.parent_path();
    if (!path.has_filename() || path.filename() == "." || path.filename() == "..") {
        if (error) {
            *error = "invalid secret file path";
        }
        return false;
    }
    const auto secure_parent = [&] {
        if (parent.empty() || ensureSecureDir(parent)) {
            return true;
        }
        if (error) {
            *error = "failed to secure parent directory: " + pathToUtf8(parent);
        }
        return false;
    };
    std::error_code ec;
    if (create_if_missing && !parent.empty() && !std::filesystem::exists(parent, ec) &&
        !secure_parent()) {
        return false;
    }

    // Readers must wait for publication and any rollback under the same lock.
    auto lock_path = path;
    lock_path += ".lock";
    NativeFileLock file_lock;
    if (!file_lock.acquire(lock_path, true, error)) {
        return false;
    }

    if (!create_if_missing ||
        std::filesystem::symlink_status(path, ec).type() != std::filesystem::file_type::not_found) {
        std::string bytes;
        if (!readSecureFileBounded(path, secret_buf.size(), true, &bytes, error)) {
            return false;
        }
        if (bytes.size() != secret_buf.size()) {
            cleanseString(bytes);
            if (error) {
                *error = "secret file has unexpected byte length";
            }
            return false;
        }
        std::memcpy(secret_buf.data(), bytes.data(), bytes.size());
        cleanseString(bytes);
        return true;
    }

    if (!secure_parent()) {
        return false;
    }
    if (RAND_bytes(secret_buf.data(), static_cast<int>(secret_buf.size())) != 1) {
        if (error) {
            *error = "RAND_bytes failed generating secret file";
        }
        return false;
    }
    return file_lock.verifyPathIdentity(lock_path, error) &&
           writeFileAtomicallySecure(path, secret_buf, false, error);
}

} // namespace

void cleanseString(std::string& s) noexcept {
    if (!s.empty()) {
        OPENSSL_cleanse(s.data(), s.size());
    }
    s.clear();
}

void cleanseBuffer(std::vector<char>& buf) noexcept {
    if (!buf.empty()) {
        OPENSSL_cleanse(buf.data(), buf.size());
    }
    buf.clear();
    buf.shrink_to_fit();
}

SecureString::SecureString(std::vector<char> bytes) noexcept : buf_(std::move(bytes)) {}

SecureString::SecureString(std::string_view value) : buf_(value.begin(), value.end()) {}

SecureString::~SecureString() {
    clear();
}

SecureString::SecureString(SecureString&& other) noexcept : buf_(std::move(other.buf_)) {
    other.clear();
}

SecureString& SecureString::operator=(SecureString&& other) noexcept {
    if (this != &other) {
        clear();
        buf_ = std::move(other.buf_);
        other.clear();
    }
    return *this;
}

void SecureString::clear() noexcept {
    cleanseBuffer(buf_);
}

SecretVault::~SecretVault() {
    lock();
}

void SecretVault::lock() noexcept {
    OPENSSL_cleanse(key_.data(), key_.size());
    unlocked_ = false;
    mode_ = KeyMode::Locked;
}

bool SecretVault::unlockWithPassphrase(
    std::string_view passphrase,
    std::span<const uint8_t> salt,
    uint64_t scrypt_n,
    uint64_t scrypt_r,
    uint64_t scrypt_p,
    std::string* error) {
    lock();
    if (passphrase.empty()) {
        if (error != nullptr) {
            *error = "passphrase must not be empty";
        }
        return false;
    }
    if (salt.size() < 16U) {
        if (error != nullptr) {
            *error = "salt must be at least 16 bytes";
        }
        return false;
    }

    constexpr uint64_t kMaxMem = 128ULL * 1024ULL * 1024ULL;
    const int rc = EVP_PBE_scrypt(
        passphrase.data(),
        passphrase.size(),
        salt.data(),
        salt.size(),
        scrypt_n,
        scrypt_r,
        scrypt_p,
        kMaxMem,
        key_.data(),
        key_.size());
    if (rc != 1) {
        OPENSSL_cleanse(key_.data(), key_.size());
        if (error != nullptr) {
            *error = "EVP_PBE_scrypt key derivation failed";
        }
        return false;
    }

    unlocked_ = true;
    mode_ = KeyMode::PassphraseScrypt;
    return true;
}

bool SecretVault::unlockWithPassphraseFile(
    const std::filesystem::path& salt_file,
    std::string_view passphrase,
    uint64_t scrypt_n,
    uint64_t scrypt_r,
    uint64_t scrypt_p,
    std::string* error) {
    lock();
    if (passphrase.empty()) {
        if (error != nullptr) {
            *error = "passphrase must not be empty";
        }
        return false;
    }

    std::array<uint8_t, kSaltBytes> salt{};
    if (!readOrCreateSecretFile(salt_file, salt, true, error)) {
        OPENSSL_cleanse(salt.data(), salt.size());
        return false;
    }

    const bool ok = unlockWithPassphrase(passphrase, salt, scrypt_n, scrypt_r, scrypt_p, error);
    OPENSSL_cleanse(salt.data(), salt.size());
    return ok;
}

bool SecretVault::unlockWithKeyfile(
    const std::filesystem::path& keyfile_path,
    bool create_if_missing,
    std::string* error) {
    lock();

    if (!readOrCreateSecretFile(keyfile_path, key_, create_if_missing, error)) {
        OPENSSL_cleanse(key_.data(), key_.size());
        return false;
    }

    unlocked_ = true;
    mode_ = KeyMode::Keyfile;
    return true;
}

bool SecretVault::unlockEphemeral(std::string* error) {
    lock();
    if (RAND_bytes(key_.data(), static_cast<int>(key_.size())) != 1) {
        OPENSSL_cleanse(key_.data(), key_.size());
        if (error != nullptr) {
            *error = "RAND_bytes failed generating ephemeral key";
        }
        return false;
    }
    unlocked_ = true;
    mode_ = KeyMode::SessionEphemeral;
    return true;
}

std::string SecretVault::buildAad(uint8_t version, int64_t profile_id, std::string_view field_name) {
    std::string aad;
    aad.reserve(32U + field_name.size());
    // The v1 prefix is part of the authenticated data for pre-rename credentials.
    aad.append(version == kLegacyEnvelopeVersion ? "spamkiller:vault:v1:" : "spamsheriff:vault:v2:");
    aad.append(std::to_string(profile_id));
    aad.push_back(':');
    aad.append(field_name);
    return aad;
}

std::optional<std::string> SecretVault::encrypt(
    int64_t profile_id,
    std::string_view field_name,
    std::string_view plaintext,
    std::string* error) const {
    if (!unlocked_) {
        if (error != nullptr) {
            *error = "vault is locked";
        }
        return std::nullopt;
    }
    if (plaintext.size() > kMaxPlaintextBytes ||
        plaintext.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        if (error != nullptr) {
            *error = "plaintext exceeds maximum supported size";
        }
        return std::nullopt;
    }

    std::array<uint8_t, kIvBytes> iv{};
    if (RAND_bytes(iv.data(), static_cast<int>(iv.size())) != 1) {
        if (error != nullptr) {
            *error = "RAND_bytes failed generating IV";
        }
        return std::nullopt;
    }

    const std::string aad = buildAad(kEnvelopeVersion, profile_id, field_name);
    std::vector<uint8_t> ciphertext(plaintext.size() + 16U);
    std::array<uint8_t, kTagBytes> tag{};

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (ctx == nullptr) {
        if (error != nullptr) {
            *error = "EVP_CIPHER_CTX_new failed";
        }
        return std::nullopt;
    }

    int out_len = 0;
    int final_len = 0;
    int aad_len = 0;
    const unsigned char empty_dummy = 0;
    const unsigned char* pt_ptr = plaintext.empty()
        ? &empty_dummy
        : reinterpret_cast<const unsigned char*>(plaintext.data());

    const bool ok =
        EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(iv.size()), nullptr) == 1 &&
        EVP_EncryptInit_ex(ctx, nullptr, nullptr, key_.data(), iv.data()) == 1 &&
        EVP_EncryptUpdate(
            ctx,
            nullptr,
            &aad_len,
            reinterpret_cast<const unsigned char*>(aad.data()),
            static_cast<int>(aad.size())) == 1 &&
        (plaintext.empty() ||
         EVP_EncryptUpdate(
             ctx,
             ciphertext.data(),
             &out_len,
             pt_ptr,
             static_cast<int>(plaintext.size())) == 1) &&
        EVP_EncryptFinal_ex(ctx, ciphertext.data() + out_len, &final_len) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, static_cast<int>(tag.size()), tag.data()) == 1;

    EVP_CIPHER_CTX_free(ctx);

    if (!ok) {
        if (error != nullptr) {
            *error = "AES-256-GCM encryption failed";
        }
        return std::nullopt;
    }

    const std::size_t total_ct = static_cast<std::size_t>(out_len + final_len);
    std::vector<uint8_t> envelope;
    envelope.reserve(1U + kIvBytes + kTagBytes + total_ct);
    envelope.push_back(kEnvelopeVersion);
    envelope.insert(envelope.end(), iv.begin(), iv.end());
    envelope.insert(envelope.end(), tag.begin(), tag.end());
    envelope.insert(envelope.end(), ciphertext.begin(), ciphertext.begin() + static_cast<std::ptrdiff_t>(total_ct));

    return base64Encode(envelope);
}

std::optional<SecureString> SecretVault::decrypt(
    int64_t profile_id,
    std::string_view field_name,
    std::string_view ciphertext_b64,
    std::string* error) const {
    if (!unlocked_) {
        if (error != nullptr) {
            *error = "vault is locked";
        }
        return std::nullopt;
    }

    const auto decoded_opt = base64Decode(ciphertext_b64);
    if (!decoded_opt.has_value()) {
        if (error != nullptr) {
            *error = "invalid base64 vault envelope";
        }
        return std::nullopt;
    }
    const auto& envelope = *decoded_opt;
    constexpr std::size_t kHeaderSize = 1U + kIvBytes + kTagBytes;
    if (envelope.size() < kHeaderSize) {
        if (error != nullptr) {
            *error = "vault envelope too short";
        }
        return std::nullopt;
    }
    if (envelope[0] != kEnvelopeVersion && envelope[0] != kLegacyEnvelopeVersion) {
        if (error != nullptr) {
            *error = "unsupported vault envelope version";
        }
        return std::nullopt;
    }

    const uint8_t* iv_ptr = envelope.data() + 1U;
    std::array<uint8_t, kTagBytes> tag{};
    std::memcpy(tag.data(), envelope.data() + 1U + kIvBytes, kTagBytes);
    const uint8_t* ct_ptr = envelope.data() + kHeaderSize;
    const std::size_t ct_len = envelope.size() - kHeaderSize;

    if (ct_len > kMaxPlaintextBytes ||
        ct_len > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        if (error != nullptr) {
            *error = "ciphertext exceeds maximum supported size";
        }
        return std::nullopt;
    }

    const std::string aad = buildAad(envelope[0], profile_id, field_name);
    std::vector<char> plaintext(ct_len, '\0');

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (ctx == nullptr) {
        cleanseBuffer(plaintext);
        if (error != nullptr) {
            *error = "EVP_CIPHER_CTX_new failed";
        }
        return std::nullopt;
    }

    int aad_len = 0;
    int out_len = 0;
    int final_len = 0;
    unsigned char final_scratch[16]{};

    bool ok =
        EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(kIvBytes), nullptr) == 1 &&
        EVP_DecryptInit_ex(ctx, nullptr, nullptr, key_.data(), iv_ptr) == 1 &&
        EVP_DecryptUpdate(
            ctx,
            nullptr,
            &aad_len,
            reinterpret_cast<const unsigned char*>(aad.data()),
            static_cast<int>(aad.size())) == 1 &&
        (ct_len == 0U ||
         EVP_DecryptUpdate(
             ctx,
             reinterpret_cast<unsigned char*>(plaintext.data()),
             &out_len,
             ct_ptr,
             static_cast<int>(ct_len)) == 1) &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, static_cast<int>(tag.size()), tag.data()) == 1;

    if (ok) {
        ok = (EVP_DecryptFinal_ex(ctx, final_scratch, &final_len) > 0);
    }

    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(final_scratch, sizeof(final_scratch));

    if (!ok) {
        cleanseBuffer(plaintext);
        if (error != nullptr) {
            *error = "AES-256-GCM authentication or decryption failed";
        }
        return std::nullopt;
    }

    if (final_len > 0) {
        // GCM is a stream cipher mode; final_len is expected to be 0.
        cleanseBuffer(plaintext);
        if (error != nullptr) {
            *error = "unexpected trailing bytes from AES-256-GCM";
        }
        return std::nullopt;
    }

    const std::size_t actual_len = static_cast<std::size_t>(out_len);
    if (actual_len < plaintext.size()) {
        OPENSSL_cleanse(plaintext.data() + actual_len, plaintext.size() - actual_len);
        plaintext.resize(actual_len);
    }

    return SecureString(std::move(plaintext));
}

} // namespace spamsheriff::core
