#pragma once
#include "core/platform_file.h"
#include "core/sanitize.h"
#include <openssl/evp.h>
#include <memory>

namespace spamsheriff::core {
// A publisher's public key must be pinned separately from the downloaded data.
// Revalidate on every launch. Missing, partial and corrupt updates use bundled rules.
inline std::optional<std::filesystem::path> signedDirectory(const std::filesystem::path& state) {
    const auto base = state / "routing";
    std::string hash, pub, sig, data;
    if (!readSecureFileBounded(base / "active", 64, false, &hash) || hash.size() != 64 ||
        hash.find_first_not_of("abcdef0123456789") != hash.npos)
        return {};
    auto directory = base / (hash + ".json");
    if (!readSecureFileBounded(base / "publisher.pub", 32, false, &pub) || pub.size() != 32 ||
        !readSecureFileBounded(base / (hash + ".sig"), 64, false, &sig) || sig.size() != 64 ||
        !readSecureFileBounded(directory, 4 * 1024 * 1024, false, &data) || sha256Hex(data) != hash)
        return {};
    auto bytes = [](const std::string& s) { return reinterpret_cast<const unsigned char*>(s.data()); };
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
        EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, bytes(pub), pub.size()), EVP_PKEY_free);
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!key || !ctx || EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) != 1 ||
        EVP_DigestVerify(ctx.get(), bytes(sig), sig.size(), bytes(data), data.size()) != 1)
        return {};
    return directory;
}
} // namespace spamsheriff::core
