#include "core/interfaces.h"
#include "core/paths.h"
#include "core/release.h"
#include "dispatch/oauth.h"
#include "core/platform_file.h"
#include "core/psl.h"
#include "core/sanitize.h"
#include "core/types.h"
#include "core/vault.h"
#include "net/child_process.h"
#include "store/blob_store.h"
#include "store/db.h"
#include "test_platform.h"

#include <nuski/core/json.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <future>
#include <iostream>
#include <limits>
#include <semaphore>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <aclapi.h>
#include <sddl.h>
#include <shellapi.h>
#else
#include <cerrno>
#include <sys/stat.h>
#endif

namespace {

int g_failures = 0;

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
        const auto base = std::filesystem::temp_directory_path();
        path =
            base / ("spamsheriff_test_" + tag + "_" + std::to_string(spamsheriff::test::currentPid()) +
                    "_" + std::to_string(seq.fetch_add(1, std::memory_order_relaxed)));
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
        std::filesystem::create_directories(path, ec);
    }

    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

std::string readWholeFile(const std::filesystem::path& p) {
    std::ifstream ifs(p, std::ios::binary);
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

bool hasPrivatePermissions(const std::filesystem::path& path, unsigned int mode) {
#ifdef _WIN32
    if (mode == 0600U) {
        return spamsheriff::core::verifySecureFilePermissions(path);
    }
    if (!std::filesystem::is_directory(path)) {
        return false;
    }
    // Check the directory's protected DACL and its single inheritable user ACE.
    HANDLE token = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return false;
    }
    alignas(TOKEN_USER) BYTE user[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]{};
    DWORD size = 0;
    const bool got_user = ::GetTokenInformation(token, TokenUser, user, sizeof(user), &size) != 0;
    ::CloseHandle(token);
    PACL acl = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    auto name = path.native();
    if (!got_user ||
        ::GetNamedSecurityInfoW(name.data(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr,
                                nullptr, &acl, nullptr, &descriptor) != ERROR_SUCCESS) {
        return false;
    }
    SECURITY_DESCRIPTOR_CONTROL flags{};
    DWORD revision = 0;
    void* raw = nullptr;
    bool ok = acl && acl->AceCount == 1 &&
              ::GetSecurityDescriptorControl(descriptor, &flags, &revision) &&
              (flags & SE_DACL_PROTECTED) && ::GetAce(acl, 0, &raw);
    if (ok) {
        auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(raw);
        constexpr auto inherit = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
        ok = ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE &&
             (ace->Header.AceFlags & inherit) == inherit &&
             (ace->Mask & FILE_ALL_ACCESS) == FILE_ALL_ACCESS &&
             ::EqualSid(&ace->SidStart, reinterpret_cast<TOKEN_USER*>(user)->User.Sid);
    }
    ::LocalFree(descriptor);
    return ok;
#else
    struct stat st{};
    return ::lstat(path.c_str(), &st) == 0 && (st.st_mode & 07777U) == mode;
#endif
}

bool makePermissive(const std::filesystem::path& path) {
#ifdef _WIN32
    // Keep full owner rights and add read access for Everyone.
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;FA;;;OW)(A;;FR;;;WD)", SDDL_REVISION_1, &descriptor, nullptr)) {
        return false;
    }
    BOOL present = FALSE;
    BOOL defaulted = FALSE;
    PACL acl = nullptr;
    auto name = path.native();
    const bool ok =
        ::GetSecurityDescriptorDacl(descriptor, &present, &acl, &defaulted) && present && acl &&
        ::SetNamedSecurityInfoW(name.data(), SE_FILE_OBJECT,
                                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                nullptr, nullptr, acl, nullptr) == ERROR_SUCCESS;
    ::LocalFree(descriptor);
    return ok;
#else
    return ::chmod(path.c_str(), static_cast<mode_t>(0644)) == 0;
#endif
}

void testPathsAndDataAssets() {
    spamsheriff::core::initProcessRuntime();
    spamsheriff::core::initProcessRuntime(); // idempotent

    const auto psl_path = spamsheriff::core::resolveAssetPath("public_suffix_list.dat");
    const auto psl_path_prefixed = spamsheriff::core::resolveAssetPath("data/public_suffix_list.dat");
    CHECK(psl_path.has_value());
    CHECK(psl_path_prefixed.has_value());
    if (psl_path && psl_path_prefixed) {
        CHECK(*psl_path == *psl_path_prefixed);
    }

    // Verify all declarative JSON data tables exist and parse cleanly with Nuski JsonValue
    for (const char* json_asset : {"esp_signatures.json", "saas_patterns.json", "abuse_routing.json"}) {
        const auto asset = spamsheriff::core::resolveAssetPath(json_asset);
        CHECK(asset.has_value());
        if (asset) {
            const std::string content = readWholeFile(*asset);
            const auto parsed = nuski::core::JsonValue::parse(content);
            CHECK(parsed.has_value());
            if (parsed) {
                CHECK(parsed->getIf<nuski::core::JsonValue::Object>() != nullptr);
            }
        }
    }

    const auto benign = spamsheriff::core::resolveAssetPath("benign_domains.txt");
    CHECK(benign.has_value());

    // Test SPAMSHERIFF_DATA_DIR override precedence
    TempDir override_dir("asset_override");
    {
        std::ofstream ofs(override_dir.path / "custom_probe.txt", std::ios::binary);
        ofs << "override-ok\n";
    }
    const spamsheriff::test::ScopedEnvVar data_override(
        "SPAMSHERIFF_DATA_DIR", spamsheriff::test::utf8PathToString(override_dir.path));
    const auto found_override = spamsheriff::core::resolveAssetPath("custom_probe.txt");
    CHECK(found_override.has_value());
    if (found_override) {
        CHECK(readWholeFile(*found_override) == "override-ok\n");
    }

    // Directories must be rejected as asset or engine file candidates
    std::error_code dir_ec;
    std::filesystem::create_directories(override_dir.path / "dir_not_a_file", dir_ec);
    CHECK(!spamsheriff::core::resolveAssetPath("dir_not_a_file").has_value());

    const spamsheriff::test::ScopedEnvVar engine_override(
        "SPAMSHERIFF_WHODIS_ENGINE",
        spamsheriff::test::utf8PathToString(override_dir.path / "dir_not_a_file"));
    const auto engine_cand = spamsheriff::core::resolveWhodisEnginePath();
    if (engine_cand.has_value()) {
        CHECK(std::filesystem::is_regular_file(*engine_cand));
    }
}

void testSanitizeUtf8AndJson() {
    using spamsheriff::core::isValidUtf8;
    using spamsheriff::core::sanitizeUtf8;
    using spamsheriff::core::sha256Hex;
    using spamsheriff::core::shannonEntropy;
    using spamsheriff::core::stripCrLf;

    // Valid UTF-8 preserved unchanged
    const std::string valid_utf8 = "Hello, M\xC3\xBCnchen \xE2\x9C\x93 \xF0\x9F\x9A\x80";
    CHECK(isValidUtf8(valid_utf8));
    CHECK(sanitizeUtf8(valid_utf8) == valid_utf8);

    // Invalid sequences: Latin-1, truncated 3-byte, overlong, UTF-16 surrogate, stray continuation
    const std::vector<std::string> bad_inputs = {
        std::string("caf\xE9"),
        std::string("trunc\xE2\x82"),
        std::string("overlong\xC0\xAF"),
        std::string("surrogate\xED\xA0\x80"),
        std::string("cont\x80\xBF"),
        std::string("trunc4\xF0\x9F\x98"),
    };

    for (const auto& bad : bad_inputs) {
        CHECK(!isValidUtf8(bad));

        // Verify raw invalid UTF-8 throws in Nuski JsonValue::serialize
        bool threw = false;
        try {
            nuski::core::JsonValue raw_val(bad);
            (void)raw_val.serialize();
        } catch (const std::invalid_argument&) {
            threw = true;
        }
        CHECK(threw);

        // Verify sanitized UTF-8 contains U+FFFD and serializes cleanly without throwing
        const std::string clean = sanitizeUtf8(bad);
        CHECK(isValidUtf8(clean));
        CHECK(clean.find("\xEF\xBF\xBD") != std::string::npos);

        bool clean_threw = false;
        try {
            nuski::core::JsonValue clean_val(clean);
            const std::string serialized = clean_val.serialize();
            CHECK(!serialized.empty());
        } catch (...) {
            clean_threw = true;
        }
        CHECK(!clean_threw);
    }

    // stripCrLf
    const std::string with_crlf = std::string("Subject: ok\r\nBcc: evil@x.tld\n") + std::string(1, '\0') + "tail";
    CHECK(stripCrLf(with_crlf) == "Subject: okBcc: evil@x.tldtail");

    // SHA-256 NIST vectors
    CHECK(sha256Hex("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    CHECK(sha256Hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    // Shannon entropy
    CHECK(shannonEntropy("") == 0.0);
    CHECK(shannonEntropy("aaaaaaaa") == 0.0);
    CHECK(shannonEntropy("0123456789abcdef") > 3.99);
}

void testDomainCanonicalizationPslAndCanary() {
    using spamsheriff::core::canonicalizeDomain;
    using spamsheriff::core::detectCanaryDomain;
    using spamsheriff::core::detectCanarySubdomain;
    using spamsheriff::core::md5Hex;
    using spamsheriff::core::PslLookup;

    // ASCII canonicalization
    const auto c1 = canonicalizeDomain("  EXAMPLE.COM. ");
    CHECK(c1.valid);
    CHECK(c1.ascii_domain == "example.com");
    CHECK(!c1.was_idn);
    CHECK(!c1.mixed_script_homoglyph);

    // Benign IDN (German umlaut, pure Latin script)
    const auto c2 = canonicalizeDomain("m\xC3\xBCnchen.de");
    CHECK(c2.valid);
    CHECK(c2.ascii_domain == "xn--mnchen-3ya.de");
    CHECK(c2.was_idn);
    CHECK(!c2.mixed_script_homoglyph);

    // Mixed-script Latin + Cyrillic 'а' (U+0430) in "pаypal.com"
    const auto c3 = canonicalizeDomain("p\xD0\xB0ypal.com");
    CHECK(c3.valid);
    CHECK(c3.was_idn);
    CHECK(c3.ascii_domain.rfind("xn--", 0) == 0);
    CHECK(c3.mixed_script_homoglyph);

    // Pre-encoded Punycode of the same mixed-script homoglyph
    const auto c4 = canonicalizeDomain(c3.ascii_domain);
    CHECK(c4.valid);
    CHECK(c4.was_idn);
    CHECK(c4.mixed_script_homoglyph);

    // Whole-script Cyrillic confusable under Latin TLD ("аррӏе.com")
    const auto c5 = canonicalizeDomain("\xD0\xB0\xD1\x80\xD1\x80\xD3\x8F\xD0\xB5.com");
    CHECK(c5.valid);
    CHECK(c5.was_idn);
    CHECK(c5.mixed_script_homoglyph);

    // Invalid domains rejected
    CHECK(!canonicalizeDomain("").valid);
    CHECK(!canonicalizeDomain("a..b.com").valid);
    CHECK(!canonicalizeDomain("-leading.com").valid);
    CHECK(!canonicalizeDomain("bad domain.com").valid);

    // Load bundled Mozilla Public Suffix List
    const auto psl_path = spamsheriff::core::resolveAssetPath("public_suffix_list.dat");
    CHECK(psl_path.has_value());
    PslLookup psl;
    std::string psl_err;
    CHECK(psl_path.has_value() && psl.loadFromFile(*psl_path, &psl_err));
    CHECK(psl.ruleCount() > 8000U);

    // Standard ICANN multi-label rule
    const auto r1 = psl.lookup("a.b.example.co.uk");
    CHECK(r1.matched_rule);
    CHECK(r1.is_icann);
    CHECK(r1.public_suffix == "co.uk");
    CHECK(r1.registrable_domain == "example.co.uk");
    CHECK(r1.subdomain_prefix == "a.b");
    CHECK(psl.registrableDomain("a.b.example.co.uk") == "example.co.uk");
    CHECK(psl.isPublicSuffix("co.uk"));
    CHECK(!psl.isPublicSuffix("example.co.uk"));

    // Wildcard (*.ck, *.kawasaki.jp) and exception (!www.ck, !city.kawasaki.jp)
    const auto r_wild = psl.lookup("foo.bar.kawasaki.jp");
    CHECK(r_wild.public_suffix == "bar.kawasaki.jp");
    CHECK(r_wild.registrable_domain == "foo.bar.kawasaki.jp");

    const auto r_exc = psl.lookup("sub.city.kawasaki.jp");
    CHECK(r_exc.public_suffix == "kawasaki.jp");
    CHECK(r_exc.registrable_domain == "city.kawasaki.jp");
    CHECK(r_exc.subdomain_prefix == "sub");

    const auto r_ck_wild = psl.lookup("a.b.ck");
    CHECK(r_ck_wild.public_suffix == "b.ck");
    CHECK(r_ck_wild.registrable_domain == "a.b.ck");

    const auto r_ck_exc = psl.lookup("www.ck");
    CHECK(r_ck_exc.public_suffix == "ck");
    CHECK(r_ck_exc.registrable_domain == "www.ck");

    // Private section toggling (blogspot.com)
    const auto r_priv_on = psl.lookup("myblog.blogspot.com", true);
    CHECK(r_priv_on.is_private);
    CHECK(r_priv_on.public_suffix == "blogspot.com");
    CHECK(r_priv_on.registrable_domain == "myblog.blogspot.com");

    const auto r_priv_off = psl.lookup("myblog.blogspot.com", false);
    CHECK(r_priv_off.is_icann);
    CHECK(r_priv_off.public_suffix == "com");
    CHECK(r_priv_off.registrable_domain == "blogspot.com");

    // Composite passive-DNS canary detection
    const std::vector<std::string> identities = {"alicevictim@example.org"};

    // Benign subdomains should NOT trigger canary
    CHECK(!detectCanaryDomain("www.example.com", psl, identities).is_canary);
    CHECK(!detectCanaryDomain("mail.example.co.uk", psl, identities).is_canary);
    CHECK(!detectCanaryDomain("smtp.newsletter.example.com", psl, identities).is_canary);
    CHECK(!detectCanaryDomain("mx1.example.org", psl, identities).is_canary);
    CHECK(!detectCanarySubdomain("mail").is_canary);
    CHECK(!detectCanarySubdomain("www").is_canary);
    CHECK(!detectCanarySubdomain("marketing").is_canary);
    CHECK(!detectCanarySubdomain("newsletter").is_canary);
    CHECK(!detectCanarySubdomain("notifications").is_canary);

    // Numeric recipient ID (>= 8 decimal digits)
    CHECK(detectCanaryDomain("1234567890.evil.tld", psl, identities).is_canary);

    // Hex run >= 8
    CHECK(detectCanaryDomain("deadbeef.evil.tld", psl, identities).is_canary);
    CHECK(detectCanaryDomain("trk-0123abcd.evil.tld", psl, identities).is_canary);

    // RFC 4648 Base32 runs >= 8 (mixed alpha+digit 2-7) and >= 16 (pure-alpha Base32)
    CHECK(detectCanaryDomain("jbswy3dp.evil.tld", psl, identities).is_canary);
    CHECK(detectCanarySubdomain("jbswydp2").is_canary);
    CHECK(detectCanarySubdomain("jbsw.ydp2").is_canary);
    const auto pure_b32_single = detectCanarySubdomain("jbswydpejbswydpe");
    CHECK(pure_b32_single.is_canary);
    CHECK(std::find(pure_b32_single.reasons.begin(), pure_b32_single.reasons.end(), "base32_run_label") !=
          pure_b32_single.reasons.end());
    const auto pure_b32_split = detectCanarySubdomain("jbswydpe.jbswydpe");
    CHECK(pure_b32_split.is_canary);
    CHECK(std::find(pure_b32_split.reasons.begin(), pure_b32_split.reasons.end(), "base32_run_concat") !=
          pure_b32_split.reasons.end());
    CHECK(detectCanaryDomain("jbswydpejbswydpe.evil.tld", psl, identities).is_canary);

    // UUID
    CHECK(detectCanaryDomain("550e8400-e29b-41d4-a716-446655440000.evil.tld", psl, identities).is_canary);

    // High-entropy label (len >= 12, H > 3.3)
    CHECK(detectCanaryDomain("x9k2m7q4p8z1r6w3.evil.tld", psl, identities).is_canary);

    // Multi-label split tokens
    CHECK(detectCanaryDomain("1234.5678.evil.tld", psl, identities).is_canary);
    CHECK(detectCanaryDomain("dead.beef.evil.tld", psl, identities).is_canary);

    // User identity raw & hashed match (including short configured identities like 'alice')
    CHECK(detectCanaryDomain("alicevictim.evil.tld", psl, identities).is_canary);
    const auto alice_res = detectCanarySubdomain("alice", {"alice"});
    CHECK(alice_res.is_canary);
    CHECK(std::find(alice_res.reasons.begin(), alice_res.reasons.end(), "user_identity_match") !=
          alice_res.reasons.end());
    // Short Base64/Base64URL encoded identity (len == 4, e.g., Base64("bob") == "Ym9i")
    const auto bob_b64_res = detectCanarySubdomain("Ym9i", {"bob"});
    CHECK(bob_b64_res.is_canary);
    CHECK(std::find(bob_b64_res.reasons.begin(), bob_b64_res.reasons.end(), "user_identity_match") !=
          bob_b64_res.reasons.end());
    CHECK(detectCanaryDomain("Ym9i.evil.tld", psl, {"bob"}).is_canary);
    // Distinct Base64URL identity (Base64("ab?") == "YWI/", Base64URL("ab?") == "YWI_")
    CHECK(!detectCanarySubdomain("YWI_").is_canary);
    const auto b64url_res = detectCanarySubdomain("YWI_", {"ab?"});
    CHECK(b64url_res.is_canary);
    CHECK(std::find(b64url_res.reasons.begin(), b64url_res.reasons.end(), "user_identity_match") !=
          b64url_res.reasons.end());
    CHECK(detectCanaryDomain("YWI_.evil.tld", psl, {"ab?"}).is_canary);
    const std::string id_md5 = md5Hex("alicevictim@example.org");
    const std::string split_hash_sub = id_md5.substr(0, 6) + "." + id_md5.substr(6, 6);
    CHECK(detectCanarySubdomain(split_hash_sub, identities).is_canary);
}

void testNativeFileLock() {
    using spamsheriff::core::NativeFileLock;

    TempDir dir("native_lock");
    const auto path = dir.path / "lock";
    const auto other = dir.path / "other.lock";
    std::string error;
    NativeFileLock second;
    {
        NativeFileLock first;
        CHECK(!first.isLocked());
        CHECK(!first.acquire(dir.path, false, &error));
        CHECK(!first.verifyPathIdentity(path));
        CHECK(first.acquire(path, false, &error));
        CHECK(first.acquire(path, true, &error));
        CHECK(!first.acquire(other, false, &error));
        const auto id = first.lockedIdentity();
        CHECK(id.valid && first.verifyPathIdentity(path));
        CHECK(hasPrivatePermissions(path, 0600U));
        CHECK(!second.acquire(path, false, &error));
        CHECK(!second.isLocked());

        NativeFileLock moved(std::move(first));
        CHECK(moved.lockedIdentity() == id);
        CHECK(second.acquire(other, true));
        second = std::move(moved);
        CHECK(second.lockedIdentity() == id);
    }
    // Destruction of both move sources must leave the transferred lock held.
    CHECK(second.verifyPathIdentity(path));
    NativeFileLock contender;
    CHECK(contender.acquire(other, false));
    contender.release();
    CHECK(!contender.acquire(path, false));

    std::error_code ec;
    const auto stale = dir.path / "stale";
    std::filesystem::rename(path, stale, ec);
    CHECK(!ec);
    CHECK(!second.verifyPathIdentity(path));
    CHECK(second.verifyPathIdentity(stale));
    CHECK(contender.acquire(path, false));
    CHECK(contender.lockedIdentity() != second.lockedIdentity());
    CHECK(!second.acquire(path, false));
    second.release();
    second.release();
    CHECK(!second.lockedIdentity().valid);
    contender.release();
    CHECK(second.acquire(path, false));
}

void testSecureFiles() {
    using namespace spamsheriff::core;

    TempDir dir("secure_files");
    CHECK(ensureSecureDir(dir.path));
    const auto path = dir.path / u8"binary \u2603";
    const std::array<uint8_t, 5> original{'a', 0, '\r', '\n', 0xff};
    const std::array<uint8_t, 1> replacement{'b'};
    const std::string expected("a\0\r\n\xff", 5);
    std::string bytes;
    std::string error;
    CHECK(!readSecureFileBounded(path, 10, true, &bytes, &error));
    CHECK(!error.empty());
    CHECK(!writeFileAtomicallySecure(dir.path, original, true));
    CHECK(writeFileAtomicallySecure(path, original, false));
    CHECK(hasPrivatePermissions(path, 0600U));
    CHECK(!writeFileAtomicallySecure(path, replacement, false));
    CHECK(!readSecureFileBounded(path, 10, true, nullptr));
    CHECK(readSecureFileBounded(path, original.size(), true, &bytes));
    CHECK(bytes == expected);
    CHECK(!readSecureFileBounded(path, original.size() - 1, true, &bytes));
    CHECK(bytes.empty());
    CHECK(!readSecureFileBounded(dir.path, 10, false, &bytes));

    auto invalid_path = path;
    invalid_path += std::filesystem::path::value_type{};
    invalid_path += "trailing";
    CHECK(!readSecureFileBounded(invalid_path, 10, true, &bytes));
    CHECK(!writeFileAtomicallySecure(invalid_path, replacement, true));
    CHECK(makePermissive(path));
    CHECK(!readSecureFileBounded(path, 10, true, &bytes));
    CHECK(bytes.empty());
    CHECK(readSecureFileBounded(path, 10, false, &bytes) && bytes == expected);
    CHECK(repairSecureFilePermissions(path, 0600U));
    CHECK(verifySecureFilePermissions(path));

    const auto fresh = dir.path / "new";
    {
        detail::ScopedPublicationSyncHook fail([](const std::filesystem::path&) { return false; });
        CHECK(!writeFileAtomicallySecure(fresh, replacement, false, &error));
        CHECK(!std::filesystem::exists(fresh));
        CHECK(!writeFileAtomicallySecure(path, replacement, true, &error));
        CHECK(readWholeFile(path) == expected);
    }
    CHECK(writeFileAtomicallySecure(path, replacement, true));
    CHECK(readWholeFile(path) == "b");
    CHECK(writeFileAtomicallySecure(path, {}, true));
    CHECK(readSecureFileBounded(path, 0, true, &bytes) && bytes.empty());

    // On sync failure, do not unlink a different file now occupying the path.
    {
        detail::ScopedPublicationSyncHook swap([](const std::filesystem::path& target) {
            std::error_code ec;
            std::filesystem::rename(target, target.parent_path() / "moved", ec);
            if (!ec) {
                std::ofstream(target, std::ios::binary) << "new owner";
            }
            return false;
        });
        CHECK(!writeFileAtomicallySecure(fresh, original, false));
        CHECK(readWholeFile(fresh) == "new owner");
    }
    for (const auto& entry : std::filesystem::directory_iterator(dir.path)) {
        CHECK(!pathToUtf8(entry.path().filename()).starts_with(".tmp."));
    }

    const auto link = dir.path / "dispatch.lock";
    std::error_code ec;
    std::filesystem::create_symlink(path, link, ec);
#ifdef _WIN32
    // Windows may require Developer Mode or the symlink privilege.
    if (ec.value() == static_cast<int>(ERROR_PRIVILEGE_NOT_HELD)) {
        return;
    }
#endif
    CHECK(!ec);
    if (!ec) {
        NativeFileLock lock;
        CHECK(!lock.acquire(link, false));
        spamsheriff::store::DispatchLock dispatch(link);
        CHECK(!dispatch.tryAcquire());
        CHECK(!repairSecureFilePermissions(link, 0600U));
        CHECK(!readSecureFileBounded(link, 10, false, &bytes));
        CHECK(!writeFileAtomicallySecure(link, original, true));
        CHECK(std::filesystem::is_symlink(link));
        CHECK(readWholeFile(path).empty());

        // Reject links before SQLite touches an existing database or sidecar.
        spamsheriff::store::Store store;
        for (const char* name : {"state.db", "state.db-wal", "state.db-shm"}) {
            const auto db_link = dir.path / name;
            std::filesystem::rename(link, db_link, ec);
            CHECK(!ec);
            CHECK(!store.open(dir.path, &error));
            CHECK(!store.isOpen());
            CHECK(readWholeFile(path).empty());
            std::filesystem::rename(db_link, link, ec);
            CHECK(!ec);
        }
        CHECK(store.open(dir.path, &error));
    }
}

void testSecretVault() {
    using spamsheriff::core::SecretVault;

    TempDir dir("vault");
    const auto salt_path = dir.path / "vault.salt";
    const auto keyfile_path = dir.path / "vault.key";

    // Synthetic credential saved by the last v1 build before the rename.
    {
        SecretVault legacy;
        const std::array<uint8_t, SecretVault::kSaltBytes> salt{};
        CHECK(legacy.unlockWithPassphrase("test-only", salt, 1024, 8, 1));
        constexpr auto saved = "AU7Y0Yw3krkVd+5dIMbpHMFbCHJziB7doryqZg1BJrKHAJ0t";
        const auto secret = legacy.decrypt(42, "password", saved);
        CHECK(secret && secret->view() == "example");
        CHECK(!legacy.decrypt(43, "password", saved));
        CHECK(!legacy.decrypt(42, "other", saved));
    }

    // 1. Passphrase mode (EVP_PBE_scrypt)
    SecretVault v_pass;
    std::string err;
    CHECK(v_pass.unlockWithPassphraseFile(salt_path, "correct-horse-battery-staple", 16384, 8, 1, &err));
    CHECK(v_pass.isUnlocked());
    CHECK(v_pass.mode() == SecretVault::KeyMode::PassphraseScrypt);
    CHECK(hasPrivatePermissions(salt_path, 0600U));

    const auto ct1 = v_pass.encrypt(42, "smtp_password", "s3cr3t-pass!", &err);
    const auto ct2 = v_pass.encrypt(42, "smtp_password", "s3cr3t-pass!", &err);
    CHECK(ct1.has_value());
    CHECK(ct2.has_value());
    if (ct1 && ct2) {
        CHECK(*ct1 != *ct2); // Fresh random 96-bit IV each call
        auto envelope = spamsheriff::core::base64Decode(*ct1);
        CHECK(envelope && !envelope->empty() && envelope->front() == 2);
        if (envelope && !envelope->empty()) {
            envelope->front() = 1;
            CHECK(!v_pass.decrypt(42, "smtp_password", spamsheriff::core::base64Encode(*envelope)));
        }

        const auto pt = v_pass.decrypt(42, "smtp_password", *ct1, &err);
        CHECK(pt.has_value());
        if (pt) {
            CHECK(pt->view() == "s3cr3t-pass!");
        }

        // AAD mismatch on profile_id or field_name MUST fail GCM verification
        CHECK(!v_pass.decrypt(43, "smtp_password", *ct1, &err).has_value());
        CHECK(!v_pass.decrypt(42, "imap_password", *ct1, &err).has_value());

        // Tampered ciphertext/tag MUST fail
        std::string tampered = *ct1;
        tampered[tampered.size() / 2] = (tampered[tampered.size() / 2] == 'A') ? 'B' : 'A';
        CHECK(!v_pass.decrypt(42, "smtp_password", tampered, &err).has_value());

        // Re-unlock with same passphrase & salt succeeds; wrong passphrase fails
        SecretVault v_pass_same;
        CHECK(v_pass_same.unlockWithPassphraseFile(salt_path, "correct-horse-battery-staple", 16384, 8, 1, &err));
        const auto pt_same = v_pass_same.decrypt(42, "smtp_password", *ct1, &err);
        CHECK(pt_same.has_value() && pt_same->view() == "s3cr3t-pass!");

        SecretVault v_pass_wrong;
        CHECK(v_pass_wrong.unlockWithPassphraseFile(salt_path, "wrong-passphrase", 16384, 8, 1, &err));
        CHECK(!v_pass_wrong.decrypt(42, "smtp_password", *ct1, &err).has_value());
    }

    // Empty plaintext round-trip
    const auto ct_empty = v_pass.encrypt(1, "empty_field", "", &err);
    CHECK(ct_empty.has_value());
    if (ct_empty) {
        const auto pt_empty = v_pass.decrypt(1, "empty_field", *ct_empty, &err);
        CHECK(pt_empty.has_value() && pt_empty->empty());
    }

    // 2. Keyfile mode (owner-only access enforced)
    SecretVault v_key;
    CHECK(v_key.unlockWithKeyfile(keyfile_path, true, &err));
    CHECK(v_key.mode() == SecretVault::KeyMode::Keyfile);
    CHECK(hasPrivatePermissions(keyfile_path, 0600U));

    const auto ct_kf = v_key.encrypt(7, "imap_password", "imap-secret", &err);
    CHECK(ct_kf.has_value());
    if (ct_kf) {
        SecretVault v_key_reload;
        CHECK(v_key_reload.unlockWithKeyfile(keyfile_path, false, &err));
        const auto pt_kf = v_key_reload.decrypt(7, "imap_password", *ct_kf, &err);
        CHECK(pt_kf.has_value() && pt_kf->view() == "imap-secret");
    }

    // Overly permissive keyfile MUST be rejected
    CHECK(makePermissive(keyfile_path));
    CHECK(!spamsheriff::core::verifySecureFilePermissions(keyfile_path));
    SecretVault v_key_badperm;
    CHECK(!v_key_badperm.unlockWithKeyfile(keyfile_path, false, &err));
    CHECK(!v_key_badperm.unlockWithKeyfile(keyfile_path, true, &err));
    CHECK(!v_key_badperm.isUnlocked());

    // 3. Session-ephemeral mode & lock()
    SecretVault v_eph;
    CHECK(v_eph.unlockEphemeral(&err));
    CHECK(v_eph.mode() == SecretVault::KeyMode::SessionEphemeral);
    const auto ct_eph = v_eph.encrypt(9, "token", "ephemeral-secret", &err);
    CHECK(ct_eph.has_value());
    if (ct_eph) {
        const auto pt_eph = v_eph.decrypt(9, "token", *ct_eph, &err);
        CHECK(pt_eph.has_value() && pt_eph->view() == "ephemeral-secret");
    }
    v_eph.lock();
    CHECK(!v_eph.isUnlocked());
    CHECK(!v_eph.encrypt(9, "token", "nope", &err).has_value());
    if (ct_eph) {
        CHECK(!v_eph.decrypt(9, "token", *ct_eph, &err).has_value());
    }

    // 4. Failed unlock MUST clear any previously unlocked key
    {
        SecretVault v_clear;
        CHECK(v_clear.unlockEphemeral(&err));
        const auto ct_prior = v_clear.encrypt(10, "pw", "prior-secret", &err);
        CHECK(ct_prior.has_value());

        // Fail unlockWithKeyfile -> prior ephemeral key must be cleared
        CHECK(!v_clear.unlockWithKeyfile(dir.path / "missing.key", false, &err));
        CHECK(!v_clear.isUnlocked());
        CHECK(v_clear.mode() == SecretVault::KeyMode::Locked);
        CHECK(!v_clear.encrypt(10, "pw", "should-fail", &err).has_value());
        if (ct_prior) {
            CHECK(!v_clear.decrypt(10, "pw", *ct_prior, &err).has_value());
        }

        // Fail unlockWithPassphraseFile (bad permissions on salt) -> prior key must be cleared
        CHECK(v_clear.unlockEphemeral(&err));
        CHECK(v_clear.isUnlocked());
        CHECK(!v_clear.unlockWithPassphraseFile(keyfile_path, "pass", 16384, 8, 1, &err));
        CHECK(!v_clear.isUnlocked());
        CHECK(v_clear.mode() == SecretVault::KeyMode::Locked);
    }

    // 5. Concurrent keyfile & salt creation must never clobber an existing winner
    {
        const auto race_key_path = dir.path / "race.key";
        constexpr int kThreads = 8;
        std::array<SecretVault, kThreads> vaults;
        std::array<bool, kThreads> ok{};
        std::promise<void> key_go;
        auto key_go_fut = key_go.get_future().share();
        std::atomic<int> key_ready{0};
        std::vector<std::thread> threads;
        threads.reserve(kThreads);
        for (int i = 0; i < kThreads; ++i) {
            threads.emplace_back([&, i]() {
                key_ready.fetch_add(1, std::memory_order_release);
                key_go_fut.wait();
                std::string terr;
                ok[i] = vaults[i].unlockWithKeyfile(race_key_path, true, &terr);
            });
        }
        while (key_ready.load(std::memory_order_acquire) < kThreads) {
            std::this_thread::yield();
        }
        key_go.set_value();
        for (auto& t : threads) {
            t.join();
        }
        for (int i = 0; i < kThreads; ++i) {
            CHECK(ok[i]);
        }
        CHECK(hasPrivatePermissions(race_key_path, 0600U));
        std::filesystem::path key_lock_path = race_key_path;
        key_lock_path += ".lock";
        CHECK(hasPrivatePermissions(key_lock_path, 0600U));
        const std::string key_bytes_before = readWholeFile(race_key_path);
        CHECK(key_bytes_before.size() == SecretVault::kKeyBytes);

        // All concurrently initialized vaults MUST share the exact same winning key
        const auto ct_race = vaults[0].encrypt(100, "smtp", "shared-secret", &err);
        CHECK(ct_race.has_value());
        if (ct_race) {
            for (int i = 1; i < kThreads; ++i) {
                const auto pt_race = vaults[i].decrypt(100, "smtp", *ct_race, &err);
                CHECK(pt_race.has_value() && pt_race->view() == "shared-secret");
            }
        }

        // Re-running unlockWithKeyfile on existing file preserves exact bytes
        SecretVault v_preserve;
        CHECK(v_preserve.unlockWithKeyfile(race_key_path, true, &err));
        CHECK(readWholeFile(race_key_path) == key_bytes_before);

        // Existing invalid/bad-mode keyfile MUST never be clobbered when create_if_missing=true
        const auto bad_existing_key = dir.path / "bad_existing.key";
        {
            std::ofstream ofs(bad_existing_key, std::ios::binary | std::ios::trunc);
            ofs << "do-not-clobber";
        }
        CHECK(spamsheriff::core::repairSecureFilePermissions(bad_existing_key, 0600U));
        SecretVault v_noclub;
        CHECK(!v_noclub.unlockWithKeyfile(bad_existing_key, true, &err));
        CHECK(readWholeFile(bad_existing_key) == "do-not-clobber");

        // Concurrent passphrase salt initialization
        const auto race_salt_path = dir.path / "race.salt";
        constexpr int kSaltThreads = 4;
        std::array<SecretVault, kSaltThreads> salt_vaults;
        std::array<bool, kSaltThreads> salt_ok{};
        std::promise<void> salt_go;
        auto salt_go_fut = salt_go.get_future().share();
        std::atomic<int> salt_ready{0};
        std::vector<std::thread> salt_threads;
        salt_threads.reserve(kSaltThreads);
        for (int i = 0; i < kSaltThreads; ++i) {
            salt_threads.emplace_back([&, i]() {
                salt_ready.fetch_add(1, std::memory_order_release);
                salt_go_fut.wait();
                std::string terr;
                salt_ok[i] = salt_vaults[i].unlockWithPassphraseFile(
                    race_salt_path, "concurrent-passphrase", 16384, 8, 1, &terr);
            });
        }
        while (salt_ready.load(std::memory_order_acquire) < kSaltThreads) {
            std::this_thread::yield();
        }
        salt_go.set_value();
        for (auto& t : salt_threads) {
            t.join();
        }
        for (int i = 0; i < kSaltThreads; ++i) {
            CHECK(salt_ok[i]);
        }
        CHECK(hasPrivatePermissions(race_salt_path, 0600U));
        std::filesystem::path salt_lock_path = race_salt_path;
        salt_lock_path += ".lock";
        CHECK(hasPrivatePermissions(salt_lock_path, 0600U));
        const std::string salt_bytes_before = readWholeFile(race_salt_path);
        CHECK(salt_bytes_before.size() == SecretVault::kSaltBytes);

        const auto ct_salt = salt_vaults[0].encrypt(200, "imap", "salt-secret", &err);
        CHECK(ct_salt.has_value());
        if (ct_salt) {
            for (int i = 1; i < kSaltThreads; ++i) {
                const auto pt_salt = salt_vaults[i].decrypt(200, "imap", *ct_salt, &err);
                CHECK(pt_salt.has_value() && pt_salt->view() == "salt-secret");
            }
        }
        SecretVault v_salt_preserve;
        CHECK(v_salt_preserve.unlockWithPassphraseFile(
            race_salt_path, "concurrent-passphrase", 16384, 8, 1, &err));
        CHECK(readWholeFile(race_salt_path) == salt_bytes_before);
    }

    // 6. Publication failures must remove unsynced secrets under the lock.
    {
#ifndef _WIN32
        auto fail_open_dir = [](const char*, int) -> int {
            errno = EACCES;
            return -1;
        };
        auto fail_fsync_dir = [](int) -> int {
            errno = EIO;
            return -1;
        };

        const auto open_fail_key = dir.path / "dir_open_fail.key";
        {
            spamsheriff::core::detail::ScopedDirSyncHooks hooks(fail_open_dir, nullptr);
            for (int attempt = 0; attempt < 2; ++attempt) {
                SecretVault v_open_fail;
                std::string dir_err;
                CHECK(!v_open_fail.unlockWithKeyfile(open_fail_key, true, &dir_err));
                CHECK(!v_open_fail.isUnlocked());
                CHECK(!dir_err.empty());
                CHECK(!std::filesystem::exists(open_fail_key));
            }
        }
#endif
        const auto fsync_fail_key = dir.path / "dir_fsync_fail.key";
        const auto fsync_fail_salt = dir.path / "dir_fsync_fail.salt";
        {
#ifdef _WIN32
            spamsheriff::core::detail::ScopedPublicationSyncHook hooks(
                [](const std::filesystem::path&) { return false; });
#else
            spamsheriff::core::detail::ScopedDirSyncHooks hooks(nullptr, fail_fsync_dir);
#endif
            // Repeated retries while fsync fails MUST keep failing and leave no unsynced file on disk.
            for (int attempt = 0; attempt < 2; ++attempt) {
                SecretVault v_key_fail;
                std::string key_err;
                CHECK(!v_key_fail.unlockWithKeyfile(fsync_fail_key, true, &key_err));
                CHECK(!v_key_fail.isUnlocked());
                CHECK(!key_err.empty());
                CHECK(!std::filesystem::exists(fsync_fail_key));

                SecretVault v_fsync_fail;
                std::string dir_err;
                CHECK(!v_fsync_fail.unlockWithPassphraseFile(
                    fsync_fail_salt, "test-passphrase", 16384, 8, 1, &dir_err));
                CHECK(!v_fsync_fail.isUnlocked());
                CHECK(!dir_err.empty());
                CHECK(!std::filesystem::exists(fsync_fail_salt));
            }
        }

        // Normal creation works cleanly on the same paths once hooks are restored
        SecretVault v_after_hooks;
        std::string ok_err;
        CHECK(v_after_hooks.unlockWithKeyfile(fsync_fail_key, true, &ok_err));
        CHECK(v_after_hooks.isUnlocked());
        CHECK(hasPrivatePermissions(fsync_fail_key, 0600U));

        SecretVault v_salt_after_hooks;
        CHECK(v_salt_after_hooks.unlockWithPassphraseFile(
            fsync_fail_salt, "test-passphrase", 16384, 8, 1, &ok_err));
        CHECK(v_salt_after_hooks.isUnlocked());
        CHECK(hasPrivatePermissions(fsync_fail_salt, 0600U));
    }

    // Pause after rename, while the publisher can still roll the file back.
    for (const bool salt : {false, true}) {
        using namespace std::chrono_literals;
        static std::binary_semaphore renamed{0};
        static std::binary_semaphore resume{0};
        static std::atomic<bool> first_sync;
        first_sync = true;
        spamsheriff::core::detail::ScopedPublicationSyncHook hooks([](const std::filesystem::path&) {
            if (first_sync.exchange(false)) {
                renamed.release();
                resume.acquire();
            }
            return false;
        });

        const auto path = dir.path / (salt ? "pending.salt" : "pending.key");
        auto unlock = [&](bool create) {
            SecretVault vault;
            const bool ok = salt
                ? vault.unlockWithPassphraseFile(path, "test-passphrase", 1024, 8, 1)
                : vault.unlockWithKeyfile(path, create);
            return ok || vault.isUnlocked();
        };
        auto writer = std::async(std::launch::async, unlock, true);
        CHECK(renamed.try_acquire_for(5s));
        CHECK(std::filesystem::exists(path));
        std::promise<void> started;
        auto reader = std::async(std::launch::async, [&]() {
            started.set_value();
            return unlock(false);
        });
        started.get_future().wait();
        CHECK(reader.wait_for(50ms) == std::future_status::timeout);
        resume.release();
        CHECK(!writer.get());
        // The key is gone. A salt reader retries creation and hits the same I/O error.
        CHECK(!reader.get());
        CHECK(!std::filesystem::exists(path));
    }

    // 7. SecureString move semantics & explicit clear
    {
        spamsheriff::core::SecureString s1("top-secret-heap-value");
        CHECK(s1.view() == "top-secret-heap-value");
        spamsheriff::core::SecureString s2(std::move(s1));
        // SecureString guarantees an empty source after a move.
        CHECK(s1.empty()); // NOLINT(bugprone-use-after-move)
        CHECK(s2.view() == "top-secret-heap-value");
        s2.clear();
        CHECK(s2.empty());
    }
}

void testBlobStore() {
    using spamsheriff::store::BlobStore;

    TempDir dir("blobs");
    const std::size_t kSmallLru = 256U * 1024U; // 256 KiB cap for deterministic eviction test
    BlobStore store(dir.path / "store_root", kSmallLru);
    std::string err;
    CHECK(store.init(&err));
    CHECK(hasPrivatePermissions(dir.path / "store_root", 0700U));
    CHECK(hasPrivatePermissions(dir.path / "store_root" / "blobs", 0700U));

    // Highly compressible raw email payload
    std::string raw_email = "From: spammer@evil.tld\r\nSubject: Buy now\r\n\r\n";
    for (int i = 0; i < 400; ++i) {
        raw_email.append("Repeated spam payload line 0123456789\r\n");
    }
    raw_email.push_back('\0');
    raw_email.append("binary-tail");

    const auto key_opt = store.put(raw_email, &err);
    CHECK(key_opt.has_value());
    if (!key_opt) {
        return;
    }

    // Content-addressed dedup returns identical key
    const auto key_dup = store.put(raw_email, &err);
    CHECK(key_dup.has_value() && *key_dup == *key_opt);

    const auto blob_file = store.blobPath(*key_opt);
    CHECK(blob_file.has_value());
    if (blob_file) {
        CHECK(hasPrivatePermissions(blob_file->parent_path(), 0700U));
        CHECK(hasPrivatePermissions(*blob_file, 0600U));
        // Verify zlib compression actually shrunk the file on disk
        CHECK(std::filesystem::file_size(*blob_file) < raw_email.size() / 4U);
    }

    // Hit from RAM cache
    const auto from_cache = store.get(*key_opt, &err);
    CHECK(from_cache.has_value() && *from_cache == raw_email);
    CHECK(store.stats().cache_hits >= 1U);

    // Reload from disk after clearing RAM cache
    store.clearCache();
    const auto from_disk = store.get(*key_opt, &err);
    CHECK(from_disk.has_value() && *from_disk == raw_email);
    CHECK(store.stats().cache_misses >= 1U);

    // Corrupt/truncate blob on disk + relax permissions -> re-put MUST validate, repair & restore 0600
    if (blob_file) {
        {
            std::ofstream corrupt_ofs(*blob_file, std::ios::binary | std::ios::trunc);
            corrupt_ofs << "TRUNCATED_CORRUPT";
        }
        CHECK(makePermissive(*blob_file));
        store.clearCache();
        CHECK(!store.get(*key_opt, &err).has_value());

        const auto repaired_key = store.put(raw_email, &err);
        CHECK(repaired_key.has_value() && *repaired_key == *key_opt);
        CHECK(hasPrivatePermissions(*blob_file, 0600U));

        store.clearCache();
        const auto after_repair = store.get(*key_opt, &err);
        CHECK(after_repair.has_value() && *after_repair == raw_email);

        // Permission hardening on an otherwise valid existing blob
        CHECK(makePermissive(*blob_file));
        const auto hardened_key = store.put(raw_email, &err);
        CHECK(hardened_key.has_value() && *hardened_key == *key_opt);
        CHECK(hasPrivatePermissions(*blob_file, 0600U));
    }

    // A corrupt length must be rejected before allocation or narrowing to zlib.
    if (blob_file) {
        std::array<uint8_t, 12> oversized{'S', 'K', 'Z', '1', 0, 0, 0, 0, 1, 0, 0, 0};
        CHECK(spamsheriff::core::writeFileAtomicallySecure(*blob_file, oversized, true));
        store.clearCache();
        CHECK(!store.get(*key_opt, &err));
        BlobStore large_limit(dir.path / "store_root", 0, std::numeric_limits<std::size_t>::max());
#ifdef _WIN32
        CHECK(!large_limit.get(*key_opt, &err));
#endif
        {
            spamsheriff::core::detail::ScopedPublicationSyncHook fail(
                [](const std::filesystem::path&) { return false; });
            CHECK(!store.put(raw_email, &err));
            CHECK(!store.get(*key_opt, &err));
        }
        CHECK(large_limit.put(raw_email, &err) == key_opt);
        CHECK(large_limit.get(*key_opt, &err) == raw_email);
    }

    // Bounded LRU eviction test: insert 10 distinct 64 KiB blobs into 256 KiB LRU
    std::vector<std::string> keys;
    for (int i = 0; i < 10; ++i) {
        std::string payload(64U * 1024U, static_cast<char>('A' + i));
        payload[0] = static_cast<char>(i);
        const auto k = store.put(payload, &err);
        CHECK(k.has_value());
        if (k) {
            keys.push_back(*k);
        }
        CHECK(store.stats().current_cache_bytes <= kSmallLru);
    }
    CHECK(store.stats().cache_evictions >= 6U);
    CHECK(store.stats().current_cache_bytes <= kSmallLru);

    // Evicted first blob still loads transparently from disk
    if (!keys.empty()) {
        const auto reloaded = store.get(keys.front(), &err);
        CHECK(reloaded.has_value() && reloaded->size() == 64U * 1024U);
    }

    // Verify path-traversal / invalid SHA-256 keys are rejected
    CHECK(!store.get("../../etc/passwd", &err).has_value());

    // Verify default 16 MiB cache constant
    CHECK(BlobStore::kDefaultMaxCacheBytes == 16U * 1024U * 1024U);
}

void testWhitelistSchemaUpgrade() {
    using namespace spamsheriff::core;
    TempDir dir("whitelist_upgrade");
    spamsheriff::store::Store store;
    CHECK(store.open(dir.path));
    MessageRecord msg;
    msg.sha256 = msg.blob_sha256 = sha256Hex("existing-message");
    const auto id = store.insertMessage(msg);
    CHECK(id.has_value());
    store.close();

    // Recreate the previous schema while retaining a real message.
    sqlite3* db = nullptr;
    const int rc =
        sqlite3_open_v2(pathToUtf8(dir.path / "state.db").c_str(), &db, SQLITE_OPEN_READWRITE, nullptr);
    CHECK(rc == SQLITE_OK);
    if (rc == SQLITE_OK) {
        CHECK(sqlite3_exec(db, "DROP TABLE whitelists", nullptr, nullptr, nullptr) == SQLITE_OK);
    }
    CHECK(sqlite3_close(db) == SQLITE_OK);

    CHECK(makePermissive(dir.path / "state.db"));
    CHECK(store.open(dir.path));
    CHECK(hasPrivatePermissions(dir.path / "state.db", 0600U));
    const auto existing = store.getMessageById(id.value_or(0));
    CHECK(existing && existing->sha256 == msg.sha256);
    CHECK(store.addWhitelist("trusted.example", "domain", "upgraded", 123));
    CHECK(store.isWhitelistedEntry("trusted.example"));
}

void testCasesAndUpdates() {
    using namespace spamsheriff;
    using namespace spamsheriff::core;
    using cases::Action;
    TempDir dir("case-history");
    store::Store db;
    CHECK(db.open(dir.path));
    MessageRecord m;
    m.sha256 = m.blob_sha256 = sha256Hex("report");
    m.subject_utf8 = "Bonus for you";
    m.arrived_at = 100;
    auto mail = db.insertMessage(m).value_or(0);
    TargetRecord t;
    t.msg_id = mail;
    t.operator_name = "Test provider";
    t.abuse_contact = "abuse@one.example";
    t.decision_state = DecisionState::Rejected;
    auto a = db.insertTarget(t).value_or(0);
    t.abuse_contact = "abuse@two.example";
    auto b = db.insertTarget(t).value_or(0);
    CHECK(a && b && a != b);
    CHECK(db.logCase(a, {200, Action::Submitted, {}, {}, {}}));
    CHECK(!db.logCase(a, {201, Action::Submitted, {}, {}, {}}));
    CHECK(db.getTargetById(a)->form_submitted && !db.getTargetById(b)->form_submitted);
    CHECK(db.getTargetById(a)->decision_state == DecisionState::Rejected);
    CHECK(db.logCase(a, {210, Action::Note, "ABC-574", "Form confirmation", {}}));
    auto r = cases::parseReply("From: support@one.example\r\nMessage-ID: <r@example>\r\nSubject: [ABC-574]\r\n"
                               "In-Reply-To: <arf-101@report.example>\r\n\r\nWe received your message. This does "
                               "not mean the problem is resolved.");
    CHECK(r && r->excerpt.find("received") != r->excerpt.npos);
    if (!r) return;
    CHECK(r->candidates(db.listCases()) == std::vector<int64_t>{a});
    CHECK(db.matchesReply(*r));
    CHECK(db.listCases(false).size() == 2);
    auto digest = db.listCases();
    for (auto& rec : digest)
        rec.references = {"<arf-101@report.example>"};
    CHECK(r->candidates(digest).size() == 2);
    auto close = *r;
    close.subject = "ABC-5742";
    CHECK(close.candidates(db.listCases()).empty());
    CHECK(!db.matchesReply(close));

    // Microsoft CDOC SIR* replies strip In-Reply-To / References and reply from cdoccm@microsoft.com
    // with "SIR<digits> - FW: <original subject>" (sometimes truncated after 35+ chars).
    {
        MessageRecord ms_msg;
        ms_msg.sha256 = ms_msg.blob_sha256 = sha256Hex("ms-cdoc-reply-test");
        ms_msg.subject_utf8 = "Throw away your glasses: 10-second ritual rejuvenates 96% of eye cells";
        ms_msg.arrived_at = 150;
        const auto ms_mid = db.insertMessage(ms_msg).value_or(0);
        TargetRecord ms_t;
        ms_t.msg_id = ms_mid;
        ms_t.operator_name = "Microsoft 365 / Exchange Online";
        ms_t.abuse_contact = "junk@office365.microsoft.com";
        ms_t.decision_state = DecisionState::Accepted;
        const auto ms_tid = db.insertTarget(ms_t).value_or(0);
        CHECK(ms_tid > 0);

        auto cdoc = cases::parseReply(
            "From: CDOC Case Management <cdoccm@microsoft.com>\r\n"
            "Message-ID: <sir-1@microsoft.com>\r\n"
            "Subject: SIR25732581 - FW: Throw away your glasses: 10-second ritual\r\n"
            " rejuvenates 96% of eye  cell\r\n\r\n"
            "To report junk mail from Office 365 tenants, send to junk@office365.microsoft.com.\r\n");
        CHECK(cdoc.has_value());
        if (cdoc) {
            CHECK(cdoc->candidates(db.listCases()) == std::vector<int64_t>{ms_tid});
            CHECK(db.matchesReply(*cdoc));
        }

        // Unrelated freemail sender echoing same subject must NOT match!
        auto fake_reply = cases::parseReply(
            "From: spammer@gmail.com\r\n"
            "Message-ID: <fake-1@gmail.com>\r\n"
            "Subject: FW: Throw away your glasses: 10-second ritual rejuvenates 96% of eye cells\r\n\r\nHi\r\n");
        CHECK(fake_reply.has_value());
        if (fake_reply) {
            CHECK(fake_reply->candidates(db.listCases()).empty());
            CHECK(!db.matchesReply(*fake_reply));
        }
        CHECK(db.deleteMessage(ms_mid));
    }
    CHECK(db.queueReply(*r));
    CHECK(!db.queueReply(*r));
    CHECK(db.pendingReplies().size() == 1);
    if (db.pendingReplies().empty()) return;
    auto id = db.pendingReplies().front().id;
    CHECK(db.logCase(a, {235, Action::Acknowledged, {}, {}, {}}, id));
    CHECK(!db.logCase(b, {240, Action::Resolved, {}, {}, {}}, id));
    CHECK(db.pendingReplies().empty());
    CHECK(db.setMessagesArchived({mail}, true));
    CHECK(!db.logCase(b, {250, Action::Submitted, {}, {}, {}}));
    CHECK(db.stageImport(m.sha256));
    CHECK(db.setPreference("test", "remember"));
    db.close();
    CHECK(db.open(dir.path));
    CHECK(db.pendingImports() == std::vector<std::string>{m.sha256});
    db.finishImport(m.sha256);
    CHECK(db.pendingImports().empty() && db.preference("test") == "remember");
    auto records = db.listCases();
    CHECK(records.size() == 2);
    for (auto& c : records)
        if (c.target == a) {
            CHECK(c.archived && c.matches("abc-574") && c.status() == "Acknowledged");
            CHECK(c.history.size() == 3 && !c.history.back().reply.empty());
            c.campaign = "abc";
        }
    core::RowSummary later;
    later.cluster_id = "abc";
    later.arrived_at = 243;
    auto impact = cases::summarize(records, {later});
    CHECK(impact.providers.size() == 1 && impact.recurring == 1 && impact.repeated == 1);
    if (!impact.providers.empty()) {
        auto& p = impact.providers[0];
        CHECK(p.rejected == 2 && p.forms == 1 && p.resolved == 0 && p.acknowledged == 1 &&
              p.response_seconds == 35);
    }
    CHECK(db.setMessagesArchived({mail}, false));
    CHECK(db.logCase(a, {255, Action::Reopened, {}, {}, {}}));
    CHECK(!db.getTargetById(a)->form_submitted);
    CHECK(db.logCase(a, {270, Action::Resolved, "ABC-574", "Provider confirmed removal", {}}));
    CHECK(db.deleteMessage(mail));
    CHECK(db.listCases().empty() && db.pendingReplies().empty());
    auto auth = dispatch::oauth::profile("google", "reader@example.org", ProfileKind::Imap);
    CHECK(auth && auth->port == 993);
    auto entry = std::string(dispatch::oauth::marker) + "google\nreader@example.org\n1000\nmock.test";
    CHECK(auth && !dispatch::oauth::encode(*auth, entry, 100).empty());
    CHECK(auth && dispatch::oauth::encode(*auth, entry, 1001).empty());
    if (auth) {
        auth->host = "unrelated.example";
        CHECK(dispatch::oauth::encode(*auth, entry, 100).empty());
    }
    std::vector<cases::Record> large(20000);
    for (size_t i = 0; i < large.size(); ++i) {
        auto& record = large[i];
        record.provider = "Provider " + std::to_string(i % 50);
        record.delivery = "ACCEPTED";
        record.ticket = "CASE-" + std::to_string(i);
        record.target = static_cast<int64_t>(i + 1);
    }
    cases::Reply lookup;
    lookup.subject = "Re: CASE-19753";
    CHECK(lookup.candidates(large) == std::vector<int64_t>{19754});
    auto perf = cases::summarize(large, {});
    CHECK(perf.providers.size() == 50 && perf.providers[0].accepted == 400 && perf.providers[0].open == 400);
    CHECK(release::version("v0.10.0") > release::version("0.9.8"));
    CHECK(!release::version("0.5") && !release::version("v9.2.0-rc"));
    std::string meta =
        R"({"tag_name":"v1.2.3","assets":[{"name":"spamsheriff-1.2.3-x","browser_download_url":"https://github.com/masterhej/spamsheriff/releases/download/v1.2.3/spamsheriff-1.2.3-x","digest":"sha256:)" +
        sha256Hex("build") + R"("}]})";
    auto asset = release::select(meta, "-x");
    CHECK(asset && asset->matches("build") && !asset->matches("tampered"));
    meta.replace(meta.find("github.com"), 10, "other.test");
    CHECK(!release::select(meta, "-x"));
}

void testDeleteDigestMember() {
    using namespace spamsheriff::core;
    TempDir dir("digest_member");
    spamsheriff::store::Store store;
    CHECK(store.open(dir.path));
    for (const auto active : {DecisionState::Queued, DecisionState::Sending}) {
        MessageRecord msg;
        msg.sha256 = msg.blob_sha256 = sha256Hex(toString(active));
        TargetRecord target;
        target.msg_id = store.insertMessage(msg).value_or(0);
        target.abuse_contact = "desk@reports.example";
        target.decision_state = active;
        const auto tid = store.insertTarget(target).value_or(0);
        CHECK(tid && store.listOutboxForTarget(tid).empty());
        std::string error;
        CHECK(!store.deleteMessage(target.msg_id, &error) && !error.empty());
        const auto retained = store.getTargetById(tid);
        CHECK(retained && retained->decision_state == active);
        const auto done = active == DecisionState::Queued ? DecisionState::Deferred : DecisionState::Accepted;
        CHECK(store.updateTargetDecision(tid, done));
        CHECK(store.deleteMessage(target.msg_id));
        CHECK(!store.getTargetById(tid));
    }
}

void testSplitSqliteStoreAndDispatchLock() {
    using namespace spamsheriff::core;
    using namespace spamsheriff::store;

    TempDir dir("sqlite");
    Store store;
    std::string err;
    CHECK(store.open(dir.path / "data", &err));
    CHECK(store.isOpen());

    // Verify permissions on data dir and both split SQLite DB files
    CHECK(hasPrivatePermissions(dir.path / "data", 0700U));
    for (const char* name : {"cache.db", "state.db"}) {
        for (const char* suffix : {"", "-wal", "-shm"}) {
            CHECK(hasPrivatePermissions(dir.path / "data" / (std::string(name) + suffix), 0600U));
        }
    }

    // Verify permanent PRAGMA configuration (cache.db WAL+NORMAL, state.db WAL+FULL+FK)
    const auto cache_jm = store.queryCachePragma("journal_mode");
    const auto cache_sync = store.queryCachePragma("synchronous");
    CHECK(cache_jm.has_value() && toLowerAscii(*cache_jm) == "wal");
    CHECK(cache_sync.has_value() && *cache_sync == "1"); // NORMAL = 1

    const auto state_jm = store.queryStatePragma("journal_mode");
    const auto state_sync = store.queryStatePragma("synchronous");
    const auto state_fk = store.queryStatePragma("foreign_keys");
    CHECK(state_jm.has_value() && toLowerAscii(*state_jm) == "wal");
    CHECK(state_sync.has_value() && *state_sync == "2"); // FULL = 2
    CHECK(state_fk.has_value() && *state_fk == "1");     // ON = 1

    // intel_cache round-trip
    IntelCacheEntry ic;
    ic.cache_key = "dns:TXT:example.com";
    ic.source = "c-ares";
    ic.payload_json = R"({"records":["v=spf1 -all"]})";
    ic.raw_zblob = {0x78, 0x9c, 0x01};
    ic.fetched_at = 1700000000;
    ic.ttl_s = 3600;
    CHECK(store.putIntelCache(ic, &err));
    const auto ic_got = store.getIntelCache(ic.cache_key);
    CHECK(ic_got.has_value());
    if (ic_got) {
        CHECK(ic_got->payload_json == ic.payload_json);
        CHECK(ic_got->raw_zblob == ic.raw_zblob);
        CHECK(ic_got->ttl_s == 3600);
    }

    // cidr_cache PK(prefix_bytes, prefix_len) and CHECK(length(prefix_bytes) IN (4, 16))
    CidrCacheEntry cidr4;
    cidr4.prefix_bytes = {198, 51, 100, 0};
    cidr4.prefix_len = 24;
    cidr4.asn = 64512;
    cidr4.rir = "ARIN";
    cidr4.block_type = CidrBlockType::Assigned;
    cidr4.org_name = "Example Spam Host";
    cidr4.abuse_emails = {"abuse@example-host.net"};
    cidr4.fetched_at = 1700000000;
    cidr4.ttl_s = 86400;
    CHECK(store.putCidrCache(cidr4, &err));

    CidrCacheEntry cidr6;
    cidr6.prefix_bytes = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    cidr6.prefix_len = 48;
    cidr6.asn = 64513;
    cidr6.rir = "RIPE";
    cidr6.block_type = CidrBlockType::Allocated;
    cidr6.org_name = "IPv6 Net";
    cidr6.abuse_emails = {"abuse@v6.example.net"};
    cidr6.fetched_at = 1700000000;
    cidr6.ttl_s = 86400;
    CHECK(store.putCidrCache(cidr6, &err));

    const auto cidr4_got = store.getCidrCache(cidr4.prefix_bytes, 24);
    CHECK(cidr4_got.has_value() && cidr4_got->asn == 64512 && cidr4_got->abuse_emails.size() == 1U);
    CHECK(store.listCidrCache().size() == 2U);

    // Invalid prefix_bytes length (5 bytes and 0 bytes) MUST fail
    CidrCacheEntry cidr_bad = cidr4;
    cidr_bad.prefix_bytes = {1, 2, 3, 4, 5};
    CHECK(!store.putCidrCache(cidr_bad, &err));
    cidr_bad.prefix_bytes.clear();
    CHECK(!store.putCidrCache(cidr_bad, &err));

    // Invalid IPv4 /33 and IPv6 /129 MUST be rejected
    CidrCacheEntry cidr_bad_v4_len = cidr4;
    cidr_bad_v4_len.prefix_len = 33;
    CHECK(!store.putCidrCache(cidr_bad_v4_len, &err));

    CidrCacheEntry cidr_bad_v6_len = cidr6;
    cidr_bad_v6_len.prefix_len = 129;
    CHECK(!store.putCidrCache(cidr_bad_v6_len, &err));

    // Unmasked host bits MUST be zero-masked on putCidrCache()
    CidrCacheEntry cidr_unmasked = cidr4;
    cidr_unmasked.prefix_bytes = {203, 0, 113, 77};
    cidr_unmasked.prefix_len = 24;
    cidr_unmasked.asn = 64520;
    CHECK(store.putCidrCache(cidr_unmasked, &err));
    const auto cidr_masked_got = store.getCidrCache({203, 0, 113, 0}, 24);
    CHECK(cidr_masked_got.has_value());
    if (cidr_masked_got) {
        const std::vector<uint8_t> expected_v4 = {203, 0, 113, 0};
        CHECK(cidr_masked_got->prefix_bytes == expected_v4);
        CHECK(cidr_masked_got->asn == 64520U);
    }
    const auto cidr_unmasked_lookup = store.getCidrCache({203, 0, 113, 200}, 24);
    CHECK(cidr_unmasked_lookup.has_value() && cidr_unmasked_lookup->asn == 64520U);

    // Non-byte-aligned mask (/25)
    CidrCacheEntry cidr_25 = cidr4;
    cidr_25.prefix_bytes = {203, 0, 113, 255};
    cidr_25.prefix_len = 25;
    cidr_25.asn = 64521;
    CHECK(store.putCidrCache(cidr_25, &err));
    const auto cidr_25_got = store.getCidrCache({203, 0, 113, 128}, 25);
    CHECK(cidr_25_got.has_value());
    if (cidr_25_got) {
        const std::vector<uint8_t> expected_25 = {203, 0, 113, 128};
        CHECK(cidr_25_got->prefix_bytes == expected_25);
    }

    // Unmasked IPv6 host bits normalized
    CidrCacheEntry cidr6_unmasked = cidr6;
    cidr6_unmasked.prefix_bytes = {
        0x20, 0x01, 0x0d, 0xb8, 0xaa, 0xbb, 0xff, 0xff,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    cidr6_unmasked.prefix_len = 48;
    cidr6_unmasked.asn = 64522;
    CHECK(store.putCidrCache(cidr6_unmasked, &err));
    const std::vector<uint8_t> expected_v6 = {
        0x20, 0x01, 0x0d, 0xb8, 0xaa, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    const auto cidr6_masked_got = store.getCidrCache(expected_v6, 48);
    CHECK(cidr6_masked_got.has_value() && cidr6_masked_got->prefix_bytes == expected_v6);

    // Re-entrancy safety on SerialLane async task wrappers (must never self-deadlock)
    const auto reentrant_cache = store.submitCacheTask([&]() {
        return store.getIntelCache(ic.cache_key);
    }).get();
    CHECK(reentrant_cache.has_value() && reentrant_cache->cache_key == ic.cache_key);

    // Profiles + imap_cursors PK(profile_id, folder_name) + foreign_keys=ON enforcement
    ProfileRecord smtp_prof;
    smtp_prof.kind = ProfileKind::Smtp;
    smtp_prof.label = "Primary SMTP";
    smtp_prof.host = "smtp.example.org";
    smtp_prof.port = 587;
    smtp_prof.tls_mode = TlsMode::StartTls;
    smtp_prof.username = "reporter@example.org";
    smtp_prof.secret_ref = "vault:enc:1";
    const auto smtp_id = store.insertProfile(smtp_prof, &err);
    CHECK(smtp_id.has_value());

    ProfileRecord imap_prof;
    imap_prof.kind = ProfileKind::Imap;
    imap_prof.label = "Spam Mailbox";
    imap_prof.host = "imap.example.org";
    imap_prof.port = 993;
    imap_prof.tls_mode = TlsMode::ImplicitTls;
    imap_prof.username = "user@example.org";
    const auto imap_id = store.insertProfile(imap_prof, &err);
    CHECK(imap_id.has_value());

    // Foreign key violation test on imap_cursors
    ImapCursorRecord bad_cursor;
    bad_cursor.profile_id = 999999;
    bad_cursor.folder_name = "INBOX";
    CHECK(!store.upsertImapCursor(bad_cursor, &err));

    if (imap_id) {
        ImapCursorRecord c_inbox{*imap_id, "INBOX", 1001U, 50U, false};
        ImapCursorRecord c_junk{*imap_id, "Junk", 2002U, 120U, true};
        CHECK(store.upsertImapCursor(c_inbox, &err));
        CHECK(store.upsertImapCursor(c_junk, &err));

        // Upsert updates INBOX without touching Junk
        c_inbox.last_uid = 75U;
        CHECK(store.upsertImapCursor(c_inbox, &err));

        const auto got_inbox = store.getImapCursor(*imap_id, "INBOX");
        const auto got_junk = store.getImapCursor(*imap_id, "Junk");
        CHECK(got_inbox.has_value() && got_inbox->last_uid == 75U && !got_inbox->manual_curated_flag);
        CHECK(got_junk.has_value() && got_junk->last_uid == 120U && got_junk->manual_curated_flag);
    }

    // Mailhosts, user identities, suppressions, smtp_quota
    MailhostRecord mh;
    mh.kind = MailhostKind::DirectIngress;
    mh.label = "Fastmail";
    mh.trusted_domains = {"messagingengine.com"};
    mh.trusted_cidrs = {"66.111.4.0/24"};
    mh.trusted_asns = {27839};
    mh.authserv_ids = {"mx.messagingengine.com"};
    mh.calibrated_at = 1700000100;
    CHECK(store.insertMailhost(mh, &err).has_value());
    const auto mhs = store.listMailhosts();
    CHECK(mhs.size() == 1U && mhs[0].trusted_asns.size() == 1U && mhs[0].trusted_asns[0] == 27839U);

    UserIdentityRecord uid;
    uid.email_lower = "Alice@Example.Org";
    uid.aliases = {"alice+news@example.org"};
    uid.display_name = "Alice";
    CHECK(store.insertUserIdentity(uid, &err).has_value());
    const auto uids = store.listUserIdentities();
    CHECK(uids.size() == 1U && uids[0].email_lower == "alice@example.org");

    CHECK(store.addSuppression("bad-desk@spammer.tld", "contact", "5.1.1 bounce", 1700000200, &err));
    CHECK(store.isSuppressed("BAD-DESK@spammer.tld"));
    CHECK(!store.isSuppressed("other@example.com"));

    if (smtp_id) {
        CHECK(store.incrementSmtpQuota(*smtp_id, "hour", 1700000000, 1, &err));
        CHECK(store.incrementSmtpQuota(*smtp_id, "hour", 1700000000, 2, &err));
        CHECK(store.getSmtpQuota(*smtp_id, "hour", 1700000000) == 3);
    }

    CHECK(store.addWhitelist("Trusted.Example", "domain", "first", 101, &err));
    CHECK(store.addWhitelist("trusted.example", "domain", "second", 102, &err));
    CHECK(store.isWhitelistedEntry("TRUSTED.EXAMPLE"));
    CHECK(!store.addWhitelist("trusted.example", "address", "", 103, &err));
    CHECK(!store.addWhitelist("trusted.example", "unsupported", "", 103, &err));
    const auto entries = store.listWhitelist();
    CHECK(entries.size() == 1 && entries.front().entry == "trusted.example" &&
          entries.front().reason == "second" && entries.front().created_at == 102);
    CHECK(store.removeWhitelist("Trusted.Example", &err));
    CHECK(!store.isWhitelistedEntry("trusted.example"));

    {
        CampaignSummary campaign;
        campaign.cluster_id = campaign.canonical_cluster_id = "delete-campaign";
        campaign.msg_count = 2;
        CHECK(store.upsertCampaign(campaign));
        MessageRecord sample;
        sample.cluster_id = campaign.cluster_id;
        sample.sha256 = sample.blob_sha256 = sha256Hex("delete-one");
        const auto first = store.insertMessage(sample).value_or(0);
        sample.sha256 = sample.blob_sha256 = sha256Hex("delete-two");
        const auto second = store.insertMessage(sample).value_or(0);
        TargetRecord child;
        child.msg_id = first;
        child.abuse_contact = "desk@trusted.example";
        const auto child_id = store.insertTarget(child).value_or(0);
        CHECK(first && second && child_id);
        CHECK(store.updateMessageState(first, MessageState::Ignored));
        CHECK(store.getMessageById(first)->state == MessageState::Ignored);
        CHECK(store.deleteMessage(first, &err));
        CHECK(!store.getTargetById(child_id));
        CHECK(!store.deleteMessage(first, &err) && !err.empty());
        CHECK(!store.updateMessageState(first, MessageState::Approved));
        const auto remaining = store.listCampaigns();
        CHECK(remaining.size() == 1 && remaining.front().msg_count == 1);
        CHECK(store.deleteMessage(second));
        CHECK(store.listCampaigns().empty());
    }

    // Messages + Targets + Outbox partial unique index + concurrent BEGIN IMMEDIATE claim
    MessageRecord msg;
    msg.sha256 = sha256Hex("sample-spam-1");
    msg.blob_sha256 = msg.sha256;
    msg.ingest_source = IngestSource::FileDrop;
    msg.ingest_origin_trust = IngestOriginTrust::UserConfirmed;
    msg.state = MessageState::Analyzed;
    msg.cluster_id = "camp-001";
    msg.arrived_at = 1700000500;
    msg.subject_utf8 = "Urgent \xE9 invalid utf8 sanitized";
    msg.injection_ip = "198.51.100.77";
    const auto msg_id = store.insertMessage(msg, &err);
    CHECK(msg_id.has_value());

    const auto msg_got = store.getMessageBySha256(msg.sha256);
    CHECK(msg_got.has_value() && isValidUtf8(msg_got->subject_utf8));

    TargetRecord tgt;
    tgt.msg_id = msg_id.value_or(0);
    tgt.cluster_id = "camp-001";
    tgt.role = TargetRole::OriginNetwork;
    tgt.operator_name = "Example Host";
    tgt.abuse_contact = "abuse@example-host.net";
    tgt.contact_kind = ContactKind::EmailArf;
    tgt.evidence_class = EvidenceClass::ClassA_TrustedIngress;
    tgt.confidence = 0.98;
    tgt.decision_state = DecisionState::Approved;
    tgt.frozen_evidence_sha256 = msg.sha256;
    const auto target_id = store.insertTarget(tgt, &err);
    CHECK(target_id.has_value());

    if (target_id && smtp_id) {
        // Re-entrancy safety on state SerialLane
        const auto reentrant_prof = store.submitStateTask([&]() {
            return store.getProfile(*smtp_id);
        }).get();
        CHECK(reentrant_prof.has_value() && reentrant_prof->id == *smtp_id);

        // Both rows exist. A synchronous call to the opposite lane must fail.
        auto cache_to_state = store.submitCacheTask([&]() {
            return store.getProfile(*smtp_id);
        });
        CHECK(cache_to_state.wait_for(std::chrono::seconds(5)) == std::future_status::ready);
        CHECK(!cache_to_state.get());
        auto state_to_cache = store.submitStateTask([&]() {
            return store.getIntelCache(ic.cache_key);
        });
        CHECK(state_to_cache.wait_for(std::chrono::seconds(5)) == std::future_status::ready);
        CHECK(!state_to_cache.get());

        // Unlocked and wrong-directory DispatchLock MUST be rejected by claimNextOutbox & recoverOrphanedSending
        DispatchLock unlocked_lock(store.dispatchLockPath());
        CHECK(!store.claimNextOutbox(*smtp_id, unlocked_lock, &err).has_value());
        CHECK(!err.empty());
        CHECK(!store.recoverOrphanedSending(unlocked_lock, &err).has_value());
        CHECK(!err.empty());

        TempDir other_dir("wrong_lock_dir");
        DispatchLock wrong_dir_lock(other_dir.path / "dispatch.lock");
        CHECK(wrong_dir_lock.tryAcquire(&err));
        CHECK(!store.claimNextOutbox(*smtp_id, wrong_dir_lock, &err).has_value());
        CHECK(!err.empty());
        CHECK(!store.recoverOrphanedSending(wrong_dir_lock, &err).has_value());
        CHECK(!err.empty());
        wrong_dir_lock.release();

        DispatchLock wrong_name_lock(dir.path / "data" / "other.lock");
        CHECK(wrong_name_lock.tryAcquire(&err));
        CHECK(!store.claimNextOutbox(*smtp_id, wrong_name_lock, &err).has_value());
        CHECK(!err.empty());
        CHECK(!store.recoverOrphanedSending(wrong_name_lock, &err).has_value());
        CHECK(!err.empty());
        wrong_name_lock.release();

        // A renamed or replaced dispatch lock must fail native file identity validation.
        {
            DispatchLock stale_lock(store.dispatchLockPath());
            CHECK(stale_lock.tryAcquire(&err));

            const auto renamed_lock_path = dir.path / "data" / "dispatch.lock.stale";
            std::error_code ren_ec;
            std::filesystem::rename(store.dispatchLockPath(), renamed_lock_path, ren_ec);
            CHECK(!ren_ec);

            // Missing path at lock.path() -> rejected
            CHECK(!stale_lock.tryAcquire(&err));
            CHECK(!store.claimNextOutbox(*smtp_id, stale_lock, &err).has_value());
            CHECK(!err.empty());
            CHECK(!store.recoverOrphanedSending(stale_lock, &err).has_value());
            CHECK(!err.empty());

            // Recreate fresh dispatch.lock at original path (different inode) -> stale_lock still rejected,
            // while fresh_lock passes validation.
            DispatchLock fresh_lock(store.dispatchLockPath());
            CHECK(fresh_lock.tryAcquire(&err));
            CHECK(!stale_lock.acquire(&err));
            CHECK(!store.claimNextOutbox(*smtp_id, stale_lock, &err).has_value());
            CHECK(!err.empty());
            CHECK(!store.recoverOrphanedSending(stale_lock, &err).has_value());
            CHECK(!err.empty());

            const auto rec_fresh = store.recoverOrphanedSending(fresh_lock, &err);
            CHECK(rec_fresh.has_value() && *rec_fresh == 0);

            stale_lock.release();
            fresh_lock.release();
            std::filesystem::remove(renamed_lock_path, ren_ec);
        }

        // Acquire matching DispatchLock for valid outbox operations
        DispatchLock lock1(store.dispatchLockPath());
        DispatchLock lock2(store.dispatchLockPath());
        CHECK(lock1.tryAcquire(&err));
        CHECK(!lock2.tryAcquire(&err));
        CHECK(lock1.dataDir() == store.dataDir());

        // Strict state transition guards & Sending exclusivity:
        // Entry into Sending is reserved strictly for claimNextOutbox(DispatchLock&).
        {
            OutboxDispatchRecord o_bad_sending;
            o_bad_sending.target_id = *target_id;
            o_bad_sending.profile_id = *smtp_id;
            o_bad_sending.arf_message_id = "<arf-bad-send@spamsheriff.local>";
            o_bad_sending.dedup_key = "dedup:bad:sending";
            o_bad_sending.state = DecisionState::Sending;
            o_bad_sending.created_at = 1700000899;
            CHECK(!store.enqueueOutbox(o_bad_sending, &err).has_value());
            CHECK(!err.empty());

            OutboxDispatchRecord o_sm;
            o_sm.target_id = *target_id;
            o_sm.profile_id = *smtp_id;
            o_sm.arf_message_id = "<arf-sm@spamsheriff.local>";
            o_sm.dedup_key = "dedup:statemachine:1";
            o_sm.state = DecisionState::Draft;
            o_sm.created_at = 1700000900;
            const auto sm_id = store.enqueueOutbox(o_sm, &err);
            CHECK(sm_id.has_value());
            if (sm_id) {
                // Disallowed Draft -> Queued directly and manual override from non-terminal Draft
                CHECK(!store.updateOutboxState(*sm_id, DecisionState::Queued, 0, "", 0, &err));
                CHECK(!store.manualOverrideOutboxState(*sm_id, DecisionState::Rejected, "not terminal", &err));
                // Allowed Draft -> ReviewHold -> Queued
                CHECK(store.updateOutboxState(*sm_id, DecisionState::ReviewHold, 0, "", 0, &err));
                CHECK(store.setMessagesArchived({tgt.msg_id}, true, &err));
                CHECK(store.getMessageById(tgt.msg_id)->archived);
                CHECK(!store.updateOutboxState(*sm_id, DecisionState::Queued, 0, "", 0, &err));
                CHECK(store.setMessagesArchived({tgt.msg_id}, false, &err));
                CHECK(store.updateOutboxState(*sm_id, DecisionState::Queued, 0, "", 0, &err));
                // Disallowed Queued -> Accepted directly, Queued -> Sending via updateOutboxState,
                // and manual override from non-terminal Queued
                CHECK(!store.updateOutboxState(*sm_id, DecisionState::Accepted, 250, "ok", 1700000901, &err));
                CHECK(!store.updateOutboxState(*sm_id, DecisionState::Sending, 0, "", 0, &err));
                CHECK(!store.manualOverrideOutboxState(*sm_id, DecisionState::Rejected, "not terminal", &err));
                // Claim (Queued -> Sending) exclusively via DispatchLock-guarded claimNextOutbox
                const auto c_sm = store.claimNextOutbox(*smtp_id, lock1, &err);
                CHECK(c_sm.has_value() && c_sm->id == *sm_id && c_sm->state == DecisionState::Sending);
                // Manual override from active Sending MUST be rejected
                CHECK(!store.manualOverrideOutboxState(*sm_id, DecisionState::Rejected, "active sending", &err));
                // Sending -> Deferred -> Queued -> claim (Sending) -> Accepted
                CHECK(store.updateOutboxState(*sm_id, DecisionState::Deferred, 421, "421 try later", 1700000902, &err));
                CHECK(!store.manualOverrideOutboxState(*sm_id, DecisionState::Rejected, "non-terminal deferred", &err));
                CHECK(store.updateOutboxState(*sm_id, DecisionState::Queued, 421, "requeued", 1700000903, &err));
                const auto c_sm2 = store.claimNextOutbox(*smtp_id, lock1, &err);
                CHECK(c_sm2.has_value() && c_sm2->id == *sm_id && c_sm2->attempts == 2);
                CHECK(store.updateOutboxState(*sm_id, DecisionState::Accepted, 250, "250 OK", 1700000904, &err));
                // Terminal Accepted MUST NOT revert to Queued or Sending via updateOutboxState
                CHECK(!store.updateOutboxState(*sm_id, DecisionState::Queued, 0, "", 0, &err));
                CHECK(!store.updateOutboxState(*sm_id, DecisionState::Sending, 0, "", 0, &err));
                // Manual override from terminal Accepted MUST NEVER allow entering Sending
                CHECK(!store.manualOverrideOutboxState(*sm_id, DecisionState::Sending, "illegal target", &err));
            }
        }

        // Test partial unique index on dedup_key for active states
        OutboxDispatchRecord o1;
        o1.target_id = *target_id;
        o1.profile_id = *smtp_id;
        o1.arf_message_id = "<arf-1@spamsheriff.local>";
        o1.dedup_key = "dedup:abuse@example-host.net:198.51.100.77";
        o1.state = DecisionState::Queued;
        o1.created_at = 1700001000;
        auto pending = o1;
        pending.arf_message_id = "<pending@reports.example>";
        pending.redacted_transcript = "queued";
        CHECK(store.setMessagesArchived({tgt.msg_id}, true, &err));
        CHECK(!store.enqueueOutbox(pending, &err));
        CHECK(err.find("archived") != std::string::npos);
        CHECK(store.setMessagesArchived({tgt.msg_id}, false, &err));
        const auto pending_id = store.enqueueOutbox(pending, &err);
        CHECK(!store.setMessagesArchived({tgt.msg_id}, true, &err));
        CHECK(!store.getMessageById(tgt.msg_id)->archived);
        CHECK(pending_id.has_value());
        CHECK(!store.deleteMessage(tgt.msg_id, &err) && !err.empty());
        CHECK(store.getTargetById(*target_id).has_value());
        DispatchLock unlocked(store.dispatchLockPath());
        std::vector<int64_t> deferred_ids;
        CHECK(!store.deferQueuedOutboxForProfile(*smtp_id, unlocked, "quota", &deferred_ids, &err));
        CHECK(store.deferQueuedOutboxForProfile(*smtp_id, lock1, "quota", &deferred_ids, &err));
        CHECK(deferred_ids == std::vector<int64_t>{*target_id});
        const auto pending_row = store.getOutboxById(pending_id.value_or(0));
        CHECK(pending_row && pending_row->state == DecisionState::Deferred && pending_row->attempts == 0);
        CHECK(pending_row && pending_row->redacted_transcript == "queued\nquota");
        const auto o1_id = store.enqueueOutbox(o1, &err);
        CHECK(o1_id.has_value());

        // Duplicate active dedup_key MUST be rejected
        OutboxDispatchRecord o_dup = o1;
        o_dup.arf_message_id = "<arf-dup@spamsheriff.local>";
        CHECK(!store.enqueueOutbox(o_dup, &err).has_value());

        // Claim o1 (Queued -> Sending) then transition Sending -> Rejected -> same dedup_key may now be enqueued again
        const auto c_o1 = store.claimNextOutbox(*smtp_id, lock1, &err);
        CHECK(!store.deleteMessage(tgt.msg_id, &err) && !err.empty());
        CHECK(c_o1.has_value() && o1_id.has_value() && c_o1->id == *o1_id);
        CHECK(o1_id.has_value() && store.updateOutboxState(*o1_id, DecisionState::Rejected, 550, "550 nope", 1700001010, &err));
        const auto o2_id = store.enqueueOutbox(o_dup, &err);
        CHECK(o2_id.has_value());

        // Claim o2 into SENDING -> simulate crash by closing Store without finishing dispatch
        const auto claimed_orphan = store.claimNextOutbox(*smtp_id, lock1, &err);
        CHECK(claimed_orphan.has_value());
        CHECK(claimed_orphan->id == *o2_id);
        CHECK(claimed_orphan->state == DecisionState::Sending);
        CHECK(claimed_orphan->attempts == 1);

        lock1.release();
        store.close();

        // Reopen Store on same data_dir and recover crash-orphaned SENDING -> DELIVERY_UNKNOWN
        CHECK(store.open(dir.path / "data", &err));
        CHECK(lock2.tryAcquire(&err));

        const auto recovered = store.recoverOrphanedSending(lock2, &err);
        CHECK(recovered.has_value() && *recovered == 1);

        const auto after_rec = store.getOutboxById(*o2_id);
        CHECK(after_rec.has_value() && after_rec->state == DecisionState::DeliveryUnknown);

        // Terminal DELIVERY_UNKNOWN MUST NOT revert to QUEUED or SENDING via updateOutboxState()
        CHECK(!store.updateOutboxState(*o2_id, DecisionState::Queued, 0, "", 0, &err));
        CHECK(!store.updateOutboxState(*o2_id, DecisionState::Sending, 0, "", 0, &err));
        CHECK(store.deferQueuedOutboxForProfile(*smtp_id, lock2, "quota", &deferred_ids, &err));
        CHECK(deferred_ids.empty());
        const auto still_unknown = store.getOutboxById(*o2_id);
        CHECK(still_unknown.has_value() && still_unknown->state == DecisionState::DeliveryUnknown);

        // DELIVERY_UNKNOWN MUST remain protected by partial unique index (never auto-retried/duplicated)
        OutboxDispatchRecord o_after_unknown = o1;
        o_after_unknown.arf_message_id = "<arf-after-unknown@spamsheriff.local>";
        CHECK(!store.enqueueOutbox(o_after_unknown, &err).has_value());

        // Distinct explicit manual override API requires non-empty audit reason,
        // never allows entering Sending, and works on terminal states (DeliveryUnknown / Rejected)
        CHECK(!store.manualOverrideOutboxState(*o2_id, DecisionState::Rejected, "", &err));
        CHECK(!store.manualOverrideOutboxState(*o2_id, DecisionState::Sending, "cannot enter sending", &err));
        CHECK(store.manualOverrideOutboxState(
            *o2_id, DecisionState::Rejected, "verified permanent bounce out-of-band", &err));
        const auto after_override = store.getOutboxById(*o2_id);
        CHECK(after_override.has_value() && after_override->state == DecisionState::Rejected);
        CHECK(after_override->redacted_transcript.find("MANUAL OVERRIDE") != std::string::npos);
        CHECK(after_override->redacted_transcript.find("verified permanent bounce out-of-band") != std::string::npos);

        // Full lifecycle: DeliveryUnknown -> manualOverride(Queued) -> claimNextOutbox ->
        // updateOutboxState(Accepted, "250 OK") MUST preserve manual-override audit history
        {
            OutboxDispatchRecord o_audit;
            o_audit.target_id = *target_id;
            o_audit.profile_id = *smtp_id;
            o_audit.arf_message_id = "<arf-audit-lifecycle@spamsheriff.local>";
            o_audit.dedup_key = "dedup:audit:lifecycle:1";
            o_audit.state = DecisionState::Queued;
            o_audit.created_at = 1700001500;
            const auto audit_id = store.enqueueOutbox(o_audit, &err);
            CHECK(audit_id.has_value());
            if (audit_id) {
                const auto c1 = store.claimNextOutbox(*smtp_id, lock2, &err);
                CHECK(c1.has_value() && c1->id == *audit_id && c1->state == DecisionState::Sending);
                CHECK(store.updateOutboxState(
                    *audit_id, DecisionState::DeliveryUnknown, 0, "post-DATA EOF", 1700001501, &err));

                const std::string override_reason = "operator confirmed remote queue dropped message";
                CHECK(store.manualOverrideOutboxState(
                    *audit_id, DecisionState::Queued, override_reason, &err));

                const auto c2 = store.claimNextOutbox(*smtp_id, lock2, &err);
                CHECK(c2.has_value() && c2->id == *audit_id && c2->state == DecisionState::Sending);
                CHECK(store.updateOutboxState(
                    *audit_id, DecisionState::Accepted, 250, "250 OK", 1700001505, &err));

                const auto final_rec = store.getOutboxById(*audit_id);
                CHECK(final_rec.has_value());
                if (final_rec) {
                    CHECK(final_rec->state == DecisionState::Accepted);
                    CHECK(final_rec->last_smtp_code == 250);
                    CHECK(final_rec->redacted_transcript.find("post-DATA EOF") != std::string::npos);
                    CHECK(final_rec->redacted_transcript.find("[MANUAL OVERRIDE DELIVERY_UNKNOWN -> QUEUED]") !=
                          std::string::npos);
                    CHECK(final_rec->redacted_transcript.find(override_reason) != std::string::npos);
                    CHECK(final_rec->redacted_transcript.find("250 OK") != std::string::npos);
                }
            }
        }

        // Concurrent BEGIN IMMEDIATE claim test across two Store connections asserting zero SQLite errors
        constexpr int kBatchSize = 20;
        for (int i = 0; i < kBatchSize; ++i) {
            OutboxDispatchRecord row;
            row.target_id = *target_id;
            row.profile_id = *smtp_id;
            row.arf_message_id = "<arf-race-" + std::to_string(i) + "@spamsheriff.local>";
            row.dedup_key = "dedup:race:" + std::to_string(i);
            row.state = DecisionState::Queued;
            row.created_at = 1700002000 + i;
            CHECK(store.enqueueOutbox(row, &err).has_value());
        }

        Store store2;
        CHECK(store2.open(dir.path / "data", &err));

        std::vector<int64_t> claimed_a;
        std::vector<int64_t> claimed_b;
        std::vector<std::string> errors_a;
        std::vector<std::string> errors_b;

        auto worker = [&](Store& s, std::vector<int64_t>& out, std::vector<std::string>& errs) {
            for (;;) {
                std::string werr;
                auto rec = s.claimNextOutbox(*smtp_id, lock2, &werr);
                if (!werr.empty()) {
                    errs.push_back(std::move(werr));
                }
                if (!rec.has_value()) {
                    break;
                }
                out.push_back(rec->id);
            }
        };

        std::thread t1(worker, std::ref(store), std::ref(claimed_a), std::ref(errors_a));
        std::thread t2(worker, std::ref(store2), std::ref(claimed_b), std::ref(errors_b));
        t1.join();
        t2.join();

        CHECK(errors_a.empty());
        CHECK(errors_b.empty());

        std::set<int64_t> unique_ids;
        for (int64_t id : claimed_a) unique_ids.insert(id);
        for (int64_t id : claimed_b) unique_ids.insert(id);

        CHECK(claimed_a.size() + claimed_b.size() == static_cast<std::size_t>(kBatchSize));
        CHECK(unique_ids.size() == static_cast<std::size_t>(kBatchSize));

        // Re-validation inside BEGIN IMMEDIATE in claimNextOutbox() and recoverOrphanedSending():
        // If dispatch.lock becomes stale AFTER pre-check while queued on state_lane_, the in-tx
        // check MUST roll back and return error without mutating outbox state.
        {
            OutboxDispatchRecord o_reval;
            o_reval.target_id = *target_id;
            o_reval.profile_id = *smtp_id;
            o_reval.arf_message_id = "<arf-intx-reval@spamsheriff.local>";
            o_reval.dedup_key = "dedup:intx:reval:1";
            o_reval.state = DecisionState::Queued;
            o_reval.created_at = 1700003000;
            const auto reval_id = store.enqueueOutbox(o_reval, &err);
            CHECK(reval_id.has_value());

            const auto moved_lock_path = dir.path / "data" / "dispatch.lock.intx_moved";
            if (reval_id) {
                // 1) Stale lock detected inside claimNextOutbox() BEGIN IMMEDIATE
                std::promise<void> lane_entered;
                auto lane_entered_fut = lane_entered.get_future();
                std::promise<void> lane_release;
                auto lane_release_fut = lane_release.get_future();

                auto blocker = store.submitStateTask([&]() {
                    lane_entered.set_value();
                    lane_release_fut.wait();
                });
                lane_entered_fut.wait();

                std::optional<OutboxDispatchRecord> stale_claim_res;
                std::string stale_claim_err;
                std::thread claim_thr([&]() {
                    stale_claim_res = store.claimNextOutbox(*smtp_id, lock2, &stale_claim_err);
                });

                // Let claimNextOutbox pass its pre-check and queue on state_lane_ behind blocker.
                std::this_thread::sleep_for(std::chrono::milliseconds(25));

                std::error_code mv_ec;
                std::filesystem::rename(store.dispatchLockPath(), moved_lock_path, mv_ec);
                CHECK(!mv_ec);

                lane_release.set_value();
                blocker.get();
                claim_thr.join();

                CHECK(!stale_claim_res.has_value());
                CHECK(!stale_claim_err.empty());
                const auto still_queued = store.getOutboxById(*reval_id);
                CHECK(still_queued.has_value() && still_queued->state == DecisionState::Queued);

                // Restore original inode -> claimNextOutbox succeeds and moves row to SENDING
                std::filesystem::rename(moved_lock_path, store.dispatchLockPath(), mv_ec);
                CHECK(!mv_ec);
                const auto ok_claim = store.claimNextOutbox(*smtp_id, lock2, &err);
                CHECK(ok_claim.has_value() && ok_claim->id == *reval_id &&
                      ok_claim->state == DecisionState::Sending);

                // 2) Stale lock detected inside recoverOrphanedSending() BEGIN IMMEDIATE
                std::promise<void> rec_entered;
                auto rec_entered_fut = rec_entered.get_future();
                std::promise<void> rec_release;
                auto rec_release_fut = rec_release.get_future();

                auto rec_blocker = store.submitStateTask([&]() {
                    rec_entered.set_value();
                    rec_release_fut.wait();
                });
                rec_entered_fut.wait();

                std::optional<int64_t> stale_rec_res;
                std::string stale_rec_err;
                std::thread rec_thr([&]() {
                    stale_rec_res = store.recoverOrphanedSending(lock2, &stale_rec_err);
                });

                std::this_thread::sleep_for(std::chrono::milliseconds(25));

                std::filesystem::rename(store.dispatchLockPath(), moved_lock_path, mv_ec);
                CHECK(!mv_ec);

                rec_release.set_value();
                rec_blocker.get();
                rec_thr.join();

                CHECK(!stale_rec_res.has_value());
                CHECK(!stale_rec_err.empty());
                const auto still_sending = store.getOutboxById(*reval_id);
                CHECK(still_sending.has_value() && still_sending->state == DecisionState::Sending);

                // Restore original inode -> recoverOrphanedSending now transitions SENDING -> DELIVERY_UNKNOWN
                std::filesystem::rename(moved_lock_path, store.dispatchLockPath(), mv_ec);
                CHECK(!mv_ec);
                const auto ok_rec = store.recoverOrphanedSending(lock2, &err);
                CHECK(ok_rec.has_value() && *ok_rec >= 1);
                const auto now_unknown = store.getOutboxById(*reval_id);
                CHECK(now_unknown.has_value() && now_unknown->state == DecisionState::DeliveryUnknown);
            }
        }

        lock2.release();
        store2.close();
    }

    store.close();

    // Closing invalidates queued outbox calls, including otherwise valid updates
    // and overrides. Reopening the same database must show the original rows.
    {
        TempDir gen_dir("claim_gen_mismatch");
        Store gen_store;
        std::string gerr;
        CHECK(gen_store.open(gen_dir.path / "data", &gerr));

        ProfileRecord gp;
        gp.kind = ProfileKind::Smtp;
        gp.label = "Gen SMTP";
        gp.host = "smtp.example.org";
        gp.port = 587;
        const auto gp_id = gen_store.insertProfile(gp, &gerr);
        CHECK(gp_id.has_value());

        MessageRecord gm;
        gm.sha256 = sha256Hex("gen-mismatch-spam");
        gm.blob_sha256 = gm.sha256;
        const auto gm_id = gen_store.insertMessage(gm, &gerr);
        CHECK(gm_id.has_value());

        TargetRecord gt;
        gt.msg_id = gm_id.value_or(0);
        gt.abuse_contact = "abuse@gen.example";
        const auto gt_id = gen_store.insertTarget(gt, &gerr);
        CHECK(gt_id.has_value());

        if (gp_id && gt_id) {
            OutboxDispatchRecord go;
            go.target_id = *gt_id;
            go.profile_id = *gp_id;
            go.arf_message_id = "<arf-gen-check@spamsheriff.local>";
            go.dedup_key = "dedup:gen:check:1";
            go.state = DecisionState::Queued;
            go.created_at = 1700008000;
            const auto go_id = gen_store.enqueueOutbox(go, &gerr);
            CHECK(go_id.has_value());
            go.arf_message_id = "<arf-gen-update@spamsheriff.local>";
            go.dedup_key = "dedup:gen:update";
            go.state = DecisionState::Draft;
            const auto draft_id = gen_store.enqueueOutbox(go, &gerr);
            CHECK(draft_id.has_value());
            go.arf_message_id = "<arf-gen-override@spamsheriff.local>";
            go.dedup_key = "dedup:gen:override";
            go.state = DecisionState::DeliveryUnknown;
            const auto unknown_id = gen_store.enqueueOutbox(go, &gerr);
            CHECK(unknown_id.has_value());

            DispatchLock glock(gen_store.dispatchLockPath());
            CHECK(glock.tryAcquire(&gerr));

            std::promise<void> entered;
            auto entered_fut = entered.get_future();
            std::promise<void> release_lane;
            auto release_fut = release_lane.get_future();

            auto blocker = gen_store.submitStateTask([&]() {
                entered.set_value();
                release_fut.wait();
            });
            entered_fut.wait();

            std::optional<OutboxDispatchRecord> claim_res;
            std::string claim_err;
            std::thread claim_thr([&]() {
                claim_res = gen_store.claimNextOutbox(*gp_id, glock, &claim_err);
            });
            std::string update_err, override_err;
            auto update = std::async(std::launch::async, [&]() {
                return gen_store.updateOutboxState(
                    draft_id.value_or(0), DecisionState::Approved, 0, "stale update", 0, &update_err);
            });
            auto override_call = std::async(std::launch::async, [&]() {
                return gen_store.manualOverrideOutboxState(
                    unknown_id.value_or(0), DecisionState::Queued, "stale override", &override_err);
            });
            CHECK(update.wait_for(std::chrono::milliseconds(25)) == std::future_status::timeout);
            CHECK(override_call.wait_for(std::chrono::milliseconds(25)) == std::future_status::timeout);

            std::thread closer([&]() {
                gen_store.close();
            });
            for (int i = 0; i < 500 && gen_store.isOpen(); ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
            CHECK(!gen_store.isOpen());

            release_lane.set_value();
            blocker.get();
            claim_thr.join();
            closer.join();

            CHECK(!claim_res.has_value());
            CHECK(!claim_err.empty());
            CHECK(!update.get() && !update_err.empty());
            CHECK(!override_call.get() && !override_err.empty());

            // Reopen and verify row remained QUEUED (not mutated into SENDING during close)
            CHECK(gen_store.open(gen_dir.path / "data", &gerr));
            const auto draft = gen_store.getOutboxById(draft_id.value_or(0));
            CHECK(draft && draft->state == DecisionState::Draft && draft->redacted_transcript.empty());
            const auto unknown = gen_store.getOutboxById(unknown_id.value_or(0));
            CHECK(unknown && unknown->state == DecisionState::DeliveryUnknown &&
                  unknown->redacted_transcript.empty());
            if (go_id) {
                const auto after = gen_store.getOutboxById(*go_id);
                CHECK(after.has_value() && after->state == DecisionState::Queued);
            }
            glock.release();
            gen_store.close();
        }
    }

    // Bounded regression test: calling Store::open() or Store::close() from either
    // cache_lane_ or state_lane_ MUST be rejected/return immediately without locking
    // open_close_mu_ or deadlocking (including while an external close() holds open_close_mu_).
    {
        TempDir lane_dir("lane_open_close_reject");
        TempDir other_lane_dir("lane_open_close_other");
        Store lane_store;
        std::string lerr;
        CHECK(lane_store.open(lane_dir.path / "data", &lerr));
        const auto orig_dir = lane_store.dataDir();

        // 1) In-lane close() and open() from cache_lane_
        auto cache_fut = lane_store.submitCacheTask([&]() -> std::pair<bool, std::string> {
            lane_store.close();
            std::string oerr;
            const bool opened = lane_store.open(other_lane_dir.path / "data", &oerr);
            return {opened, oerr};
        });
        const auto cache_status = cache_fut.wait_for(std::chrono::seconds(5));
        CHECK(cache_status == std::future_status::ready);
        if (cache_status == std::future_status::ready) {
            const auto [opened, oerr] = cache_fut.get();
            CHECK(!opened);
            CHECK(!oerr.empty());
        }
        CHECK(lane_store.isOpen());
        CHECK(lane_store.dataDir() == orig_dir);

        // 2) In-lane close() and open() from state_lane_
        auto state_fut = lane_store.submitStateTask([&]() -> std::pair<bool, std::string> {
            lane_store.close();
            std::string oerr;
            const bool opened = lane_store.open(other_lane_dir.path / "data", &oerr);
            return {opened, oerr};
        });
        const auto state_status = state_fut.wait_for(std::chrono::seconds(5));
        CHECK(state_status == std::future_status::ready);
        if (state_status == std::future_status::ready) {
            const auto [opened, oerr] = state_fut.get();
            CHECK(!opened);
            CHECK(!oerr.empty());
        }
        CHECK(lane_store.isOpen());
        CHECK(lane_store.dataDir() == orig_dir);

        // 3) In-lane close() and open() while external close() ALREADY holds open_close_mu_
        std::promise<void> entered;
        auto entered_fut = entered.get_future();
        std::promise<void> proceed;
        auto proceed_fut = proceed.get_future();

        auto closing_lane_fut = lane_store.submitCacheTask([&]() -> std::pair<bool, std::string> {
            entered.set_value();
            proceed_fut.wait();
            lane_store.close();
            std::string oerr;
            const bool opened = lane_store.open(other_lane_dir.path / "data", &oerr);
            return {opened, oerr};
        });
        entered_fut.wait();

        std::thread ext_closer([&]() {
            lane_store.close();
        });
        for (int i = 0; i < 500 && lane_store.isOpen(); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        CHECK(!lane_store.isOpen());

        proceed.set_value();
        const auto closing_status = closing_lane_fut.wait_for(std::chrono::seconds(5));
        CHECK(closing_status == std::future_status::ready);
        if (closing_status == std::future_status::ready) {
            const auto [opened, oerr] = closing_lane_fut.get();
            CHECK(!opened);
            CHECK(!oerr.empty());
        }
        ext_closer.join();
        CHECK(!lane_store.isOpen());
    }

    // Regression test: delayed cache task calling getIntelCache() while close() runs
    // must execute inline without null-lane dereference, while external submissions during
    // close() are rejected cleanly.
    {
        TempDir close_dir("close_drain");
        Store drain_store;
        std::string derr;
        CHECK(drain_store.open(close_dir.path / "data", &derr));

        IntelCacheEntry drain_entry;
        drain_entry.cache_key = "dns:TXT:drain.example";
        drain_entry.source = "c-ares";
        drain_entry.payload_json = R"({"records":["v=spf1 -all"]})";
        drain_entry.fetched_at = 1700009999;
        drain_entry.ttl_s = 600;
        CHECK(drain_store.putIntelCache(drain_entry, &derr));

        std::promise<void> task_started;
        auto started_fut = task_started.get_future();
        std::promise<void> allow_finish;
        auto allow_fut = allow_finish.get_future();

        auto delayed_fut = drain_store.submitCacheTask([&]() -> std::optional<IntelCacheEntry> {
            task_started.set_value();
            allow_fut.wait();
            return drain_store.getIntelCache(drain_entry.cache_key);
        });

        started_fut.wait();

        std::thread closer([&]() {
            drain_store.close();
        });

        // Wait until close() transitions the store into closing_ state.
        for (int i = 0; i < 500 && drain_store.isOpen(); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        CHECK(!drain_store.isOpen());

        // External lane submission during close() must throw cleanly (no null deref).
        bool submit_during_close_threw = false;
        try {
            (void)drain_store.submitCacheTask([]() { return 42; });
        } catch (const std::runtime_error&) {
            submit_during_close_threw = true;
        }
        CHECK(submit_during_close_threw);
        CHECK(!drain_store.getIntelCache(drain_entry.cache_key).has_value());

        // Unblock the delayed in-lane task while close() is draining.
        allow_finish.set_value();
        closer.join();

        const auto delayed_res = delayed_fut.get();
        CHECK(delayed_res.has_value());
        if (delayed_res) {
            CHECK(delayed_res->cache_key == drain_entry.cache_key);
            CHECK(delayed_res->payload_json == drain_entry.payload_json);
        }

        // External submission after close() must also throw cleanly.
        bool submit_after_close_threw = false;
        try {
            (void)drain_store.submitCacheTask([]() { return 42; });
        } catch (const std::runtime_error&) {
            submit_after_close_threw = true;
        }
        CHECK(submit_after_close_threw);
        CHECK(!drain_store.isOpen());
    }

    // Regression test: delayed cache task + close() + concurrent open() MUST serialize
    // via open_close_mu_ so open() waits for close() drain to complete before installing
    // replacement handles.
    {
        TempDir dir_first("open_close_first");
        TempDir dir_second("open_close_second");
        Store life_store;
        std::string lerr;
        CHECK(life_store.open(dir_first.path / "data", &lerr));

        IntelCacheEntry e1;
        e1.cache_key = "dns:TXT:first.example";
        e1.source = "c-ares";
        e1.payload_json = R"({"dir":"first"})";
        e1.fetched_at = 1700010000;
        e1.ttl_s = 600;
        CHECK(life_store.putIntelCache(e1, &lerr));

        std::promise<void> task_started;
        auto started_fut = task_started.get_future();
        std::promise<void> allow_finish;
        auto allow_fut = allow_finish.get_future();

        auto delayed_fut = life_store.submitCacheTask([&]() -> std::optional<IntelCacheEntry> {
            task_started.set_value();
            allow_fut.wait();
            return life_store.getIntelCache(e1.cache_key);
        });

        started_fut.wait();

        std::thread closer([&]() {
            life_store.close();
        });

        for (int i = 0; i < 500 && life_store.isOpen(); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        CHECK(!life_store.isOpen());

        std::atomic<bool> reopen_finished{false};
        bool reopen_ok = false;
        std::string reopen_err;
        std::thread reopener([&]() {
            reopen_ok = life_store.open(dir_second.path / "data", &reopen_err);
            reopen_finished.store(true, std::memory_order_release);
        });

        // Verify open() stays blocked waiting on open_close_mu_ while close() drains.
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        CHECK(!reopen_finished.load(std::memory_order_acquire));

        allow_finish.set_value();
        closer.join();
        reopener.join();

        const auto delayed_res = delayed_fut.get();
        CHECK(delayed_res.has_value());
        if (delayed_res) {
            CHECK(delayed_res->cache_key == e1.cache_key);
            CHECK(delayed_res->payload_json == e1.payload_json);
        }

        CHECK(reopen_finished.load(std::memory_order_acquire));
        CHECK(reopen_ok);
        CHECK(life_store.isOpen());
        CHECK(!life_store.getIntelCache(e1.cache_key).has_value());

        IntelCacheEntry e2;
        e2.cache_key = "dns:TXT:second.example";
        e2.source = "c-ares";
        e2.payload_json = R"({"dir":"second"})";
        e2.fetched_at = 1700010001;
        e2.ttl_s = 600;
        CHECK(life_store.putIntelCache(e2, &lerr));
        const auto got_e2 = life_store.getIntelCache(e2.cache_key);
        CHECK(got_e2.has_value() && got_e2->payload_json == e2.payload_json);

        life_store.close();
    }
}

std::filesystem::path argumentPath(int index, char** argv) {
#ifdef _WIN32
    // main's narrow arguments use the active code page, even for a UTF-16 launch.
    (void)argv;
    int count = 0;
    auto** args = ::CommandLineToArgvW(::GetCommandLineW(), &count);
    if (!args) {
        return {};
    }
    std::filesystem::path path;
    if (index < count) {
        path = args[index];
    }
    ::LocalFree(args);
    return path;
#else
    return spamsheriff::test::stringToUtf8Path(argv[index]);
#endif
}

int runLockWorker(const std::filesystem::path& data_dir, std::string_view target_claims) {
    using namespace spamsheriff::store;
    int limit = 0;
    const auto* end = target_claims.data() + target_claims.size();
    const auto parsed = std::from_chars(target_claims.data(), end, limit);
    if (data_dir.empty() || parsed.ec != std::errc{} || parsed.ptr != end || limit <= 0) {
        return 2;
    }

    std::string error;
    DispatchLock lock(data_dir / "dispatch.lock");
    if (!lock.tryAcquire(&error)) {
        std::cerr << error;
        return 10;
    }
    std::cout << 'R' << std::flush;
    if (std::cin.get() != 'G') {
        return 11;
    }

    Store store;
    if (!store.open(data_dir, &error)) {
        std::cerr << error;
        return 12;
    }
    const auto profiles = store.listProfiles(spamsheriff::core::ProfileKind::Smtp);
    if (profiles.size() != 1) {
        return 13;
    }
    for (int i = 0; i < limit; ++i) {
        if (!store.claimNextOutbox(profiles.front().id, lock, &error) || !error.empty()) {
            std::cerr << error;
            return 14;
        }
    }
    return 0;
}

void testMultiProcessDispatchLockAndClaim(const std::filesystem::path& executable) {
    using namespace spamsheriff::core;
    using namespace spamsheriff::store;

    TempDir dir("multiproc");
    const auto data_dir = dir.path / u8"data \u2603";
    std::string err;

    int64_t smtp_id = 0;
    constexpr int kTotalRows = 12;
    constexpr int kChildClaimLimit = 5;

    // Seed the database before launching the competing process.
    {
        Store seed;
        CHECK(seed.open(data_dir, &err));

        ProfileRecord smtp_prof;
        smtp_prof.kind = ProfileKind::Smtp;
        smtp_prof.label = "MultiProc SMTP";
        smtp_prof.host = "smtp.example.org";
        smtp_prof.port = 587;
        const auto pid_opt = seed.insertProfile(smtp_prof, &err);
        CHECK(pid_opt.has_value());
        smtp_id = pid_opt.value_or(0);

        MessageRecord msg;
        msg.sha256 = sha256Hex("multiproc-spam");
        msg.blob_sha256 = msg.sha256;
        const auto mid = seed.insertMessage(msg, &err);
        CHECK(mid.has_value());

        TargetRecord tgt;
        tgt.msg_id = mid.value_or(0);
        tgt.abuse_contact = "abuse@multiproc.example";
        const auto tid = seed.insertTarget(tgt, &err);
        CHECK(tid.has_value());

        if (tid && smtp_id > 0) {
            for (int i = 0; i < kTotalRows; ++i) {
                OutboxDispatchRecord row;
                row.target_id = *tid;
                row.profile_id = smtp_id;
                row.arf_message_id = "<arf-mp-" + std::to_string(i) + "@spamsheriff.local>";
                row.dedup_key = "dedup:mp:" + std::to_string(i);
                row.state = DecisionState::Queued;
                row.created_at = 1700005000 + i;
                CHECK(seed.enqueueOutbox(row, &err).has_value());
            }
        }
        seed.close();
    }

    using namespace std::chrono_literals;
    spamsheriff::net::ChildProcessOptions options;
    options.executable = executable;
    options.args = {"--lock-worker", pathToUtf8(data_dir), std::to_string(kChildClaimLimit)};

    DispatchLock parent_lock(data_dir / "dispatch.lock");
    std::promise<bool> ready;
    std::promise<int> exited;
    bool signaled = false; // Output and exit callbacks are serialized.
    spamsheriff::net::ChildProcess child;
    const bool launched = child.start(
        options,
        [&](std::string_view chunk) {
            if (!signaled) {
                signaled = true;
                ready.set_value(chunk == "R");
            }
        },
        [](std::string_view chunk) { std::cerr << chunk; },
        [&](int code) {
            if (!signaled) {
                ready.set_value(false);
            }
            exited.set_value(code);
        },
        &err);
    CHECK(launched);
    if (!launched) {
        std::cerr << err << '\n';
        return;
    }

    auto locked = ready.get_future();
    const bool holding = locked.wait_for(10s) == std::future_status::ready && locked.get();
    CHECK(holding);
    if (!holding) {
        return;
    }
    CHECK(!parent_lock.tryAcquire(&err));
    CHECK(!err.empty());
    CHECK(child.writeStdin("G\n"));
    child.closeStdin();
    auto status = exited.get_future();
    const bool completed = status.wait_for(15s) == std::future_status::ready;
    CHECK(completed);
    if (!completed) {
        return;
    }
    CHECK(status.get() == 0);

    // Parent can now acquire dispatch.lock and claim the remaining rows with zero SQLite errors
    CHECK(parent_lock.tryAcquire(&err));
    Store parent_store;
    CHECK(parent_store.open(data_dir, &err));
    int parent_claimed = 0;
    for (;;) {
        std::string werr;
        auto rec = parent_store.claimNextOutbox(smtp_id, parent_lock, &werr);
        CHECK(werr.empty());
        if (!rec.has_value()) {
            break;
        }
        ++parent_claimed;
    }
    CHECK(parent_claimed == kTotalRows - kChildClaimLimit);

    parent_lock.release();
    parent_store.close();
}

} // namespace

int main(int argc, char** argv) {
    spamsheriff::core::initProcessRuntime();
    if (argc > 1 && std::string_view(argv[1]) == "--lock-worker") {
        return argc == 4 ? runLockWorker(argumentPath(2, argv), argv[3]) : 2;
    }
    if (argc == 0) {
        return 2;
    }
    testPathsAndDataAssets();
    testSanitizeUtf8AndJson();
    testDomainCanonicalizationPslAndCanary();
    testNativeFileLock();
    testSecureFiles();
    testSecretVault();
    testBlobStore();
    testWhitelistSchemaUpgrade();
    testDeleteDigestMember();
    testCasesAndUpdates();
    testSplitSqliteStoreAndDispatchLock();
    testMultiProcessDispatchLockAndClaim(std::filesystem::absolute(argumentPath(0, argv)));

    if (g_failures > 0) {
        std::cerr << "test_store FAILED with " << g_failures << " error(s).\n";
        return 1;
    }
    std::cout << "test_store PASSED (all assertions succeeded).\n";
    return 0;
}
