#include "core/paths.h"
#include "core/sanitize.h"
#include "dispatch/arf_builder.h"
#include "dispatch/imap_client.h"
#include "dispatch/smtp_pool.h"
#include "dispatch/unroller.h"
#include "mocks/loopback_servers.h"
#include "net/platform_socket.h"
#include "net/reactor.h"
#include "store/db.h"
#include "test_platform.h"

#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509_vfy.h>

#include <array>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <future>
#include <iostream>
#include <memory>
#include <span>
#include <string>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

namespace {

using namespace std::chrono_literals;
using namespace spamsheriff;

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
        path = std::filesystem::temp_directory_path() /
               ("spamsheriff_dispatch_test_" + tag + "_" + std::to_string(test::currentPid()) + "_" +
                std::to_string(seq.fetch_add(1, std::memory_order_relaxed)));
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
        std::filesystem::create_directories(path, ec);
    }

    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

#ifdef _WIN32
void checkNonInheritable(net::NativeSocket fd) {
    DWORD flags = 0;
    CHECK(::GetHandleInformation(reinterpret_cast<HANDLE>(fd), &flags) != 0);
    CHECK((flags & HANDLE_FLAG_INHERIT) == 0);
}
#endif

void testPlatformSocket() {
    std::cout << "[RUN] testPlatformSocket\n";
    std::array<uint8_t, 4> v4{};
    CHECK(net::parseIpv4Address("192.0.2.45", v4.data()));
    CHECK(v4.front() == 192 && v4.back() == 45);
    CHECK(net::formatIpv4Address(v4.data()) == "192.0.2.45");
    CHECK(!net::parseIpv4Address("256.0.0.1", v4.data()));
    CHECK(!net::parseIpv4Address(std::string_view("127.0.0.1\0x", 11), v4.data()));
    CHECK(!net::parseIpv4Address("127.0.0.1", nullptr));
    CHECK(net::formatIpv4Address(nullptr).empty());
    std::array<uint8_t, 16> v6{};
    CHECK(net::parseIpv6Address("2001:db8::42", v6.data()));
    CHECK(v6.front() == 0x20 && v6.back() == 0x42);
    std::array<uint8_t, 16> round_trip{};
    CHECK(net::parseIpv6Address(net::formatIpv6Address(v6.data()), round_trip.data()));
    CHECK(round_trip == v6);
    CHECK(!net::parseIpv6Address("2001::db8::42", v6.data()));
    CHECK(!net::parseIpv6Address(std::string(64, 'f'), v6.data()));
    CHECK(net::formatIpv6Address(nullptr).empty());

    std::string error;
    CHECK(!net::isValidSocket(net::kInvalidSocket));
    CHECK(!net::createSocketPair(nullptr, true, &error));
    CHECK(!error.empty());
    CHECK(!net::isValidSocket(net::connectNonBlockingTcp("example.invalid", 443, &error)));
    CHECK(!net::attachSslToSocket(nullptr, net::kInvalidSocket, &error));
    CHECK(!net::isSocketInterrupted(0));
    CHECK(!net::isSocketInProgress(0));
    CHECK(!net::isSocketWouldBlock(0));

    net::NativeSocket pair[2]{};
    if (!net::createSocketPair(pair, true, &error)) {
        std::cerr << error << '\n';
        CHECK(false);
        return;
    }
    CHECK(net::isValidSocket(pair[0]) && net::isValidSocket(pair[1]));
#ifdef _WIN32
    checkNonInheritable(pair[0]);
    checkNonInheritable(pair[1]);
#endif
    CHECK(net::socketPendingError(pair[0]) == 0);
    char byte = 0;
    int code = 0;
    CHECK(net::recvSocketBytes(pair[1], &byte, 1, &code) == -1);
    CHECK(net::isSocketWouldBlock(code));
    CHECK(!net::socketErrorMessage(code).empty());
    CHECK(net::setSocketNonBlocking(pair[1], false));
    CHECK(net::setSocketNonBlocking(pair[1]));

    // Destroying the SSL object must leave the underlying socket usable.
    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    CHECK(ctx != nullptr);
    if (ctx) {
        SSL* ssl = SSL_new(ctx);
        CHECK(!net::attachSslToSocket(ssl, net::kInvalidSocket, &error));
        CHECK(net::attachSslToSocket(ssl, pair[0], &error));
        SSL_free(ssl);
        SSL_CTX_free(ctx);
    }

    std::promise<char> received;
    auto result = received.get_future();
    net::NetReactor reactor;
    const auto watch =
        reactor.addWatch(pair[1], net::NetReactor::kEventRead, [&](net::NativeSocket fd, short events) {
            char value = 0;
            if ((events & net::NetReactor::kEventRead) && net::recvSocketBytes(fd, &value, 1) == 1) {
                received.set_value(value);
            }
        });
    CHECK(net::sendSocketBytes(pair[0], "x", 1, &code) == 1);
    CHECK(code == 0);
    CHECK(result.wait_for(2s) == std::future_status::ready && result.get() == 'x');
    reactor.removeWatch(watch);
    reactor.stop();
    CHECK(reactor.watchCountForTest() == 0);
    net::shutdownSocket(pair[0]);
    net::closeSocket(pair[0]);
    net::closeSocket(pair[0]);
    net::closeSocket(pair[1]);
    CHECK(pair[0] == net::kInvalidSocket && pair[1] == net::kInvalidSocket);
    CHECK(net::sendSocketBytes(pair[0], "x", 1, &code) == -1);
    CHECK(code != 0);

    CHECK(net::createSocketPair(pair, false, &error));
    if (net::isValidSocket(pair[0]) && net::isValidSocket(pair[1])) {
        net::shutdownSocket(pair[0]);
        net::closeSocket(pair[0]);
        CHECK(net::recvSocketBytes(pair[1], &byte, 1, &code) == 0);
        CHECK(code == 0);
        net::closeSocket(pair[1]);
    }
}

void testNonBlockingTcp() {
    std::cout << "[RUN] testNonBlockingTcp\n";
    std::string error;
    auto socket = net::createNonBlockingTcpSocket(AF_INET, &error);
    CHECK(net::isValidSocket(socket));
#ifdef _WIN32
    checkNonInheritable(socket);
#endif
    net::closeSocket(socket);
    CHECK(net::socketPendingError(socket) != 0);

    auto checkConnect = [](uint16_t port, bool expect_success) {
        std::string detail;
        auto client = net::connectNonBlockingTcp("127.0.0.1", port, &detail);
        if (!net::isValidSocket(client)) {
            // A refusal may also be reported synchronously by connect().
            CHECK(!expect_success && !detail.empty());
            return;
        }
        std::promise<short> completion;
        auto ready = completion.get_future();
        net::NetReactor reactor;
        (void)reactor.addWatch(client, net::NetReactor::kEventWrite, [&](net::NativeSocket, short events) {
            reactor.stop();
            completion.set_value(events);
        });
        CHECK(
            ready.wait_for(5s) == std::future_status::ready && (ready.get() & net::NetReactor::kEventWrite) != 0);
        reactor.stop();
        CHECK((net::socketPendingError(client) == 0) == expect_success);
        net::closeSocket(client);
    };
    test::LoopbackHttpServer server;
    checkConnect(server.port(), true);
    checkConnect(test::allocateClosedLoopbackPort(), false);
}

void testReactorRestartAndCancellation() {
    std::promise<void> stopped;
    auto done = stopped.get_future();
    std::atomic<bool> cancelled_fired{false};
    net::NetReactor::TimerId pending = 0;
    net::NetReactor reactor;
    reactor.post([&]() {
        const auto timer = reactor.callAfter(0ms, [&]() { cancelled_fired = true; });
        reactor.cancelTimer(timer);
        reactor.post([&]() { reactor.cancelTimer(pending); });
        pending = reactor.callAfter(0ms, [&]() { cancelled_fired = true; });
        (void)reactor.callAfter(5ms, [&]() {
            reactor.stop();
            stopped.set_value();
        });
    });
    CHECK(done.wait_for(2s) == std::future_status::ready);
    reactor.stop();
    CHECK(!cancelled_fired.load());
    CHECK(reactor.timerCountForTest() == 0);
    const auto writes = reactor.wakeupWriteCountForTest();
    CHECK(reactor.start());
    std::promise<void> restarted;
    auto ready = restarted.get_future();
    reactor.post([&]() { restarted.set_value(); });
    CHECK(ready.wait_for(2s) == std::future_status::ready);
    CHECK(reactor.wakeupWriteCountForTest() > writes);
    reactor.stop();
}

void testTlsTrustSources() {
    std::cout << "[RUN] testTlsTrustSources\n";
    TempDir temp("trust");
    const auto bundle = temp.path / "cacert.pem";
    const auto default_file = temp.path / "default.pem";
    const auto cert = test::generateSelfSignedCert("localhost", "DNS:localhost");
    const auto default_cert = test::generateSelfSignedCert("default.test", "DNS:default.test", 2);
    CHECK(std::ofstream(bundle, std::ios::binary) << cert.cert_pem);
    CHECK(std::ofstream(default_file, std::ios::binary) << default_cert.cert_pem);
    test::ScopedEnvVar data_dir("SPAMSHERIFF_DATA_DIR", core::pathToUtf8(temp.path));
    test::ScopedEnvVar cert_file("SSL_CERT_FILE", core::pathToUtf8(default_file));
    std::string error;
    CHECK(!net::configureOpenSslTrust(nullptr, {}, {}, true, &error));
    auto verify = [](SSL_CTX* ctx, const std::string& pem) {
        std::unique_ptr<BIO, decltype(&BIO_free)> bio(
            BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())),
            BIO_free);
        std::unique_ptr<X509, decltype(&X509_free)> leaf(
            bio ? PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr) : nullptr,
            X509_free);
        std::unique_ptr<X509_STORE_CTX, decltype(&X509_STORE_CTX_free)> chain(
            X509_STORE_CTX_new(),
            X509_STORE_CTX_free);
        return leaf && chain &&
               X509_STORE_CTX_init(chain.get(), SSL_CTX_get_cert_store(ctx), leaf.get(), nullptr) == 1 &&
               X509_STORE_CTX_verify(chain.get()) == 1;
    };
    auto configure = [&](std::string_view file, std::string_view pem, bool defaults) {
        std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
        if (!net::configureOpenSslTrust(ctx.get(), file, pem, defaults, &error)) {
            return false;
        }
        CHECK(verify(ctx.get(), cert.cert_pem));
        // Bundled and default roots merge. Explicit overrides isolate the store.
        CHECK(verify(ctx.get(), default_cert.cert_pem) == (defaults && file.empty() && pem.empty()));
        return true;
    };
    const auto path = core::pathToUtf8(bundle);
    CHECK(configure({}, {}, true));
    CHECK(!configure({}, {}, false));
    CHECK(configure(path, {}, false));
    CHECK(configure(path, {}, true));
    CHECK(!configure(path + ".missing", {}, true));
    CHECK(!configure(path + '\0' + "suffix", {}, true));
    CHECK(!configure(path, "invalid PEM", true));
    CHECK(configure(path + ".missing", cert.cert_pem, false));
    CHECK(configure({}, cert.cert_pem, true));
}

std::vector<core::UserIdentityRecord> sampleIdentities() {
    core::UserIdentityRecord id;
    id.email_lower = "alice.victim@example.org";
    id.aliases = {"alice.alias@example.org"};
    id.display_name = "Alice Victim";
    return {id};
}

// --- Test 1: RFC 5965/6650 ARF Builder, Dot-Stuffing, Header Safety, Part 3 Fallback ---
void testArfBuilderAndWireHardening() {
    std::cout << "[RUN] testArfBuilderAndWireHardening\n";

    // Dot-stuffing blocks "\r\n.\r\n" SMTP smuggling and normalizes bare LF/CR & NULs.
    const std::string smuggle_attempt =
        std::string("Subject: Test\n\nLine1\r\n.\r\nMAIL FROM:<evil@bad>\rLine2") +
        std::string("\0", 1) + "\n.leadingdot";
    const std::string stuffed = dispatch::dotStuffSmtpData(smuggle_attempt);
    CHECK(stuffed.find('\0') == std::string::npos);
    CHECK(stuffed.find("\r\n..\r\nMAIL FROM:<evil@bad>\r\n") != std::string::npos);
    CHECK(stuffed.find("\r\n..leadingdot\r\n.\r\n") != std::string::npos);
    // Ensure only ONE "\r\n.\r\n" exists, strictly at the very end!
    const std::size_t first_term = stuffed.find("\r\n.\r\n");
    CHECK(first_term == stuffed.size() - 5U);

    // RFC 2047 CRLF-stripped header encoding.
    const std::string injected_hdr = "Abuse\r\nBcc: attacker@evil.test";
    const std::string safe_ascii = dispatch::encodeRfc2047HeaderValue(injected_hdr);
    CHECK(safe_ascii.find('\r') == std::string::npos);
    CHECK(safe_ascii.find('\n') == std::string::npos);
    const std::string non_ascii = dispatch::encodeRfc2047HeaderValue("Übung Abuse Report");
    CHECK(non_ascii.rfind("=?UTF-8?B?", 0) == 0);

    // Basic ARF build: never fabricates absent Part 2 fields, defangs URLs, includes SHA-256.
    dispatch::ArfRequest req;
    req.reporter_from = "abuse-bot@reporter.example\r\nBcc: evil@bad";
    req.abuse_to = "abuse@provider.example";
    req.target_operator = "Provider Networks";
    req.reported_uris = {"https://phish.evil.example/login?email=alice.victim@example.org"};
    req.raw_original_email =
        "From: spammer@evil.example\r\n"
        "To: alice.victim@example.org\r\n"
        "Subject: Urgent\r\n"
        "\r\n"
        "Click https://phish.evil.example/login\r\n";
    req.user_identities = sampleIdentities();

    const auto arf = dispatch::ArfBuilder::build(req);
    CHECK(arf.ok);
    CHECK(arf.rfc5322_message.find("Auto-Submitted: auto-generated\r\n") != std::string::npos);
    CHECK(arf.rfc5322_message.find("Content-Type: multipart/report; report-type=feedback-report; boundary=\"") != std::string::npos);
    CHECK(arf.rfc5322_message.find('\0') == std::string::npos);
    CHECK(dispatch::inspectWireSafety(arf.rfc5322_message).has_bare_lf_or_cr == false);
    CHECK(arf.part1_brief.find("hxxps://phish[.]evil[.]example/login") != std::string::npos);
    CHECK(arf.part1_brief.find(arf.original_sha256) != std::string::npos);
    // Absent fields MUST NOT be fabricated in Part 2!
    CHECK(arf.part2_feedback_report.find("Feedback-Type: abuse\r\n") != std::string::npos);
    CHECK(arf.part2_feedback_report.find("User-Agent: SpamSheriff/" SPAMSHERIFF_VERSION "\r\n") != std::string::npos);
    CHECK(arf.part2_feedback_report.find("Version: 1\r\n") != std::string::npos);
    CHECK(arf.part2_feedback_report.find("Source-IP:") == std::string::npos);
    CHECK(arf.part2_feedback_report.find("Reporting-MTA:") == std::string::npos);
    CHECK(arf.part2_feedback_report.find("Arrival-Date:") == std::string::npos);
    CHECK(arf.part2_feedback_report.find("Original-Mail-From:") == std::string::npos);
    CHECK(arf.part2_feedback_report.find("Original-Rcpt-To:") == std::string::npos);
    CHECK(arf.part2_feedback_report.find("alice.victim") == std::string::npos);

    CHECK(dispatch::PrivacyMunger::redactTextIdentities(
        "a%6Cice.victim&#64;example.org", req.user_identities).find("victim") == std::string::npos);

    // Part 3 auto-fallback to text/rfc822-headers on >998-char line (never silently folded!).
    {
        dispatch::ArfRequest overlong = req;
        overlong.auth.dkim_verdict = core::AuthVerdict::Pass;
        overlong.requested_munge_mode = core::MungeMode::DkimSafe;
        overlong.raw_original_email =
            "From: a@evil.example\r\nSubject: Overlong\r\n\r\n" + std::string(1200U, 'Z') + "\r\n";
        const auto res = dispatch::ArfBuilder::build(overlong);
        CHECK(res.ok);
        CHECK(res.used_headers_only_fallback);
        CHECK(res.part3_content_type == "text/rfc822-headers");
        CHECK(res.fallback_reason == "overlong_lines_exceed_998");
    }

    // Part 3 auto-fallback on NUL bytes in DKIM-Safe mode.
    {
        dispatch::ArfRequest with_nul = req;
        with_nul.auth.dkim_verdict = core::AuthVerdict::Pass;
        with_nul.requested_munge_mode = core::MungeMode::DkimSafe;
        with_nul.raw_original_email =
            std::string("From: a@evil.example\r\nSubject: Nul\r\n\r\nBad") +
            std::string("\0", 1) + "Body\r\n";
        const auto res = dispatch::ArfBuilder::build(with_nul);
        CHECK(res.ok);
        CHECK(res.used_headers_only_fallback);
        CHECK(res.part3_content_type == "text/rfc822-headers");
        CHECK(res.rfc5322_message.find('\0') == std::string::npos);
    }

    // Part 3 auto-fallback on 8-bit octets over a 7-bit-only relay, vs message/rfc822 on 8BITMIME relay.
    {
        dispatch::ArfRequest eight_bit = req;
        eight_bit.auth.dkim_verdict = core::AuthVerdict::Pass;
        eight_bit.requested_munge_mode = core::MungeMode::DkimSafe;
        eight_bit.raw_original_email =
            "From: a@evil.example\r\nSubject: UTF8\r\n\r\nCaf\xC3\xA9 8-bit body\r\n";
        eight_bit.relay_supports_8bitmime = false;
        const auto res7 = dispatch::ArfBuilder::build(eight_bit);
        CHECK(res7.ok);
        CHECK(res7.used_headers_only_fallback);
        CHECK(res7.part3_content_type == "text/rfc822-headers");
        CHECK(res7.fallback_reason == "8bit_content_on_7bit_relay");

        eight_bit.relay_supports_8bitmime = true;
        const auto res8 = dispatch::ArfBuilder::build(eight_bit);
        CHECK(res8.ok);
        CHECK(!res8.used_headers_only_fallback);
        CHECK(res8.part3_content_type == "message/rfc822");
        CHECK(res8.requires_8bitmime);
    }

    // Part 3 auto-fallback on bare LF/CR in DKIM-Safe mode (never mutates DKIM-signed octets!).
    {
        dispatch::ArfRequest bare_lf = req;
        bare_lf.auth.dkim_verdict = core::AuthVerdict::Pass;
        bare_lf.requested_munge_mode = core::MungeMode::DkimSafe;
        bare_lf.raw_original_email =
            "From: a@evil.example\nSubject: BareLF\n\nBody with bare LF\n";
        const auto res = dispatch::ArfBuilder::build(bare_lf);
        CHECK(res.ok);
        CHECK(res.used_headers_only_fallback);
        CHECK(res.part3_content_type == "text/rfc822-headers");
        CHECK(res.fallback_reason == "bare_lf_or_cr_in_dkim_safe");
    }

    // Strict Privacy re-encodes an overlong text body to clean 7-bit quoted-printable
    // without needlessly downgrading Part 3 to text/rfc822-headers.
    {
        dispatch::ArfRequest strict_long = req;
        strict_long.auth.dkim_verdict = core::AuthVerdict::None;
        strict_long.requested_munge_mode = core::MungeMode::StrictPrivacy;
        strict_long.raw_original_email =
            "From: a@evil.example\r\nSubject: StrictLong\r\n\r\n" + std::string(1200U, 'A') + "\r\n";
        const auto res = dispatch::ArfBuilder::build(strict_long);
        CHECK(res.ok);
        CHECK(!res.used_headers_only_fallback);
        CHECK(res.part3_content_type == "message/rfc822");
        CHECK(!dispatch::inspectWireSafety(res.part3_payload).has_overlong_lines);
    }

    // Part 3 explicit force_headers_only (550 content-rejected fallback).
    {
        dispatch::ArfRequest forced = req;
        forced.force_headers_only = true;
        const auto res = dispatch::ArfBuilder::build(forced);
        CHECK(res.ok);
        CHECK(res.used_headers_only_fallback);
        CHECK(res.part3_content_type == "text/rfc822-headers");
    }
}

// --- Test 2: Dual-Mode Privacy Munger (DKIM-Safe & Strict Privacy) ---
void testDualModePrivacyMunger() {
    std::cout << "[RUN] testDualModePrivacyMunger\n";
    const auto ids = sampleIdentities();

    // 2A: DKIM-Safe Munge computes union of h= across multiple valid DKIM + ARC signatures,
    // scrubs all unsigned PII headers + ARF Original-Rcpt-To, and keeps signed headers + body byte-exact!
    {
        const std::string signed_from = "From: promo@evil.example\r\n";
        const std::string signed_subj = "Subject: Exact Signed Subject\r\n";
        const std::string signed_msgid = "Message-ID: <abc123@evil.example>\r\n";
        const std::string signed_fb = "Feedback-ID: 12345:camp99:esp:sendgrid\r\n";
        const std::string exact_body = "Signed body content MUST remain byte-exact.\r\nSecond line.\r\n";

        const std::string raw_email =
            "Return-Path: <bounce+alice.victim=example.org@evil.example>\r\n"
            "Reply-To: alice.victim@example.org\r\n"
            "Delivered-To: alice.victim@example.org\r\n"
            "X-Original-To: alice.victim@example.org\r\n"
            "Envelope-To: alice.victim@example.org\r\n"
            "X-Forwarded-To: alice.alias@example.org\r\n"
            "Received: from mx.evil.example ([198.51.100.77]) by mx.example.org with ESMTPS id Q9999\r\n"
            " for <alice.victim@example.org>; Thu, 18 Dec 2026 12:00:00 +0000\r\n"
            "Authentication-Results: mx.example.org; dkim=pass header.d=evil.example smtp.rcptto=alice.victim@example.org\r\n"
            "To: alice.victim@example.org\r\n"
            "Cc: alice.alias@example.org\r\n"
            "List-Unsubscribe: <https://evil.example/unsub?email=alice.victim@example.org>\r\n"
            "DKIM-Signature: v=1; a=rsa-sha256; d=evil.example; s=s1; h=from:subject; bh=AAAA; b=BBBB\r\n"
            "ARC-Message-Signature: i=1; a=rsa-sha256; d=fwd.example; s=a1; h=message-id:feedback-id; bh=CCCC; b=DDDD\r\n" +
            signed_from + signed_subj + signed_msgid + signed_fb + "\r\n" + exact_body;

        core::AuthSummary auth;
        auth.dkim_verdict = core::AuthVerdict::Pass;
        core::DkimSignatureInfo sig1;
        sig1.verdict = core::AuthVerdict::Pass;
        sig1.signed_headers_h = {"from", "subject"};
        auth.dkim_sigs.push_back(sig1);
        auth.arc_verdict = core::AuthVerdict::Pass;
        core::ArcSetInfo arc1;
        arc1.instance_i = 1;
        arc1.verdict = core::AuthVerdict::Pass;
        auth.arc_sets.push_back(arc1);

        dispatch::ArfRequest req;
        req.reporter_from = "abuse@reporter.example";
        req.abuse_to = "abuse@sendgrid.com";
        req.original_rcpt_to = "alice.victim@example.org";
        req.source_ip = "198.51.100.77";
        req.raw_original_email = raw_email;
        req.auth = auth;
        req.user_identities = ids;
        req.requested_munge_mode = core::MungeMode::DkimSafe;

        const auto arf = dispatch::ArfBuilder::build(req);
        CHECK(arf.ok);
        CHECK(arf.effective_munge_mode == core::MungeMode::DkimSafe);
        CHECK(arf.part3_content_type == "message/rfc822");
        // Signed headers & body MUST be preserved byte-exact!
        CHECK(arf.part3_payload.find(signed_from) != std::string::npos);
        CHECK(arf.part3_payload.find(signed_subj) != std::string::npos);
        CHECK(arf.part3_payload.find(signed_msgid) != std::string::npos);
        CHECK(arf.part3_payload.find(signed_fb) != std::string::npos);
        CHECK(arf.part3_payload.find("\r\n\r\n" + exact_body) != std::string::npos);
        CHECK(arf.rfc5322_message.ends_with(exact_body + "\r\n--" + arf.boundary + "--\r\n"));
        req.auth.dkim_verdict = core::AuthVerdict::Fail;
        req.auth.dkim_sigs.clear();
        req.original_mail_from = "bounce+alice.victim=example.org@evil.example";
        const auto arc_only = dispatch::ArfBuilder::build(req);
        CHECK(arc_only.ok && arc_only.effective_munge_mode == core::MungeMode::StrictPrivacy);
        CHECK(arc_only.rfc5322_message.find("alice.victim") == std::string::npos);
        // Queue ID and IP in Received preserved while 'for <alice.victim@...>' scrubbed!
        CHECK(arf.part3_payload.find("id Q9999") != std::string::npos);
        CHECK(arf.part3_payload.find("198.51.100.77") != std::string::npos);
        // Zero user identity leaks across all 3 parts (including ARF Original-Rcpt-To)!
        CHECK(arf.rfc5322_message.find("alice.victim") == std::string::npos);
        CHECK(arf.rfc5322_message.find("alice.alias") == std::string::npos);
        CHECK(arf.part2_feedback_report.find("Original-Rcpt-To:") == std::string::npos);
    }

    // 2B: Strict Privacy Munge (auto-selected when no valid DKIM exists):
    // Decodes base64 + quoted-printable MIME parts, scrubs raw, URL-encoded, HTML-entity,
    // base64, base64url, MD5, SHA1, SHA256, VERP/tracking tokens, preserves ESP IDs,
    // re-encodes to 7-bit safe MIME, and appends X-SpamSheriff-Redacted!
    {
        const std::string email = "alice.victim@example.org";
        const std::string b64_email = core::base64Encode(std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(email.data()), email.size()));
        const std::string md5_email = core::md5Hex(email);
        const std::string sha1_email = core::sha1Hex(email);
        const std::string sha256_email = core::sha256Hex(email);

        const std::string plain_secret =
            "Hello Alice Victim (" + email + ")\r\n"
            "Encoded: " + b64_email + " md5=" + md5_email + " sha1=" + sha1_email + "\r\n"
            "VERP: bounce+alice.victim=example.org@evil.example\r\n";
        const std::string plain_b64 = core::base64Encode(std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(plain_secret.data()), plain_secret.size()));

        const std::string html_qp =
            "<html><body>\r\n"
            "<p>Hi a&#108;ice.victim&#64;example.org and alice.victim&commat;example.org</p>\r\n"
            "<a href=3D\"https://evil.example/c?email=3Dalice.victim%40example.org&h=3D" +
            sha256_email + "&trk=3Dsecret999\">Click</a>\r\n"
            "</body></html>\r\n";

        const std::string raw_multipart =
            "Received: from o1.sg.example ([198.51.100.88]) by mx.example.org id QUEUE-ESP-42\r\n"
            " for <alice.victim@example.org>; Thu, 18 Dec 2026 12:00:00 +0000\r\n"
            "X-SG-EID: SG-TENANT-XYZ-9988\r\n"
            "Feedback-ID: 777:tenant42:marketing:sendgrid\r\n"
            "From: deals@evil.example\r\n"
            "To: alice.victim@example.org\r\n"
            "Subject: Offer for Alice Victim\r\n"
            "MIME-Version: 1.0\r\n"
            "Content-Type: multipart/alternative; boundary=\"inner_b\"\r\n"
            "\r\n"
            "--inner_b\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n"
            "Content-Transfer-Encoding: base64\r\n"
            "\r\n" +
            plain_b64 + "\r\n"
            "--inner_b\r\n"
            "Content-Type: text/html; charset=utf-8\r\n"
            "Content-Transfer-Encoding: quoted-printable\r\n"
            "\r\n" +
            html_qp +
            "--inner_b--\r\n";

        dispatch::ArfRequest req;
        req.reporter_from = "abuse@reporter.example";
        req.abuse_to = "abuse@sendgrid.com";
        req.esp_account_ref = "tenant42";
        req.raw_original_email = raw_multipart;
        req.auth.dkim_verdict = core::AuthVerdict::None; // No valid DKIM -> auto-select StrictPrivacy!
        req.requested_munge_mode = core::MungeMode::DkimSafe;
        req.user_identities = ids;

        const auto arf = dispatch::ArfBuilder::build(req);
        CHECK(arf.ok);
        CHECK(arf.effective_munge_mode == core::MungeMode::StrictPrivacy);
        CHECK(arf.part3_payload.find("X-SpamSheriff-Redacted: pii-scrubbed (DKIM invalidated)\r\n") != std::string::npos);
        // ESP tenant & queue IDs preserved!
        CHECK(arf.part3_payload.find("X-SG-EID: SG-TENANT-XYZ-9988") != std::string::npos);
        CHECK(arf.part3_payload.find("Feedback-ID: 777:tenant42:marketing:sendgrid") != std::string::npos);
        CHECK(arf.part3_payload.find("QUEUE-ESP-42") != std::string::npos);
        // Zero canary leaks in ANY form across all 3 ARF parts!
        const std::string full_lower = core::toLowerAscii(arf.rfc5322_message);
        CHECK(full_lower.find("alice.victim") == std::string::npos);
        CHECK(full_lower.find("alice victim") == std::string::npos);
        CHECK(full_lower.find("alice.victim%40") == std::string::npos);
        CHECK(full_lower.find("&#108;ice") == std::string::npos);
        CHECK(arf.rfc5322_message.find(b64_email) == std::string::npos);
        CHECK(full_lower.find(md5_email) == std::string::npos);
        CHECK(full_lower.find(sha1_email) == std::string::npos);
        CHECK(full_lower.find(sha256_email) == std::string::npos);
        CHECK(full_lower.find("secret999") == std::string::npos);
        // Re-encoded cleanly to 7-bit safe MIME!
        CHECK(!dispatch::inspectWireSafety(arf.part3_payload).has_8bit_octets);
        CHECK(!dispatch::inspectWireSafety(arf.part3_payload).has_overlong_lines);
    }
}

// --- Test 3: 3-Tier Cooldown & Campaign Digest Coalescer + WebformDossierExporter ---
void testCooldownAndWebformExporter() {
    std::cout << "[RUN] testCooldownAndWebformExporter\n";

    dispatch::CooldownCoalescer cc;
    const int64_t t0 = 1766000000;

    // K=3 individual ARFs per (contact, campaign)/24h
    for (int i = 1; i <= 3; ++i) {
        const auto d = cc.evaluateAndRecord(
            "abuse@isp.example", "camp-A", "198.51.100." + std::to_string(i),
            "hash-" + std::to_string(i), t0 + i * 60);
        CHECK(d.action == dispatch::CooldownCoalescer::Action::SendIndividual);
    }

    // 72h unchanged (contact, resource) dedup suppresses repeat of identical resource + hash.
    {
        const auto dup = cc.evaluateAndRecord(
            "abuse@isp.example", "camp-B", "198.51.100.1", "hash-1", t0 + 3600);
        CHECK(dup.action == dispatch::CooldownCoalescer::Action::Suppress);
        CHECK(dup.reason == dispatch::CooldownCoalescer::Reason::ResourceDedup72h);
    }

    // Incidents #4 and #5 on camp-A coalesce into 1 single-Part-3 Digest!
    {
        dispatch::DigestSample s4{"sha4", t0 + 400, "198.51.100.4", "Q4", "Spam 4"};
        const auto d4 = cc.evaluateAndRecord("abuse@isp.example", "camp-A", "198.51.100.4", "hash-4", t0 + 400, s4);
        CHECK(d4.action == dispatch::CooldownCoalescer::Action::CoalesceIntoDigest);
        CHECK(d4.queued_digest_count == 1U);

        dispatch::DigestSample s5{"sha5", t0 + 500, "198.51.100.5", "Q5", "Spam 5"};
        const auto d5 = cc.evaluateAndRecord("abuse@isp.example", "camp-A", "198.51.100.5", "hash-5", t0 + 500, s5);
        CHECK(d5.action == dispatch::CooldownCoalescer::Action::CoalesceIntoDigest);
        CHECK(d5.queued_digest_count == 2U);

        const auto digest = cc.takeDigestToSend("abuse@isp.example", "camp-A", t0 + 600);
        CHECK(digest.has_value());
        CHECK(digest->samples.size() == 2U);

        // Build actual single-Part-3 Digest ARF and verify Incidents: 2 + summary table.
        dispatch::ArfRequest dreq;
        dreq.reporter_from = "abuse@reporter.example";
        dreq.abuse_to = "abuse@isp.example";
        dreq.incident_count = static_cast<uint32_t>(digest->samples.size());
        dreq.digest_samples = digest->samples;
        dreq.raw_original_email = "From: x@evil.example\r\nSubject: Spam 4\r\n\r\nBody\r\n";
        const auto darf = dispatch::ArfBuilder::build(dreq);
        CHECK(darf.ok);
        CHECK(darf.part2_feedback_report.find("Incidents: 2\r\n") != std::string::npos);
        CHECK(darf.part1_brief.find("Campaign Digest Samples (2):") != std::string::npos);

        // Further incident on camp-A in same 24h suppressed (digest already sent).
        const auto d6 = cc.evaluateAndRecord("abuse@isp.example", "camp-A", "198.51.100.6", "hash-6", t0 + 700);
        CHECK(d6.action == dispatch::CooldownCoalescer::Action::Suppress);
        CHECK(d6.reason == dispatch::CooldownCoalescer::Reason::CampaignDigestAlreadySent);
    }

    // Global per-contact <= 5/24h hard cap (currently at 3 individuals + 1 digest = 4).
    {
        CHECK(cc.globalCountLast24h("abuse@isp.example", t0 + 800) == 4U);
        const auto d5th = cc.evaluateAndRecord("abuse@isp.example", "camp-B", "198.51.100.20", "hash-20", t0 + 800);
        CHECK(d5th.action == dispatch::CooldownCoalescer::Action::SendIndividual);
        CHECK(cc.globalCountLast24h("abuse@isp.example", t0 + 900) == 5U);

        const auto d6th = cc.evaluateAndRecord("abuse@isp.example", "camp-C", "198.51.100.21", "hash-21", t0 + 900);
        CHECK(d6th.action == dispatch::CooldownCoalescer::Action::Suppress);
        CHECK(d6th.reason == dispatch::CooldownCoalescer::Reason::GlobalContactCap24h);
    }

    // After 72h, previously deduped resource is allowed again!
    {
        const auto after72 = cc.evaluateAndRecord(
            "abuse@isp.example", "camp-D", "198.51.100.1", "hash-1", t0 + 73LL * 3600LL);
        CHECK(after72.action == dispatch::CooldownCoalescer::Action::SendIndividual);
    }

    // WebformDossierExporter curated https:// allowlist + platform launcher arguments.
    const auto curated = dispatch::WebformDossierExporter::loadCuratedPortalUrls();
    CHECK(!curated.empty());
    CHECK(dispatch::WebformDossierExporter::isAllowedCuratedPortalUrl("https://abuse.cloudflare.com/", curated));
    CHECK(!dispatch::WebformDossierExporter::isAllowedCuratedPortalUrl("http://abuse.cloudflare.com/", curated));
    CHECK(!dispatch::WebformDossierExporter::isAllowedCuratedPortalUrl("https://evil.spam.example/", curated));
    CHECK(!dispatch::WebformDossierExporter::isAllowedCuratedPortalUrl("file:///etc/passwd", curated));
    CHECK(!dispatch::WebformDossierExporter::isAllowedCuratedPortalUrl("-evil", curated));

    std::vector<std::string> captured_argv;
    std::string err;
    const bool launched = dispatch::WebformDossierExporter::openCuratedPortal(
        "https://abuse.cloudflare.com/",
        curated,
        &err,
        [&](const std::vector<std::string>& argv) -> int {
            captured_argv = argv;
            return 0;
        });
    CHECK(launched);
#ifdef _WIN32
    constexpr auto launcher = "ShellExecuteExW";
#elif defined(__APPLE__)
    constexpr auto launcher = "open";
#else
    constexpr auto launcher = "xdg-open";
#endif
    const std::vector<std::string> expected_argv{launcher, "https://abuse.cloudflare.com/"};
    CHECK(captured_argv == expected_argv);

    const bool rejected = dispatch::WebformDossierExporter::openCuratedPortal(
        "https://uncurated.evil.example/form", curated, &err);
    CHECK(!rejected);

    // Keep the original subject and reserve Source-IP for the SMTP peer.
    // Website evidence belongs in the host's brief and scoped URI fields.
    {
        dispatch::ArfRequest hreq;
        hreq.reporter_from = "reporter@test.local";
        hreq.abuse_to = "abuse@vps-host.example";
        hreq.target_operator = "VPS Host (Hosts spam-landing.example @ 203.0.113.55)";
        hreq.target_role = core::TargetRole::HostingProvider;
        hreq.source_ip = "198.51.100.10";
        hreq.target_host_ip = "203.0.113.55";
        hreq.reported_domain = "spam-landing.example";
        hreq.reported_domains = {"spam-landing.example"};
        hreq.reported_uris = {"https://spam-landing.example/go"};
        hreq.report_time_utc = t0;
        hreq.arrival_time_utc = t0 - 60;
        hreq.raw_original_email = "From: x@evil.example\r\nSubject: Spam\r\n\r\nVisit https://spam-landing.example/go\r\n";

        const auto harf = dispatch::ArfBuilder::build(hreq);
        CHECK(harf.ok);
        CHECK(harf.rfc5322_message.find("Subject: FW: Spam\r\n") != std::string::npos);
        CHECK(harf.part1_brief.find("Reported-Host-IP: 203.0.113.55\r\n") != std::string::npos);
        CHECK(harf.part1_brief.find("Reported-Domain: spam-landing.example\r\n") != std::string::npos);
        CHECK(harf.part1_brief.find("198.51.100.10") == std::string::npos);
        CHECK(harf.part1_brief.find("web resource") != std::string::npos);
        CHECK(harf.part1_brief.find("Case-ID: <") == std::string::npos);
        CHECK(harf.part2_feedback_report.find("Source-IP: 203.0.113.55\r\n") == std::string::npos);
        CHECK(harf.part2_feedback_report.find("Source-IP: 198.51.100.10\r\n") == std::string::npos);
        CHECK(harf.part2_feedback_report.find("X-Originating-Mail-IP: 198.51.100.10\r\n") == std::string::npos);
        CHECK(harf.part2_feedback_report.find("Reported-Domain: spam-landing.example\r\n") != std::string::npos);
        CHECK(harf.part2_feedback_report.find("Reported-Uri: https://spam-landing.example/go\r\n") != std::string::npos);

        CHECK(harf.part1_brief.find("Report chain") == std::string::npos);
        auto contextual = hreq;
        contextual.chain.enabled = true;
        contextual.chain.link_hosts = 2;
        contextual.chain.roles = {core::TargetRole::OriginNetwork, core::TargetRole::Registrar};
        const auto chained = dispatch::ArfBuilder::build(contextual);
        CHECK(chained.part1_brief.find("[your role: Website host] - spam-landing.example at 203.0.113.55") != std::string::npos);
        CHECK(chained.part1_brief.find("2 distinct hosts") != std::string::npos);
        CHECK(chained.part1_brief.find("Registration - ") != std::string::npos);
        CHECK(chained.part1_brief.find("198.51.100.10") == std::string::npos);
        CHECK(chained.part2_feedback_report == harf.part2_feedback_report);
        CHECK(chained.part3_payload == harf.part3_payload);
        auto digest = hreq;
        digest.digest_samples.resize(2);
        digest.digest_samples.front().source_ip = hreq.source_ip;
        digest.digest_samples.front().queue_id = "mail-queue-id";
        digest.esp_account_ref = "unrelated-sender-account";
        const auto web_digest = dispatch::ArfBuilder::build(digest);
        CHECK(web_digest.ok);
        CHECK(web_digest.part1_brief.find(hreq.source_ip) == std::string::npos);
        CHECK(web_digest.part1_brief.find("mail-queue-id") == std::string::npos);
        CHECK(web_digest.part2_feedback_report.find("unrelated-sender-account") == std::string::npos);

        dispatch::ArfRequest rreq = hreq;
        rreq.abuse_to = "abuse@registrar.example";
        rreq.target_role = core::TargetRole::Registrar;
        rreq.target_host_ip.clear();
        rreq.reported_domain = "burner-from.example";
        rreq.reported_domains = {"burner-from.example"};
        rreq.reported_uris.clear();
        const auto rarf = dispatch::ArfBuilder::build(rreq);
        CHECK(rarf.ok);
        CHECK(rarf.rfc5322_message.find("Subject: FW: Spam\r\n") != std::string::npos);
        CHECK(rarf.part2_feedback_report.find("Source-IP:") == std::string::npos);
        CHECK(rarf.part2_feedback_report.find("X-Originating-Mail-IP: 198.51.100.10\r\n") == std::string::npos);
        CHECK(rarf.part2_feedback_report.find("Reported-Domain: burner-from.example\r\n") != std::string::npos);

        dispatch::ArfRequest sreq = hreq;
        sreq.abuse_to = "trust@saas.example";
        sreq.target_role = core::TargetRole::SaasBackend;
        sreq.target_host_ip.clear();
        sreq.reported_domain.clear();
        sreq.reported_domains.clear();
        sreq.reported_resource = "https://saas.example/spammer/30min";
        sreq.reported_uris = {"https://saas.example/spammer/30min"};
        const auto sarf = dispatch::ArfBuilder::build(sreq);
        CHECK(sarf.ok);
        CHECK(sarf.rfc5322_message.find("Subject: FW: Spam\r\n") != std::string::npos);
        CHECK(sarf.part2_feedback_report.find("Source-IP:") == std::string::npos);
        CHECK(sarf.part2_feedback_report.find("X-Originating-Mail-IP: 198.51.100.10\r\n") == std::string::npos);
        CHECK(sarf.part2_feedback_report.find("Reported-Uri: https://saas.example/spammer/30min\r\n") != std::string::npos);

        // A missing web host must never turn the email relay into an accused web server.
        auto missing_host = hreq;
        missing_host.target_host_ip.clear();
        missing_host.reported_domains.clear();
        missing_host.reported_domain.clear();
        const auto no_host = dispatch::ArfBuilder::build(missing_host);
        CHECK(no_host.ok);
        CHECK(no_host.part2_feedback_report.find("Source-IP:") == std::string::npos);
        CHECK(no_host.rfc5322_message.find("Subject: Abuse Report [198.51.100.10]") == std::string::npos);

        hreq.target_host_ips = {"203.0.113.55", "203.0.113.56"};
        hreq.raw_original_email =
            "From: sender@spam-landing.example\r\nTo: person@recipient.example\r\n"
            "Delivered-To: person@recipient.example\r\nSubject: A test\r\nMessage-ID: <abc@spam-landing.example>\r\n"
            "X-SG-ID: customer-42\r\nFeedback-ID: person@recipient.example\r\nCc: info@recipient.example\r\n\r\nUnwanted message for person@recipient.example\r\n";
        hreq.reported_uris.push_back("https://spam-landing.example/go?email=person%40recipient.example&trk=secret");
        hreq.reported_uris.push_back("https://spam-landing.example/info");
        const auto form = dispatch::WebformDossierExporter::buildForm(hreq);
        CHECK(form.description.find("URL 2 (redacted)") != std::string::npos);
        CHECK(form.description.find("URL 3: https://spam-landing.example/info") != std::string::npos);
        CHECK(form.description.find("198.51.100.10") == std::string::npos);
        CHECK(form.description.find("203.0.113.56") != std::string::npos);
        CHECK(form.description.find("secret") == std::string::npos);
        CHECK(form.redacted_email.find("person@recipient.example") == std::string::npos);
        CHECK(form.redacted_email.find("X-SG-ID: customer-42") != std::string::npos);
        auto value = [&](std::string_view key) {
            for (const auto& field : form.fields) if (field.key == key) return field.value;
            return std::string{};
        };
        CHECK(value("domain_0") == "spam-landing.example");
        CHECK(value("host_ip_0") == "203.0.113.55");
        CHECK(value("host_ip_1") == "203.0.113.56");
        CHECK(value("mail_ip").empty());
        CHECK(value("url_0") == "https://spam-landing.example/go");
        CHECK(value("url_1").find("person") == std::string::npos);
        CHECK(value("time").ends_with("Z"));
        CHECK(value("message_id") == "<abc@spam-landing.example>");
        CHECK(value("headers").find("Unwanted message") == std::string::npos);

        auto office = hreq;
        office.target_role = core::TargetRole::EspOperator;
        office.abuse_to = "junk@office365.microsoft.com";
        office.chain.enabled = true;
        office.queue_id = "Q31337";
        office.chain.trusted_ingress = true;
        office.raw_original_email = "X-MS-Exchange-CrossTenant-Network-Message-Id: 00000000-1234-4abc-8123-000000000000\r\n"
            "X-AliDM-RcptTo: test-recipient-token\r\n" + office.raw_original_email;
        const auto office_arf = dispatch::ArfBuilder::build(office);
        CHECK(office_arf.part1_brief.find("Network Message ID: 00000000-1234") != std::string::npos);
        CHECK(office_arf.rfc5322_message.find("Content-Disposition: attachment; filename=\"reported-message.eml\"\r\n") != std::string::npos);
        CHECK(office_arf.part3_payload.find("test-recipient-token") == std::string::npos);
        CHECK(office_arf.part1_brief.find("[your role: Email service] - SMTP peer 198.51.100.10, receiving queue Q31337") != std::string::npos);
        auto azure = office;
        azure.abuse_to = "cert@microsoft.com";
        const auto azure_arf = dispatch::ArfBuilder::build(azure);
        CHECK(azure_arf.part1_brief.find("Network Message ID: 00000000-1234") != std::string::npos);
        CHECK(azure_arf.rfc5322_message.find("Content-Disposition: inline\r\n") != std::string::npos);
        auto private_copy = office;
        private_copy.queue_id = "person@recipient.example";
        const auto privacy_form = dispatch::WebformDossierExporter::buildForm(private_copy);
        CHECK(privacy_form.description.find("person@recipient.example") == std::string::npos);
        CHECK(privacy_form.description.find("203.0.113.55") == std::string::npos);
        CHECK(dispatch::WebformDossierExporter::buildForm(office).description.find("Network Message ID") != std::string::npos);
        office.abuse_to = "abuse@unrelated.example";
        CHECK(dispatch::ArfBuilder::build(office).part1_brief.find("Network Message ID:") == std::string::npos);
        office.abuse_to = "junk@office365.microsoft.com";
        office.chain.trusted_ingress = false;
        CHECK(dispatch::ArfBuilder::build(office).part1_brief.find("Network Message ID:") == std::string::npos);

        // CooldownCoalescer::seedDispatched restores 24h cap and 72h resource dedup across restarts.
        dispatch::CooldownCoalescer seeded;
        const int64_t t_now = 1797616800;
        for (int i = 0; i < 5; ++i) {
            seeded.seedDispatched("junk@office365.microsoft.com", "camp-" + std::to_string(i),
                                  "res-" + std::to_string(i), "hash-" + std::to_string(i),
                                  t_now - 3600 + i, false, t_now);
        }
        CHECK(seeded.globalCountLast24h("junk@office365.microsoft.com", t_now) == 5U);
        const auto capped = seeded.evaluateAndRecord(
            "junk@office365.microsoft.com", "camp-new", "res-new", "hash-new", t_now);
        CHECK(capped.action == dispatch::CooldownCoalescer::Action::Suppress);
        CHECK(capped.reason == dispatch::CooldownCoalescer::Reason::GlobalContactCap24h);

        auto ticket = hreq;
        ticket.target_role = core::TargetRole::EspOperator;
        ticket.abuse_to = "abuse@sendgrid.com";
        const auto sg = dispatch::ArfBuilder::build(ticket);
        CHECK(sg.ok);
        CHECK(sg.part1_brief.find("X-SG-ID: customer-42") != std::string::npos);
        CHECK(sg.part1_brief.find("Unwanted message") != std::string::npos);
        CHECK(sg.part1_brief.find("person@recipient.example") == std::string::npos);
        CHECK(sg.part3_payload.find("person@recipient.example") == std::string::npos);
        CHECK(sg.part3_payload.find("info@recipient.example") == std::string::npos);
        ticket.force_headers_only = true;
        CHECK(dispatch::ArfBuilder::build(ticket).part1_brief.find("Unwanted message") == std::string::npos);
        ticket.force_headers_only = false;
        ticket.abuse_to = "email-abuse@amazon.com";
        const auto ses = dispatch::ArfBuilder::build(ticket);
        CHECK(ses.ok);
        CHECK(ses.part1_brief.find("Message-ID: <abc@spam-landing.example>") != std::string::npos);
        CHECK(ses.part1_brief.find("Unwanted message") == std::string::npos);
        CHECK(ses.part1_brief.find("person@recipient.example") == std::string::npos);
    }
}

// --- Test 4: Pooled OpenSSL SMTP Client (STARTTLS, Implicit TLS, Pooling, Redaction, Bounces, Outbox, Canary) ---
void testSmtpPoolLoopback() {
    std::cout << "[RUN] testSmtpPoolLoopback\n";

    const auto cert = test::generateSelfSignedCert(
        "mail.test.local", "DNS:localhost,DNS:mail.test.local,IP:127.0.0.1", 101);

    net::NetReactor reactor;

    // 4A: STARTTLS + pre-STARTTLS plaintext discard + EHLO reissue + AUTH PLAIN redaction
    //     + BODY=8BITMIME + connection reuse across 10 messages via RSET!
    {
        test::LoopbackSmtpConfig scfg;
        scfg.tls_mode = core::TlsMode::StartTls;
        scfg.cert = cert;
        scfg.inject_plaintext_after_starttls = true;
        scfg.multiline_250_reply = true;
        test::LoopbackSmtpServer server(scfg);

        dispatch::SmtpPoolOptions opts;
        opts.tls.ca_pem = cert.cert_pem;
        opts.tls.verify_hostname = "mail.test.local";
        opts.post_data_timeout = std::chrono::seconds(1);
        dispatch::SmtpPool pool(reactor, opts);
        CHECK(pool.postDataTimeout() >= std::chrono::seconds(60));

        core::ProfileRecord prof;
        prof.id = 10;
        prof.kind = core::ProfileKind::Smtp;
        prof.host = "127.0.0.1";
        prof.port = server.port();
        prof.tls_mode = core::TlsMode::StartTls;
        prof.username = scfg.expected_username;

        const std::string secret_b64 = core::base64Encode(std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(scfg.expected_password.data()),
            scfg.expected_password.size()));

        for (int i = 0; i < 10; ++i) {
            dispatch::SmtpSendRequest req;
            req.profile = prof;
            req.secret = scfg.expected_password;
            req.preferred_auth = "PLAIN";
            req.mail_from = "reporter@test.local";
            req.rcpt_to = "abuse@target.example";
            req.rfc5322_message = "From: reporter@test.local\r\nTo: abuse@target.example\r\n"
                                  "Subject: Msg " + std::to_string(i) + "\r\n\r\nCaf\xC3\xA9 body\r\n";
            req.requires_8bitmime = true;

            auto p = std::make_shared<std::promise<dispatch::SmtpSendResult>>();
            auto f = p->get_future();
            pool.sendMessage(std::move(req), [p](dispatch::SmtpSendResult r) { p->set_value(std::move(r)); });
            const auto res = f.get();
            CHECK(res.final_state == core::DecisionState::Accepted);
            CHECK(res.smtp_code == 250);
            CHECK(res.enhanced_code == "2.0.0");
            CHECK(res.negotiated_8bitmime);
            CHECK(res.tls_protocol_version == "TLSv1.3" || res.tls_protocol_version == "TLSv1.2");
            CHECK(res.redacted_transcript.find(scfg.expected_password) == std::string::npos);
            CHECK(res.redacted_transcript.find(secret_b64) == std::string::npos);
            if (i == 0) {
                CHECK(!res.reused_connection);
                CHECK(res.discarded_pre_tls_bytes > 0U);
                CHECK(res.redacted_transcript.find("AUTH PLAIN [REDACTED]") != std::string::npos);
                // Leave TLS idle beyond the mock's 250 ms receive timeout before RSET.
                std::this_thread::sleep_for(350ms);
            } else {
                CHECK(res.reused_connection);
            }
        }

        CHECK(server.connectionCount() == 1);
        CHECK(server.rsetCount() == 9);
        CHECK(server.postTlsEhloCount() == 1);
        const auto msgs = server.receivedMessages();
        CHECK(msgs.size() == 10U);
        CHECK(msgs[0].had_8bitmime_param);
        pool.closeAll();
    }

    // 4B: Implicit TLS + AUTH LOGIN redaction + partial-wildcard & hostname mismatch rejection!
    {
        test::LoopbackSmtpConfig scfg;
        scfg.tls_mode = core::TlsMode::ImplicitTls;
        scfg.cert = cert;
        scfg.advertise_auth_plain = false;
        scfg.advertise_auth_login = true;
        test::LoopbackSmtpServer server(scfg);

        dispatch::SmtpPoolOptions opts;
        opts.tls.ca_pem = cert.cert_pem;
        opts.tls.verify_hostname = "mail.test.local";
        dispatch::SmtpPool pool(reactor, opts);

        core::ProfileRecord prof;
        prof.id = 11;
        prof.kind = core::ProfileKind::Smtp;
        prof.host = "127.0.0.1";
        prof.port = server.port();
        prof.tls_mode = core::TlsMode::ImplicitTls;
        prof.username = scfg.expected_username;

        dispatch::SmtpSendRequest req;
        req.profile = prof;
        req.secret = scfg.expected_password;
        req.preferred_auth = "LOGIN";
        std::string live_transcript;
        req.on_transcript_line = [&](std::string_view line) {
            live_transcript.append(line).push_back('\n');
        };
        req.mail_from = "reporter@test.local";
        req.rcpt_to = "abuse@target.example";
        req.rfc5322_message = "From: a@test.local\r\nSubject: LoginTest\r\n\r\nHello\r\n";

        auto p = std::make_shared<std::promise<dispatch::SmtpSendResult>>();
        auto f = p->get_future();
        pool.sendMessage(std::move(req), [p](dispatch::SmtpSendResult r) { p->set_value(std::move(r)); });
        const auto res = f.get();
        CHECK(res.final_state == core::DecisionState::Accepted);
        CHECK(live_transcript == res.redacted_transcript);
        CHECK(res.redacted_transcript.find("AUTH LOGIN") != std::string::npos);
        CHECK(res.redacted_transcript.find("[REDACTED AUTH DATA]") != std::string::npos);
        CHECK(res.redacted_transcript.find(scfg.expected_password) == std::string::npos);
        CHECK(res.redacted_transcript.find(scfg.expected_username) == std::string::npos);

        // Wrong hostname must fail TLS verification (SSL_set1_host).
        dispatch::SmtpSendRequest bad_host = {};
        bad_host.profile = prof;
        bad_host.profile.id = 12;
        bad_host.secret = scfg.expected_password;
        bad_host.mail_from = "a@test.local";
        bad_host.rcpt_to = "b@test.local";
        bad_host.rfc5322_message = "From: a@test.local\r\n\r\nhi\r\n";
        dispatch::TlsClientConfig bad_tls;
        bad_tls.ca_pem = cert.cert_pem;
        bad_tls.verify_hostname = "wrong-host.test.local";
        bad_host.tls_override = bad_tls;

        auto p2 = std::make_shared<std::promise<dispatch::SmtpSendResult>>();
        auto f2 = p2->get_future();
        pool.sendMessage(std::move(bad_host), [p2](dispatch::SmtpSendResult r) { p2->set_value(std::move(r)); });
        const auto res2 = f2.get();
        CHECK(res2.final_state != core::DecisionState::Accepted);
        pool.closeAll();
    }

    // 4C: Partial wildcard cert MUST be rejected (X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS).
    {
        const auto pwild_cert = test::generateSelfSignedCert("m*.test.local", "DNS:m*.test.local", 102);
        test::LoopbackSmtpConfig scfg;
        scfg.tls_mode = core::TlsMode::ImplicitTls;
        scfg.cert = pwild_cert;
        test::LoopbackSmtpServer server(scfg);

        dispatch::SmtpPoolOptions opts;
        opts.tls.ca_pem = pwild_cert.cert_pem;
        opts.tls.verify_hostname = "mail.test.local";
        dispatch::SmtpPool pool(reactor, opts);

        dispatch::SmtpSendRequest req;
        req.profile.id = 13;
        req.profile.host = "127.0.0.1";
        req.profile.port = server.port();
        req.profile.tls_mode = core::TlsMode::ImplicitTls;
        req.mail_from = "a@test.local";
        req.rcpt_to = "b@test.local";
        req.rfc5322_message = "From: a@test.local\r\n\r\nhi\r\n";

        auto p = std::make_shared<std::promise<dispatch::SmtpSendResult>>();
        auto f = p->get_future();
        pool.sendMessage(std::move(req), [p](dispatch::SmtpSendResult r) { p->set_value(std::move(r)); });
        const auto res = f.get();
        CHECK(res.final_state != core::DecisionState::Accepted);
        pool.closeAll();
    }

    // 4D: Bounce classification (421 rate halving, 5.1.x recipient suppression keeping profile active,
    //     5.7.x profile pause + headers-only fallback) + DispatchLock outbox DELIVERY_UNKNOWN + CanaryGate!
    {
        TempDir tmp("smtp_store");
        store::Store store;
        std::string serr;
        CHECK(store.open(tmp.path, &serr));

        core::ProfileRecord prof;
        prof.kind = core::ProfileKind::Smtp;
        prof.label = "loopback-smtp";
        prof.host = "127.0.0.1";
        prof.tls_mode = core::TlsMode::ImplicitTls;
        prof.username = "reporter@test.local";
        prof.rate_preset = "consumer";

        test::LoopbackSmtpConfig scfg;
        scfg.tls_mode = core::TlsMode::ImplicitTls;
        scfg.cert = cert;
        scfg.rcpt_replies = {
            "250 2.1.5 OK\r\n",                                        // msg 1 (421 on DATA)
            "550 5.1.1 User unknown\r\n",                              // msg 2 (5.1.x recipient suppress, profile active)
            "550 5.2.2 Mailbox full; message rejected\r\n",            // msg 3 (5.2.x mailbox error must NOT pause profile)
            "550 Recipient address rejected: User unknown\r\n",        // msg 4 (generic recipient reject must NOT pause profile)
            "250 2.1.5 OK\r\n",                                        // msg 5 (5.7.1 on DATA -> profile pause)
            "250 2.1.5 OK\r\n",                                        // msg 6 (outbox __DROP__ -> DELIVERY_UNKNOWN)
            "250 2.1.5 OK\r\n",                                        // msg 7 (outbox post-DATA timeout -> DELIVERY_UNKNOWN)
        };
        scfg.data_replies = {
            "421 4.7.0 Rate limit exceeded\r\n",
            "550 5.7.1 Content rejected as spam\r\n",
            "__DROP__",
            "__DELAY_MS:800__",
        };
        test::LoopbackSmtpServer server(scfg);
        prof.port = server.port();

        const auto pid_opt = store.insertProfile(prof, &serr);
        CHECK(pid_opt.has_value());
        prof.id = *pid_opt;

        dispatch::SmtpPoolOptions opts;
        opts.tls.ca_pem = cert.cert_pem;
        opts.tls.verify_hostname = "mail.test.local";
        opts.allow_short_timeout_for_test = true;
        opts.post_data_timeout = std::chrono::milliseconds(250);
        opts.now_fn = []() -> int64_t { return 1766001000; };
        dispatch::SmtpPool pool(reactor, opts);

        auto sendSync = [&](std::string rcpt) {
            dispatch::SmtpSendRequest req;
            req.profile = prof;
            req.secret = scfg.expected_password;
            req.mail_from = "reporter@test.local";
            req.rcpt_to = std::move(rcpt);
            req.rfc5322_message = "From: reporter@test.local\r\nSubject: Test\r\n\r\nBody\r\n";
            auto p = std::make_shared<std::promise<dispatch::SmtpSendResult>>();
            auto f = p->get_future();
            pool.sendMessage(std::move(req), [p](dispatch::SmtpSendResult r) { p->set_value(std::move(r)); }, &store);
            return f.get();
        };

        // 421 rate halving: 20/min -> 10/min
        CHECK(pool.effectiveRateLimit(prof.id, prof.rate_preset).per_minute == 20);
        const auto r421 = sendSync("a@target.example");
        CHECK(r421.final_state == core::DecisionState::Deferred);
        CHECK(r421.rate_halved);
        CHECK(pool.effectiveRateLimit(prof.id, prof.rate_preset).per_minute == 10);
        CHECK(pool.effectiveRateLimit(prof.id, prof.rate_preset).per_hour == 75);

        // 5.1.1 recipient bounce -> suppresses contact, keeps profile active!
        const auto r511 = sendSync("deadbox@target.example");
        CHECK(r511.final_state == core::DecisionState::Rejected);
        CHECK(r511.enhanced_code == "5.1.1");
        CHECK(r511.suppress_recipient);
        CHECK(!r511.profile_paused);
        CHECK(!pool.isProfilePaused(prof.id));
        CHECK(store.isSuppressed("deadbox@target.example"));

        // 5.2.2 mailbox full & plain 550 recipient rejected -> must NOT pause SMTP profile!
        prof.rate_preset = "dedicated"; // keep quota headroom for the extra bounce checks
        const auto r522 = sendSync("fullbox@target.example");
        CHECK(r522.final_state == core::DecisionState::Rejected);
        CHECK(r522.enhanced_code == "5.2.2");
        CHECK(!r522.profile_paused);
        CHECK(!pool.isProfilePaused(prof.id));

        const auto r550_rcpt = sendSync("badrcpt@target.example");
        CHECK(r550_rcpt.final_state == core::DecisionState::Rejected);
        CHECK(!r550_rcpt.profile_paused);
        CHECK(!pool.isProfilePaused(prof.id));

        // 5.7.1 content rejected -> pauses profile & suggests text/rfc822-headers fallback!
        const auto r571 = sendSync("desk@target.example");
        CHECK(r571.final_state == core::DecisionState::Rejected);
        CHECK(r571.enhanced_code == "5.7.1");
        CHECK(r571.profile_paused);
        CHECK(r571.suggest_headers_only_fallback);
        CHECK(pool.isProfilePaused(prof.id));

        // Resume profile and test DispatchLock-guarded outbox post-DATA disconnect -> DELIVERY_UNKNOWN!
        pool.resumeProfile(prof.id);
        CHECK(!pool.isProfilePaused(prof.id));

        CHECK(pool.effectiveRateLimit(prof.id, "consumer").per_minute == 10);
        pool.resumeProfile(prof.id, true);
        prof.rate_preset = "consumer";
        CHECK(pool.effectiveRateLimit(prof.id, prof.rate_preset).per_minute == 20);
        const auto now = opts.now_fn();
        CHECK(store.incrementSmtpQuota(prof.id, "minute", now / 60, 15));
        const auto blocked = sendSync("quota@target.example");
        CHECK(blocked.quota_exceeded && blocked.retry_after_seconds == 60 - now % 60);
        CHECK(blocked.error_detail.find("20/min") != std::string::npos);
        CHECK(store.getSmtpQuota(prof.id, "minute", now / 60) == 20);
        CHECK(store.incrementSmtpQuota(prof.id, "hour", now / 3600, 145));
        const auto hourly = sendSync("quota@target.example");
        CHECK(hourly.quota_exceeded && hourly.retry_after_seconds == 3600 - now % 3600);
        CHECK(store.incrementSmtpQuota(prof.id, "day", now / 86400, 595));
        const auto daily = sendSync("quota@target.example");
        CHECK(daily.quota_exceeded && daily.retry_after_seconds == 86400 - now % 86400);

        prof.rate_preset = "dedicated";

        core::MessageRecord msg_rec;
        msg_rec.sha256 = core::sha256Hex("msg-outbox-1");
        msg_rec.blob_sha256 = msg_rec.sha256;
        const auto mid = store.insertMessage(msg_rec, &serr);
        CHECK(mid.has_value());

        core::TargetRecord tgt;
        tgt.msg_id = *mid;
        tgt.abuse_contact = "abuse@drop.example";
        const auto tid = store.insertTarget(tgt, &serr);
        CHECK(tid.has_value());

        core::OutboxDispatchRecord ob1;
        ob1.target_id = *tid;
        ob1.profile_id = prof.id;
        ob1.arf_message_id = "<arf-drop-1@test.local>";
        ob1.dedup_key = "dedup-drop-1";
        ob1.state = core::DecisionState::Queued;
        ob1.created_at = 1766001000;
        const auto oid1 = store.enqueueOutbox(ob1, &serr);
        CHECK(oid1.has_value());

        core::OutboxDispatchRecord ob2 = ob1;
        ob2.arf_message_id = "<arf-timeout-2@test.local>";
        ob2.dedup_key = "dedup-timeout-2";
        const auto oid2 = store.enqueueOutbox(ob2, &serr);
        CHECK(oid2.has_value());

        store::DispatchLock dlock(store.dispatchLockPath());
        CHECK(dlock.tryAcquire(&serr));

        auto dispatchOne = [&]() {
            auto p = std::make_shared<std::promise<std::pair<std::optional<int64_t>, dispatch::SmtpSendResult>>>();
            auto f = p->get_future();
            pool.dispatchNextOutbox(
                store, dlock, prof,
                [&](const core::OutboxDispatchRecord& rec) -> std::optional<dispatch::SmtpSendRequest> {
                    dispatch::SmtpSendRequest req;
                    req.profile = prof;
                    req.secret = scfg.expected_password;
                    req.mail_from = "reporter@test.local";
                    req.rcpt_to = "abuse@drop.example";
                    req.rfc5322_message = "Message-ID: " + rec.arf_message_id + "\r\n\r\nARF body\r\n";
                    return req;
                },
                [p](std::optional<int64_t> id, dispatch::SmtpSendResult r) {
                    p->set_value({id, std::move(r)});
                });
            return f.get();
        };

        // Disconnect immediately after "\r\n.\r\n" -> DELIVERY_UNKNOWN persisted in state.db!
        const auto [id1, drop_res] = dispatchOne();
        CHECK(id1 == oid1);
        CHECK(drop_res.delivery_unknown);
        CHECK(drop_res.final_state == core::DecisionState::DeliveryUnknown);
        const auto persisted1 = store.getOutboxById(*oid1);
        CHECK(persisted1.has_value() && persisted1->state == core::DecisionState::DeliveryUnknown);

        // Post-DATA timeout -> DELIVERY_UNKNOWN persisted in state.db!
        const auto [id2, to_res] = dispatchOne();
        CHECK(id2 == oid2);
        CHECK(to_res.delivery_unknown);
        CHECK(to_res.error_detail == "SMTP post-DATA response timeout");
        CHECK(to_res.final_state == core::DecisionState::DeliveryUnknown);
        const auto persisted2 = store.getOutboxById(*oid2);
        CHECK(persisted2.has_value() && persisted2->state == core::DecisionState::DeliveryUnknown);

        pool.closeAll();
        dlock.release();
        store.close();
    }

    // 4E: Exercise the Canary Gate independently of the delayed outbox response.
    {
        TempDir tmp("smtp_canary");
        store::Store store;
        std::string serr;
        CHECK(store.open(tmp.path, &serr));
        test::LoopbackSmtpConfig scfg;
        scfg.cert = cert;
        scfg.tls_mode = core::TlsMode::ImplicitTls;
        scfg.data_replies = {"250 2.0.0 Canary Accepted\r\n", "451 4.7.0 Deferred\r\n"};
        test::LoopbackSmtpServer server(scfg);
        core::ProfileRecord prof;
        prof.label = "canary";
        prof.host = "127.0.0.1";
        prof.port = server.port();
        prof.tls_mode = scfg.tls_mode;
        prof.username = scfg.expected_username;
        prof.id = store.insertProfile(prof, &serr).value();
        dispatch::SmtpPoolOptions opts;
        opts.tls.ca_pem = cert.cert_pem;
        opts.tls.verify_hostname = "mail.test.local";
        dispatch::SmtpPool pool(reactor, opts);
        dispatch::CanaryGate gate;
        const auto sample_canary = dispatch::CanaryGate::buildBenignCanaryArf("me@test.local", "me@test.local");
        CHECK(sample_canary.challenge_token.rfind("SS-CANARY-", 0) == 0);
        CHECK(sample_canary.rfc5322_message.find("GTUBE") == std::string::npos);

        auto sendCanary = [&](dispatch::CanaryGate& target) {
            auto cp = std::make_shared<std::promise<std::tuple<bool, std::string, dispatch::SmtpSendResult>>>();
            auto cf = cp->get_future();
            target.sendCanary(
                pool, prof, scfg.expected_password, "reporter@test.local", "reporter@test.local",
                [cp](bool ok, std::string tok, dispatch::SmtpSendResult r) {
                    cp->set_value({ok, std::move(tok), std::move(r)});
                });
            return cf.get();
        };
        const auto [canary_ok, canary_tok, canary_res] = sendCanary(gate);
        if (!canary_ok) {
            std::cerr << "Canary failed " << canary_res.error_detail << "\n" << canary_res.redacted_transcript;
        }
        CHECK(canary_ok);
        const auto delivered = server.receivedMessages();
        CHECK(delivered.size() == 1U);
        CHECK(!delivered.empty() && delivered.back().raw_data.find(canary_tok) != std::string::npos);
        CHECK(!canary_tok.empty());
        CHECK(!gate.canEnableAutoSend(store, prof.id)); // Neither confirmed nor mailhost configured!
        CHECK(!gate.confirmChallenge(prof.id, "wrong-token"));
        CHECK(!delivered.empty() && gate.confirmChallenge(prof.id, delivered.front().raw_data));
        CHECK(!gate.confirmChallenge(prof.id, canary_tok));
        CHECK(!gate.canEnableAutoSend(store, prof.id)); // Still needs >= 1 DirectIngress mailhost!

        core::MailhostRecord mh;
        mh.kind = core::MailhostKind::DirectIngress;
        mh.label = "my-mx";
        mh.trusted_domains = {"mx.example.org"};
        CHECK(store.insertMailhost(mh, &serr).has_value());
        CHECK(gate.canEnableAutoSend(store, prof.id));

        dispatch::CanaryGate failed_gate;
        const auto [ok, challenge, rejected] = sendCanary(failed_gate);
        CHECK(!ok && rejected.smtp_code == 451 && rejected.rate_halved);
        CHECK(!failed_gate.confirmChallenge(prof.id, challenge));
        CHECK(!failed_gate.canEnableAutoSend(store, prof.id));
        pool.closeAll();
        store.close();
    }

    // 4F: SmtpPool::verifyConnection (STARTTLS + AUTH + NOOP, bad password, closed port, never mutates policy/quota)
    {
        test::LoopbackSmtpConfig scfg;
        scfg.cert = cert;
        scfg.tls_mode = core::TlsMode::StartTls;
        scfg.expected_username = "verify-user@test.local";
        scfg.expected_password = "Verify-Secret-99!";
        test::LoopbackSmtpServer server(scfg);

        core::ProfileRecord prof;
        prof.id = 77;
        prof.label = "verify-relay";
        prof.host = "127.0.0.1";
        prof.port = server.port();
        prof.tls_mode = core::TlsMode::StartTls;
        prof.username = scfg.expected_username;

        dispatch::SmtpPoolOptions opts;
        opts.tls.ca_pem = cert.cert_pem;
        opts.tls.verify_hostname = "mail.test.local";
        // Windows loopback TCP retries SYN for ~2s before reporting WSAECONNREFUSED.
        opts.connect_timeout = std::chrono::milliseconds(5000);
        opts.command_timeout = std::chrono::milliseconds(2500);
        dispatch::SmtpPool pool(reactor, opts);

        auto verifySync = [&](const core::ProfileRecord& p, std::string secret) {
            auto prom = std::make_shared<std::promise<dispatch::SmtpSendResult>>();
            auto fut = prom->get_future();
            dispatch::SmtpSendRequest req;
            req.profile = p;
            req.secret = std::move(secret);
            pool.verifyConnection(std::move(req), [prom](dispatch::SmtpSendResult r) {
                prom->set_value(std::move(r));
            });
            return fut.get();
        };

        // 1. Valid credentials succeed via TLS + AUTH PLAIN + NOOP without sending any email.
        const auto ok_res = verifySync(prof, scfg.expected_password);
        CHECK(ok_res.final_state == core::DecisionState::Accepted);
        CHECK(!ok_res.tls_protocol_version.empty());
        CHECK(ok_res.redacted_transcript.find("C: NOOP") != std::string::npos);
        CHECK(ok_res.redacted_transcript.find("C: AUTH PLAIN [REDACTED]") != std::string::npos);
        CHECK(ok_res.redacted_transcript.find(scfg.expected_password) == std::string::npos);
        CHECK(server.receivedMessages().empty());

        // 2. Bad password fails cleanly with 535, never pauses profile, never leaks secret.
        const auto bad_res = verifySync(prof, "Wrong-Secret-00!");
        CHECK(bad_res.final_state == core::DecisionState::Rejected);
        CHECK(bad_res.smtp_code == 535);
        CHECK(bad_res.error_detail.find("authentication failed") != std::string::npos);
        CHECK(!bad_res.profile_paused);
        CHECK(!pool.isProfilePaused(prof.id));
        CHECK(bad_res.redacted_transcript.find("Wrong-Secret-00!") == std::string::npos);
        CHECK(server.receivedMessages().empty());

        // 3. Closed port fails cleanly without pausing profile.
        core::ProfileRecord closed_prof = prof;
        closed_prof.port = test::allocateClosedLoopbackPort();
        const auto closed_res = verifySync(closed_prof, scfg.expected_password);
        CHECK(closed_res.final_state == core::DecisionState::Deferred);
        CHECK(closed_res.error_detail.find("TCP connect failed") != std::string::npos);
        CHECK(!pool.isProfilePaused(prof.id));

        pool.closeAll();
    }
}

// --- Test 5: Non-Blocking OpenSSL IMAP Client (STARTTLS, Cursors, Two-Phase Fetch, MOVE/UIDPLUS) ---
void testImapClientLoopback() {
    std::cout << "[RUN] testImapClientLoopback\n";

    const auto cert = test::generateSelfSignedCert(
        "imap.test.local", "DNS:localhost,DNS:imap.test.local,IP:127.0.0.1", 201);
    net::NetReactor reactor;

    // 5A: STARTTLS + pre-STARTTLS discard + redacted LOGIN + two-phase fetch + 25 MiB skip + UIDVALIDITY reset!
    {
        TempDir tmp("imap_store");
        store::Store store;
        std::string serr;
        CHECK(store.open(tmp.path, &serr));

        test::LoopbackImapConfig icfg;
        icfg.tls_mode = core::TlsMode::StartTls;
        icfg.cert = cert;
        icfg.inject_plaintext_after_starttls = true;
        icfg.advertise_move = true;
        icfg.advertise_uidplus = true;

        test::LoopbackImapFolder inbox;
        inbox.uidvalidity = 1001;
        inbox.messages = {
            {1, 0, 0, "From: spam1@evil.example\r\nSubject: S1\r\n\r\nBody 1\r\n"},
            {2, 0, 0, "From: spam2@evil.example\r\nSubject: S2\r\n\r\nBody 2\r\n"},
            {3, 30U * 1024U * 1024U, 0, "Oversized placeholder"}, // 30 MiB > 25 MiB -> skipped in Phase 1!
        };
        icfg.folders["SpamQueue"] = inbox;
        test::LoopbackImapServer server(icfg);

        core::ProfileRecord prof;
        prof.kind = core::ProfileKind::Imap;
        prof.label = "loopback-imap";
        prof.host = "127.0.0.1";
        prof.port = server.port();
        prof.tls_mode = core::TlsMode::StartTls;
        prof.username = icfg.expected_username;
        const auto pid_opt = store.insertProfile(prof, &serr);
        CHECK(pid_opt.has_value());
        prof.id = *pid_opt;

        dispatch::ImapClientOptions opts;
        opts.tls.ca_pem = cert.cert_pem;
        opts.tls.verify_hostname = "imap.test.local";
        dispatch::ImapClient client(reactor, opts);

        auto pullSync = [&](bool use_auth_plain, bool verify = false, bool defer = false) {
            dispatch::ImapPullRequest req;
            req.profile = prof;
            req.secret = icfg.expected_password;
            req.folder_name = "SpamQueue";
            req.use_authenticate_plain = use_auth_plain;
            req.verify_only = verify;
            req.defer_cursor = defer;
            auto p = std::make_shared<std::promise<dispatch::ImapPullResult>>();
            auto f = p->get_future();
            client.pullFolder(std::move(req), store, [p](dispatch::ImapPullResult r) { p->set_value(std::move(r)); });
            return f.get();
        };

        const auto probe = pullSync(false, true);
        CHECK(probe.ok && probe.messages.empty() && !store.getImapCursor(prof.id, "SpamQueue"));
        auto interrupted = pullSync(false, false, true);
        CHECK(interrupted.ok && interrupted.messages.size() == 2 && !store.getImapCursor(prof.id, "SpamQueue"));
        // Pull 1: fetches UID 1 & 2, skips oversized UID 3 without dropping TLS, advances cursor to last_uid=3.
        const auto p1 = pullSync(false);
        CHECK(p1.ok);
        CHECK(p1.discarded_pre_tls_bytes > 0U);
        CHECK(p1.uidvalidity == 1001U);
        CHECK(!p1.uidvalidity_reset);
        CHECK(p1.messages.size() == 2U);
        CHECK(p1.messages[0].uid == 1U);
        CHECK(p1.messages[1].uid == 2U);
        CHECK(p1.skipped_oversized_uids.size() == 1U && p1.skipped_oversized_uids[0] == 3U);
        CHECK(p1.new_last_uid == 3U);
        CHECK(p1.redacted_transcript.find("LOGIN [REDACTED]") != std::string::npos);
        CHECK(p1.redacted_transcript.find(icfg.expected_password) == std::string::npos);
        CHECK(p1.redacted_transcript.find("BODY.PEEK[]") != std::string::npos);

        const auto cur1 = store.getImapCursor(prof.id, "SpamQueue");
        CHECK(cur1.has_value() && cur1->uidvalidity == 1001U && cur1->last_uid == 3U);

        // Pull 2: server returns UID 3 for 4:* per RFC 3501, client filters uid > last_uid -> 0 re-fetched!
        const auto p2 = pullSync(true); // Also exercises AUTHENTICATE PLAIN redaction!
        CHECK(p2.ok);
        CHECK(p2.messages.empty());
        CHECK(p2.new_last_uid == 3U);
        CHECK(p2.redacted_transcript.find("[REDACTED AUTH DATA]") != std::string::npos);
        CHECK(p2.redacted_transcript.find(icfg.expected_password) == std::string::npos);

        // Pull 3: UIDVALIDITY changes (1001 -> 2002) -> resets last_uid=0 and re-fetches!
        test::LoopbackImapFolder rotated;
        rotated.uidvalidity = 2002;
        rotated.messages = {
            {1, 0, 0, "From: rotated@evil.example\r\nSubject: NewEpoch\r\n\r\nBody\r\n"},
        };
        server.setFolder("SpamQueue", rotated);

        const auto p3 = pullSync(false);
        CHECK(p3.ok);
        CHECK(p3.uidvalidity == 2002U);
        CHECK(p3.uidvalidity_reset);
        CHECK(p3.messages.size() == 1U && p3.messages[0].uid == 1U);
        CHECK(p3.new_last_uid == 1U);

        // Lying server literal cap test: declares 50 bytes in Phase 1, sends {30000000} literal in Phase 2!
        test::LoopbackImapFolder lying;
        lying.uidvalidity = 3003;
        lying.messages = {
            {1, 50U, 30U * 1024U * 1024U, "short"},
        };
        server.setFolder("SpamQueue", lying);
        const auto p4 = pullSync(false);
        CHECK(!p4.ok);
        CHECK(p4.literal_cap_exceeded);
        const auto after_failure = store.getImapCursor(prof.id, "SpamQueue");
        CHECK(after_failure && after_failure->uidvalidity == 3003U && after_failure->last_uid == 0U);

        store.close();
    }

    // 5B: Opt-in cleanup capability probing: MOVE -> UIDPLUS -> Refuse (NEVER bare EXPUNGE)!
    auto runCleanupCase = [&](bool adv_move, bool adv_uidplus) {
        test::LoopbackImapConfig icfg;
        icfg.tls_mode = core::TlsMode::ImplicitTls;
        icfg.cert = cert;
        icfg.advertise_move = adv_move;
        icfg.advertise_uidplus = adv_uidplus;
        icfg.folders["INBOX"] = {1001, {{1, 0, 0, "From: x@y\r\n\r\nhi\r\n"}}};
        test::LoopbackImapServer server(icfg);

        dispatch::ImapClientOptions opts;
        opts.tls.ca_pem = cert.cert_pem;
        opts.tls.verify_hostname = "imap.test.local";
        dispatch::ImapClient client(reactor, opts);

        dispatch::ImapCleanupRequest req;
        req.profile.id = 50;
        req.profile.kind = core::ProfileKind::Imap;
        req.profile.host = "127.0.0.1";
        req.profile.port = server.port();
        req.profile.tls_mode = core::TlsMode::ImplicitTls;
        req.profile.username = icfg.expected_username;
        req.secret = icfg.expected_password;
        req.folder_name = "INBOX";
        req.destination_folder = "Processed";
        req.uids = {1U};

        auto p = std::make_shared<std::promise<dispatch::ImapCleanupResult>>();
        auto f = p->get_future();
        client.cleanupMessages(std::move(req), [p](dispatch::ImapCleanupResult r) { p->set_value(std::move(r)); });
        const auto res = f.get();

        // Verify server NEVER received a bare EXPUNGE command!
        for (const auto& cmd : server.receivedCommands()) {
            const std::size_t sp = cmd.find(' ');
            const std::string rest = (sp == std::string::npos) ? cmd : cmd.substr(sp + 1U);
            CHECK(rest != "EXPUNGE");
        }
        return res;
    };

    const auto move_res = runCleanupCase(true, true);
    CHECK(move_res.ok);
    CHECK(move_res.method_used == "MOVE");

    const auto uidplus_res = runCleanupCase(false, true);
    CHECK(uidplus_res.ok);
    CHECK(uidplus_res.method_used == "UIDPLUS");

    const auto refuse_res = runCleanupCase(false, false);
    CHECK(!refuse_res.ok);
    CHECK(refuse_res.refused_no_capability);
}

// --- Test 6: Opt-In libcurl CURLM RedirectUnroller (SSRF, Meta Refresh, Caps, Canary, SOCKS5h) ---
void testRedirectUnrollerLoopback() {
    std::cout << "[RUN] testRedirectUnrollerLoopback\n";

    // 6A: Strict global-unicast SSRF IP allowlist verification.
    CHECK(!dispatch::isGlobalUnicastIp("192.0.2.1"));
    CHECK(!dispatch::isGlobalUnicastIp("198.51.100.2"));
    CHECK(!dispatch::isGlobalUnicastIp("203.0.113.9"));
    CHECK(!dispatch::isGlobalUnicastIp("2001:db8::1"));
    CHECK(!dispatch::isGlobalUnicastIp("0.0.0.0"));
    CHECK(!dispatch::isGlobalUnicastIp("0.1.2.3"));
    CHECK(!dispatch::isGlobalUnicastIp("127.0.0.1"));
    CHECK(!dispatch::isGlobalUnicastIp("10.0.0.1"));
    CHECK(!dispatch::isGlobalUnicastIp("172.16.0.1"));
    CHECK(!dispatch::isGlobalUnicastIp("172.31.255.254"));
    CHECK(!dispatch::isGlobalUnicastIp("192.168.1.1"));
    CHECK(!dispatch::isGlobalUnicastIp("100.64.0.1"));
    CHECK(!dispatch::isGlobalUnicastIp("169.254.169.254"));
    CHECK(!dispatch::isGlobalUnicastIp("224.0.0.1"));
    CHECK(!dispatch::isGlobalUnicastIp("255.255.255.255"));
    CHECK(!dispatch::isGlobalUnicastIp("::"));
    CHECK(!dispatch::isGlobalUnicastIp("::1"));
    CHECK(!dispatch::isGlobalUnicastIp("fe80::1"));
    CHECK(!dispatch::isGlobalUnicastIp("fc00::1"));
    CHECK(!dispatch::isGlobalUnicastIp("fd00::1"));
    CHECK(!dispatch::isGlobalUnicastIp("ff02::1"));
    CHECK(!dispatch::isGlobalUnicastIp("64:ff9b::7f00:1"));
    CHECK(!dispatch::isGlobalUnicastIp("2002:7f00:1::"));
    CHECK(!dispatch::isGlobalUnicastIp("2001:0:4136:e378::1"));
    CHECK(!dispatch::isGlobalUnicastIp("::ffff:127.0.0.1"));
    CHECK(!dispatch::isGlobalUnicastIp("[::ffff:169.254.169.254]"));

    CHECK(dispatch::isGlobalUnicastIp("93.184.216.34"));
    CHECK(dispatch::isGlobalUnicastIp("1.1.1.1"));
    CHECK(dispatch::isGlobalUnicastIp("2606:2800:220:1:248:1893:25c8:1946"));

    net::NetReactor reactor;
    test::LoopbackHttpServer http_srv;
    const std::string port_str = std::to_string(http_srv.port());

    http_srv.addRoute("/hop1", {
        302, "Found", {{"Location", "/hop2"}}, "Redirecting...", false, 0, false, 0
    });
    http_srv.addRoute("/hop2", {
        200, "OK", {{"Content-Type", "text/html"}},
        "<html><head><meta http-equiv=\"refresh\" content=\"0; url=/final\"></head></html>",
        false, 0, false, 0
    });
    http_srv.addRoute("/final", {
        200, "OK", {{"Content-Type", "text/html"}}, "<html><body>Landing Page</body></html>",
        false, 0, false, 0
    });
    http_srv.addRoute("/chunked-bomb", {
        200, "OK", {}, "", true, 200U * 1024U, false, 0
    });
    http_srv.addRoute("/header-bomb", {
        200, "OK", {}, "", false, 0, true, 48U * 1024U
    });

    const auto ids = sampleIdentities();

    // 6B: Production unroller refuses Passive mode AND blocks SSRF / non-80/443 ports!
    {
        dispatch::RedirectUnroller prod_unroller(reactor);

        auto runSync = [&](std::string url, core::OpSecMode mode) {
            auto p = std::make_shared<std::promise<dispatch::UnrollResult>>();
            auto f = p->get_future();
            prod_unroller.unroll(std::move(url), mode, ids, [p](dispatch::UnrollResult r) { p->set_value(std::move(r)); });
            return f.get();
        };

        const auto passive_res = runSync("http://127.0.0.1:" + port_str + "/final", core::OpSecMode::Passive);
        CHECK(passive_res.status == dispatch::UnrollStatus::RefusedPassiveMode);

        CHECK(runSync("http://127.0.0.1/admin", core::OpSecMode::Active).status == dispatch::UnrollStatus::BlockedSsrf);
        CHECK(runSync("http://169.254.169.254/latest/meta-data/", core::OpSecMode::Active).status == dispatch::UnrollStatus::BlockedSsrf);
        CHECK(runSync("http://[::ffff:127.0.0.1]/", core::OpSecMode::Active).status == dispatch::UnrollStatus::BlockedSsrf);
        CHECK(runSync("http://93.184.216.34:8080/", core::OpSecMode::Active).status == dispatch::UnrollStatus::BlockedSsrf);
        CHECK(runSync("file:///etc/passwd", core::OpSecMode::Active).status == dispatch::UnrollStatus::InvalidUrl);
    }

    // 6C: Multi-hop Location + <meta refresh>, CURLOPT_RESOLVE pinning, query canary scrubbing,
    //     path canary abort, neutral UA, zero cookies/Referer, 64 KiB chunked bomb & 32 KiB header bomb!
    {
        dispatch::RedirectUnrollerOptions opts;
        opts.allow_loopback_for_test = true;
        opts.resolver_override = [](std::string_view /*host*/) -> std::vector<std::string> {
            return {"127.0.0.1"};
        };
        dispatch::RedirectUnroller unroller(reactor, opts);

        auto runSync = [&](std::string url) {
            auto p = std::make_shared<std::promise<dispatch::UnrollResult>>();
            auto f = p->get_future();
            unroller.unroll(std::move(url), core::OpSecMode::Active, ids, [p](dispatch::UnrollResult r) {
                p->set_value(std::move(r));
            });
            return f.get();
        };

        // Multi-hop (HTTP 302 Location -> 200 <meta refresh> -> 200 final) + query canary scrubbing.
        const auto chain = runSync(
            "http://redir.test.local:" + port_str +
            "/hop1?email=alice.victim%40example.org&utm_campaign=phish&keep=42");
        CHECK(chain.status == dispatch::UnrollStatus::Completed);
        CHECK(chain.query_was_scrubbed);
        CHECK(chain.hops.size() == 3U);
        CHECK(chain.hops[0].pinned_ip == "127.0.0.1");
        CHECK(chain.hops[0].redirect_kind == "location");
        CHECK(chain.hops[1].redirect_kind == "meta_refresh");
        CHECK(chain.final_url == "http://redir.test.local:" + port_str + "/final");

        const auto reqs = http_srv.recordedRequests();
        CHECK(reqs.size() >= 3U);
        CHECK(reqs[0].target == "/hop1?keep=42");
        CHECK(reqs[0].headers_lower.count("cookie") == 0U);
        CHECK(reqs[0].headers_lower.count("referer") == 0U);
        CHECK(reqs[0].headers_lower.count("user-agent") == 1U);
        CHECK(reqs[0].headers_lower.at("user-agent").find("Mozilla/5.0") != std::string::npos);

        // Path canary abort: user identity MD5 inside URL path -> aborts BEFORE hitting server!
        const std::size_t reqs_before_canary = http_srv.recordedRequests().size();
        const std::string path_canary_url =
            "http://redir.test.local:" + port_str + "/track/" + core::md5Hex("alice.victim@example.org") + "/go";
        const auto path_abort = runSync(path_canary_url);
        CHECK(path_abort.status == dispatch::UnrollStatus::AbortedCanaryInPath);
        CHECK(http_srv.recordedRequests().size() == reqs_before_canary);

        // Chunked-encoding bomb (200 KiB with no Content-Length) -> aborted cleanly at 64 KiB cap!
        const auto bomb_body = runSync("http://redir.test.local:" + port_str + "/chunked-bomb");
        CHECK(bomb_body.status == dispatch::UnrollStatus::BodyCapExceeded);
        CHECK(bomb_body.body_cap_exceeded);

        // Header bomb (48 KiB of headers) -> aborted cleanly at 32 KiB cap!
        const auto bomb_hdr = runSync("http://redir.test.local:" + port_str + "/header-bomb");
        CHECK(bomb_hdr.status == dispatch::UnrollStatus::HeaderCapExceeded);
        CHECK(bomb_hdr.header_cap_exceeded);
    }

    // 6D: Fail-closed socks5h:// proxy (never falls back to direct!).
    {
        const uint16_t closed_proxy_port = test::allocateClosedLoopbackPort();
        dispatch::RedirectUnrollerOptions opts;
        opts.allow_loopback_for_test = true;
        opts.proxy_url = "socks5h://127.0.0.1:" + std::to_string(closed_proxy_port);
        opts.connect_timeout = std::chrono::milliseconds(1500);
        opts.total_timeout = std::chrono::milliseconds(3000);
        dispatch::RedirectUnroller proxy_unroller(reactor, opts);

        const std::size_t reqs_before = http_srv.recordedRequests().size();
        auto p = std::make_shared<std::promise<dispatch::UnrollResult>>();
        auto f = p->get_future();
        proxy_unroller.unroll(
            "http://127.0.0.1:" + port_str + "/final",
            core::OpSecMode::Active,
            ids,
            [p](dispatch::UnrollResult r) { p->set_value(std::move(r)); });
        const auto res = f.get();
        CHECK(res.status == dispatch::UnrollStatus::ProxyError);
        CHECK(!res.warnings.empty());
        CHECK(http_srv.recordedRequests().size() == reqs_before); // Strictly zero direct fallback!
    }
}

} // namespace

int main() {
    core::initProcessRuntime();

    testPlatformSocket();
    testNonBlockingTcp();
    testReactorRestartAndCancellation();
    testTlsTrustSources();
    testArfBuilderAndWireHardening();
    testDualModePrivacyMunger();
    testCooldownAndWebformExporter();
    testSmtpPoolLoopback();
    testImapClientLoopback();
    testRedirectUnrollerLoopback();

    if (g_failures > 0) {
        std::cerr << "[SUMMARY] test_dispatch_loopback FAILED (" << g_failures << " checks failed)\n";
        return 1;
    }
    std::cout << "[SUMMARY] test_dispatch_loopback PASSED\n";
    return 0;
}
