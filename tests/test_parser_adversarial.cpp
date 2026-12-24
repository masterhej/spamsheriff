#include "test_platform.h"
#include "core/psl.h"
#include "core/mail_statistics.h"
#include "core/sanitize.h"
#include "core/types.h"
#include "parser/cluster.h"
#include "parser/esp_rules.h"
#include "parser/ingest_splitter.h"
#include "parser/mime_parser.h"
#include "parser/pdf_links.h"
#include "parser/url_extract.h"

#include <nuski/core/json.h>
#include <zlib.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace {

int g_failures = 0;

void checkImpl(bool cond, const char* expr, int line) {
    if (!cond) {
        std::cerr << "[FAIL] line " << line << ": " << expr << "\n";
        ++g_failures;
    }
}

#define CHECK(expr) checkImpl(static_cast<bool>(expr), #expr, __LINE__)

std::filesystem::path fixturePath(std::string_view rel) {
    using spamsheriff::test::stringToUtf8Path;
    return stringToUtf8Path(SPAMSHERIFF_TEST_FIXTURES_DIR) / "adversarial" / stringToUtf8Path(rel);
}

std::string readWholeFile(const std::filesystem::path& p) {
    std::ifstream ifs(p, std::ios::binary);
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

bool hasWarning(const std::vector<std::string>& warnings, std::string_view target) {
    return std::find(warnings.begin(), warnings.end(), target) != warnings.end();
}

bool hasUrlHost(const std::vector<spamsheriff::core::ExtractedUrl>& urls, std::string_view host) {
    for (const auto& u : urls) {
        if (u.host_ascii == host) {
            return true;
        }
    }
    return false;
}

const spamsheriff::core::ExtractedUrl* findUrlByHost(
    const std::vector<spamsheriff::core::ExtractedUrl>& urls,
    std::string_view host) {
    for (const auto& u : urls) {
        if (u.host_ascii == host) {
            return &u;
        }
    }
    return nullptr;
}

std::vector<uint8_t> zlibCompressBytes(std::span<const uint8_t> input, int level = Z_BEST_COMPRESSION) {
    uLongf dest_len = compressBound(static_cast<uLong>(input.size()));
    std::vector<uint8_t> out(dest_len);
    const int rc = compress2(
        out.data(), &dest_len,
        input.data(), static_cast<uLong>(input.size()),
        level);
    CHECK(rc == Z_OK);
    out.resize(dest_len);
    return out;
}

void testIngestSplitter() {
    using namespace spamsheriff::parser;

    // 1. Strict RFC 4155 "From " line validation
    CHECK(isRfc4155FromLine("From user@example.com Fri Dec 18 10:00:00 2026"));
    CHECK(isRfc4155FromLine("From MAILER-DAEMON Mon Jan  5 08:15:30 UTC 2026"));
    CHECK(isRfc4155FromLine("From - Tue Feb 10 23:59:59 2026 +0000\r\n"));
    CHECK(!isRfc4155FromLine(">From user@example.com Fri Dec 18 10:00:00 2026"));
    CHECK(!isRfc4155FromLine("From the desk of accounting: please review."));
    CHECK(!isRfc4155FromLine("From: user@example.com"));
    CHECK(!isRfc4155FromLine("From user@example.com Foo Dec 18 10:00:00 2026"));
    CHECK(!isRfc4155FromLine("From user@example.com Fri Dec 32 10:00:00 2026"));
    CHECK(!isRfc4155FromLine("From user@example.com Fri Dec 18 25:00:00 2026"));

    CHECK(!isRfc4155FromLine("From user@example.com Fri Dec 18 10:00:00 2026\textra"));

    // 2. Stream fixture .mbox file without unescaping ">From "
    std::vector<SplitMessage> msgs;
    const auto stats = streamMboxFile(
        fixturePath("mbox_rfc4155_sample.mbox"),
        [&](SplitMessage&& m) {
            msgs.push_back(std::move(m));
            return true;
        });
    CHECK(stats.error.empty());
    CHECK(stats.messages_emitted == 3U);
    CHECK(stats.oversized_skipped == 0U);
    CHECK(msgs.size() == 3U);
    if (msgs.size() == 3U) {
        CHECK(msgs[0].envelope_from_line.rfind("From sender1@evil-campaign.example", 0) == 0U);
        CHECK(msgs[0].raw_bytes.find("Return-Path: <sender1@evil-campaign.example>") == 0U);
        // ">From " MUST remain escaped (no destructive unescaping prior to DKIM!)
        CHECK(msgs[0].raw_bytes.find(">From fake-quote@example.net") != std::string::npos);
        CHECK(msgs[0].raw_bytes.find("From the desk of accounting") != std::string::npos);
        CHECK(msgs[1].raw_bytes.find("second-link.evil.example") != std::string::npos);
        CHECK(msgs[2].raw_bytes.find("Final body line.") != std::string::npos);
    }

    // Early stop from callback
    std::size_t stop_count = 0;
    (void)streamMboxFile(
        fixturePath("mbox_rfc4155_sample.mbox"),
        [&](SplitMessage&&) {
            ++stop_count;
            return false;
        });
    CHECK(stop_count == 1U);

    // 3. Streaming oversize guard (message 2 exceeds cap, messages 1 & 3 still emit cleanly)
    {
        std::string big_mbox;
        big_mbox += "From a@x.tld Fri Dec 18 10:00:00 2026\nFrom: a@x.tld\nSubject: ok1\n\nsmall1\n\n";
        big_mbox += "From b@x.tld Fri Dec 18 10:01:00 2026\nFrom: b@x.tld\nSubject: huge\n\n";
        big_mbox.append(8192U, 'A');
        big_mbox += "\n\nFrom c@x.tld Fri Dec 18 10:02:00 2026\nFrom: c@x.tld\nSubject: ok3\n\nsmall3\n";

        std::istringstream iss(big_mbox);
        std::vector<SplitMessage> streamed;
        const auto s2 = streamMbox(
            iss,
            [&](SplitMessage&& m) {
                streamed.push_back(std::move(m));
                return true;
            },
            1024U);
        CHECK(s2.messages_emitted == 2U);
        CHECK(s2.oversized_skipped == 1U);
        CHECK(streamed.size() == 3U);
        if (streamed.size() == 3U) {
            CHECK(!streamed[0].truncated_oversize);
            CHECK(streamed[1].truncated_oversize);
            CHECK(streamed[1].raw_bytes.empty());
            CHECK(!streamed[2].truncated_oversize);
            CHECK(streamed[2].raw_bytes.find("small3") != std::string::npos);
        }
    }

    // 4. Multi-message paste splitting: explicit delimiter + concatenated raw RFC 5322
    {
        const std::string concat_paste =
            "Return-Path: <a@one.example>\r\n"
            "From: a@one.example\r\n"
            "Subject: First\r\n"
            "Date: Fri, 18 Dec 2026 10:00:00 +0000\r\n\r\n"
            "Body one.\r\n\r\n"
            "Return-Path: <b@two.example>\r\n"
            "From: b@two.example\r\n"
            "Subject: Second\r\n"
            "Date: Fri, 18 Dec 2026 10:05:00 +0000\r\n\r\n"
            "Body two.\r\n";
        CHECK(looksLikeEmailSource(concat_paste));
        CHECK(looksLikeEmailSource("\n==========\n" + concat_paste));
        CHECK(looksLikeEmailSource("X-Received: testing\n  continued\nSUBJECT: test\n\nhello"));
        CHECK(!looksLikeEmailSource("https://example.org\nnotes: not an email"));
        CHECK(!looksLikeEmailSource("Some text\n\nFrom: x\nTo: y\n"));
        CHECK(!looksLikeEmailSource("Subject: single header\n\nordinary text"));
        const auto split = splitMultiPaste(concat_paste);
        CHECK(split.size() == 2U);
        if (split.size() == 2U) {
            CHECK(split[0].raw_bytes.find("Body one.") != std::string::npos);
            CHECK(split[1].raw_bytes.find("Body two.") != std::string::npos);
        }
    }
    {
        const std::string delim_paste =
            "From: a@one.example\nSubject: One\nDate: Fri, 18 Dec 2026 10:00:00 +0000\n\nBody 1\n"
            "==========\n"
            "From: b@two.example\nSubject: Two\nDate: Fri, 18 Dec 2026 10:01:00 +0000\n\nBody 2\n";
        const auto split = splitMultiPaste(delim_paste);
        CHECK(split.size() == 2U);
    }
    // Repeated plausible headers inside a part must not trigger tail rescans.
    // Both messages deliberately reuse the same outer boundary.
    {
        std::string first =
            "From: a@one.example\nContent-Type: multipart/mixed; boundary=part\n\n"
            "--part\nContent-Type: multipart/mixed; boundary=part-inner\n\n"
            "--part-inner\nContent-Type: text/plain\n\n";
        for (int i = 0; i < 20000; ++i) {
            first += "Return-Path: <nested@example.org>\nSubject: inside\n\n";
        }
        first += "--part-inner--\n\nReturn-Path: <still@inside.example>\nSubject: inside\n\n"
                 "--part-- \t\n";
        const std::string second =
            "Return-Path: <b@two.example>\nFrom: b@two.example\nSubject: second\n"
            "Content-Type: multipart/mixed; boundary=part\n\n--part\n\nBody\n--part--\n";
        const auto split = splitMultiPaste(first + "\n" + second);
        CHECK(split.size() == 2U);
        if (split.size() == 2U) {
            CHECK(split[0].raw_bytes == first);
            CHECK(split[1].raw_bytes == second);
        }
    }
    // Single multipart message with embedded message/rfc822 must NOT be split into 2 messages!
    {
        const std::string raw_smug = readWholeFile(fixturePath("smuggling_ics_svg.eml"));
        const auto split = splitMultiPaste(raw_smug);
        CHECK(split.size() == 1U);
        if (split.size() == 1U) {
            CHECK(split[0].raw_bytes == raw_smug);
        }
    }
}

void testMimeParserAndHardCaps(
    const spamsheriff::core::PslLookup& psl,
    const spamsheriff::parser::UrlExtractor& url_ext,
    const spamsheriff::parser::EspRuleEngine& esp_eng) {
    using namespace spamsheriff::parser;

    MimeParser parser;
    ParseOptions opts;
    opts.psl = &psl;
    opts.url_extractor = &url_ext;
    opts.esp_engine = &esp_eng;

    // 1. Fixture parse: RFC 2047, QP, HTML smuggling, HTML attachment, ICS, SVG, message/rfc822, List-Unsubscribe, inline image
    {
        const std::string raw = readWholeFile(fixturePath("smuggling_ics_svg.eml"));
        const auto parsed = parser.parse(raw, opts);

        CHECK(parsed.sha256_hex == spamsheriff::core::sha256Hex(raw));
        CHECK(parsed.raw_size == raw.size());
        CHECK(!parsed.has_duplicate_or_multi_from);
        CHECK(parsed.from_address == "security@phish-mailer.example");
        CHECK(parsed.from_domain == "phish-mailer.example");
        CHECK(parsed.return_path_address == "bounce@phish-mailer.example");
        CHECK(parsed.return_path_domain == "phish-mailer.example");
        CHECK(parsed.subject_utf8 == "Urgent Action \xE2\x82\xAC""100 Verify");
        // 2026-12-18 12:30:00 -0500 == 2026-12-18 17:30:00 UTC == 1797615000
        CHECK(parsed.header_date_utc == 1797615000);

        // Zero-copy ByteSpan check
        CHECK(!parsed.headers.empty());
        for (const auto& h : parsed.headers) {
            CHECK(h.raw_span.offset + h.raw_span.length <= raw.size());
            CHECK(h.name_span.offset + h.name_span.length <= raw.size());
            CHECK(h.value_span.offset + h.value_span.length <= raw.size());
            CHECK(spamsheriff::core::toLowerAscii(
                      std::string_view(raw).substr(h.name_span.offset, h.name_span.length)) ==
                  h.name_lower);
        }

        // Verify all extracted payload URLs and benign w3.org exclusion
        CHECK(!hasUrlHost(parsed.urls, "www.w3.org"));
        CHECK(hasUrlHost(parsed.urls, "base-target.evil.example"));
        CHECK(hasUrlHost(parsed.urls, "meta-redir.evil.example"));
        CHECK(hasUrlHost(parsed.urls, "css-bg.evil.example"));
        CHECK(hasUrlHost(parsed.urls, "smuggled-l1.evil.example"));
        CHECK(hasUrlHost(parsed.urls, "html-attach.evil.example"));
        CHECK(hasUrlHost(parsed.urls, "ics-folded.evil.example"));
        CHECK(hasUrlHost(parsed.urls, "ics-loc.evil.example"));
        CHECK(hasUrlHost(parsed.urls, "svg-click.evil.example"));
        CHECK(hasUrlHost(parsed.urls, "rfc822-inner.evil.example"));
        CHECK(hasUrlHost(parsed.urls, "unsub.tracker-phish.example"));

        // Verify <base href> resolved relative <form action="submit/login">
        const auto* base_u = findUrlByHost(parsed.urls, "base-target.evil.example");
        CHECK(base_u != nullptr &&
              base_u->canonical_url == "https://base-target.evil.example/portal/submit/login");

        // Verify inline image flagging on HTML (cid:) and SVG (data:image/) parts
        std::size_t inline_img_parts = 0;
        for (const auto& part : parsed.parts) {
            if (part.has_inline_image) {
                ++inline_img_parts;
            }
        }
        CHECK(inline_img_parts >= 2U);
        CHECK(parsed.dom_hash64 != 0ULL);
        CHECK(parsed.simhash64 != 0ULL);
    }

    // 2. Quoted comma in From: is NOT multi-From; duplicate From and multi-mailbox From ARE flagged
    {
        const std::string quoted_ok =
            "From: \"Doe, John\" <john@example.com>\r\n"
            "Subject: ok\r\n\r\nHi\r\n";
        const auto p_ok = parser.parse(quoted_ok, opts);
        CHECK(!p_ok.has_duplicate_or_multi_from);
        CHECK(p_ok.from_address == "john@example.com");

        const std::string multi_from =
            "From: a@one.example, b@two.example\r\nSubject: bad\r\n\r\nHi\r\n";
        const auto p_multi = parser.parse(multi_from, opts);
        CHECK(p_multi.has_duplicate_or_multi_from);

        const std::string dup_from =
            "From: a@one.example\r\nFrom: b@two.example\r\nSubject: dup\r\n\r\nHi\r\n";
        const auto p_dup = parser.parse(dup_from, opts);
        CHECK(p_dup.has_duplicate_or_multi_from);
    }

    // 3. Overlong lines (>998), NUL bytes, 8-bit octets, invalid UTF-8 JSON safety, CP1252/Latin-1
    {
        std::string nasty =
            "From: sender@evil.example\r\n"
            "Subject: Bad\xFF\xFEUTF8\r\n"
            "Content-Type: text/plain; charset=windows-1252\r\n\r\n"
            "Price \x80""99 ";
        nasty.push_back('\0');
        nasty.append(1005U, 'X');
        nasty += "\r\n";

        const auto p = parser.parse(nasty, opts);
        CHECK(p.has_nul_bytes);
        CHECK(p.has_8bit_octets);
        CHECK(p.has_overlong_lines);
        CHECK(spamsheriff::core::isValidUtf8(p.subject_utf8));
        // Must serialize cleanly via Nuski JsonValue without throwing!
        bool threw = false;
        try {
            nuski::core::JsonValue jv(p.subject_utf8);
            CHECK(!jv.serialize().empty());
        } catch (...) {
            threw = true;
        }
        CHECK(!threw);

        // Verify CP1252 0x80 -> U+20AC Euro sign
        const std::vector<uint8_t> cp_bytes = {0x80, '9', '9'};
        CHECK(decodeCharsetToUtf8(cp_bytes, "cp1252") == "\xE2\x82\xAC""99");
        const std::vector<uint8_t> l1_bytes = {'c', 'a', 'f', 0xE9};
        CHECK(decodeCharsetToUtf8(l1_bytes, "iso-8859-1") == "caf\xC3\xA9");
        const std::vector<uint8_t> malformed = {'A', 0, 0x00, 0xDC, 'B', 0, 0x41};
        const auto recovered = decodeCharsetToUtf8(malformed, "UTF-16LE");
        CHECK(recovered.starts_with("A") && spamsheriff::core::isValidUtf8(recovered));
        CHECK(recovered.size() <= malformed.size() * 4U);
        CHECK(decodeCharsetToUtf8({}, "UTF-16LE").empty());
        const std::vector<uint8_t> invalid = {'x', 0xFF, 'y'};
        const auto skipped = decodeCharsetToUtf8(invalid, "SHIFT_JIS");
        CHECK(skipped.starts_with("x") && skipped.ends_with("y"));
        CHECK(spamsheriff::core::isValidUtf8(skipped));
    }

    // 4. Forwarder markers (SRS0=, SRS1=, X-Forwarded-To, Resent-*, List-Id)
    {
        const std::vector<std::string> fwd_cases = {
            "Return-Path: <SRS0=abc=12=orig.example=user@fwd.example>\r\nFrom: u@o.example\r\n\r\nhi\r\n",
            "Return-Path: <SRS1=xyz@fwd.example>\r\nFrom: u@o.example\r\n\r\nhi\r\n",
            "X-Forwarded-To: victim@example.org\r\nFrom: u@o.example\r\n\r\nhi\r\n",
            "Resent-From: relay@fwd.example\r\nFrom: u@o.example\r\n\r\nhi\r\n",
            "List-Id: <news.list.example>\r\nFrom: u@o.example\r\n\r\nhi\r\n",
        };
        for (const auto& c : fwd_cases) {
            CHECK(parser.parse(c, opts).has_forwarder_markers);
        }
        CHECK(!parser.parse("From: u@o.example\r\nSubject: direct\r\n\r\nhi\r\n", opts).has_forwarder_markers);
    }

    // 5. Hard cap: 25 MiB raw size bomb
    {
        std::string huge_raw(25U * 1024U * 1024U + 64U, 'A');
        const auto p = parser.parse(huge_raw, opts);
        CHECK(hasWarning(p.parser_warnings, "raw_size_exceeds_25mib_cap"));
        CHECK(p.parts.empty());
    }

    // 6. Hard cap: >256 KiB header block, >1,000 headers, >100 Received headers
    {
        std::string big_hdrs;
        for (int i = 0; i < 120; ++i) {
            big_hdrs += "Received: from hop" + std::to_string(i) + ".example by mx.example; Fri, 18 Dec 2026 10:00:00 +0000\r\n";
        }
        for (int i = 0; i < 1050; ++i) {
            big_hdrs += "X-Noise-" + std::to_string(i) + ": value\r\n";
        }
        big_hdrs += "From: a@evil.example\r\n\r\nbody\r\n";
        const auto p = parser.parse(big_hdrs, opts);
        CHECK(p.headers.size() == 1000U);
        CHECK(p.received_hops.size() == 100U);
        CHECK(hasWarning(p.parser_warnings, "header_count_cap_exceeded"));
        CHECK(hasWarning(p.parser_warnings, "received_header_cap_exceeded"));
    }
    {
        std::string huge_hdr_block = "From: a@evil.example\r\nX-Pad: ";
        huge_hdr_block.append(270U * 1024U, 'Z');
        huge_hdr_block += "\r\n\r\nbody\r\n";
        const auto p = parser.parse(huge_hdr_block, opts);
        CHECK(hasWarning(p.parser_warnings, "header_block_cap_exceeded"));
        CHECK(p.headers.size() == 1U); // oversized field was never decoded
    }

    // 7. Hard cap: Depth-20 nested MIME bomb (capped at 16)
    {
        std::string deep = "From: a@evil.example\r\nMIME-Version: 1.0\r\n";
        for (int d = 0; d < 20; ++d) {
            deep += "Content-Type: multipart/mixed; boundary=\"B" + std::to_string(d) + "\"\r\n\r\n";
            deep += "--B" + std::to_string(d) + "\r\n";
        }
        deep += "Content-Type: text/plain\r\n\r\nToo deep https://too-deep.evil.example/x\r\n";
        for (int d = 19; d >= 0; --d) {
            deep += "--B" + std::to_string(d) + "--\r\n";
        }
        const auto p = parser.parse(deep, opts);
        CHECK(hasWarning(p.parser_warnings, "mime_max_depth_exceeded"));
        for (const auto& part : p.parts) {
            CHECK(part.depth <= 16U);
        }
        CHECK(!hasUrlHost(p.urls, "too-deep.evil.example"));
    }

    {
        const auto missing = parser.parse(
            "Content-Type: multipart/mixed; boundary=abc\r\n\r\n--abc-extra\r\n", opts);
        CHECK(hasWarning(missing.parser_warnings, "mime_boundary_not_found"));
        const auto incomplete = parser.parse(
            "Content-Type: multipart/mixed; boundary=abc\r\n\r\n--abc\r\n\r\nbody", opts);
        CHECK(hasWarning(incomplete.parser_warnings, "mime_missing_closing_boundary"));
    }

    // 8. Hard cap: >256 MIME parts bomb
    {
        std::string wide =
            "From: a@evil.example\r\n"
            "MIME-Version: 1.0\r\n"
            "Content-Type: multipart/mixed; boundary=\"WIDE\"\r\n\r\n";
        for (int i = 0; i < 280; ++i) {
            wide += "--WIDE\r\nContent-Type: text/plain\r\n\r\npart " + std::to_string(i) + "\r\n";
        }
        wide += "--WIDE--\r\n";
        const auto p = parser.parse(wide, opts);
        CHECK(p.parts.size() <= 256U);
        CHECK(hasWarning(p.parser_warnings, "mime_max_parts_cap_exceeded"));
    }

    // 9. Hard cap: 16 MiB decoded size & expansion ratio cap
    {
        std::string decoded_bomb =
            "From: a@evil.example\r\nContent-Type: text/plain\r\n\r\n";
        decoded_bomb.append(17U * 1024U * 1024U, 'B');
        const auto p = parser.parse(decoded_bomb, opts);
        CHECK(hasWarning(p.parser_warnings, "mime_decoded_size_cap_exceeded"));
    }
    {
        // Trigger ratio cap explicitly via custom tight ratio limit on CP1252 0x80 (1 byte -> 3 UTF-8 bytes)
        ParseOptions ratio_opts = opts;
        ratio_opts.limits.max_expansion_ratio = 2U;
        std::string cp_msg =
            "From: a@evil.example\r\nContent-Type: text/plain; charset=windows-1252\r\n\r\n";
        cp_msg.append(6000U, static_cast<char>(0x80));
        cp_msg += " https://beyond-limit.evil.example/";
        const auto p = parser.parse(cp_msg, ratio_opts);
        CHECK(hasWarning(p.parser_warnings, "mime_expansion_ratio_cap_exceeded"));
        CHECK(p.urls.empty());
    }
    {
        std::string split_cp = "Content-Type: text/plain; charset=utf-8\r\n\r\n";
        split_cp.append(16383U, ' ');
        split_cp += "\xE2\x82\xAC https://chunk.evil.example/";
        auto exact = opts;
        exact.limits.max_decoded_bytes = split_cp.size() - split_cp.find("\r\n\r\n") - 4U;
        const auto p = parser.parse(split_cp, exact);
        CHECK(!hasWarning(p.parser_warnings, "mime_decoded_size_cap_exceeded"));
        CHECK(hasUrlHost(p.urls, "chunk.evil.example"));
    }

    // 10. RFC 3464 Bounce / NDR detection, URL isolation, recipient_domain priority, and benign products.office.com
    {
        CHECK(url_ext.isBenignDomain("products.office.com"));

        const std::string ndr_raw =
            "Return-Path: <>\r\n"
            "Delivered-To: Victim@Corp-Recipient.Example\r\n"
            "Envelope-To: alias@env-recipient.example\r\n"
            "X-Original-To: orig@orig-recipient.example\r\n"
            "From: Mail Delivery Subsystem <MAILER-DAEMON@relay.example>\r\n"
            "To: victim@to-recipient.example\r\n"
            "Subject: Undelivered Mail Returned to Sender\r\n"
            "MIME-Version: 1.0\r\n"
            "Content-Type: multipart/report; report-type=Delivery-Status; boundary=\"NDR-B1\"\r\n\r\n"
            "--NDR-B1\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n\r\n"
            "Delivery failed. Diagnostic info: https://bounce-info.relay.example/txid=1\r\n"
            "Outer wrapper SaaS link: https://outer-ndr.vercel.app/status\r\n"
            "--NDR-B1\r\n"
            "Content-Type: text/html; charset=utf-8\r\n\r\n"
            "<html><body><img src=\"https://products.office.com/ndr-logo.png\">"
            "<a href=\"https://bounce-info.relay.example/html-help\">Help</a></body></html>\r\n"
            "--NDR-B1\r\n"
            "Content-Type: message/delivery-status\r\n\r\n"
            "Reporting-MTA: dns; mx.relay.example\r\n"
            "Action: failed\r\n"
            "Status: 5.1.1\r\n"
            "--NDR-B1\r\n"
            "Content-Type: message/rfc822\r\n\r\n"
            "From: spoofed@victim-brand.example\r\n"
            "To: bounced-target@remote.example\r\n"
            "Subject: Verify account\r\n"
            "Content-Type: text/html; charset=utf-8\r\n\r\n"
            "<html><body><a href=\"https://lure-test.netlify.app/verify\">Verify</a></body></html>\r\n"
            "--NDR-B1--\r\n";

        const auto parsed = parser.parse(ndr_raw, opts);
        CHECK(parsed.is_bounce_ndr);
        CHECK(parsed.recipient_domain == "corp-recipient.example");
        CHECK(!hasUrlHost(parsed.urls, "bounce-info.relay.example"));
        CHECK(!hasUrlHost(parsed.urls, "outer-ndr.vercel.app"));
        CHECK(!hasUrlHost(parsed.urls, "products.office.com"));
        CHECK(hasUrlHost(parsed.urls, "lure-test.netlify.app"));

        bool saw_netlify = false;
        bool saw_vercel = false;
        for (const auto& s : parsed.saas_matches) {
            if (s.provider_id == "netlify" && s.resource_id == "lure-test") {
                saw_netlify = true;
            } else if (s.provider_id == "vercel") {
                saw_vercel = true;
            }
        }
        CHECK(saw_netlify);
        CHECK(!saw_vercel);
    }

    // Heuristic NDR detection (null Return-Path + Auto-Submitted / mailer-daemon + rfc822 / rfc822-headers)
    {
        const std::string heuristic_ndr_with_rfc822 =
            "Return-Path: <>\r\n"
            "Auto-Submitted: auto-replied\r\n"
            "From: noreply@relay.example\r\n"
            "Content-Type: multipart/mixed; boundary=\"HN1\"\r\n\r\n"
            "--HN1\r\n"
            "Content-Type: text/plain\r\n\r\n"
            "Bounce wrapper https://outer-wrapper.relay.example/diag\r\n"
            "--HN1\r\n"
            "Content-Type: message/rfc822\r\n\r\n"
            "From: phish@sender.example\r\n"
            "Subject: Original\r\n\r\n"
            "Embedded payload https://inner-payload.evil.example/go\r\n"
            "--HN1--\r\n";
        const auto p_h1 = parser.parse(heuristic_ndr_with_rfc822, opts);
        CHECK(p_h1.is_bounce_ndr);
        CHECK(!hasUrlHost(p_h1.urls, "outer-wrapper.relay.example"));
        CHECK(hasUrlHost(p_h1.urls, "inner-payload.evil.example"));

        // NDR with text/rfc822-headers only (no embedded message/rfc822) keeps outer URLs without crashing
        const std::string headers_only_ndr =
            "Return-Path: <>\r\n"
            "From: Postmaster <postmaster@relay.example>\r\n"
            "Content-Type: multipart/mixed; boundary=\"HN2\"\r\n\r\n"
            "--HN2\r\n"
            "Content-Type: text/plain\r\n\r\n"
            "Notice https://headers-only.relay.example/info\r\n"
            "--HN2\r\n"
            "Content-Type: text/rfc822-headers\r\n\r\n"
            "From: sender@evil.example\r\n"
            "Subject: Original\r\n"
            "--HN2--\r\n";
        const auto p_h2 = parser.parse(headers_only_ndr, opts);
        CHECK(p_h2.is_bounce_ndr);
        CHECK(hasUrlHost(p_h2.urls, "headers-only.relay.example"));
    }

    // recipient_domain priority order: trusted envelope headers only (Delivered-To > Envelope-To > X-Original-To);
    // untrusted To: header alone must NOT populate recipient_domain (prevents spammer self-guard spoofing).
    {
        const auto p_env = parser.parse(
            "Envelope-To: <u@Env.Example>\r\nX-Original-To: u@orig.example\r\nTo: u@to.example\r\n\r\nhi\r\n",
            opts);
        CHECK(p_env.recipient_domain == "env.example");

        const auto p_orig = parser.parse(
            "X-Original-To: u@Orig.Example\r\nTo: u@to.example\r\n\r\nhi\r\n",
            opts);
        CHECK(p_orig.recipient_domain == "orig.example");

        const auto p_single_to = parser.parse(
            "To: \"Doe, Jane\" <jane@Single-To.Example>\r\n\r\nhi\r\n",
            opts);
        CHECK(p_single_to.recipient_domain.empty());

        const auto p_multi_to = parser.parse(
            "To: a@one.example, b@two.example\r\n\r\nhi\r\n",
            opts);
        CHECK(p_multi_to.recipient_domain.empty());

        const auto p_dup_to = parser.parse(
            "To: a@one.example\r\nTo: b@two.example\r\n\r\nhi\r\n",
            opts);
        CHECK(p_dup_to.recipient_domain.empty());
    }
}

void testUrlDeobfuscator(
    const spamsheriff::core::PslLookup& psl,
    const spamsheriff::parser::UrlExtractor& ext) {
    using namespace spamsheriff::parser;
    const std::vector<std::string> user_ids = {"alice.victim@example.org"};

    // 1. HTML entities + zero-width/control chars
    {
        const std::string raw =
            "&#104;&#x74;tps&colon;&sol;&sol;ev\xE2\x80\x8Bil\xEF\xBB\xBF-phish.example/lo\tgin?a=1&amp;b=2";
        const auto u = ext.normalizeUrl(raw, "text/html", {}, &psl, user_ids);
        CHECK(u.has_value());
        if (u) {
            CHECK(u->host_ascii == "evil-phish.example");
            CHECK(u->etld_plus_one == "evil-phish.example");
            CHECK(u->canonical_url == "https://evil-phish.example/login?a=1&b=2");
        }
    }

    // 2. Percent-decoding bounded at <= 3 rounds
    {
        const std::string three_rounds = "https%25253A%25252F%25252Fthree-rounds.evil.example%25252Fok";
        const auto u3 = ext.normalizeUrl(three_rounds, "text/plain", {}, &psl, user_ids);
        CHECK(u3.has_value());
        if (u3) {
            CHECK(u3->host_ascii == "three-rounds.evil.example");
        }
        const std::string four_rounds = "https%2525253A%2525252F%2525252Ffour.evil.example";
        const auto u4 = ext.normalizeUrl(four_rounds, "text/plain", {}, &psl, user_ids);
        CHECK(!u4.has_value());
        const auto mixed = ext.normalizeUrl("https%3A%2F%2Fmixed.evil.example%2F%25252541", "text/plain");
        CHECK(mixed && mixed->canonical_url == "https://mixed.evil.example/%41");

        UrlExtractOutput scanned;
        ext.extractFromPlainText(three_rounds + " " + four_rounds + " www.bare.evil.example",
                                 "text/plain", {}, scanned);
        CHECK(scanned.urls.size() == 2U);
        CHECK(hasUrlHost(scanned.urls, "three-rounds.evil.example"));
        CHECK(hasUrlHost(scanned.urls, "www.bare.evil.example"));
    }

    // 3. Credential decoy stripping
    {
        const auto u = ext.normalizeUrl(
            "https://paypal.com@evil-cred.example/signin", "text/html", {}, &psl, user_ids);
        CHECK(u.has_value());
        if (u) {
            CHECK(u->host_ascii == "evil-cred.example");
            CHECK(u->canonical_url == "https://evil-cred.example/signin");
            CHECK(u->canonical_url.find("paypal.com") == std::string::npos);
        }
    }

    // 4. Obfuscated IPv4 literals (dword, hex, octal, shorthand) & IPv6 literal
    {
        const auto u_dword = ext.normalizeUrl("http://3232235777/login", "text/html", {}, &psl, user_ids);
        CHECK(u_dword.has_value() && u_dword->is_ip_literal && u_dword->host_ascii == "192.168.1.1");

        const auto u_hex1 = ext.normalizeUrl("http://0xc0a80101/login", "text/html", {}, &psl, user_ids);
        CHECK(u_hex1.has_value() && u_hex1->is_ip_literal && u_hex1->host_ascii == "192.168.1.1");

        const auto u_hex4 = ext.normalizeUrl("http://0xc0.0xa8.0x01.0x01/", "text/html", {}, &psl, user_ids);
        CHECK(u_hex4.has_value() && u_hex4->is_ip_literal && u_hex4->host_ascii == "192.168.1.1");

        const auto u_oct = ext.normalizeUrl("http://0300.0250.0001.0001/", "text/html", {}, &psl, user_ids);
        CHECK(u_oct.has_value() && u_oct->is_ip_literal && u_oct->host_ascii == "192.168.1.1");

        const auto u_v6 = ext.normalizeUrl("https://[2001:0db8::1]:8443/x", "text/html", {}, &psl, user_ids);
        CHECK(u_v6.has_value() && u_v6->is_ip_literal && u_v6->host_ascii == "2001:db8::1");
    }

    // 5. Static open-redirectors (SafeLinks, Proofpoint URLDefense v2 & v3, Google /url?q=, nested)
    {
        const auto u_sl = ext.normalizeUrl(
            "https://nam10.safelinks.protection.outlook.com/?url=https%3A%2F%2Ftarget-sl.evil.example%2Fverify&data=05",
            "text/html", {}, &psl, user_ids);
        CHECK(u_sl.has_value() && u_sl->host_ascii == "target-sl.evil.example");

        const auto u_pp2 = ext.normalizeUrl(
            "https://urldefense.proofpoint.com/v2/url?u=https-3A__target-2Dpp2.evil.example_auth_step1&d=DwMFaQ",
            "text/html", {}, &psl, user_ids);
        CHECK(u_pp2.has_value() && u_pp2->host_ascii == "target-pp2.evil.example");

        const auto u_pp3 = ext.normalizeUrl(
            "https://urldefense.com/v3/__https://target-pp3.evil.example/claim__;!!AbCdEf!123$",
            "text/html", {}, &psl, user_ids);
        CHECK(u_pp3.has_value() && u_pp3->host_ascii == "target-pp3.evil.example");

        const auto u_gg = ext.normalizeUrl(
            "https://www.google.com/url?q=https%3A%2F%2Ftarget-gg.evil.example%2Fgo&sa=D",
            "text/html", {}, &psl, user_ids);
        CHECK(u_gg.has_value() && u_gg->host_ascii == "target-gg.evil.example");

        // Nested SafeLinks -> Google redirector
        const auto u_nested = ext.normalizeUrl(
            "https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fwww.google.com%2Furl%3Fq%3Dhttps%253A%252F%252Fnested-redir.evil.example%252Ffinal",
            "text/html", {}, &psl, user_ids);
        CHECK(u_nested.has_value() && u_nested->host_ascii == "nested-redir.evil.example");
    }

    // 6. IDNA2008 Punycode + homoglyph flagging + PSL eTLD+1 + composite canary + benign filter
    {
        // Mixed-script Latin + Cyrillic 'а' (U+0430) in "pаypal.co.uk"
        const auto u_homo = ext.normalizeUrl(
            "https://login.p\xD0\xB0ypal.co.uk/verify", "text/html", {}, &psl, user_ids);
        CHECK(u_homo.has_value());
        if (u_homo) {
            CHECK(u_homo->is_homoglyph);
            CHECK(u_homo->host_ascii.find("xn--") != std::string::npos);
            CHECK(u_homo->etld_plus_one.find(".co.uk") != std::string::npos);
        }

        // Composite canary subdomain (numeric recipient ID >= 8 digits)
        const auto u_canary = ext.normalizeUrl(
            "https://1234567890.track.evil-domain.co.uk/click/555/a1b2c3d4e5f6a7b8",
            "text/html", {}, &psl, user_ids);
        CHECK(u_canary.has_value());
        if (u_canary) {
            CHECK(u_canary->etld_plus_one == "evil-domain.co.uk");
            CHECK(u_canary->is_canary);
            CHECK(u_canary->path_template == "/click/{id}/{token}");
        }

        // Benign domain filter: fonts.googleapis.com benign, storage.googleapis.com NOT benign
        static_assert(!noexcept(ext.isBenignDomain(std::string_view{})));
        CHECK(ext.isBenignDomain("w3.org"));
        CHECK(ext.isBenignDomain("sub.w3.org"));
        CHECK(ext.isBenignDomain("fonts.googleapis.com"));
        CHECK(!ext.isBenignDomain("storage.googleapis.com"));
        CHECK(!ext.isBenignDomain("docs.google.com"));
    }

    {
        UrlExtractOptions opts;
        opts.psl = &psl;
        UrlExtractOutput out;
        ext.extractFromHtml(
            "<base href='https://base.example/p/'><a href='www.real-phish.example/login'>"
            "login</a><a href='relative'>relative</a>", "text/html", opts, out);
        const auto* bare = findUrlByHost(out.urls, "www.real-phish.example");
        CHECK(bare && bare->etld_plus_one == "real-phish.example");
        CHECK(bare && bare->canonical_url == "http://www.real-phish.example/login");
        const auto* relative = findUrlByHost(out.urls, "base.example");
        CHECK(relative && relative->canonical_url == "https://base.example/p/relative");
    }

    // 7. Recursive HTML smuggling depth <= 3 & <= 256 KiB cap
    {
        auto b64 = [](std::string_view s) {
            return spamsheriff::core::base64Encode(std::span<const uint8_t>(
                reinterpret_cast<const uint8_t*>(s.data()), s.size()));
        };
        std::string lvl4 = "<a href=\"https://depth4-blocked.evil.example/\">d4</a>";
        std::string lvl3 = "<a href=\"https://depth3-ok.evil.example/\">d3</a>"
                           "<iframe src=\"data:text/html;base64," + b64(lvl4) + "\"></iframe>";
        std::string lvl2 = "<iframe src=\"data:text/html;base64," + b64(lvl3) + "\"></iframe>";
        std::string lvl1 = "<iframe src=\"data:text/html;base64," + b64(lvl2) + "\"></iframe>";
        std::string root = "<iframe src=\"data:text/html;base64," + b64(lvl1) + "\"></iframe>";

        UrlExtractOptions uopts;
        uopts.psl = &psl;
        UrlExtractOutput uout;
        ext.extractFromHtml(root, "text/html", uopts, uout);
        CHECK(uout.html_smuggling_detected);
        CHECK(hasUrlHost(uout.urls, "depth3-ok.evil.example"));
        CHECK(!hasUrlHost(uout.urls, "depth4-blocked.evil.example"));
        CHECK(hasWarning(uout.warnings, "html_smuggling_max_depth_exceeded"));

        const auto payload = b64("<a href='https://encoded.evil.example/'>open</a>");
        for (const std::string prefix : {"data%3Atext/html", "data%25253Atext%2Fhtml"}) {
            UrlExtractOutput encoded;
            ext.extractFromHtml("<iframe src='" + prefix + ";base64," + payload + "'>",
                                "text/html", uopts, encoded);
            CHECK(encoded.html_smuggling_detected);
            const auto* link = findUrlByHost(encoded.urls, "encoded.evil.example");
            CHECK(link && link->source_context == "html_smuggling");
        }
        UrlExtractOutput too_deep;
        ext.extractFromHtml("<iframe src='data%2525253Atext/html;base64," + payload + "'>",
                            "text/html", uopts, too_deep);
        CHECK(!too_deep.html_smuggling_detected && too_deep.urls.empty());

        // Two parts share the same per-message byte budget.
        UrlExtractOutput parts;
        const std::string padding(140U * 1024U, ' ');
        ext.extractFromHtml("<iframe src='data:text/html;base64," + b64(padding) + "'>",
                            "text/html", uopts, parts);
        ext.extractFromHtml("<iframe src='data:text/html;base64," + b64(padding + lvl4) + "'>",
                            "html_attachment", uopts, parts);
        CHECK(hasWarning(parts.warnings, "html_smuggling_max_bytes_exceeded"));
        CHECK(parts.urls.empty());

        // >256 KiB HTML smuggling payload rejected
        std::string big_smug(300U * 1024U, 'A');
        std::string big_root = "<a href=\"data:text/html;base64," + b64(big_smug) + "\">x</a>";
        UrlExtractOutput big_out;
        ext.extractFromHtml(big_root, "text/html", uopts, big_out);
        CHECK(hasWarning(big_out.warnings, "html_smuggling_max_bytes_exceeded"));
    }

    // 8. 1,024 URL cap + srcset extraction + linear-time adversarial HTML resilience
    {
        std::string many_links;
        for (int i = 0; i < 1200; ++i) {
            many_links += "<a href=\"https://cap" + std::to_string(i) + ".evil.example/p\">x</a>";
        }
        UrlExtractOptions uopts;
        uopts.psl = &psl;
        UrlExtractOutput uout;
        ext.extractFromHtml(many_links, "text/html", uopts, uout);
        CHECK(uout.urls.size() == kMaxExtractedUrls);
        CHECK(uout.hit_url_cap);

        // srcset multi-candidate extraction
        UrlExtractOutput ss_out;
        ext.extractFromHtml(
            "<img srcset=\"https://ss1.evil.example/a.png 1x, https://ss2.evil.example/b.png 2x\">",
            "text/html", uopts, ss_out);
        CHECK(hasUrlHost(ss_out.urls, "ss1.evil.example"));
        CHECK(hasUrlHost(ss_out.urls, "ss2.evil.example"));

        UrlExtractOutput punctuation;
        ext.extractFromPlainText("https://tail.evil.example/a(b)" + std::string(100000U, ')'),
                                 "text/plain", uopts, punctuation);
        CHECK(punctuation.urls.size() == 1U &&
              punctuation.urls.front().canonical_url == "https://tail.evil.example/a(b)");

        // Pathological unclosed tags (200 KiB)
        std::string evil_html;
        evil_html.reserve(200U * 1024U);
        for (int i = 0; i < 10000; ++i) {
            evil_html += "<a href=\"unterminated ";
        }
        const auto t0 = std::chrono::steady_clock::now();
        UrlExtractOutput redos_out;
        ext.extractFromHtml(evil_html, "text/html", uopts, redos_out);
        const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        CHECK(elapsed_ms < 2000);
    }
}

void testPdfLinksAndBombs(
    const spamsheriff::core::PslLookup& psl,
    const spamsheriff::parser::UrlExtractor& ext) {
    using namespace spamsheriff::parser;

    // 1. Valid PDF with uncompressed /URI (...), /URI <hex>, FlateDecode stream, and /ObjStm
    {
        const std::string flate_body =
            "10 0 obj << /S /URI /URI (https://pdf-flate.evil.example/click) >> endobj";
        const auto comp_flate = zlibCompressBytes(std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(flate_body.data()), flate_body.size()));

        const std::string objstm_body =
            "20 0 << /S /URI /URI (https://pdf-objstm.evil.example/hidden\\(1\\)) >> "
            "<< /S /URI /URI <68747470733a2f2f7064662d6f626a73746d2d6865782e6576696c2e6578616d706c65> >>";
        const auto comp_objstm = zlibCompressBytes(std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(objstm_body.data()), objstm_body.size()));

        std::string pdf =
            "%PDF-1.7\n"
            "1 0 obj << /Type /Annot /A << /S /URI /URI (https://pdf-lit.evil.example/a(b)c) >> >> endobj\n"
            "2 0 obj << /S /URI /URI <68747470733A2F2F7064662D6865782E6576696C2E6578616D706C652F70> >> endobj\n"
            "3 0 obj << /Filter /FlateDecode /Length " + std::to_string(comp_flate.size()) + " >>\nstream\n";
        pdf.append(reinterpret_cast<const char*>(comp_flate.data()), comp_flate.size());
        pdf += "\nendstream\nendobj\n"
               "4 0 obj << /Type /ObjStm /N 1 /First 5 /Filter /FlateDecode /Length " +
               std::to_string(comp_objstm.size()) + " >>\nstream\n";
        pdf.append(reinterpret_cast<const char*>(comp_objstm.data()), comp_objstm.size());
        pdf += "\nendstream\nendobj\n%%EOF\n";

        const auto res = extractPdfLinks(std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(pdf.data()), pdf.size()));
        CHECK(!res.bomb_detected);
        CHECK(res.streams_decompressed == 2U);
        CHECK(res.raw_uris.size() == 5U);

        auto containsUri = [&](std::string_view u) {
            return std::find(res.raw_uris.begin(), res.raw_uris.end(), u) != res.raw_uris.end();
        };
        CHECK(containsUri("https://pdf-lit.evil.example/a(b)c"));
        CHECK(containsUri("https://pdf-hex.evil.example/p"));
        CHECK(containsUri("https://pdf-flate.evil.example/click"));
        CHECK(containsUri("https://pdf-objstm.evil.example/hidden(1)"));
        CHECK(containsUri("https://pdf-objstm-hex.evil.example"));

        // Also test PDF attached inside a MIME message
        const std::string pdf_b64 = spamsheriff::core::base64Encode(std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(pdf.data()), pdf.size()));
        const std::string eml =
            "From: sender@evil.example\r\n"
            "MIME-Version: 1.0\r\n"
            "Content-Type: multipart/mixed; boundary=\"PDFB\"\r\n\r\n"
            "--PDFB\r\n"
            "Content-Type: application/pdf; name=\"doc.pdf\"\r\n"
            "Content-Transfer-Encoding: base64\r\n"
            "Content-Disposition: attachment; filename=\"doc.pdf\"\r\n\r\n" +
            pdf_b64 + "\r\n--PDFB--\r\n";

        MimeParser mp;
        ParseOptions popts;
        popts.psl = &psl;
        popts.url_extractor = &ext;
        const auto parsed = mp.parse(eml, popts);
        CHECK(hasUrlHost(parsed.urls, "pdf-objstm.evil.example"));
        const auto* pdf_u = findUrlByHost(parsed.urls, "pdf-objstm.evil.example");
        CHECK(pdf_u != nullptr && pdf_u->source_context == "pdf");
    }

    // Stored DEFLATE blocks retain marker bytes. Check inflation explicitly
    // because the uncompressed PDF scan can also see a stored URI.
    {
        const std::string body = "endstream\n/URI (https://length.evil.example/after)";
        const auto compressed = zlibCompressBytes(std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(body.data()), body.size()), Z_NO_COMPRESSION);
        const std::string bytes(reinterpret_cast<const char*>(compressed.data()), compressed.size());
        CHECK(bytes.find("endstream") != std::string::npos);
        const std::string pdf = "%PDF-1.7\n1 0 obj << /Length1 2 /Length " +
            std::to_string(bytes.size()) + " /Filter /FlateDecode >>\nstream\r\n" +
            bytes + "\r\nendstream\nendobj\n%%EOF\n";
        const auto res = extractPdfLinks(std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(pdf.data()), pdf.size()));
        CHECK(!res.bomb_detected && res.streams_decompressed == 1U);
        CHECK(res.total_inflated_bytes == body.size());
        CHECK(res.raw_uris.size() == 1U && res.raw_uris.front() == "https://length.evil.example/after");
    }

    // 2. 1000:1 FlateDecode compression bomb -> strictly rejected!
    {
        std::vector<uint8_t> zeros(500U * 1024U, 0x00U); // compresses ~1000:1 to ~500 bytes
        const auto comp = zlibCompressBytes(zeros);
        CHECK(zeros.size() / std::max<std::size_t>(1U, comp.size()) > 500U);

        std::string bomb_pdf =
            "%PDF-1.7\n1 0 obj << /Filter /FlateDecode /Length " +
            std::to_string(comp.size()) + " >>\nstream\n";
        bomb_pdf.append(reinterpret_cast<const char*>(comp.data()), comp.size());
        bomb_pdf += "\nendstream\nendobj\n%%EOF\n";

        const auto res = extractPdfLinks(std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(bomb_pdf.data()), bomb_pdf.size()));
        CHECK(res.bomb_detected);
        CHECK(hasWarning(res.warnings, "pdf_flatedecode_compression_ratio_bomb_detected"));
        CHECK(res.total_inflated_bytes < 1024U * 1024U);
    }

    // 3. >= 1 MiB inflated bomb with low compression ratio (~1.5:1) -> strictly rejected!
    {
        std::vector<uint8_t> noisy(1024U * 1024U);
        uint32_t state = 0x12345678U;
        for (std::size_t i = 0; i < noisy.size(); ++i) {
            state = state * 1664525U + 1013904223U;
            noisy[i] = static_cast<uint8_t>((state >> 24U) & 0x3FU); // low-ratio compressible
        }
        const auto comp = zlibCompressBytes(noisy, Z_BEST_SPEED);
        CHECK(noisy.size() / std::max<std::size_t>(1U, comp.size()) < 50U);

        std::string bomb_pdf =
            "%PDF-1.7\n1 0 obj << /Filter /FlateDecode /Length " +
            std::to_string(comp.size()) + " >>\nstream\n";
        bomb_pdf.append(reinterpret_cast<const char*>(comp.data()), comp.size());
        bomb_pdf += "\nendstream\nendobj\n%%EOF\n";

        const auto res = extractPdfLinks(std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(bomb_pdf.data()), bomb_pdf.size()));
        CHECK(res.bomb_detected);
        CHECK(hasWarning(res.warnings, "pdf_flatedecode_inflated_size_limit_exceeded"));
    }
}

void testEspAndSaasRules(
    const spamsheriff::core::PslLookup& psl,
    const spamsheriff::parser::UrlExtractor& ext,
    const spamsheriff::parser::EspRuleEngine& eng) {
    using namespace spamsheriff::parser;

    CHECK(eng.espProviderCount() >= 12U);
    CHECK(eng.compromisedMarkerCount() >= 4U);
    CHECK(eng.saasPatternCount() >= 23U);

    MimeParser mp;
    ParseOptions opts;
    opts.psl = &psl;
    opts.url_extractor = &ext;
    opts.esp_engine = &eng;

    {
        const auto normal = mp.parse(
            "Received: from test by mail.example with ESMTPSA id abc\r\n"
            "X-AntiAbuse: sender tracing\r\nX-Authenticated-Sender: sender@sample.example\r\n"
            "Return-Path: <bounce@b.email-od.com>\r\nFrom: sender@sample.example\r\n\r\n"
            "https://myshop.myshopify.com/offer https://project.webflow.io/Form "
            "https://www.wordpress.com/help https://docs.webflow.io/manual "
            "https://webflow.io/ https://webflow.io.unrelated.example/ "
            "https://first.wixsite.com/second/offers\r\n", opts);
        CHECK(normal.esp_matches.size() == 1);
        CHECK(!normal.esp_matches.empty() && normal.esp_matches[0].provider_id == "socketlabs");
        CHECK(normal.saas_matches.size() == 3);
        CHECK(std::ranges::any_of(normal.saas_matches, [](const auto& m) {
            return m.provider_id == "webflow" && m.abuse_email == "abuse@webflow.com";
        }));
        CHECK(std::ranges::any_of(normal.saas_matches, [](const auto& m) {
            return m.provider_id == "shopify" && m.abuse_email.empty() && m.webform_url.starts_with("https://www.shopify.com/");
        }));
        CHECK(std::ranges::any_of(normal.saas_matches, [](const auto& m) {
            return m.provider_id == "wix" && m.url.ends_with("/second/offers");
        }));
        const auto poet = mp.parse("Return-Path: <returns@sendingservice.net>\r\nSubject: Hi\r\n\r\nMail", opts);
        CHECK(poet.esp_matches.size() == 1 && poet.esp_matches[0].provider_id == "mailpoet");
    }

    // 1. Fixture esp_compromised.eml (SendGrid + PHP + Exim + ESMTPSA + S3 + Google Forms + Bitly)
    {
        const std::string raw = readWholeFile(fixturePath("esp_compromised.eml"));
        const auto parsed = mp.parse(raw, opts);

        bool saw_sg = false;
        bool saw_php = false;
        bool saw_exim = false;
        bool saw_esmtpsa = false;
        for (const auto& m : parsed.esp_matches) {
            if (m.provider_id == "sendgrid" && !m.is_compromised_host) {
                saw_sg = true;
                CHECK(m.tenant_id == "tenant-sg-99");
                CHECK(m.abuse_email == "abuse@sendgrid.com");
            } else if (m.provider_id == "php_originating_script" && m.is_compromised_host) {
                saw_php = true;
            } else if (m.provider_id == "exim_source_args" && m.is_compromised_host) {
                saw_exim = true;
            } else if (m.provider_id == "received_esmtpsa" && m.is_compromised_host) {
                saw_esmtpsa = true;
            }
        }
        CHECK(saw_sg);
        CHECK(saw_php);
        CHECK(saw_exim);
        CHECK(!saw_esmtpsa); // RFC 3848 describes authenticated, encrypted transport.

        auto hasSaas = [&](std::string_view pid, std::string_view expected_res) {
            for (const auto& s : parsed.saas_matches) {
                if (s.provider_id == pid && (expected_res.empty() || s.resource_id == expected_res)) {
                    return true;
                }
            }
            return false;
        };
        CHECK(hasSaas("aws_s3", "phish-bucket"));
        CHECK(hasSaas("google_forms", "1FAIpQLSeFakeFormId"));
        CHECK(hasSaas("bitly", "3xFakeShort"));
    }

    // 2. Spot-check remaining ESPs (AWS SES, Mailgun, M365, Google Workspace, Postmark, SparkPost, Brevo, Mailchimp, Klaviyo, HubSpot, Constant Contact)
    struct EspProbe {
        const char* hdrs;
        const char* expected_id;
        const char* expected_tenant;
    };
    const std::vector<EspProbe> probes = {
        {"X-SES-Outgoing: 2026.12.18\r\nFeedback-ID: ses-acct-42:1:2:amazonses.com\r\n", "aws_ses", "ses-acct-42"},
        {"X-Mailgun-Sid: mg-sid-77\r\n", "mailgun", "mg-sid-77"},
        {"X-MS-Exchange-CrossTenant-Id: 1111-2222\r\n", "m365", "1111-2222"},
        {"X-Google-Smtp-Source: AGHT+123\r\nFeedback-ID: gw-tenant:camp:google\r\n", "google_workspace", "gw-tenant"},
        {"X-Postmark-Server-Id: pm-99\r\n", "postmark", "pm-99"},
        {"X-MSFBL: sp-fbl-token\r\n", "sparkpost", "sp-fbl-token"},
        {"X-Sib-Id: brevo-55\r\n", "brevo", "brevo-55"},
        {"X-MC-User: mc-user-88\r\n", "mailchimp", "mc-user-88"},
        {"X-Kmail-Account: klav-12\r\n", "klaviyo", "klav-12"},
        {"X-HubSpot-MID: hs-mid-33\r\n", "hubspot", "hs-mid-33"},
        {"X-MJ-Mid: probe\r\n", "mailjet", ""},
        {"X-MailerLite-ID: probe\r\n", "mailerlite", ""},
        {"X-MailChannels-Auth-Id: probe\r\n", "mailchannels", ""},
        {"X-MailerSend-Message-Id: probe\r\n", "mailersend", ""},
        {"X-CFID: probe\r\n", "activecampaign", ""},
        {"Feedback-ID: probe:activecampaign\r\n", "activecampaign", ""},
        {"X-SFMC-Stack: probe\r\n", "salesforce_marketing_cloud", ""},
        {"X-CIO-Delivery-Id: probe\r\n", "customer_io", ""},
        {"X-Roving-Id: cc-id-44\r\n", "constant_contact", "cc-id-44"},
    };
    for (const auto& pr : probes) {
        const std::string raw = std::string(pr.hdrs) + "From: a@test.example\r\n\r\nhi\r\n";
        const auto parsed = mp.parse(raw, opts);
        bool matched = false;
        for (const auto& m : parsed.esp_matches) {
            if (m.provider_id == pr.expected_id) {
                matched = true;
                CHECK(m.tenant_id == pr.expected_tenant);
                if (m.provider_id == "m365") {
                    CHECK(m.abuse_email == "junk@office365.microsoft.com");
                } else if (m.provider_id == "aws_ses") {
                    CHECK(m.abuse_email == "email-abuse@amazon.com");
                }
            }
        }
        CHECK(matched);
    }

    // 3. Comprehensive SaaS patterns + negative checks (EC2 != S3, Google Docs != Google Forms)
    const std::vector<std::pair<std::string, std::string>> saas_urls = {
        {"https://d12345.cloudfront.net/app.js", "aws_cloudfront"},
        {"https://storage.googleapis.com/bad-gcs-bucket/index.html", "gcs"},
        {"https://forms.gle/ShortFormAbc", "google_forms"},
        {"https://evil-site.pages.dev/login", "cloudflare_pages_workers"},
        {"https://phish-worker.workers.dev/api", "cloudflare_pages_workers"},
        {"https://pub-123.r2.dev/file.html", "cloudflare_pages_workers"},
        {"https://evilacct.blob.core.windows.net/container/p.html", "azure_blob"},
        {"https://phish-app.netlify.app/", "netlify"},
        {"https://phish-app.vercel.app/", "vercel"},
        {"https://phish-proj.web.app/", "firebase_hosting"},
        {"https://evil.typeform.com/to/xyz", "typeform"},
        {"https://tally.so/r/w7AbCd", "tally"},
        {"https://my.canva.site/phish", "canva"},
        {"https://airtable.com/app123/shr456", "airtable"},
        {"https://tinyurl.com/badslug", "tinyurl"},
        {"https://sample.onrender.com/test", "render"},
        {"https://sample.railway.app/test", "railway"},
        {"https://sample.fly.dev/test", "fly_io"},
        {"https://sample.replit.app/test", "replit"},
        {"https://sample.repl.co/test", "replit"},
        {"https://sample.supabase.co/test", "supabase"},
        {"https://www.surveymonkey.com/r/test", "surveymonkey"},
        {"https://is.gd/test", "is_gd"},
        {"https://app.box.com/s/test", "box"},
        {"https://sample.figma.site/test", "figma"},
    };
    std::vector<spamsheriff::core::ExtractedUrl> norm_urls;
    for (const auto& [url_str, expected_pid] : saas_urls) {
        (void)expected_pid;
        auto nu = ext.normalizeUrl(url_str, "text/html", {}, &psl);
        CHECK(nu.has_value());
        if (nu) {
            norm_urls.push_back(*nu);
        }
    }
    // Negative cases: non-S3 EC2 host & Google Docs (not Forms)
    if (auto ec2 = ext.normalizeUrl("https://ec2-1-2-3-4.compute-1.amazonaws.com/", "text/html", {}, &psl)) {
        norm_urls.push_back(*ec2);
    }
    if (auto gdoc = ext.normalizeUrl("https://docs.google.com/document/d/12345/edit", "text/html", {}, &psl)) {
        norm_urls.push_back(*gdoc);
    }

    const auto saas_matches = eng.matchSaas(norm_urls);
    for (const auto& [url_str, expected_pid] : saas_urls) {
        bool found = false;
        for (const auto& m : saas_matches) {
            if (m.provider_id == expected_pid && m.url == url_str) {
                found = true;
                break;
            }
        }
        CHECK(found);
    }
    for (const auto& m : saas_matches) {
        CHECK(m.url.find("compute-1.amazonaws.com") == std::string::npos);
        CHECK(m.url.find("/document/d/12345") == std::string::npos);
    }

    // 4. SparkPost X-MSFBL base64 JSON customer_id decoding (with whitespace & subaccount_id)
    {
        auto b64 = [](std::string_view s) {
            return spamsheriff::core::base64Encode(std::span<const uint8_t>(
                reinterpret_cast<const uint8_t*>(s.data()), s.size()));
        };
        const std::string sp_json = R"({"r":"victim@corp.example","customer_id":"8845","subaccount_id":"0"})";
        const std::string sp_b64 = b64(sp_json);
        const std::string sp_folded =
            sp_b64.substr(0, 12U) + "\r\n " + sp_b64.substr(12U);
        const std::string sp_raw =
            "X-MSFBL: opaque-prefix|" + sp_folded + "\r\n"
            "From: sender@mail.example\r\n\r\nhi\r\n";
        const auto parsed_sp = mp.parse(sp_raw, opts);
        bool saw_sp = false;
        for (const auto& m : parsed_sp.esp_matches) {
            if (m.provider_id == "sparkpost") {
                saw_sp = true;
                CHECK(m.tenant_id == "8845");
                CHECK(m.abuse_email == "abuse@sparkpost.com");
            }
        }
        CHECK(saw_sp);

        // Non-zero subaccount_id and numeric JSON fields
        const std::string sp_sub_json = R"({"customer_id":8845,"subaccount_id":42})";
        std::string sp_sub_b64 = b64(sp_sub_json);
        while (!sp_sub_b64.empty() && sp_sub_b64.back() == '=') {
            sp_sub_b64.pop_back(); // test unpadded tolerance
        }
        const std::string sp_sub_raw =
            "X-MSFBL: sig|" + sp_sub_b64 + "\r\n"
            "From: sender@mail.example\r\n\r\nhi\r\n";
        const auto parsed_sp_sub = mp.parse(sp_sub_raw, opts);
        bool saw_sp_sub = false;
        for (const auto& m : parsed_sp_sub.esp_matches) {
            if (m.provider_id == "sparkpost") {
                saw_sp_sub = true;
                CHECK(m.tenant_id == "8845/sub:42");
            }
        }
        CHECK(saw_sp_sub);
    }

    // 5. Adobe Marketo: X-Binding + X-MarketoID matches 'marketo' and NEVER 'sparkpost'
    {
        const std::string mkt_raw =
            "X-Binding: 987654\r\n"
            "X-MarketoID: 123-ABC-456:7890:12345\r\n"
            "From: promo@brand.example\r\n\r\nhi\r\n";
        const auto parsed_mkt = mp.parse(mkt_raw, opts);
        bool saw_marketo = false;
        bool saw_sparkpost = false;
        for (const auto& m : parsed_mkt.esp_matches) {
            if (m.provider_id == "marketo") {
                saw_marketo = true;
                CHECK(m.tenant_id == "123-ABC-456");
                CHECK(m.abuse_email == "abuse@marketo.com");
            } else if (m.provider_id == "sparkpost") {
                saw_sparkpost = true;
            }
        }
        CHECK(saw_marketo);
        CHECK(!saw_sparkpost);
    }

    // 6. Alibaba DirectMail DKIM / Return-Path matching
    {
        const std::string ali_raw =
            "Return-Path: <bounce@dm.aliyun.com>\r\n"
            "DKIM-Signature: v=1; a=rsa-sha256; d=dm-fbl.aliyuncs.com; s=s1; bh=abc=; b=xyz=\r\n"
            "Feedback-ID: 100:200:300:ali-tenant-77\r\n"
            "From: sender@campaign.example\r\n\r\nhi\r\n";
        const auto parsed_ali = mp.parse(ali_raw, opts);
        bool saw_ali = false;
        for (const auto& m : parsed_ali.esp_matches) {
            if (m.provider_id == "alibaba_directmail") {
                saw_ali = true;
                CHECK(m.abuse_email == "abuse@alibaba-inc.com");
                CHECK(m.tenant_id == "ali-tenant-77");
            }
        }
        CHECK(saw_ali);

        const std::string ali_dkim_only =
            "DKIM-Signature: v=1; a=rsa-sha256; d=dm-fbl.aliyuncs.com; s=s1; bh=abc=; b=xyz=\r\n"
            "From: sender@campaign.example\r\n\r\nhi\r\n";
        const auto parsed_ali_dkim = mp.parse(ali_dkim_only, opts);
        bool saw_ali_dkim = false;
        for (const auto& m : parsed_ali_dkim.esp_matches) {
            if (m.provider_id == "alibaba_directmail") {
                saw_ali_dkim = true;
                CHECK(m.abuse_email == "abuse@alibaba-inc.com");
            }
        }
        CHECK(saw_ali_dkim);
    }
}

void testCorpusHardeningParser(
    const spamsheriff::core::PslLookup& psl,
    const spamsheriff::parser::UrlExtractor& ext,
    const spamsheriff::parser::EspRuleEngine& eng) {
    using namespace spamsheriff::parser;

    MimeParser mp;
    ParseOptions opts;
    opts.psl = &psl;
    opts.url_extractor = &ext;
    opts.esp_engine = &eng;

    // 1. RFC 2047 Big5 charset decoding (valid UTF-8 output, zero replacement chars)
    {
        // Big5 bytes 0xA4 0xA4 0xA4 0xE5 == UTF-8 "中文" (\xE4\xB8\xAD\xE6\x96\x87)
        const std::string big5_bytes = std::string("Promo ") + "\xA4\xA4\xA4\xE5" + " Offer";
        const std::string b64 = spamsheriff::core::base64Encode(std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(big5_bytes.data()), big5_bytes.size()));
        const std::string raw =
            "From: deals@charset.example\r\n"
            "Subject: =?big5?B?" + b64 + "?=\r\n"
            "\r\nBody\r\n";
        const auto parsed = mp.parse(raw, opts);
        CHECK(parsed.subject_utf8 == std::string("Promo \xE4\xB8\xAD\xE6\x96\x87 Offer"));
        CHECK(parsed.subject_utf8.find("\xEF\xBF\xBD") == std::string::npos);
    }

    // 2. HTML href unbalanced trailing ']' stripping (while preserving IPv6 brackets)
    {
        UrlExtractOptions uopts;
        uopts.psl = &psl;
        UrlExtractOutput uout;
        ext.extractFromHtml(
            "<a href=\"https://promo.spam.example/tok123--]\">Go</a>"
            "<a href=\"http://[2001:db8::1]/v6path\">V6</a>",
            "text/html", uopts, uout);
        const auto* u1 = findUrlByHost(uout.urls, "promo.spam.example");
        CHECK(u1 != nullptr && u1->canonical_url == "https://promo.spam.example/tok123--");
        const auto* u2 = findUrlByHost(uout.urls, "2001:db8::1");
        CHECK(u2 != nullptr && u2->canonical_url == "http://[2001:db8::1]/v6path");
    }

    // 3. Blank X-Source-* headers do NOT trigger compromised-host markers; non-empty still do
    {
        const std::string blank_xsrc =
            "From: support@selfhost.example\r\n"
            "X-Source: \r\n"
            "X-Source-Args:   \r\n"
            "X-Source-Dir: \r\n"
            "\r\nHi\r\n";
        const auto p_blank = mp.parse(blank_xsrc, opts);
        for (const auto& m : p_blank.esp_matches) {
            CHECK(m.provider_id != "exim_source_args" && m.provider_id != "exim_source_dir");
        }

        const std::string real_xsrc =
            "From: support@victim.example\r\n"
            "X-Source-Args: /usr/bin/php /srv/victim/public_html/wp-cron.php\r\n"
            "\r\nHi\r\n";
        const auto p_real = mp.parse(real_xsrc, opts);
        bool saw_exim = false;
        for (const auto& m : p_real.esp_matches) {
            if (m.provider_id == "exim_source_args" && m.is_compromised_host) {
                saw_exim = true;
            }
        }
        CHECK(saw_exim);
    }

    // 4. M365 shared consumer GUID maps to offending @outlook.com From: address & abuse@outlook.com
    {
        const std::string consumer_raw =
            "From: Scammer <consumer.sender@outlook.com>\r\n"
            "X-MS-Exchange-CrossTenant-Id: 84df9e7f-e9f6-40af-b435-aaaaaaaaaaaa\r\n"
            "\r\nHi\r\n";
        const auto p_cons = mp.parse(consumer_raw, opts);
        bool saw_cons_acct = false;
        for (const auto& m : p_cons.esp_matches) {
            if (m.provider_id == "m365" &&
                m.tenant_id == "consumer.sender@outlook.com" &&
                m.provider_name == "Microsoft Outlook Consumer" &&
                m.abuse_email == "abuse@outlook.com") {
                saw_cons_acct = true;
            }
        }
        CHECK(saw_cons_acct);
    }

    // 4b. Gmail image/signature proxy URLs on ci*.googleusercontent.com do NOT trigger google_usercontent SaaS,
    //     while genuine googleusercontent.com hosted payloads still match.
    {
        std::vector<spamsheriff::core::ExtractedUrl> proxy_urls;
        for (const char* u : {
                 "https://ci3.googleusercontent.com/mail-sig/AIorK4zExampleSig",
                 "https://ci5.googleusercontent.com/proxy/abc123#https://example.org/logo.png",
                 "https://ci4.googleusercontent.com/meips/ADKq_NExample=s0-d-e1-ft",
                 "https://doc-00.googleusercontent.com/download/evil-payload.html"}) {
            if (auto nu = ext.normalizeUrl(u, "text/html", {}, &psl)) {
                proxy_urls.push_back(*nu);
            }
        }
        const auto matches = eng.matchSaas(proxy_urls);
        CHECK(matches.size() == 1U);
        if (!matches.empty()) {
            CHECK(matches[0].provider_id == "google_usercontent");
            CHECK(matches[0].url.find("doc-00.googleusercontent.com") != std::string::npos);
        }
    }

    // 5. Scam drop-box extraction works across shared freemail inbox (Delivered-To: @gmail.com),
    //    even with compute_hashes=false, while excluding recipient/From/unsubscribe/retina assets
    {
        const std::string scam_raw =
            "Delivered-To: victim.inbox@gmail.com\r\n"
            "From: Lottery <sender.scam@outlook.com>\r\n"
            "To: victim.inbox@gmail.com\r\n"
            "Subject: Claim Prize\r\n"
            "Content-Type: text/html; charset=utf-8\r\n\r\n"
            "<p>Contact <a href=\"mailto:Email%3Ascam.collector@gmail.com\">Email:scam.collector@gmail.com</a></p>"
            "<img src=\"https://cdn.spam.example/logo@2x.png\">"
            "<p>Sent to victim.inbox@gmail.com. Unsubscribe: unsubscribe@spam.example</p>\r\n";
        ParseOptions no_hash_opts = opts;
        no_hash_opts.compute_hashes = false;
        const auto p_scam = mp.parse(scam_raw, no_hash_opts);
        CHECK(std::find(p_scam.dropbox_emails.begin(), p_scam.dropbox_emails.end(),
                        "scam.collector@gmail.com") != p_scam.dropbox_emails.end());
        CHECK(std::find(p_scam.dropbox_emails.begin(), p_scam.dropbox_emails.end(),
                        "victim.inbox@gmail.com") == p_scam.dropbox_emails.end());
        CHECK(std::find(p_scam.dropbox_emails.begin(), p_scam.dropbox_emails.end(),
                        "sender.scam@outlook.com") == p_scam.dropbox_emails.end());
        CHECK(std::find(p_scam.dropbox_emails.begin(), p_scam.dropbox_emails.end(),
                        "unsubscribe@spam.example") == p_scam.dropbox_emails.end());
        CHECK(std::find(p_scam.dropbox_emails.begin(), p_scam.dropbox_emails.end(),
                        "logo@2x.png") == p_scam.dropbox_emails.end());

        // Non-freemail corporate recipient domain still excludes colleague addresses on same domain
        const std::string corp_raw =
            "Delivered-To: alice@corp-victim.example\r\n"
            "From: spam@evil.example\r\n"
            "To: alice@corp-victim.example\r\n\r\n"
            "Cc colleague bob@corp-victim.example or claim.desk@proton.me\r\n";
        const auto p_corp = mp.parse(corp_raw, opts);
        CHECK(std::find(p_corp.dropbox_emails.begin(), p_corp.dropbox_emails.end(),
                        "claim.desk@proton.me") != p_corp.dropbox_emails.end());
        CHECK(std::find(p_corp.dropbox_emails.begin(), p_corp.dropbox_emails.end(),
                        "bob@corp-victim.example") == p_corp.dropbox_emails.end());
    }
}

void testCampaignClusterer() {
    using namespace spamsheriff::parser;

    // 1. 64-bit Charikar SimHash & 4x16-bit LSH band Pigeonhole guarantee
    const std::string common_body =
        "Dear customer your banking account has been temporarily suspended due to unusual login activity "
        "detected from an unrecognized device in another region please verify your identity immediately "
        "using our secure online verification portal before your outgoing wire transfers and card privileges "
        "are permanently restricted our automated fraud monitoring system requires confirmation within twenty four "
        "hours to avoid mandatory manual compliance review and temporary closure of your savings and checking "
        "accounts please have your billing address telephone number and security confirmation questions ready "
        "before clicking the verification button below thank you for your prompt attention to this urgent matter "
        "customer security operations department global retail banking services division headquarters reference ";
    const std::string body_a = common_body + "case alpha";
    const std::string body_b = common_body + "case beta";
    const std::string body_unrelated =
        "Weekly gardening newsletter featuring heirloom tomato varieties organic compost schedules "
        "spring pruning instructions for apple orchards and greenhouse humidity tips for backyard growers "
        "mulching techniques for perennial flower beds drip irrigation timers and seasonal soil testing";

    const uint64_t sh_a = computeSimHash64(body_a);
    const uint64_t sh_b = computeSimHash64(body_b);
    const uint64_t sh_u = computeSimHash64(body_unrelated);
    CHECK(sh_a != 0ULL && sh_b != 0ULL && sh_u != 0ULL);
    CHECK(hammingDistance64(sh_a, computeSimHash64("<p>" + body_a + "</p>")) == 0U);
    CHECK(hammingDistance64(sh_a, sh_b) < hammingDistance64(sh_a, sh_u));
    CHECK(hammingDistance64(sh_a, sh_u) > 8U);

    // Verify 4x16-bit LSH Pigeonhole Principle for worst-case 3-bit flip across 3 distinct bands
    const uint64_t sh_3bit = sh_a ^ 0x0000000100010001ULL;
    CHECK(hammingDistance64(sh_a, sh_3bit) == 3U);
    const auto bands_a = simHashBands(sh_a);
    const auto bands_3 = simHashBands(sh_3bit);
    bool shared_band = false;
    for (std::size_t i = 0; i < 4U; ++i) {
        if (bands_a[i] == bands_3[i]) {
            shared_band = true;
        }
    }
    CHECK(shared_band);

    // 2. HTML DOM tag-skeleton hash: identical layout -> identical hash; plain text -> 0
    const uint64_t dom1 = computeDomHash64(
        "<html><body><table><tr><td><a href=\"https://a.example/1\">Click A</a></td></tr></table></body></html>");
    const uint64_t dom2 = computeDomHash64(
        "<html><body><table class=\"x\"><tr><td><a href=\"https://b.example/2\">Click B</a></td></tr></table></body></html>");
    const uint64_t dom3 = computeDomHash64(
        "<html><body><div id=\"wrap\"><form><input /><button>Go</button></form></div></body></html>");
    CHECK(dom1 != 0ULL);
    CHECK(dom1 == dom2);
    CHECK(dom1 != dom3);
    CHECK(computeDomHash64("Just plain text without HTML tags") == 0ULL);

    // 3. Union-Find strong-key merge + canonical_cluster_id merge forwarding
    {
        CampaignClusterer clusterer;

        ClusterInput m1;
        m1.message_key = "msg-1";
        m1.timestamp_utc = 1000;
        m1.verified_dkim_domains = {"evil-dkim.example"};
        const auto r1 = clusterer.addMessage(m1);
        CHECK(r1.created_new);

        ClusterInput m2;
        m2.message_key = "msg-2";
        m2.timestamp_utc = 2000;
        m2.landing_etld_plus_one = {"evil-landing.example"};
        const auto r2 = clusterer.addMessage(m2);
        CHECK(r2.created_new);
        CHECK(r1.canonical_cluster_id != r2.canonical_cluster_id);

        // Message 3 bridges cluster 1 and cluster 2 via BOTH strong keys
        ClusterInput m3;
        m3.message_key = "msg-3";
        m3.timestamp_utc = 3000;
        m3.verified_dkim_domains = {"evil-dkim.example"};
        m3.landing_etld_plus_one = {"evil-landing.example"};
        const auto r3 = clusterer.addMessage(m3);
        CHECK(!r3.created_new);
        CHECK(r3.merged_from_ids.size() == 1U);
        CHECK(r3.canonical_cluster_id == r1.canonical_cluster_id);

        // Forwarding pointer resolves old cluster 2 -> canonical cluster 1
        CHECK(clusterer.resolveCanonicalClusterId(r2.cluster_id) == r1.canonical_cluster_id);
        const auto s2 = clusterer.getSummary(r2.cluster_id);
        CHECK(s2.has_value() && s2->canonical_cluster_id == r1.canonical_cluster_id);

        const auto canon_list = clusterer.listCanonicalClusters();
        CHECK(canon_list.size() == 1U);
        CHECK(canon_list[0].msg_count == 3);
    }

    // 4. Corroborated weak keys (SimHash + DOM merge; single weak key alone does NOT merge)
    {
        CampaignClusterer clusterer;

        ClusterInput w1;
        w1.message_key = "poly-1";
        w1.simhash64 = sh_a;
        w1.dom_hash64 = dom1;
        const auto rw1 = clusterer.addMessage(w1);

        // Same SimHash within Hamming <= 3 (3-bit flip across 3 LSH bands) AND same DOM skeleton -> MUST merge!
        ClusterInput w2;
        w2.message_key = "poly-2";
        w2.simhash64 = sh_3bit;
        w2.dom_hash64 = dom2;
        const auto rw2 = clusterer.addMessage(w2);
        CHECK(rw2.canonical_cluster_id == rw1.canonical_cluster_id);

        // Only SimHash (no DOM, no NS, no strong key) -> NOT corroborated -> MUST NOT merge!
        ClusterInput w3;
        w3.message_key = "simhash-only";
        w3.simhash64 = sh_3bit;
        w3.dom_hash64 = 0ULL;
        const auto rw3 = clusterer.addMessage(w3);
        CHECK(rw3.canonical_cluster_id != rw1.canonical_cluster_id);

        // Only DOM match with completely different text -> NOT corroborated -> MUST NOT merge!
        ClusterInput w4;
        w4.message_key = "dom-only";
        w4.simhash64 = sh_u;
        w4.dom_hash64 = dom1;
        const auto rw4 = clusterer.addMessage(w4);
        CHECK(rw4.canonical_cluster_id != rw1.canonical_cluster_id);
    }

    // A single corroborated weak match must not tie the votes of a persisted campaign.
    {
        CampaignClusterer clusterer;
        spamsheriff::core::CampaignSummary saved;
        saved.cluster_id = "persisted";
        saved.msg_count = 1000;
        saved.simhash64 = sh_a | 1ULL;
        saved.dom_hash64 = dom1;
        clusterer.loadExistingCluster(saved);

        ClusterInput newcomer;
        newcomer.message_key = "weak-newcomer";
        newcomer.simhash64 = saved.simhash64 ^ 1ULL;
        newcomer.dom_hash64 = dom2;
        const auto result = clusterer.addMessage(newcomer);
        CHECK(!result.created_new && result.canonical_cluster_id == saved.cluster_id);
        const auto updated = clusterer.getSummary(saved.cluster_id);
        CHECK(updated && updated->msg_count == saved.msg_count + 1);
        CHECK(updated && updated->simhash64 == saved.simhash64);
    }

    // 5. Anti-poisoning: NEVER merge solely on shared SendGrid, Cloudflare, shorteners, or raw /24!
    {
        CampaignClusterer clusterer;

        ClusterInput p1;
        p1.message_key = "poison-1";
        p1.simhash64 = sh_a;
        p1.esp_provider_id = "sendgrid";
        p1.esp_tenant_keys = {"sendgrid"}; // bare provider without tenant ID -> rejected!
        p1.verified_dkim_domains = {"sendgrid.net"};
        p1.landing_etld_plus_one = {"pages.dev", "bit.ly", "cloudflare.com"};
        p1.ns_set_key = "ns1.cloudflare.com,ns2.cloudflare.com";
        p1.injection_ip_slash24 = "198.51.100.0/24";
        p1.origin_asn = 64512;
        const auto rp1 = clusterer.addMessage(p1);

        ClusterInput p2;
        p2.message_key = "poison-2";
        p2.simhash64 = sh_u;
        p2.esp_provider_id = "sendgrid";
        p2.esp_tenant_keys = {"sendgrid"};
        p2.verified_dkim_domains = {"sendgrid.net"};
        p2.landing_etld_plus_one = {"pages.dev", "bit.ly", "cloudflare.com"};
        p2.ns_set_key = "ns1.cloudflare.com,ns2.cloudflare.com";
        p2.injection_ip_slash24 = "198.51.100.0/24";
        p2.origin_asn = 64512;
        const auto rp2 = clusterer.addMessage(p2);

        CHECK(rp1.canonical_cluster_id != rp2.canonical_cluster_id);

        // Multi-/24 snowshoe ASN summary tracked without falsely merging unrelated clusters
        ClusterInput p3;
        p3.message_key = "snowshoe-3";
        p3.injection_ip_slash24 = "198.51.101.0/24";
        p3.origin_asn = 64512;
        (void)clusterer.addMessage(p3);

        const auto snowshoe = clusterer.asnSnowshoeSummary();
        CHECK(snowshoe.size() == 1U);
        if (snowshoe.size() == 1U) {
            CHECK(snowshoe[0].asn == 64512U);
            CHECK(snowshoe[0].distinct_slash24_count == 2U);
        }
    }
}

void testStatistics() {
    using namespace spamsheriff;
    auto parse = [](std::string headers) { return parser::MimeParser{}.parse(headers + "\r\n\r\n"); };
    auto addresses = parser::statisticsMailboxes(parse(
        "Delivered-To: Inbox@Example.test\r\nDelivered-To: forwarder@example.test\r\n"
        "Envelope-To: alias+shop@example.test\r\nTo: Somebody <decoy@example.test>\r\n"
        "From: \"Offers, Daily\" <MAIL@EXAMPLE.TEST>"));
    CHECK(addresses.recipient == "alias+shop@example.test");
    CHECK(addresses.delivered_to == "inbox@example.test");
    CHECK(!addresses.inferred_recipient);
    CHECK(addresses.sender == "mail@example.test");

    const auto many = parse("To: A <a@example.test>, B <b@example.test>\r\n"
                            "From: a@example.test\r\nFrom: b@example.test");
    CHECK(parser::statisticsMailboxes(many).recipient.empty());
    CHECK(parser::statisticsMailboxes(many).sender.empty());
    CHECK(parser::statisticsMailboxes(many, {"B@example.test"}).recipient == "b@example.test");
    CHECK(parser::statisticsMailboxes(many, {"a@example.test", "b@example.test"}).recipient.empty());
    CHECK(parser::statisticsMailboxes(parse("To: undisclosed-recipients:;")).recipient.empty());
    CHECK(parser::statisticsMailboxes(parse("To: a@example.test")).inferred_recipient);
    CHECK(parser::statisticsMailboxes(parse("To: wrong@example.test\r\nDelivered-To: right@example.test"))
            .recipient == "right@example.test");
    CHECK(parser::statisticsMailboxes(parse("X-Original-To: original@example.test\r\nEnvelope-To: alias@example.test"))
            .recipient == "original@example.test");

    using namespace stats;
    constexpr int64_t day = 86400;
    constexpr int64_t today = 20000 * day;
    Snapshot snapshot;
    snapshot.now = today + 12 * 3600;
    Mail a;
    a.timestamp = today + 60;
    a.recipient = "alias@example.test";
    a.delivered_to = "inbox@example.test";
    a.sender = "z@sender.test";
    a.reported = true;
    a.sending_ip = "192.0.2.4";
    a.linked_hosts = {"link.test", "link.test", "second.test"};
    snapshot.messages.push_back(a);
    a.timestamp = today - 6 * day;
    a.sender = "a@sender.test";
    a.reported = false;
    snapshot.messages.push_back(a);
    a.timestamp -= 1;
    snapshot.messages.push_back(a);
    snapshot.messages.emplace_back();
    snapshot.messages.emplace_back().timestamp = today + 200 * day;

    const auto week = summarize(snapshot, 7);
    CHECK(week.total == 2 && week.reported == 1 && week.different_mailbox == 2);
    CHECK(week.rows(Group::Recipients).size() == 1);
    CHECK(week.rows(Group::Mailboxes).front().label == "inbox@example.test");
    CHECK(week.rows(Group::Senders).front().label == "a@sender.test"); // stable tie
    CHECK(week.rows(Group::Domains).front().count == 2);
    CHECK(week.rows(Group::Sites).size() == 2 && week.rows(Group::Sites).front().count == 2);
    CHECK(week.rows(Group::SendingIps).front().last_seen == today + 60);
    CHECK(week.hourly[0] == 2);
    const auto sender = summarize(snapshot, 7, {Group::Senders, "a@sender.test"});
    CHECK(sender.total == 1 && sender.reported == 0);
    CHECK(summarize(snapshot, 0, {Group::Mailboxes, "inbox@example.test"}).total == 3);
    CHECK(summarize(snapshot, 0, {Group::Domains, "sender.test"}).total == 3);
    CHECK(summarize(snapshot, 0, {Group::Domains, "test"}).total == 0);
    CHECK(summarize(snapshot, 0, {Group::Sites, "link.test"}).total == 3);
    CHECK(summarize(snapshot, 0, {Group::SendingIps, "192.0.2.4"}).total == 3);
    CHECK(week.timeline.size() == 7 && week.timeline.front().count == 1 &&
          week.timeline[3].count == 0 && week.timeline.back().count == 1);
    const auto all = summarize(snapshot, 0);
    CHECK(all.total == 5 && all.undated == 2 && all.no_recipient == 2);
    CHECK(all.timeline.size() == 8);
    CHECK(percentage(29, 40) == "72.5%");
    CHECK(percentage(0, 0) == "0%");
    CHECK(summarize({}, 0).timeline.empty());

    snapshot.messages.assign(5051, a);
    snapshot.messages[0].timestamp = today - 5000 * day;
    const auto long_history = summarize(snapshot, 0);
    CHECK(long_history.total == 5051 && long_history.timeline.size() <= 31);
    CHECK(long_history.rows(Group::Sites).front().count == 5051);
    CHECK(long_history.timeline.back().count == 5050);
    CHECK(summarize(snapshot, 90).total == 5050);
}

} // namespace

int main() {
    spamsheriff::core::initProcessRuntime();

    const auto psl_path = spamsheriff::core::resolveAssetPath("public_suffix_list.dat");
    CHECK(psl_path.has_value());
    spamsheriff::core::PslLookup psl;
    std::string err;
    CHECK(psl_path.has_value() && psl.loadFromFile(*psl_path, &err));

    spamsheriff::parser::UrlExtractor url_ext;
    CHECK(url_ext.loadDefaultBenignDomains(&err));
    CHECK(url_ext.benignDomainCount() > 20U);

    spamsheriff::parser::EspRuleEngine esp_eng;
    CHECK(esp_eng.loadDefaults(&err));

    testStatistics();
    testIngestSplitter();
    testMimeParserAndHardCaps(psl, url_ext, esp_eng);
    testUrlDeobfuscator(psl, url_ext);
    testPdfLinksAndBombs(psl, url_ext);
    testEspAndSaasRules(psl, url_ext, esp_eng);
    testCorpusHardeningParser(psl, url_ext, esp_eng);
    testCampaignClusterer();

    if (g_failures > 0) {
        std::cerr << "test_parser_adversarial FAILED with " << g_failures << " failure(s).\n";
        return 1;
    }
    std::cout << "test_parser_adversarial PASSED.\n";
    return 0;
}
