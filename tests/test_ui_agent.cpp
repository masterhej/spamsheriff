#include "cli/cli_runner.h"
#include "cli/engine_facade.h"
#include "core/interfaces.h"
#include "core/types.h"
#include "dispatch/arf_builder.h"
#include "mocks/loopback_servers.h"
#include "mocks/mock_dns.h"
#include "ui/app_shell.h"
#include "ui/statistics_graphics.h"
#include "ui/inspector_tabs.h"
#include "ui/paste_drawer.h"
#include "ui/settings_dialog.h"
#include "ui/triage_view.h"

#include <nuski/agent/agent_bridge.h>
#include <nuski/agent/audits.h>
#include <nuski/core/event_loop.h>
#include <nuski/core/json.h>
#include <nuski/core/theme.h>
#include <nuski/gfx/draw_list.h>
#include <nuski/gfx/font.h>
#include <nuski/ui/a11y_observer.h>
#include <nuski/ui/ui_context.h>
#include <nuski/window/input.h>

#include "test_platform.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <future>
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace {

using namespace spamsheriff;
using nuski::core::JsonValue;

int g_failures = 0;

void checkImpl(bool cond, const char* expr, int line) {
    if (!cond) {
        std::cerr << "[FAIL] line " << line << ": " << expr << "\n";
        ++g_failures;
    }
}

#define CHECK(expr) checkImpl(static_cast<bool>(expr), #expr, __LINE__)

constexpr int64_t kTestBaseUtc = 1797595200LL; // 2026-12-18 12:00:00 UTC

struct TempDir {
    std::filesystem::path path;

    explicit TempDir(const std::string& tag) {
        static std::atomic<uint64_t> seq{0};
        path = std::filesystem::temp_directory_path() /
               ("spamsheriff_ui_agent_" + tag + "_" + std::to_string(test::currentPid()) + "_" +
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

void writeFile(const std::filesystem::path& p, std::string_view data) {
    std::error_code ec;
    std::filesystem::create_directories(p.parent_path(), ec);
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ofs.write(data.data(), static_cast<std::streamsize>(data.size()));
}

class MockWhodisClient final : public core::IWhodisClient {
public:
    uint64_t lookupRegistration(
        std::vector<std::string> targets,
        core::OpSecMode /*mode*/,
        core::WhodisBatchCallback cb) override {
        const uint64_t handle = ++next_handle_;
        std::vector<core::WhodisResult> results;
        results.reserve(targets.size());
        for (const auto& t : targets) {
            core::WhodisResult r;
            r.target = t;
            r.ok = true;
            r.source_protocol = "rdap";
            r.rir = "ARIN";
            r.cidr = "198.51.100.0/24";
            r.block_type = core::CidrBlockType::Assigned;
            r.asn = 64512U;
            r.org_name = "Origin ISP LLC";
            r.abuse_emails = {"abuse@origin-isp.example"};
            core::WhodisEntity ent;
            ent.handle = "ABUSE-ORIG";
            ent.name = "Origin ISP Abuse";
            ent.roles = {"abuse"};
            ent.emails = {"abuse@origin-isp.example"};
            r.entities.push_back(std::move(ent));
            r.fetched_at = kTestBaseUtc;
            results.push_back(std::move(r));
        }
        if (cb) {
            cb(std::move(results));
        }
        return handle;
    }

    uint64_t runOperation(
        std::string /*operation*/,
        std::vector<std::string> targets,
        core::OpSecMode mode,
        core::WhodisBatchCallback cb) override {
        return lookupRegistration(std::move(targets), mode, std::move(cb));
    }

    void cancelRun(uint64_t /*run_handle*/) override {}

    [[nodiscard]] bool isAvailable() const override { return true; }

private:
    std::atomic<uint64_t> next_handle_{0};
};

std::string buildSyntheticSpamEmail(int idx, std::string_view subject_suffix) {
    const std::string date_str = dispatch::formatRfc5322UtcDate(kTestBaseUtc + idx);
    std::string raw;
    raw += "Received: from mail.spamorigin.example ([198.51.100.42])\r\n";
    raw += "        by mx.mycorp.example with ESMTPS id QID" + std::to_string(1000 + idx) + "; " + date_str + "\r\n";
    raw += "From: promo" + std::to_string(idx) + "@spamorigin.example\r\n";
    raw += "To: victim@mycorp.example\r\n";
    raw += "Date: " + date_str + "\r\n";
    raw += "Message-ID: <msg-" + std::to_string(idx) + "@spamorigin.example>\r\n";
    raw += "Subject: Urgent Offer " + std::string(subject_suffix) + "\r\n";
    raw += "MIME-Version: 1.0\r\n";
    raw += "Content-Type: text/plain; charset=UTF-8\r\n";
    raw += "\r\n";
    raw += "Claim your reward at https://spamorigin.example/claim/" + std::to_string(idx) + "\r\n";
    return raw;
}

void pumpHeadless(nuski::HeadlessEventLoop& loop, int advance_ms = 50) {
    for (int i = 0; i < 16 && loop.runOnce(); ++i) {}
    if (advance_ms > 0) {
        loop.advance(nuski::Clock::Time(advance_ms));
    }
    for (int i = 0; i < 32 && loop.runOnce(); ++i) {}
}

void sendKey(
    nuski::ui::UiContext& ctx,
    nuski::ui::Widget& root,
    nuski::window::Key key,
    std::uint8_t mods = nuski::window::ModNone,
    std::string text = {}) {
    nuski::window::KeyEvent ev;
    ev.key = key;
    ev.pressed = true;
    ev.mods = mods;
    ev.text = std::move(text);
    (void)ctx.dispatch(root, nuski::window::InputEvent{ev});
}

void sendText(nuski::ui::UiContext& ctx, nuski::ui::Widget& root, std::string text) {
    (void)ctx.dispatch(root, nuski::window::InputEvent{nuski::window::TextInputEvent{std::move(text)}});
}

void clickWidget(nuski::ui::UiContext& ctx, nuski::ui::Widget& root, nuski::ui::Widget& target) {
    nuski::gfx::DrawList dl;
    ctx.RenderFrame(root, dl, 1280.f, 800.f);
    const auto b = target.clippedBounds;
    const float cx = b.x + b.width * 0.5f;
    const float cy = b.y + b.height * 0.5f;
    (void)ctx.dispatch(root, nuski::window::InputEvent{
        nuski::window::PointerButtonEvent{cx, cy, nuski::window::MouseButton::Left, true, nuski::window::ModNone, 1}});
    (void)ctx.dispatch(root, nuski::window::InputEvent{
        nuski::window::PointerButtonEvent{cx, cy, nuski::window::MouseButton::Left, false, nuski::window::ModNone, 1}});
}

void assertAuditsPass(
    ui::AppShell& shell,
    nuski::ui::UiContext& ctx,
    unsigned width,
    unsigned height,
    const char* label) {
    nuski::agent::AgentBridge bridge(shell, ctx, width, height, false);
    const bool settled = bridge.settle();
    if (!settled) {
        std::cerr << "[AUDIT FAIL] " << label << " @ " << width << "x" << height
                  << ": AgentBridge::settle() returned false (repeating timer or unstable layout)\n";
    }
    CHECK(settled);

    const auto report = bridge.audit();
    if (!report.passed) {
        for (const auto& v : report.violations) {
            std::cerr << "[AUDIT VIOLATION] " << label << " @ " << width << "x" << height
                      << " | audit=" << v.audit
                      << " | id=" << v.semanticId
                      << " | msg=" << v.message
                      << " | actual=" << v.actual
                      << " | required=" << v.required << "\n";
        }
    }
    CHECK(report.passed);
}

struct TestHarness {
    TempDir dir;
    test::MockDnsResolver dns;
    MockWhodisClient whodis;
    std::unique_ptr<cli::EngineFacade> engine;
    nuski::HeadlessEventLoop loop;
    std::unique_ptr<nuski::ui::UiContext> ctx;
    std::unique_ptr<ui::AppShell> shell;

    explicit TestHarness(const std::string& tag, const nuski::gfx::FontFace& font,
                         std::optional<dispatch::TlsClientConfig> smtp_tls_override = std::nullopt,
                         bool synthetic_freemail = false)
        : dir(tag) {
        dns.addMx("origin-isp.example", "mx.origin-isp.example");
        dns.addA("mx.origin-isp.example", "192.0.2.10");
        dns.addPtr("42.100.51.198.in-addr.arpa", "mail.spamorigin.example");
        dns.addA("mail.spamorigin.example", "198.51.100.42");
        dns.addTxt("spamorigin.example", "v=spf1 ip4:198.51.100.0/24 -all");
        dns.addA("spamorigin.example", "198.51.100.42");

        cli::EngineOptions opts;
        opts.data_dir = dir.path / "state";
        opts.auto_start_whodis = false;
        opts.enable_whodis_cli_fallback = false;
        opts.dns_override = &dns;
        opts.whodis_override = &whodis;
        opts.imap_tls_override = smtp_tls_override;
        opts.smtp_tls_override = std::move(smtp_tls_override);
        opts.evaluation_time_override = kTestBaseUtc + 60;

        engine = std::make_unique<cli::EngineFacade>(std::move(opts));
        std::string err;
        std::optional<test::ScopedEnvVar> data_override;
        if (synthetic_freemail) {
            writeFile(dir.path / "abuse_routing.json", R"({"freemail_domains":["mail.example"]})");
            data_override.emplace("SPAMSHERIFF_DATA_DIR", test::utf8PathToString(dir.path));
        }
        const bool ok = engine->initialize(&err);
        data_override.reset();
        if (!ok) {
            std::cerr << "Engine initialize failed: " << err << "\n";
        }
        CHECK(ok);

        core::MailhostRecord mh;
        mh.kind = core::MailhostKind::DirectIngress;
        mh.label = "Corp Direct MX";
        mh.trusted_domains = {"mx.mycorp.example"};
        CHECK(engine->addMailhost(mh).has_value());

        ctx = std::make_unique<nuski::ui::UiContext>(
            font, nuski::themeTokens(nuski::Theme::Midnight), &loop);
        shell = std::make_unique<ui::AppShell>(*engine, loop, *ctx);

        nuski::gfx::DrawList dl;
        ctx->RenderFrame(*shell, dl, 1280.f, 800.f);
    }

    ~TestHarness() {
        shell.reset();
        ctx.reset();
        if (engine) {
            engine->shutdown();
        }
    }
};

void testCliPaths() {
    const std::string name = "邮件 folder/é.eml";
    const auto path = test::stringToUtf8Path(name);
    const auto opts = cli::parseCliArgs({"bin/spamsheriff-cli.EXE", "--watch", "--watch-dir", name,
        "--data-dir", name, "--analyze", name, "--arf-out", name, "--smtp-ca-file", name,
        "--calibrate-mailhosts", name, name});
    CHECK(opts.ok() && opts.program_name == "spamsheriff-cli");
    CHECK(opts.watch_dir == path && opts.data_dir == path && opts.analyze_path == path);
    CHECK(opts.arf_out_dir == path && opts.smtp_ca_file == path && opts.calibrate_mailhosts_dir == path);
    CHECK(opts.positional_paths.size() == 1 && opts.positional_paths.front() == path);
    CHECK(!cli::parseCliArgs({"test", std::string("a\0b", 3)}).ok());
    CHECK(!cli::parseCliArgs({"test", "--data-dir", "\xFF"}).ok());
}

void testStatisticsDashboard(const nuski::gfx::FontFace& font) {
    TestHarness h("statistics", font);
    auto& shell = *h.shell;
    auto& db = h.engine->store();
    auto waitForStats = [&] {
        for (int i = 0; i < 500 && !shell.find("statistics/refresh")->states.enabled; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
            pumpHeadless(h.loop, 5);
        }
        CHECK(shell.find("statistics/refresh")->states.enabled);
    };
    CHECK(shell.actionRegistry().trigger("tools.statistics"));
    waitForStats();
    CHECK(shell.find("statistics/private")->states.checked);
    CHECK(!shell.find("statistics/export")->states.enabled);
    assertAuditsPass(shell, *h.ctx, 1024, 680, "statistics/empty");

    store::BlobStore blobs(db.dataDir() / "blobs");
    CHECK(blobs.init());
    for (int i = 0; i < 5; ++i) {
        std::string raw = "Delivered-To: final@inbox.example\r\nEnvelope-To: alias" + std::to_string(i % 2) +
            "@inbox.example\r\nFrom: sender" + std::to_string(i) + "@mail.example\r\n";
        if (i == 3) raw += "Content-Type: multipart/report; report-type=delivery-status; boundary=a\r\n";
        raw += "\r\nBody\r\n";
        const auto sha = blobs.put(raw);
        CHECK(sha);
        if (!sha) return;
        core::MessageRecord msg;
        msg.sha256 = msg.blob_sha256 = *sha;
        msg.arrived_at = kTestBaseUtc - i * 4 * 86400;
        msg.injection_ip = "198.51.100.5";
        msg.state = i == 4 ? core::MessageState::Ignored : core::MessageState::Analyzed;
        auto id = db.insertMessage(msg);
        CHECK(id);
        if (!id) return;
        if (i == 0) {
            for (const auto* contact : {"abuse@a.example", "abuse@b.example"}) {
                core::TargetRecord t;
                t.msg_id = *id;
                t.abuse_contact = contact;
                t.decision_state = core::DecisionState::Accepted;
                CHECK(db.insertTarget(t));
            }
        }
        core::ArtifactRecord link;
        link.kind = core::ArtifactKind::Url;
        link.canonical_value = "https://offers.example/one?tracking=secret";
        auto link2 = link;
        link2.canonical_value = "https://offers.example/two";
        CHECK(db.replaceArtifacts(*id, {link, link2}));
    }
    clickWidget(*h.ctx, shell, *shell.find("statistics/refresh"));
    waitForStats();
    CHECK(shell.find("statistics/export")->states.enabled);
    CHECK(shell.find("statistics/overview")->value == "3 messages, 2 recipients, 3 senders, 1 reported.");
    auto* table = dynamic_cast<nuski::ui::TableView*>(shell.find("statistics/table"));
    auto* groups = dynamic_cast<nuski::ui::SegmentedControl*>(shell.find("statistics/groups"));
    auto* range = dynamic_cast<nuski::ui::SegmentedControl*>(shell.find("statistics/period"));
    auto* search = dynamic_cast<nuski::ui::LineEdit*>(shell.find("statistics/search"));
    CHECK(table && groups && range && search);
    if (!table || !groups || !range || !search) return;
    CHECK(table->rowCount() == 2);
    table->selectRow(0);
    clickWidget(*h.ctx, shell, *shell.find("statistics/copy"));
    CHECK(h.ctx->paste() == "alias0@inbox.example");
    clickWidget(*h.ctx, shell, *shell.find("statistics/filter"));
    CHECK(shell.find("statistics/clear")->visible);
    CHECK(groups->currentIndex() == static_cast<std::size_t>(stats::Group::Senders));
    CHECK(table->rowCount() == 2);
    CHECK(shell.find("statistics/overview")->value.starts_with("2 messages"));
    assertAuditsPass(shell, *h.ctx, 1024U, 680U, "statistics/filter");
    clickWidget(*h.ctx, shell, *shell.find("statistics/clear"));
    CHECK(!shell.find("statistics/clear")->visible);
    CHECK(table->rowCount() == 3);
    search->setText("SENDER1");
    CHECK(table->rowCount() == 1);
    search->setText("missing");
    CHECK(table->rowCount() == 0);
    groups->select(static_cast<std::size_t>(stats::Group::Sites));
    CHECK(table->rowCount() == 1 && search->text().empty());
    table->selectRow(0);
    clickWidget(*h.ctx, shell, *shell.find("statistics/copy"));
    CHECK(h.ctx->paste() == "offers.example");
    range->select(1);
    CHECK(shell.find("statistics/overview")->value.starts_with("2 messages"));
    clickWidget(*h.ctx, shell, *shell.find("statistics/private"));
    CHECK(shell.find("statistics/status")->accessibleName.find("full email") != std::string::npos);
    assertAuditsPass(shell, *h.ctx, 1024U, 680U, "statistics/week");
    assertAuditsPass(shell, *h.ctx, 1280U, 800U, "statistics/wide");

    auto ready = std::make_shared<std::promise<stats::Snapshot>>();
    auto future = ready->get_future();
    CHECK(h.engine->requestStatistics({}, [ready](auto data) { ready->set_value(std::move(data)); }));
    if (future.wait_for(std::chrono::seconds(5)) != std::future_status::ready) { CHECK(false); return; }
    auto snapshot = future.get();
    CHECK(snapshot.ignored == 1 && snapshot.bounces == 1 && !snapshot.failed);
    CHECK(snapshot.messages.size() == 3);
    for (int i = 0; i < 80; ++i) {
        auto& item = snapshot.messages.emplace_back();
        item.sender = std::string(50, 'w') + std::to_string(i) + "@example.test";
        item.timestamp = kTestBaseUtc;
    }
    const auto report = stats::summarize(snapshot, 0);
    auto path = h.dir.path / "history.pdf";
    std::string error;
    CHECK(ui::statistics::savePdf(report, path, true, &error));
    std::ifstream input(path, std::ios::binary);
    const std::string bytes((std::istreambuf_iterator<char>(input)), {});
    CHECK(bytes.starts_with("%PDF-1.4"));
    CHECK(bytes.find("%%EOF") != std::string::npos && bytes.find("xref") != std::string::npos);
    CHECK(bytes.find("/Type /Page ") != bytes.rfind("/Type /Page "));
    CHECK(!ui::statistics::savePdf(report, path, false, &error)); // preserve the existing anonymous file
    spamsheriff::cases::Impact outcomes;
    outcomes.providers.resize(50);
    outcomes.providers.front().name = "example provider";
    CHECK(ui::statistics::saveOutcomes(outcomes, 0, h.dir.path / "outcomes.pdf"));
    CHECK(!ui::statistics::saveOutcomes(outcomes, 0, h.dir.path / "outcomes.pdf"));
    CHECK(!ui::statistics::savePdf({}, h.dir.path / "empty.pdf", true));
    CHECK(ui::statistics::savePdf(report, h.dir.path / "private.pdf", false));
    clickWidget(*h.ctx, shell, *shell.find("statistics/refresh"));
    shell.close(*h.ctx);
    h.ctx->flushDeferred();
    pumpHeadless(h.loop);
    CHECK(!shell.top());
}

void testReplyFolder(const nuski::gfx::FontFace& font) {
    auto cert = test::generateSelfSignedCert("mail.test.local", "DNS:mail.test.local,IP:127.0.0.1", 402);
    test::LoopbackImapConfig cfg;
    cfg.cert = cert;
    cfg.tls_mode = core::TlsMode::StartTls;
    test::LoopbackImapFolder folder;
    folder.uidvalidity = 88;
    folder.messages = {{1, 0, 0,
                        "From: desk@host.example\r\nMessage-ID: <123@host.example>\r\n"
                        "Subject: Ticket 8741\r\n\r\nYour message has been received."}};
    cfg.folders["Replies"] = folder;
    test::LoopbackImapServer server(cfg);
    dispatch::TlsClientConfig tls;
    tls.ca_pem = cert.cert_pem;
    tls.use_default_verify_paths = false;
    tls.verify_hostname = "mail.test.local";
    TestHarness h("reply_folder", font, tls);
    core::ProfileRecord account;
    account.kind = core::ProfileKind::Imap;
    account.host = "127.0.0.1";
    account.label = "Reply inbox";
    account.port = server.port();
    account.username = cfg.expected_username;
    account.tls_mode = cfg.tls_mode;
    auto id = h.engine->saveProfile(account, cfg.expected_password);
    CHECK(id);
    if (!id) return;
    h.shell->openMailbox();
    assertAuditsPass(*h.shell, *h.ctx, 1024, 680, "mailbox/profile");
    h.shell->close(*h.ctx);
    h.ctx->flushDeferred();
    for (int i = 0; i < 2; ++i) {
        auto finish = std::make_shared<std::promise<bool>>();
        auto result = finish->get_future();
        h.engine->syncMailbox(*id, "Replies", true, [finish](bool ok, std::string) { finish->set_value(ok); });
        CHECK(result.wait_for(std::chrono::seconds(10)) == std::future_status::ready && result.get());
        CHECK(h.engine->store().pendingReplies().size() == 1);
        CHECK(h.engine->listRowSummaries().empty());
        auto cursor = h.engine->store().getImapCursor(*id, "Replies");
        CHECK(cursor && cursor->last_uid == 1);
    }
    h.shell->openCases();
    auto* tabs = dynamic_cast<nuski::ui::SegmentedControl*>(h.shell->find("cases/tabs"));
    CHECK(tabs);
    if (tabs) tabs->select(2);
    assertAuditsPass(*h.shell, *h.ctx, 1024, 680, "cases/replies");
    CHECK(!h.shell->find("cases/apply")->states.enabled);
}

void testWorkspaceTools(const nuski::gfx::FontFace& font) {
    TestHarness h("workspace_tools", font);
    auto& shell = *h.shell;
    for (auto action : {"tools.cases", "tools.search", "tools.outcomes", "tools.mailbox", "tools.preferences",
                        "help.tutorial", "help.updates"}) {
        CHECK(shell.actionRegistry().trigger(action));
        CHECK(shell.top());
        assertAuditsPass(shell, *h.ctx, 1024, 680, action);
        if (shell.find("tour/a")) {
            for (auto name : {"tour/b", "tour/a", "tour/b"})
                clickWidget(*h.ctx, shell, *shell.find(name));
            CHECK(!shell.find("tour/a")->visible);
        }
        shell.close(*h.ctx);
        h.ctx->flushDeferred();
        CHECK(!shell.top());
    }
    CHECK(h.engine->listRowSummaries().empty());
}

void testAboutAndThemes(const nuski::gfx::FontFace& font) {
    TestHarness h("about_themes", font);
    auto& shell = *h.shell;
    CHECK(shell.find("shell/welcome")->visible && !shell.mainSplitter().visible);
    CHECK(!shell.find("toolbar/send_batch")->states.enabled);
    assertAuditsPass(shell, *h.ctx, 1024U, 680U, "welcome");
    auto& actions = shell.actionRegistry();
    CHECK(actions.trigger("help.about"));
    CHECK(shell.top() == shell.find("about"));
    CHECK(shell.find("about/version")->accessibleName == "Version " SPAMSHERIFF_VERSION);
    CHECK(shell.find("about/copyright")->accessibleName.find("Aleksandr Oreshkin") != std::string::npos);
    CHECK(shell.find("about/warranty")->accessibleName.find("assume all risk") != std::string::npos);
    CHECK(shell.find("about/warranty")->accessibleName.find("warranty") != std::string::npos);
    CHECK(shell.find("about/license")->accessibleName.find("AGPL-3.0-only") != std::string::npos);
    assertAuditsPass(shell, *h.ctx, 1024U, 680U, "about");
    clickWidget(*h.ctx, shell, *shell.find("about/copy"));
    CHECK(h.ctx->paste() == "https://cyberfracture.com/software/spamsheriff/");
    CHECK(shell.find("about/website")->accessibleName == h.ctx->paste());
    clickWidget(*h.ctx, shell, *shell.find("about/done"));
    h.ctx->flushDeferred();
    CHECK(!shell.top());

    CHECK(actions.trigger("tools.guide"));
    CHECK(shell.top() == shell.find("guide"));
    assertAuditsPass(shell, *h.ctx, 1024U, 680U, "reporting_guide");
    auto* search = dynamic_cast<nuski::ui::LineEdit*>(shell.find("guide/search"));
    auto* tabs = dynamic_cast<nuski::ui::SegmentedControl*>(shell.find("guide/tabs"));
    CHECK(search && tabs);
    if (search && tabs) {
        search->setText("WEBFLOW.IO");
        CHECK(shell.find("guide/provider")->accessibleName == "Webflow");
        clickWidget(*h.ctx, shell, *shell.find("guide/copy"));
        CHECK(h.ctx->paste() == "abuse@webflow.com");
        search->setText("Porkbun");
        CHECK(!shell.find("guide/copy")->visible && shell.find("guide/form")->visible);
        search->setText("nobody.example");
        CHECK(!shell.find("guide/form")->visible && !shell.find("guide/copy")->visible);
        tabs->select(1);
        search->setText("APWG");
        CHECK(shell.find("guide/provider")->accessibleName == "APWG");
        CHECK(shell.find("guide/status")->accessibleName.find("never") != std::string::npos);
        assertAuditsPass(shell, *h.ctx, 1024U, 680U, "guide/manual");
    }
    clickWidget(*h.ctx, shell, *shell.find("guide/done"));
    h.ctx->flushDeferred();
    CHECK(!shell.top());

    CHECK(actions.find("view.theme.midnight")->checked);
    sendKey(*h.ctx, shell, nuski::window::Key::T, nuski::window::ModCtrl);
    CHECK(actions.find("view.theme.daylight")->checked);
    std::size_t choices = 0;
    for (const auto& choice : actions.all()) {
        if (!choice.id.starts_with("view.theme.")) continue;
        ++choices;
        CHECK(actions.trigger(choice.id));
        CHECK(choice.checked);
        CHECK(std::ranges::count_if(actions.all(), [](const auto& item) {
            return item.id.starts_with("view.theme.") && item.checked;
        }) == 1);
    }
    CHECK(choices == 8);
    CHECK(actions.trigger("view.theme.sage"));
    CHECK(actions.trigger("view.theme.sage"));
    CHECK(actions.find("view.theme.sage")->checked);
    CHECK(h.ctx->theme.accent == nuski::themeTokens(nuski::Theme::Sage).accent);
    CHECK(shell.statusBar().segmentText("theme") == "Theme: Sage");
    CHECK(actions.trigger("help.about"));
    assertAuditsPass(shell, *h.ctx, 1280U, 800U, "about_light");
    sendKey(*h.ctx, shell, nuski::window::Key::Escape);
    h.ctx->flushDeferred();
    CHECK(!shell.top());

    auto reopen = [&] {
        h.shell.reset();
        h.ctx = std::make_unique<nuski::ui::UiContext>(font, nuski::themeTokens(), &h.loop);
        h.shell = std::make_unique<ui::AppShell>(*h.engine, h.loop, *h.ctx);
    };
    reopen();
    CHECK(h.shell->statusBar().segmentText("theme") == "Theme: Sage");
    CHECK(h.ctx->theme.window == nuski::themeTokens(nuski::Theme::Sage).window);
    writeFile(h.engine->store().dataDir() / "ui-theme", "unknown theme");
    reopen();
    CHECK(h.shell->actionRegistry().find("view.theme.midnight")->checked);
}

void testFileDropAndPasteIngest(const nuski::gfx::FontFace& font) {
    TestHarness h("drop_paste", font);
    CHECK(h.shell->accessibleName == "SpamSheriff Forensic Cockpit");

    // (a) Synthetic FileDropEvent ingests .eml file into QueueTableView
    const auto eml_path = h.dir.path / test::stringToUtf8Path("dropped 邮件.eml");
    writeFile(eml_path, buildSyntheticSpamEmail(1, "Dropped"));

    nuski::window::FileDropEvent drop;
    drop.x = 400.f;
    drop.y = 400.f;
    drop.paths = {"", std::string("bad\0name", 8), "\xFF"};
    CHECK(!h.shell->onFileDrop(drop, *h.ctx));
    drop.paths = {test::utf8PathToString(eml_path)};
    CHECK(h.ctx->dispatch(*h.shell, nuski::window::PlatformEvent{drop}));
    auto* state = h.shell->find("workflow/state");
    CHECK(state && state->accessibleName == "Analyzing");
    auto* progress = dynamic_cast<nuski::ui::ProgressBar*>(h.shell->find("workflow/progress"));
    CHECK(progress && progress->visible && progress->indeterminate());

    CHECK(h.engine->waitUntilIdle(std::chrono::seconds(10)));
    pumpHeadless(h.loop, 60);

    CHECK(h.shell->triageView().queueTable().rowCount() == 1U);
    CHECK(h.shell->triageView().queueTable().selectedMessageId().has_value());
    CHECK(!h.shell->find("shell/welcome")->visible && h.shell->mainSplitter().visible);
    CHECK(!progress->visible && !progress->indeterminate());
    CHECK(state->accessibleName == "Set up sending");
    CHECK(h.shell->toastHost().count() == 1U);
    CHECK(h.shell->toastHost().children().back()->accessibleName == "1 message added");
    h.shell->clearToasts();
    CHECK(h.shell->onFileDrop(drop, *h.ctx));
    CHECK(h.engine->waitUntilIdle(std::chrono::seconds(10)));
    pumpHeadless(h.loop, 60);
    CHECK(h.shell->triageView().queueTable().rowCount() == 1U);
    CHECK(h.shell->toastHost().count() == 1U);
    CHECK(h.shell->toastHost().children().back()->accessibleName == "Already in the queue");
    drop.paths = {test::utf8PathToString(h.dir.path / "missing.eml")};
    CHECK(h.shell->onFileDrop(drop, *h.ctx));
    pumpHeadless(h.loop, 60);
    CHECK(!progress->visible && h.shell->toastHost().children().back()->accessibleName == "No messages added");
    h.shell->clearToasts();

    auto& triage = h.shell->triageView();
    triage.setActiveFilter(std::string(ui::TriageView::kFilterFailed));
    CHECK(state->accessibleName == "No matches");
    clickWidget(*h.ctx, *h.shell, *h.shell->find("workflow/action"));
    CHECK(triage.activeFilter() == ui::TriageView::kFilterAll);
    triage.setActiveFilter(std::string(ui::TriageView::kFilterFailed));

    // (b) The platform paste shortcut opens PasteDrawer.
#ifdef __APPLE__
    constexpr auto modifier = nuski::window::ModSuper;
#else
    constexpr auto modifier = nuski::window::ModCtrl;
#endif
    sendKey(
        *h.ctx,
        *h.shell,
        nuski::window::Key::V,
        static_cast<std::uint8_t>(modifier | nuski::window::ModShift));

    auto* drawer_widget = h.shell->find("paste_drawer");
    CHECK(drawer_widget != nullptr);
    auto* drawer = dynamic_cast<ui::PasteDrawer*>(drawer_widget);
    CHECK(drawer != nullptr);

    if (drawer != nullptr) {
        CHECK(!drawer->ingestButton().states.enabled);
        drawer->editor().setText("   \n");
        CHECK(!drawer->ingestButton().states.enabled);
        drawer->editor().setText(buildSyntheticSpamEmail(2, "Pasted"));
        CHECK(drawer->ingestButton().states.enabled);
        clickWidget(*h.ctx, *h.shell, drawer->ingestButton());
        h.ctx->flushDeferred();
    }

    CHECK(h.shell->top() == nullptr);
    CHECK(h.engine->waitUntilIdle(std::chrono::seconds(10)));
    pumpHeadless(h.loop, 60);

    CHECK(h.shell->triageView().queueTable().rowCount() == 2U);
    CHECK(triage.activeFilter() == ui::TriageView::kFilterAll);
    CHECK(triage.queueTable().selectedSummary()->subject_utf8.find("Pasted") != std::string::npos);
}

void testForensicEditorReflow(const nuski::gfx::FontFace& font) {
    TestHarness h("editor_reflow", font);
    h.engine->ingestRawBytes(buildSyntheticSpamEmail(3, "Reflow"), core::IngestSource::Cli);
    CHECK(h.engine->waitUntilIdle(std::chrono::seconds(10)));
    pumpHeadless(h.loop);
    nuski::gfx::DrawList frame;
    std::string source = "Received:";
    for (int i = 0; i < 32; ++i) source += " from mail.example";

    const auto checkEditor = [&](std::string_view id, float narrow_width) {
        auto* edit = dynamic_cast<nuski::ui::TextEdit*>(h.shell->find(id));
        CHECK(edit != nullptr);
        if (!edit) return;
        CHECK(edit->monospace);
        CHECK(edit->wordWrap);
        edit->setText(source);
        // End moves to the first visual line boundary without inserting a newline.
        const auto firstLineEnd = [&](float width) {
            h.ctx->RenderFrame(*h.shell, frame, width, 720.f);
            h.ctx->focus(edit);
            edit->select(0, 0);
            sendKey(*h.ctx, *h.shell, nuski::window::Key::End);
            return edit->cursor();
        };
        const auto narrow = firstLineEnd(narrow_width);
        const auto wide = firstLineEnd(1280.f);
        CHECK(narrow > 0U);
        CHECK(wide > narrow);
        CHECK(wide < source.size());
        CHECK(firstLineEnd(narrow_width) == narrow);
        CHECK(edit->text() == source);
    };

    auto& inspector = h.shell->inspectorTabs();
    inspector.selectTab("targets");
    checkEditor("inspector/targets/arf_preview", 1024.f);
    inspector.selectTab("raw");
    checkEditor("inspector/raw/editor", 1024.f);
    inspector.selectTab("transcript");
    checkEditor("inspector/transcript/editor", 1024.f);

    auto* drawer = h.shell->openPasteDrawer();
    // The modal caps its preferred width at 720, so constrain it for the narrow pass.
    checkEditor("paste_drawer/editor", 560.f);
    if (drawer != nullptr) {
        drawer->reject();
        h.ctx->flushDeferred();
    }
}

void testCoalescing500And5000Rows(const nuski::gfx::FontFace& font) {
    TestHarness h("coalesce_perf", font);

    auto makeRows = [](std::size_t n) {
        std::vector<core::RowSummary> rows;
        rows.reserve(n);
        for (std::size_t i = 0; i < n; ++i) {
            core::RowSummary r;
            r.msg_id = static_cast<int64_t>(i + 1U);
            r.cluster_id = "camp-" + std::to_string(i % 25U);
            r.arrived_at = kTestBaseUtc + static_cast<int64_t>(i);
            r.subject_utf8 = "Bulk Campaign Message #" + std::to_string(i + 1U);
            r.from_domain = "sender" + std::to_string(i % 20U) + ".example";
            r.injection_ip = "198.51.100." + std::to_string((i % 200U) + 1U);
            r.origin_asn = 64512U;
            r.state = (i % 3U == 0U) ? core::MessageState::Approved : core::MessageState::Held;
            r.target_count = 2U;
            r.approved_count = (i % 3U == 0U) ? 1U : 0U;
            r.held_count = (i % 3U == 0U) ? 0U : 1U;
            r.has_dkim_pass = (i % 2U == 0U);
            r.has_spf_pass = true;
            rows.push_back(std::move(r));
        }
        return rows;
    };

    // 500-row progressive burst within 10 ms (< 33 ms coalesce interval)
    pumpHeadless(h.loop, 40);
    const uint64_t applied_before_500 = h.shell->appliedSnapshotCount();
    for (std::size_t count = 10; count <= 500; count += 10) {
        h.shell->enqueueRowSnapshot(makeRows(count));
        if (count % 100 == 0) {
            h.loop.advance(nuski::Clock::Time(2));
            (void)h.loop.runOnce();
        }
    }
    for (int i = 0; i < 8 && h.loop.runOnce(); ++i) {}
    const uint64_t burst_applies_500 = h.shell->appliedSnapshotCount() - applied_before_500;
    CHECK(burst_applies_500 <= 2U);

    pumpHeadless(h.loop, 40);
    CHECK(h.shell->triageView().queueTable().rowCount() == 500U);

    // 5,000-row progressive burst + RenderFrame p99 & delta apply measurement
    const uint64_t applied_before_5000 = h.shell->appliedSnapshotCount();
    for (std::size_t count = 500; count <= 5000; count += 500) {
        h.shell->enqueueRowSnapshot(makeRows(count));
        h.loop.advance(nuski::Clock::Time(1));
        (void)h.loop.runOnce();
    }
    const uint64_t burst_applies_5000 = h.shell->appliedSnapshotCount() - applied_before_5000;
    CHECK(burst_applies_5000 <= 2U);

    pumpHeadless(h.loop, 40);
    CHECK(h.shell->triageView().queueTable().rowCount() == 5000U);
    const double delta_apply_ms = h.shell->lastApplyDurationMs();

    // Measure RenderFrame p99 across 40 frames scrolling through the 5,000-row virtual table
    std::vector<double> frame_times_ms;
    frame_times_ms.reserve(40);
    nuski::gfx::DrawList dl;
    // Warm up glyph atlas / layout caches before measuring steady-state scroll frames.
    h.ctx->RenderFrame(*h.shell, dl, 1280.f, 800.f);
    for (int f = 0; f < 40; ++f) {
        h.shell->triageView().queueTable().scrollTo(0.f, static_cast<float>(f * 160));
        const auto t0 = std::chrono::steady_clock::now();
        h.ctx->RenderFrame(*h.shell, dl, 1280.f, 800.f);
        const auto t1 = std::chrono::steady_clock::now();
        frame_times_ms.push_back(std::chrono::duration<double, std::milli>(t1 - t0).count());
    }
    std::sort(frame_times_ms.begin(), frame_times_ms.end());
    const double p99_ms = frame_times_ms[static_cast<std::size_t>(frame_times_ms.size() * 99U / 100U)];

#if defined(NDEBUG) && !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_UNDEFINED__)
#ifdef _WIN32
    constexpr double kMaxP99FrameMs = 16.0;
#else
    constexpr double kMaxP99FrameMs = 8.0;
#endif
    if (p99_ms >= kMaxP99FrameMs || delta_apply_ms > 4.0) {
        std::cerr << "[PERF] 5000 rows, median frame " << frame_times_ms[frame_times_ms.size() / 2]
                  << " ms, p99 frame " << p99_ms << " ms, snapshot apply " << delta_apply_ms << " ms\n";
    }
    CHECK(p99_ms < kMaxP99FrameMs);
    CHECK(delta_apply_ms <= 4.0);
#else
    CHECK(p99_ms < 500.0);
    CHECK(delta_apply_ms < 200.0);
#endif
}

void testFocusScopedShortcutsUndoAndGlobals(const nuski::gfx::FontFace& font) {
    TestHarness h("shortcuts", font);

    h.engine->ingestRawBytes(buildSyntheticSpamEmail(10, "Shortcuts"), core::IngestSource::Cli);
    CHECK(h.engine->waitUntilIdle(std::chrono::seconds(10)));
    pumpHeadless(h.loop, 60);

    const auto msg_id = h.shell->triageView().queueTable().selectedMessageId();
    CHECK(msg_id.has_value());
    if (!msg_id.has_value()) {
        return;
    }

    const auto initial_targets = h.engine->listTargetsForMessage(*msg_id);
    CHECK(!initial_targets.empty());
    if (initial_targets.empty()) {
        return;
    }
    const auto initial_state = initial_targets.front().decision_state;

    const auto typeMessageShortcuts = [&] {
        sendKey(*h.ctx, *h.shell, nuski::window::Key::I, nuski::window::ModNone, "i");
        sendKey(*h.ctx, *h.shell, nuski::window::Key::W, nuski::window::ModNone, "w");
        sendKey(*h.ctx, *h.shell, nuski::window::Key::Delete);
        const auto msg = h.engine->store().getMessageById(*msg_id);
        CHECK(msg && msg->state != core::MessageState::Ignored);
        CHECK(h.engine->listWhitelist().empty());
        CHECK(!h.shell->isUndoBannerVisible());
    };

    // 1. Typing "ahs iw" inside PasteDrawer TextEdit MUST NOT fire triage shortcuts
    auto* drawer = h.shell->openPasteDrawer();
    CHECK(drawer != nullptr);
    if (drawer != nullptr) {
        nuski::gfx::DrawList dl;
        h.ctx->RenderFrame(*h.shell, dl, 1280.f, 800.f);
        CHECK(h.ctx->focused() == &drawer->editor());
        sendKey(*h.ctx, *h.shell, nuski::window::Key::A, nuski::window::ModNone, "a");
        sendKey(*h.ctx, *h.shell, nuski::window::Key::H, nuski::window::ModNone, "h");
        sendKey(*h.ctx, *h.shell, nuski::window::Key::S, nuski::window::ModNone, "s");
        sendKey(*h.ctx, *h.shell, nuski::window::Key::Space, nuski::window::ModNone, " ");
        typeMessageShortcuts();
        CHECK(drawer->editor().text() == "ahs iw");
        drawer->reject();
        h.ctx->flushDeferred();
    }
    CHECK(h.engine->listTargetsForMessage(*msg_id).front().decision_state == initial_state);
    CHECK(h.engine->listSuppressions().empty());

    // 2. Typing "ahs iw" inside SettingsDialog LineEdit MUST NOT fire triage shortcuts
    auto* dlg = h.shell->openSettingsDialog();
    CHECK(dlg != nullptr);
    if (dlg != nullptr) {
        nuski::gfx::DrawList dl;
        h.ctx->RenderFrame(*h.shell, dl, 1280.f, 800.f);
        h.ctx->focus(&dlg->profileLabelEdit());
        sendKey(*h.ctx, *h.shell, nuski::window::Key::A, nuski::window::ModNone, "a");
        sendKey(*h.ctx, *h.shell, nuski::window::Key::H, nuski::window::ModNone, "h");
        sendKey(*h.ctx, *h.shell, nuski::window::Key::S, nuski::window::ModNone, "s");
        sendKey(*h.ctx, *h.shell, nuski::window::Key::Space, nuski::window::ModNone, " ");
        typeMessageShortcuts();
        CHECK(dlg->profileLabelEdit().text() == "ahs iw");
        dlg->reject();
        h.ctx->flushDeferred();
    }
    CHECK(h.engine->listTargetsForMessage(*msg_id).front().decision_state == initial_state);
    CHECK(h.engine->listSuppressions().empty());

    // 3. Ctrl+K opens CommandPalette; typing "ahs iw" in filter MUST NOT fire triage shortcuts
    sendKey(*h.ctx, *h.shell, nuski::window::Key::K, nuski::window::ModCtrl);
    auto* palette = dynamic_cast<nuski::ui::CommandPalette*>(h.shell->find("command_palette"));
    CHECK(palette != nullptr);
    if (palette != nullptr) {
        nuski::gfx::DrawList dl;
        h.ctx->RenderFrame(*h.shell, dl, 1280.f, 800.f);
        sendKey(*h.ctx, *h.shell, nuski::window::Key::A, nuski::window::ModNone, "a");
        sendKey(*h.ctx, *h.shell, nuski::window::Key::H, nuski::window::ModNone, "h");
        sendKey(*h.ctx, *h.shell, nuski::window::Key::S, nuski::window::ModNone, "s");
        sendKey(*h.ctx, *h.shell, nuski::window::Key::Space, nuski::window::ModNone, " ");
        typeMessageShortcuts();
        CHECK(palette->filter().text() == "ahs iw");
        sendKey(*h.ctx, *h.shell, nuski::window::Key::Escape, nuski::window::ModNone);
        h.ctx->flushDeferred();
    }
    CHECK(h.shell->top() == nullptr);
    CHECK(h.engine->listTargetsForMessage(*msg_id).front().decision_state == initial_state);
    CHECK(h.engine->listSuppressions().empty());

    // 4. Focus QueueTableView: bare A, H, Space, S fire cleanly, and Undo reverses S
    nuski::gfx::DrawList dl;
    h.ctx->RenderFrame(*h.shell, dl, 1280.f, 800.f);
    h.ctx->focus(&h.shell->triageView().queueTable());
    CHECK(h.ctx->focused() == &h.shell->triageView().queueTable());

    sendKey(*h.ctx, *h.shell, nuski::window::Key::A);
    CHECK(h.engine->listTargetsForMessage(*msg_id).front().decision_state == core::DecisionState::Approved);

    sendKey(*h.ctx, *h.shell, nuski::window::Key::H);
    CHECK(h.engine->listTargetsForMessage(*msg_id).front().decision_state == core::DecisionState::ReviewHold);

    sendKey(*h.ctx, *h.shell, nuski::window::Key::Space);
    CHECK(h.engine->listTargetsForMessage(*msg_id).front().decision_state == core::DecisionState::Approved);

    sendKey(*h.ctx, *h.shell, nuski::window::Key::Space);
    CHECK(h.engine->listTargetsForMessage(*msg_id).front().decision_state == core::DecisionState::ReviewHold);

    sendKey(*h.ctx, *h.shell, nuski::window::Key::S);
    CHECK(!h.engine->listSuppressions().empty());
    CHECK(h.shell->isUndoBannerVisible());
    CHECK(h.shell->toastHost().count() >= 1U);

    // Click Undo Suppression button on the Undo banner (and verify suppression removed)
    auto* undo_btn = h.shell->find("shell/undo_banner/undo");
    CHECK(undo_btn != nullptr);
    if (undo_btn != nullptr) {
        clickWidget(*h.ctx, *h.shell, *undo_btn);
    }
    CHECK(h.engine->listSuppressions().empty());
    CHECK(!h.shell->isUndoBannerVisible());

    // 5. Ctrl+Enter invokes sendApprovedBatch
    h.shell->setDryRunDispatch(true);
    const uint64_t sends_before = h.shell->sendBatchInvocationCount();
    h.ctx->focus(nullptr);
    sendKey(*h.ctx, *h.shell, nuski::window::Key::Return, nuski::window::ModCtrl);
    CHECK(h.shell->sendBatchInvocationCount() == sends_before + 1U);
}

void testIgnoreAndDelete(const nuski::gfx::FontFace& font) {
    using core::DecisionState;
    using core::MessageState;
    using nuski::window::Key;
    TestHarness h("ignore_delete", font);
    auto& shell = *h.shell;
    auto& triage = shell.triageView();
    auto& table = triage.queueTable();
    auto& inspector = shell.inspectorTabs();
    auto& store = h.engine->store();
    auto& ignore = inspector.ignoreMessageButton();
    auto& del = inspector.deleteMessageButton();
    const auto checkEmpty = [&] {
        CHECK(table.visibleSummaries().empty());
        CHECK(!shell.selectedMessageId());
        CHECK(!ignore.states.enabled && !del.states.enabled && !inspector.whitelistMessageButton().states.enabled);
    };
    checkEmpty();
    for (const char* action : {"triage.ignore", "triage.whitelist", "triage.delete"}) {
        const auto* item = shell.actionRegistry().find(action);
        CHECK(item && item->key == Key::Unknown);
    }

    h.engine->ingestRawBytes(buildSyntheticSpamEmail(60, "Ignore"), core::IngestSource::Cli);
    CHECK(h.engine->waitUntilIdle(std::chrono::seconds(10)));
    pumpHeadless(h.loop);
    const auto target = inspector.selectedTarget();
    CHECK(target);
    if (!target) return;
    const auto id = target->msg_id;
    h.engine->approveTarget(target->id);
    shell.refreshNow();
    auto* report = shell.find("toolbar/send_batch");
    auto* undo = shell.find("shell/undo_banner/undo");
    CHECK(report && undo);
    if (!report || !undo) return;
    CHECK(report->accessibleName == "Report All (1)");
    clickWidget(*h.ctx, shell, ignore);
    CHECK(shell.isUndoBannerVisible());
    CHECK(table.cellText(0, 1) == "IGNORED / OK");
    CHECK(table.cellText(0, 5) == "IGNORED");
    CHECK(ignore.accessibleName == "Restore");
    CHECK(inspector.progressBadge().accessibleName == "IGNORED / OK");
    CHECK(!inspector.sendReportsButton().states.enabled && !inspector.retryFailedButton().visible);
    CHECK(report->accessibleName == "Report All");
    const auto ignored = store.getMessageById(id);
    CHECK(ignored && ignored->state == MessageState::Ignored);

    // Even protected or stale target counts must never override the message state.
    auto stale = h.engine->listRowSummaries();
    CHECK(stale.size() == 1U);
    if (stale.empty()) return;
    stale.front().approved_count = stale.front().failed_count = stale.front().held_count = 1;
    shell.enqueueRowSnapshot(std::move(stale));
    pumpHeadless(h.loop);
    const auto status = shell.statusBar().segmentText("queue");
    CHECK(status.find("Ignored: 1") != status.npos && status.find("Ready: 0") != status.npos);
    CHECK(status.find("Failed:") == status.npos && report->accessibleName == "Report All");
    for (auto filter : {triage.kFilterReady, triage.kFilterFailed, triage.kFilterHold}) {
        triage.setActiveFilter(std::string(filter));
        checkEmpty();
    }
    triage.setActiveFilter(std::string(triage.kFilterIgnored));
    CHECK(triage.activeFilterLabel() == "Ignored / OK");
    CHECK(table.selectedMessageId() == id && table.cellText(0, 1) == "IGNORED / OK");
    const auto& roots = triage.filterTree().roots();
    CHECK(std::any_of(roots.begin(), roots.end(), [](const auto& node) {
        return node.id == ui::TriageView::kFilterIgnored && node.detail == "1";
    }));
    clickWidget(*h.ctx, shell, *undo);
    checkEmpty();
    triage.setActiveFilter(std::string(triage.kFilterAll));
    CHECK(report->accessibleName == "Report All (1)" && !shell.isUndoBannerVisible());
    CHECK(ignore.accessibleName == "Ignore / OK" && inspector.sendReportsButton().states.enabled);

    CHECK(store.updateTargetDecision(target->id, DecisionState::Deferred));
    shell.refreshNow();
    CHECK(shell.resumeFailedButton().visible && inspector.retryFailedButton().visible);
    h.ctx->focus(&table);
    for (const auto key : {Key::Delete, Key::I, Key::W}) sendKey(*h.ctx, shell, key, nuski::window::ModShift);
    CHECK(table.selectedMessageId() == id && !shell.isUndoBannerVisible());
    sendKey(*h.ctx, shell, Key::I);
    CHECK(ignore.accessibleName == "Restore" && shell.isUndoBannerVisible());
    CHECK(!shell.resumeFailedButton().visible && !inspector.retryFailedButton().visible);
    sendKey(*h.ctx, shell, Key::Space);
    CHECK(table.cellText(0, 1) == "IGNORED / OK");
    sendKey(*h.ctx, shell, Key::I);
    CHECK(!shell.isUndoBannerVisible() && shell.resumeFailedButton().visible);
    CHECK(table.cellText(0, 1).starts_with("FAILED"));
    sendKey(*h.ctx, shell, Key::I);
    clickWidget(*h.ctx, shell, ignore);
    CHECK(!shell.isUndoBannerVisible() && inspector.retryFailedButton().visible);
    CHECK(table.cellText(0, 1).starts_with("FAILED"));

    for (int i : {61, 62}) {
        h.engine->ingestRawBytes(buildSyntheticSpamEmail(i, "Delete"), core::IngestSource::Cli);
    }
    CHECK(h.engine->waitUntilIdle(std::chrono::seconds(10)));
    pumpHeadless(h.loop);
    const auto rows = table.visibleSummaries();
    CHECK(rows.size() == 3U);
    if (rows.size() != 3U) return;
    table.selectMessageId(rows[1].msg_id);
    clickWidget(*h.ctx, shell, del);
    CHECK(!store.getMessageById(rows[1].msg_id));
    CHECK(table.visibleSummaries().size() == 2U && shell.selectedMessageId() == rows[2].msg_id);
    CHECK(shell.toastHost().count() > 0U);
    h.ctx->focus(&table);
    sendKey(*h.ctx, shell, Key::Delete);
    CHECK(!store.getMessageById(rows[2].msg_id));
    CHECK(table.visibleSummaries().size() == 1U && shell.selectedMessageId() == id);
    for (const auto state : {DecisionState::Queued, DecisionState::Sending}) {
        CHECK(store.updateTargetDecision(target->id, state));
        shell.clearToasts();
        sendKey(*h.ctx, shell, Key::Delete);
        CHECK(store.getMessageById(id) && shell.selectedMessageId() == id);
        CHECK(shell.toastHost().count() > 0U);
    }
    CHECK(store.updateTargetDecision(target->id, DecisionState::Deferred));
    sendKey(*h.ctx, shell, Key::Delete);
    pumpHeadless(h.loop);
    checkEmpty();
    CHECK(!store.getMessageById(id) && !shell.resumeFailedButton().visible);
    CHECK(shell.statusBar().segmentText("queue").starts_with("Msgs: 0"));
}

void testWhitelistActionsAndSettings(const nuski::gfx::FontFace& font) {
    using nuski::window::Key;
    TestHarness h("whitelist", font, std::nullopt, true);
    auto& shell = *h.shell;
    auto& table = shell.triageView().queueTable();
    auto& store = h.engine->store();
    const auto ingest = [&](int i, std::string sender) {
        auto raw = buildSyntheticSpamEmail(i, "Whitelist");
        const auto pos = raw.find("From: ") + 6U;
        raw.replace(pos, raw.find("\r\n", pos) - pos, sender);
        h.engine->ingestRawBytes(std::move(raw), core::IngestSource::Cli);
        CHECK(h.engine->waitUntilIdle(std::chrono::seconds(10)));
        pumpHeadless(h.loop);
    };
    ingest(70, "first@news.corp.example");
    ingest(71, "second@corp.example");
    ingest(72, "friend@mail.example");
    ingest(73, "other@mail.example");
    const auto rows = table.visibleSummaries();
    CHECK(rows.size() == 4U);
    if (rows.size() != 4U) return;
    const auto isIgnored = [&](std::size_t index) {
        const auto msg = store.getMessageById(rows[index].msg_id);
        return msg && msg->state == core::MessageState::Ignored;
    };
    table.selectMessageId(rows[0].msg_id);
    clickWidget(*h.ctx, shell, shell.inspectorTabs().whitelistMessageButton());
    auto entries = h.engine->listWhitelist();
    CHECK(entries.size() == 1U && entries.front().kind == "domain" && entries.front().entry == "corp.example");
    CHECK(shell.isUndoBannerVisible() && isIgnored(0) && isIgnored(1) && !isIgnored(2));
    auto* undo = shell.find("shell/undo_banner/undo");
    CHECK(undo);
    if (!undo) return;
    clickWidget(*h.ctx, shell, *undo);
    CHECK(!isIgnored(0) && !isIgnored(1) && h.engine->listWhitelist().empty());

    CHECK(store.addWhitelist("corp.example", "domain", "original", kTestBaseUtc));
    h.ctx->focus(&table);
    sendKey(*h.ctx, shell, Key::W);
    CHECK(isIgnored(0) && isIgnored(1));
    sendKey(*h.ctx, shell, Key::Z, nuski::window::ModCtrl);
    entries = h.engine->listWhitelist();
    CHECK(entries.size() == 1U && entries.front().reason == "original" && entries.front().created_at == kTestBaseUtc);
    CHECK(!isIgnored(0) && !isIgnored(1) && !shell.isUndoBannerVisible());
    CHECK(h.engine->removeWhitelist(" Corp.EXAMPLE. "));
    CHECK(h.engine->addWhitelist("xn--bcher-kva.example", "domain"));
    CHECK(h.engine->removeWhitelist("bücher.example."));
    CHECK(h.engine->listWhitelist().empty());

    table.selectMessageId(rows[2].msg_id);
    sendKey(*h.ctx, shell, Key::W);
    entries = h.engine->listWhitelist();
    CHECK(entries.size() == 1U && entries.front().entry == "friend@mail.example" && entries.front().kind == "address");
    CHECK(isIgnored(2) && !isIgnored(3));
    CHECK(shell.undoLastAction());
    CHECK(!isIgnored(2) && h.engine->listWhitelist().empty());

    auto* dlg = shell.openSettingsDialog("whitelist");
    CHECK(dlg && dlg->currentTabKey() == "whitelist");
    if (!dlg) return;
    auto* edit = dynamic_cast<nuski::ui::LineEdit*>(dlg->find("settings/whitelist/entry"));
    auto* add = dlg->find("settings/whitelist/add");
    auto* status = dlg->find("settings/whitelist/status");
    auto* summary = dlg->find("settings/whitelist/summary");
    CHECK(edit && add && status && summary && dlg->find("settings/whitelist/list"));
    if (!edit || !add || !status || !summary) return;
    edit->setText("mail.example");
    clickWidget(*h.ctx, shell, *add);
    CHECK(h.engine->listWhitelist().empty() && status->accessibleName.find("freemail") != std::string::npos);
    edit->setText("Corp.Example.");
    clickWidget(*h.ctx, shell, *add);
    edit->setText("friend@mail.example");
    clickWidget(*h.ctx, shell, *add);
    entries = h.engine->listWhitelist();
    CHECK(entries.size() == 2U && entries[0].kind == "domain" && entries[1].kind == "address");
    CHECK(summary->accessibleName.find("(2)") != std::string::npos);
    CHECK(dlg->find("settings/whitelist/remove_1"));
    for (const char* expected : {"corp.example", "friend@mail.example"}) {
        auto* label = dlg->find("settings/whitelist/label_0");
        CHECK(label && label->accessibleName.find(expected) != std::string::npos);
        auto* remove = dlg->find("settings/whitelist/remove_0");
        CHECK(remove);
        if (remove) clickWidget(*h.ctx, shell, *remove);
    }
    CHECK(h.engine->listWhitelist().empty() && !dlg->find("settings/whitelist/remove_0"));
    CHECK(summary->accessibleName.find("(0)") != std::string::npos);
    dlg->accept();
    h.ctx->flushDeferred();
}

void testInspectorTabsAndPortals(const nuski::gfx::FontFace& font) {
    TestHarness h("inspector", font);

    h.engine->ingestRawBytes(buildSyntheticSpamEmail(20, "Inspector"), core::IngestSource::Cli);
    CHECK(h.engine->waitUntilIdle(std::chrono::seconds(10)));
    pumpHeadless(h.loop, 60);

    auto& insp = h.shell->inspectorTabs();
    // Opens directly on Tab 0: Report ("targets") for 1-click SpamCop workflow!
    CHECK(insp.currentTabKey() == "targets");
    CHECK(insp.selectedTarget().has_value());
    CHECK(insp.approvedTargetCount() >= 1U);

    // Copy one field at a time, preserving edits to the complaint while switching fields.
    auto click = [&](const char* id) {
        auto* w = h.shell->find(id);
        CHECK(w != nullptr);
        if (w) clickWidget(*h.ctx, *h.shell, *w);
    };
    CHECK(insp.currentArfPreviewText().find("Report chain") == std::string::npos);
    click("inspector/targets/chain");
    CHECK(insp.currentArfPreviewText().find("[your role: Sending network]") != std::string::npos);
    click("inspector/targets/form_fields");
    CHECK(h.shell->top() && h.shell->top() == h.shell->find("form"));
    CHECK(!h.shell->find("form/open"));
    assertAuditsPass(*h.shell, *h.ctx, 1024U, 680U, "form/minimum");
    auto* editor = dynamic_cast<nuski::ui::TextEdit*>(h.shell->find("form/value"));
    CHECK(editor && !editor->readOnly);
    if (editor) editor->setText("Please investigate this email. I did not request it.");
    click("form/copy/chain");
    CHECK(h.ctx->paste().find("[your role: Sending network]") != std::string::npos);
    click("form/copy/mail_ip");
    CHECK(h.ctx->paste() == "198.51.100.42");
    CHECK(editor && editor->readOnly && editor->text() == h.ctx->paste());
    click("form/copy/url_0");
    CHECK(h.ctx->paste() == "https://spamorigin.example/claim/20");
    click("form/copy/description");
    CHECK(h.ctx->paste() == "Please investigate this email. I did not request it.");
    CHECK(editor && !editor->readOnly);
    CHECK(h.shell->find("form/status")->accessibleName == "Description copied.");
    click("form/done");
    h.ctx->flushDeferred();
    CHECK(!h.shell->top());

    click("inspector/targets/chain");
    CHECK(insp.currentArfPreviewText().find("Report chain") == std::string::npos);
    // Tab 1: Hops & Infra
    insp.selectTab("hops");
    CHECK(insp.currentTabKey() == "hops");
    CHECK(insp.hopsTree().visibleRowCount() >= 4U);

    // Back to Tab 0: Report + DKIM-Safe / Strict Privacy toggle + Copy Dossier + Checklist checkbox
    insp.selectTab("targets");
    CHECK(insp.currentTabKey() == "targets");
    CHECK(insp.selectedTarget().has_value());

    // Clicking the recipient CheckBox toggles between Approved (checked) and ReviewHold (unchecked)
    if (auto* cb = dynamic_cast<nuski::ui::CheckBox*>(h.shell->find("inspector/targets/check_0"))) {
        CHECK(cb->states.checked);
        clickWidget(*h.ctx, *h.shell, *cb);
        CHECK(insp.approvedTargetCount() == 0U);
        if (auto* cb2 = dynamic_cast<nuski::ui::CheckBox*>(h.shell->find("inspector/targets/check_0"))) {
            CHECK(!cb2->states.checked);
            clickWidget(*h.ctx, *h.shell, *cb2);
            CHECK(insp.approvedTargetCount() >= 1U);
        }
    }

    // The one-click path keeps ambiguous input available for correction.
    auto* clipboard = h.shell->find("toolbar/paste_clipboard");
    CHECK(clipboard && clipboard->accessibleName == "Paste Clipboard");
    if (!clipboard) return;
    for (const std::string text : {"", "https://mail.example/\nordinary text with a colon: in it"}) {
        h.ctx->copy(text);
        clickWidget(*h.ctx, *h.shell, *clipboard);
        auto* drawer = dynamic_cast<ui::PasteDrawer*>(h.shell->top());
        CHECK(drawer && drawer->editor().text() == text);
        if (!drawer) return;
        CHECK(h.shell->find("paste_drawer/ingest")->states.enabled == !text.empty());
        const auto& hint = h.shell->find("paste_drawer/status")->accessibleName;
        CHECK(hint.find(text.empty() ? "No clipboard text" : "Headers may be missing") != std::string::npos);
        drawer->reject();
        h.ctx->flushDeferred();
    }
    CHECK(h.shell->triageView().queueTable().rowCount() == 1U);
    h.ctx->copy("\xef\xbb\xbf" + buildSyntheticSpamEmail(21, "Clipboard OneClick"));
    clickWidget(*h.ctx, *h.shell, *clipboard);
    CHECK(h.shell->top() == nullptr);
    CHECK(h.engine->waitUntilIdle(std::chrono::seconds(10)));
    pumpHeadless(h.loop, 60);
    CHECK(h.shell->triageView().queueTable().rowCount() == 2U);
    CHECK(insp.currentTabKey() == "targets");

    // Clicking Send Reports without SMTP configured opens Settings directly to SMTP Profiles tab!
    h.shell->setDryRunDispatch(false);
    clickWidget(*h.ctx, *h.shell, insp.sendReportsButton());
    CHECK(h.shell->top() != nullptr);
    if (auto* dlg = dynamic_cast<ui::SettingsDialog*>(h.shell->top())) {
        dlg->reject();
        h.ctx->flushDeferred();
    }
    h.shell->clearToasts();

    // Re-select message #1 for portal & raw checks
    h.shell->triageView().queueTable().selectRow(0);
    pumpHeadless(h.loop, 20);

    insp.setMungeMode(core::MungeMode::StrictPrivacy);
    const std::string arf_strict = insp.currentArfPreviewText();
    CHECK(arf_strict.find("Feedback-Type:") != std::string::npos);

    insp.setMungeMode(core::MungeMode::DkimSafe);
    const std::string arf_dkim = insp.currentArfPreviewText();
    CHECK(arf_dkim.find("Feedback-Type:") != std::string::npos);

    auto* copy_btn = h.shell->find("inspector/targets/copy_dossier");
    CHECK(copy_btn != nullptr);
    if (copy_btn != nullptr) {
        clickWidget(*h.ctx, *h.shell, *copy_btn);
        CHECK(!h.ctx->paste().empty());
    }

    // Verify curated portal allowlist enforcement via spawn override
    std::vector<std::string> spawned_argv;
    insp.setCuratedPortalUrls({"https://abuse.curated.example/report"});
    insp.setPortalSpawnOverride([&spawned_argv](const std::vector<std::string>& argv) -> int {
        spawned_argv = argv;
        return 0;
    });
    auto* inline_form = h.shell->find("inspector/targets/open_form_0");
    CHECK(inline_form && !inline_form->visible);
    CHECK(spawned_argv.empty());

    // Inject a detail with curated portal URL to verify openCuratedPortal succeeds cleanly
    auto detail = h.engine->getMessageDetail(*h.shell->triageView().queueTable().selectedMessageId());
    CHECK(detail.has_value());
    if (detail.has_value() && !detail->targets.empty()) {
        detail->targets.front().abuse_contact = "https://abuse.curated.example/report";
        detail->targets.front().contact_kind = core::ContactKind::WebformDossier;
        insp.setMessageDetail(*detail);
        CHECK(inline_form && inline_form->visible && inline_form->states.enabled);
        click("inspector/targets/open_form_0");
        CHECK(spawned_argv.size() == 2U && spawned_argv.back() == "https://abuse.curated.example/report");
        CHECK(h.shell->find("form/open") && h.shell->find("form/open")->accessibleName == "Reopen form");
        click("form/done");
        h.ctx->flushDeferred();
        spawned_argv.clear();
        click("inspector/targets/form_fields");
        assertAuditsPass(*h.shell, *h.ctx, 1280U, 800U, "form/portal");
        CHECK(spawned_argv.empty());
        click("form/open");
        CHECK(spawned_argv.size() == 2 && spawned_argv.back() == "https://abuse.curated.example/report");
        click("form/done");
        h.ctx->flushDeferred();
    }

    // Tab 2: Campaign
    insp.selectTab("campaign");
    CHECK(insp.currentTabKey() == "campaign");

    // Tab 3: Raw
    insp.selectTab("raw");
    CHECK(insp.currentTabKey() == "raw");
    CHECK(insp.currentRawPreviewText().find("Subject: Urgent Offer Inspector") != std::string::npos);

    // Tab 4: Transcript
    insp.selectTab("transcript");
    CHECK(insp.currentTabKey() == "transcript");
    h.shell->enqueueTranscriptLine("S: 250 2.0.0 Ok queued as ABC123");
    pumpHeadless(h.loop, 50);
    CHECK(insp.currentTranscriptText().find("250 2.0.0 Ok queued as ABC123") != std::string::npos);
}

void testSettingsSecretIsolationAndCrud(const nuski::gfx::FontFace& font) {
    TestHarness h("settings_secret", font);

    nuski::ui::BufferedA11yObserver a11y;
    h.ctx->addAccessibilityObserver(&a11y);

    auto* dlg = h.shell->openSettingsDialog();
    CHECK(dlg != nullptr);
    if (dlg == nullptr) {
        h.ctx->removeAccessibilityObserver(&a11y);
        return;
    }

    nuski::gfx::DrawList dl;
    h.ctx->RenderFrame(*h.shell, dl, 1280.f, 800.f);

    // Type password into SecretLineEdit via real text/key events
    const std::string secret = "S3cr3t!P@ssw0rd#99";
    h.ctx->focus(&dlg->passwordEdit());
    sendText(*h.ctx, *h.shell, secret + "X");
    sendKey(*h.ctx, *h.shell, nuski::window::Key::Backspace);

    CHECK(dlg->passwordEdit().secretView() == secret);
    CHECK(dlg->passwordEdit().value == std::string(secret.size(), '*'));
    CHECK(dlg->passwordEdit().text() == std::string(secret.size(), '*'));
    CHECK(dlg->passwordEdit().isPasswordProtected());

    // Ctrl+C must NEVER copy secret bytes to clipboard
    h.ctx->copy("clean-clipboard");
    sendKey(*h.ctx, *h.shell, nuski::window::Key::A, nuski::window::ModCtrl);
    sendKey(*h.ctx, *h.shell, nuski::window::Key::C, nuski::window::ModCtrl);
    CHECK(h.ctx->paste() == "clean-clipboard");

    // AgentBridge with redactValues=false: password MUST NEVER appear anywhere in tree.query
    nuski::agent::AgentBridge bridge(*h.shell, *h.ctx, 1280, 800, /*redactValues=*/false);
    const JsonValue query_req = JsonValue::Object{
        {"jsonrpc", "2.0"},
        {"id", int64_t{1}},
        {"method", "tree.query"},
        {"params", JsonValue::Object{}},
    };
    const JsonValue query_resp = bridge.handleRequest(query_req);
    const std::string serialized = query_resp.serialize();
    // Non-vacuous proof: tree.query succeeded and returned the password widget node itself,
    // while never exposing secret bytes (Nuski omits "value" on password widgets or masks it).
    CHECK(serialized.find("\"result\"") != std::string::npos);
    CHECK(serialized.find("settings/profiles/password") != std::string::npos);
    CHECK(serialized.find(secret) == std::string::npos);
    CHECK(serialized.find("S3cr3t") == std::string::npos);
    CHECK(serialized.find("P@ssw0rd") == std::string::npos);

    // BufferedA11yObserver updates: non-empty notifications received AND zero secret bytes!
    const auto a11y_updates = a11y.drain();
    CHECK(!a11y_updates.empty());
    for (const auto& u : a11y_updates) {
        CHECK(u.value.find(secret) == std::string::npos);
        CHECK(u.name.find(secret) == std::string::npos);
        CHECK(u.value.find("S3cr3t") == std::string::npos);
    }

    // Save SMTP profile & verify secret encrypted in SecretVault
    dlg->profileLabelEdit().setText("Primary Relay");
    dlg->profileHostEdit().setText("smtp.relay.example");
    dlg->profilePortEdit().setText("587");
    dlg->profileUsernameEdit().setText("abuse-reporter@mycorp.example");
    clickWidget(*h.ctx, *h.shell, dlg->saveProfileButton());

    const auto profiles = h.engine->listProfiles(core::ProfileKind::Smtp);
    CHECK(profiles.size() == 1U);
    if (!profiles.empty()) {
        const auto dec = h.engine->vault().decrypt(
            profiles.front().id, cli::EngineFacade::kVaultPasswordField, profiles.front().secret_ref);
        CHECK(dec.has_value());
        if (dec.has_value()) {
            CHECK(dec->view() == secret);
        }
    }

    auto* rate = dynamic_cast<nuski::ui::SegmentedControl*>(dlg->find("settings/profiles/rate"));
    CHECK(rate != nullptr);
    if (rate && !profiles.empty()) {
        CHECK(profiles.front().rate_preset == "consumer");
        CHECK(rate->currentIndex() == 0U && rate->value == "Standard (20/m)");
        CHECK(!rate->textTruncated);
        for (const auto index : {1U, 0U}) {
            rate->select(index);
            clickWidget(*h.ctx, *h.shell, dlg->saveProfileButton());
            const auto saved = h.engine->getProfile(profiles.front().id);
            CHECK(saved && saved->rate_preset == (index ? "dedicated" : "consumer"));
            auto* selector = dynamic_cast<nuski::ui::ComboBox*>(dlg->find("settings/profiles/selector"));
            CHECK(selector != nullptr);
            if (!selector) break;
            selector->select(0U);
            rate->select(1U - index);
            selector->select(1U);
            CHECK(rate->currentIndex() == index);
            CHECK(rate->value == (index ? "Dedicated (60/m)" : "Standard (20/m)"));
            CHECK(!rate->textTruncated);
        }
    }

    // Tab 1: Mailhosts & IDs + Auto-Calibrate
    dlg->selectTab("mailhosts");
    h.ctx->RenderFrame(*h.shell, dl, 1280.f, 800.f);
    if (auto* id_email = dynamic_cast<nuski::ui::LineEdit*>(h.shell->find("settings/mailhosts/id_email"))) {
        id_email->setText("victim@mycorp.example");
    }
    if (auto* id_name = dynamic_cast<nuski::ui::LineEdit*>(h.shell->find("settings/mailhosts/id_name"))) {
        id_name->setText("Victim User");
    }
    if (auto* add_id_btn = h.shell->find("settings/mailhosts/add_identity")) {
        clickWidget(*h.ctx, *h.shell, *add_id_btn);
    }
    CHECK(h.engine->listUserIdentities().size() == 1U);

    if (auto* mh_lbl = dynamic_cast<nuski::ui::LineEdit*>(h.shell->find("settings/mailhosts/mh_label"))) {
        mh_lbl->setText("Edge Forwarder");
    }
    if (auto* mh_tgt = dynamic_cast<nuski::ui::LineEdit*>(h.shell->find("settings/mailhosts/mh_targets"))) {
        mh_tgt->setText("fwd.mycorp.example, 203.0.113.0/24");
    }
    if (auto* add_mh_btn = h.shell->find("settings/mailhosts/add_mailhost")) {
        clickWidget(*h.ctx, *h.shell, *add_mh_btn);
    }
    CHECK(h.engine->listMailhosts().size() >= 2U);

    // Auto-Calibrate with 5 good sample emails
    const auto cal_dir = h.dir.path / test::stringToUtf8Path("good 样本");
    for (int i = 0; i < 5; ++i) {
        const std::string date_str = dispatch::formatRfc5322UtcDate(kTestBaseUtc + i);
        std::string good;
        good += "Received: from remote" + std::to_string(i) + ".example ([198.51.100." +
                std::to_string(50 + i) + "]) by inbound.calhost.example with ESMTPS; " + date_str + "\r\n";
        good += "From: friend" + std::to_string(i) + "@remote.example\r\n";
        good += "To: victim@mycorp.example\r\n";
        good += "Subject: Good mail " + std::to_string(i) + "\r\n\r\nHello.\r\n";
        writeFile(cal_dir / ("good_" + std::to_string(i) + ".eml"), good);
    }
    if (auto* cal_edit = dynamic_cast<nuski::ui::LineEdit*>(h.shell->find("settings/mailhosts/calibrate_dir"))) {
        cal_edit->setText(test::utf8PathToString(cal_dir));
    }
    if (auto* cal_btn = h.shell->find("settings/mailhosts/calibrate_btn")) {
        clickWidget(*h.ctx, *h.shell, *cal_btn);
    }
    CHECK(h.engine->listMailhosts().size() >= 3U);

    // Tab 2: Automation & OpSec (Canary Gate, Watch Folder, OpSec + socks5h://)
    dlg->selectTab("automation");
    h.ctx->RenderFrame(*h.shell, dl, 1280.f, 800.f);
    CHECK(dlg->canaryStatusText().find("Locked") != std::string::npos);

    const auto watch_dir = h.dir.path / test::stringToUtf8Path("watch 收件箱");
    std::filesystem::create_directories(watch_dir);
    if (auto* w_edit = dynamic_cast<nuski::ui::LineEdit*>(h.shell->find("settings/automation/watch_dir"))) {
        w_edit->setText(test::utf8PathToString(watch_dir));
    }
    if (auto* w_start = h.shell->find("settings/automation/watch_start")) {
        clickWidget(*h.ctx, *h.shell, *w_start);
    }
    CHECK(h.engine->isWatchingFolder());
    if (auto* w_stop = h.shell->find("settings/automation/watch_stop")) {
        clickWidget(*h.ctx, *h.shell, *w_stop);
    }
    CHECK(!h.engine->isWatchingFolder());

    if (auto* opsec_seg = dynamic_cast<nuski::ui::SegmentedControl*>(h.shell->find("settings/automation/opsec"))) {
        opsec_seg->select(1U); // Active
    }
    if (auto* proxy_edit = dynamic_cast<nuski::ui::LineEdit*>(h.shell->find("settings/automation/proxy_url"))) {
        proxy_edit->setText("socks5h://127.0.0.1:9050");
    }
    if (auto* apply_btn = h.shell->find("settings/automation/apply_opsec")) {
        clickWidget(*h.ctx, *h.shell, *apply_btn);
    }
    CHECK(h.engine->status().opsec_mode == core::OpSecMode::Active);
    CHECK(dlg->proxyUrl() == "socks5h://127.0.0.1:9050");
    CHECK(h.engine->unrollerProxyUrl() == "socks5h://127.0.0.1:9050");
    CHECK(h.shell->opsecBadge().accessibleName == "ACTIVE");
    const auto* opsec_status = h.shell->find("shell/statusbar/opsec");
    CHECK(opsec_status && opsec_status->accessibleName == "OpSec: ACTIVE");

    // Verify editing SMTP host invalidates prior Canary Gate verification!
    if (!profiles.empty()) {
        auto prof_a = profiles.front();
        CHECK(h.engine->store().setProfileCanaryVerified(prof_a.id, kTestBaseUtc));
        CHECK(h.engine->canEnableAutoSend(prof_a.id));
        CHECK(h.engine->setAutoSendEnabled(true, prof_a.id));
        CHECK(h.engine->isAutoSendEnabled());

        // Switching active SMTP profile to an unverified profile B must disable Auto-Send!
        core::ProfileRecord prof_b;
        prof_b.kind = core::ProfileKind::Smtp;
        prof_b.label = "Backup Unverified";
        prof_b.host = "smtp2.relay.example";
        prof_b.port = 587;
        prof_b.tls_mode = core::TlsMode::StartTls;
        prof_b.username = "backup@mycorp.example";
        const auto pid_b = h.engine->saveProfile(prof_b, std::nullopt);
        CHECK(pid_b.has_value());
        if (pid_b.has_value()) {
            h.engine->setActiveSmtpProfileId(*pid_b);
            CHECK(!h.engine->isAutoSendEnabled());
        }

        // Editing profile A's SMTP host clears canary_verified_at in state.db & CanaryGate!
        h.engine->setActiveSmtpProfileId(prof_a.id);
        CHECK(h.engine->setAutoSendEnabled(true, prof_a.id));
        prof_a.host = "changed.relay.example";
        CHECK(h.engine->updateProfile(prof_a, std::nullopt));
        const auto reloaded_a = h.engine->getProfile(prof_a.id);
        CHECK(reloaded_a.has_value() && reloaded_a->canary_verified_at == 0);
        CHECK(!h.engine->canEnableAutoSend(prof_a.id));
        CHECK(!h.engine->isAutoSendEnabled());
    }

    dlg->accept();
    h.ctx->flushDeferred();
    h.ctx->removeAccessibilityObserver(&a11y);
}

void testUiEngineIntegrationFixes(const nuski::gfx::FontFace& font) {
    TestHarness h("ui_engine_integration", font);

    h.engine->ingestRawBytes(buildSyntheticSpamEmail(41, "Integration Msg"), core::IngestSource::Cli);
    CHECK(h.engine->waitUntilIdle(std::chrono::seconds(10)));
    pumpHeadless(h.loop, 60);
    CHECK(h.shell->selectedMessageId().has_value());

    // 1. Privacy toggle propagates both DKIM-Safe and Strict Privacy into EngineFacade::targetMungeMode!
    auto sel_target = h.shell->inspectorTabs().selectedTarget();
    CHECK(sel_target.has_value());
    if (sel_target.has_value()) {
        h.shell->inspectorTabs().selectTab("targets");
        h.shell->inspectorTabs().setMungeMode(core::MungeMode::DkimSafe);
        CHECK(h.engine->targetMungeMode(sel_target->id) == core::MungeMode::DkimSafe);
        h.shell->inspectorTabs().setMungeMode(core::MungeMode::StrictPrivacy);
        CHECK(h.engine->targetMungeMode(sel_target->id) == core::MungeMode::StrictPrivacy);
        const auto built = h.engine->buildArfForTarget(sel_target->id, std::nullopt);
        CHECK(built.ok && built.effective_munge_mode == core::MungeMode::StrictPrivacy);
    }

    // 2. Empty filter clears selection & Inspector cleanly (no stale message detail!).
    h.shell->triageView().setActiveFilter(std::string(ui::TriageView::kFilterFailed));
    CHECK(!h.shell->selectedMessageId().has_value());
    CHECK(!h.shell->inspectorTabs().selectedTarget().has_value());
    h.shell->triageView().setActiveFilter(std::string(ui::TriageView::kFilterAll));
    CHECK(h.shell->selectedMessageId().has_value());

    // 3. Undo after suppressing an already-suppressed contact preserves the prior suppression!
    if (sel_target.has_value() && !sel_target->abuse_contact.empty()) {
        const std::string contact = sel_target->abuse_contact;
        CHECK(h.engine->store().addSuppression(contact, "policy", "preexisting-rule", kTestBaseUtc));
        h.ctx->focus(&h.shell->triageView().queueTable());
        sendKey(*h.ctx, *h.shell, nuski::window::Key::S);
        CHECK(h.shell->undoLastSuppression());
        bool found_prior = false;
        for (const auto& s : h.engine->listSuppressions()) {
            if (s.contact_or_domain == contact && s.reason == "preexisting-rule") {
                found_prior = true;
            }
        }
        CHECK(found_prior);
    }
}

void testDirectReportForms(const nuski::gfx::FontFace& font) {
    using core::ContactKind;
    using core::DecisionState;
    TestHarness h("direct_forms", font);
    auto& shell = *h.shell;
    auto& inspector = shell.inspectorTabs();
    auto& engine = *h.engine;
    auto& triage = shell.triageView();
    for (int i : {71, 72}) {
        engine.ingestRawBytes(buildSyntheticSpamEmail(i, "Report form"), core::IngestSource::Cli);
    }
    CHECK(engine.waitUntilIdle(std::chrono::seconds(10)));
    pumpHeadless(h.loop, 60);
    const auto rows = engine.listRowSummaries();
    if (rows.size() != 2U) { CHECK(false); return; }
    const auto msg_id = rows[0].msg_id;
    const auto targets = engine.listTargetsForMessage(msg_id);
    if (targets.empty()) { CHECK(false); return; }
    auto add = [&](std::string address, ContactKind kind, DecisionState state) {
        core::TargetRecord target;
        target.msg_id = msg_id;
        target.contact_kind = kind;
        target.abuse_contact = std::move(address);
        target.decision_state = state;
        target.role = core::TargetRole::HostingProvider;
        return engine.store().insertTarget(target).value_or(0);
    };
    const std::string cloudflare = "https://abuse.cloudflare.com/";
    const std::string porkbun = "https://porkbun.com/abuse";
    const auto cf_id = add(cloudflare, ContactKind::WebformDossier, DecisionState::Draft);
    const auto pb_id = add(porkbun, ContactKind::WebformDossier, DecisionState::Draft);
    CHECK(cf_id && pb_id);
    CHECK(add("abuse@digitalocean.com", ContactKind::EmailArf, DecisionState::Deferred));
    CHECK(add("abuse@digitalocean.com", ContactKind::EmailArf, DecisionState::DeliveryUnknown));
    CHECK(add("abuse@unknown.example", ContactKind::EmailArf, DecisionState::Rejected));
    CHECK(add("https://not-the-provider.example/", ContactKind::WebformDossier, DecisionState::Draft));
    engine.suppressContact("abuse@ovh.net", "operator", "Manual suppression");
    CHECK(add("abuse@ovh.net", ContactKind::EmailArf, DecisionState::Suppressed));
    engine.holdTarget(targets[0].id, "Manual test");
    pumpHeadless(h.loop, 60);
    triage.setActiveFilter(std::string(ui::TriageView::kFilterForms));
    CHECK(triage.queueTable().rowCount() == 1U);
    CHECK(triage.queueTable().selectedMessageId() == msg_id);
    CHECK(triage.queueTable().selectedSummary()->forms.size() == 2U);
    CHECK(shell.find("workflow/action")->accessibleName == "Open form");
    CHECK(shell.find("workflow/state")->accessibleName == "Form 1 of 2");
    CHECK(inspector.selectedTarget()->id == cf_id);
    CHECK(inspector.retryFailedButton().visible);
    for (int i = 0; i <= 7; ++i) {
        auto* shortcut = shell.find("inspector/targets/open_form_" + std::to_string(i));
        CHECK(shortcut && shortcut->visible == (i == 1 || i == 2));
    }
    auto click = [&](const char* id) {
        auto* widget = shell.find(id);
        CHECK(widget && widget->visible && widget->states.enabled);
        if (widget) clickWidget(*h.ctx, shell, *widget);
        h.ctx->flushDeferred();
    };
    std::vector<std::string> opened;
    bool fail = false;
    inspector.setPortalSpawnOverride([&](const std::vector<std::string>& argv) {
        CHECK(argv.size() == 2);
        opened.push_back(argv.back());
        return fail ? 1 : 0;
    });
    assertAuditsPass(shell, *h.ctx, 1024, 680, "forms/with_retry");
    click("workflow/next_form");
    CHECK(opened.empty());
    CHECK(shell.find("workflow/state")->accessibleName == "Form 2 of 2");
    CHECK(inspector.selectedTarget()->id == pb_id);
    CHECK(shell.find("workflow/hint")->accessibleName.find("Porkbun") != std::string::npos);
    click("workflow/action");
    CHECK(opened.size() == 1 && opened.back() == porkbun);
    if (!shell.top()) { CHECK(false); return; }
    CHECK(shell.find("form/provider")->accessibleName.find("Porkbun") != std::string::npos);
    CHECK(shell.find("form/copy/description"));
    click("form/done");
    fail = true;
    click("inspector/targets/open_form_1");
    CHECK(inspector.selectedTarget()->id == cf_id);
    CHECK(opened.size() == 2 && opened.back() == cloudflare);
    if (!shell.top()) { CHECK(false); return; }
    CHECK(shell.find("form/provider")->accessibleName.find("Cloudflare") != std::string::npos);
    assertAuditsPass(shell, *h.ctx, 1024, 680, "forms/browser_unavailable");
    click("form/copy_link");
    CHECK(h.ctx->paste() == cloudflare);
    fail = false;
    click("form/open");
    CHECK(opened.size() == 3 && opened.back() == cloudflare);
    CHECK(!shell.find("form/copy_link")->visible);
    click("form/submitted");
    pumpHeadless(h.loop, 60);
    CHECK(engine.store().getTargetById(cf_id)->decision_state == DecisionState::Draft);
    CHECK(engine.store().getTargetById(cf_id)->form_submitted);
    CHECK(!engine.store().getTargetById(pb_id)->form_submitted);
    CHECK(shell.find("workflow/hint")->accessibleName.find("Porkbun") != std::string::npos);
    CHECK(engine.recordCase(cf_id, cases::Action::Reopened));
    pumpHeadless(h.loop, 60);
    CHECK(!engine.store().getTargetById(cf_id)->form_submitted);
    CHECK(shell.find("workflow/state")->accessibleName.find("of 2") != std::string::npos);
    ui::QueueTableView filed;
    core::RowSummary form_only;
    form_only.msg_id = msg_id;
    form_only.submitted_count = 1;
    form_only.state = core::MessageState::Failed;
    filed.setSummaries({form_only});
    CHECK(filed.cellText(0, 1) == "FILED 1");
    CHECK(engine.setMessagesArchived({msg_id}, true));
    pumpHeadless(h.loop, 60);
    CHECK(triage.queueTable().rowCount() == 0);
    CHECK(shell.find("workflow/action")->accessibleName != "Open form");
}

void testBulkArchive(const nuski::gfx::FontFace& font) {
    using core::DecisionState;
    TestHarness h("bulk_archive", font);
    auto& shell = *h.shell;
    auto& triage = shell.triageView();
    auto& table = triage.queueTable();
    auto& engine = *h.engine;
    auto& db = engine.store();
    for (int i = 1; i <= 8; ++i) {
        engine.ingestRawBytes(buildSyntheticSpamEmail(60 + i, "Bulk archive"), core::IngestSource::Cli);
    }
    CHECK(engine.waitUntilIdle(std::chrono::seconds(10)));
    pumpHeadless(h.loop, 60);
    const auto rows = engine.listRowSummaries();
    CHECK(rows.size() == 8U);
    if (rows.size() != 8U) return;
    std::vector<int64_t> registrar;
    for (int i : {0, 1}) {
        auto targets = db.listTargetsForMessage(rows[i].msg_id);
        if (targets.empty()) { CHECK(false); return; }
        auto t = targets.front();
        t.id = 0;
        t.abuse_contact = "abuse@registrar.example";
        t.role = core::TargetRole::Registrar;
        t.decision_state = DecisionState::Deferred;
        auto id = db.insertTarget(t);
        CHECK(id);
        if (!id) return;
        registrar.push_back(*id);
        t.abuse_contact = "abuse@host.example";
        t.decision_state = DecisionState::Accepted;
        t.role = core::TargetRole::HostingProvider;
        CHECK(db.insertTarget(t));
        engine.approveTarget(targets.front().id);
    }
    pumpHeadless(h.loop, 60);
    shell.refreshNow();
    CHECK(engine.resumableTargetCount() == 2U);
    auto click = [&](const char* id) {
        auto* w = shell.find(id);
        CHECK(w && w->visible && w->states.enabled);
        if (w) clickWidget(*h.ctx, shell, *w);
        h.ctx->flushDeferred();
    };
    CHECK(table.rowCount() == 8U);
    table.selectMessageId(table.visibleSummaries().front().msg_id);
    click("triage/archive");
    assertAuditsPass(shell, *h.ctx, 1024, 680, "archive/select");
    click("archive/clear");
    CHECK(!shell.find("archive/confirm")->states.enabled);
    click("archive/row/1");
    click("archive/next");
    click("archive/row/0");
    CHECK(shell.find("archive/confirm")->accessibleName == "Archive (2)");
    click("archive/previous");
    CHECK(shell.find("archive/row/1")->states.checked);
    click("archive/cancel");
    CHECK(table.rowCount() == 8U);
    click("triage/archive");
    click("archive/partial");
    CHECK(shell.find("archive/confirm")->accessibleName == "Archive (2)");
    click("archive/confirm");
    CHECK(!shell.top());
    CHECK(table.rowCount() == 6U);
    CHECK(db.getMessageById(rows[0].msg_id)->archived);
    CHECK(engine.resumableTargetCount() == 0U);
    CHECK(!shell.resumeFailedButton().visible);
    CHECK(db.getTargetById(registrar[0])->decision_state == DecisionState::Deferred);
    engine.approveTarget(registrar[0]);
    CHECK(db.getTargetById(registrar[0])->decision_state == DecisionState::Deferred);
    CHECK(shell.undoLastAction());
    CHECK(table.rowCount() == 8U && engine.resumableTargetCount() == 2U);

    triage.setActiveFilter(std::string(ui::TriageView::kFilterFailed));
    CHECK(table.rowCount() == 2U);
    click("triage/archive");
    click("archive/all");
    click("archive/confirm");
    CHECK(table.rowCount() == 0U);
    triage.setActiveFilter(std::string(ui::TriageView::kFilterAll));
    CHECK(table.rowCount() == 6U);
    click("triage/archive");
    click("archive/all");
    click("archive/confirm");
    CHECK(table.rowCount() == 0U);
    CHECK(!shell.find("toolbar/send_batch")->states.enabled);
    std::vector<cli::DispatchItemResult> results;
    CHECK(engine.resumeFailedBatchSync(0, true, true, &results));
    CHECK(results.empty());
    triage.setActiveFilter(std::string(ui::TriageView::kFilterArchived));
    CHECK(table.rowCount() == 8U);
    CHECK(table.cellText(0, 1) == "ARCHIVED");
    CHECK(!shell.inspectorTabs().sendReportsButton().states.enabled);
    CHECK(shell.find("triage/archive")->accessibleName == "Restore");
    assertAuditsPass(shell, *h.ctx, 1024, 680, "archive/history");
    click("triage/archive");
    click("archive/all");
    click("archive/confirm");
    CHECK(table.rowCount() == 0U);
    triage.setActiveFilter(std::string(ui::TriageView::kFilterAll));
    CHECK(table.rowCount() == 8U && engine.resumableTargetCount() == 2U);
    CHECK(engine.sendApprovedBatchSync(0, true, &results));
    CHECK(results.size() == 8U);

    // One in-flight member must prevent a stale selection from being partly applied.
    CHECK(db.updateTargetDecision(registrar[1], DecisionState::Sending));
    std::string error;
    CHECK(!engine.setMessagesArchived({rows[0].msg_id, rows[1].msg_id}, true, &error));
    CHECK(!error.empty() && !db.getMessageById(rows[0].msg_id)->archived);
}

void testResumeFailed(const nuski::gfx::FontFace& font) {
    TestHarness h("resume", font);
    h.shell->setDryRunDispatch(true);
    auto& inspector = h.shell->inspectorTabs();
    auto& retry = inspector.retryFailedButton();
    auto& resume = h.shell->resumeFailedButton();
    CHECK(!retry.visible && !resume.visible);

    for (int i : {51, 52}) {
        h.engine->ingestRawBytes(buildSyntheticSpamEmail(i, "Resume"), core::IngestSource::Cli);
    }
    CHECK(h.engine->waitUntilIdle(std::chrono::seconds(10)));
    pumpHeadless(h.loop, 60);
    const auto rows = h.engine->listRowSummaries();
    CHECK(rows.size() == 2U);
    if (rows.size() != 2U) return;
    const auto first = h.engine->listTargetsForMessage(rows[0].msg_id);
    const auto second = h.engine->listTargetsForMessage(rows[1].msg_id);
    CHECK(first.size() == 1U && second.size() == 1U);
    if (first.empty() || second.empty()) return;

    using core::DecisionState;
    auto& store = h.engine->store();
    CHECK(store.updateTargetDecision(first.front().id, DecisionState::Suppressed));
    CHECK(store.addSuppression(first.front().abuse_contact, "manual", "test", kTestBaseUtc));
    h.shell->triageView().queueTable().selectMessageId(rows[0].msg_id);
    h.shell->refreshNow();
    CHECK(!retry.visible && !resume.visible);
    auto* check = dynamic_cast<nuski::ui::CheckBox*>(h.shell->find("inspector/targets/check_0"));
    CHECK(check && check->states.enabled && !check->states.checked);
    if (!check) return;
    auto* all = h.shell->find("inspector/targets/check_all");
    CHECK(all != nullptr);
    if (!all) return;
    clickWidget(*h.ctx, *h.shell, *all);
    CHECK(h.engine->isContactPermanentlySuppressed(first.front().abuse_contact));
    clickWidget(*h.ctx, *h.shell, *check);
    const auto approved = store.getTargetById(first.front().id);
    CHECK(approved && approved->decision_state == DecisionState::Approved);
    CHECK(!h.engine->isContactPermanentlySuppressed(first.front().abuse_contact));

    CHECK(store.updateTargetDecision(first.front().id, DecisionState::Suppressed));
    CHECK(store.updateTargetDecision(second.front().id, DecisionState::Deferred));
    h.shell->refreshNow();
    CHECK(resume.visible && resume.accessibleName == "Resume Failed (2)");
    CHECK(retry.visible && retry.accessibleName == "Retry Failed (1)");
    CHECK(inspector.lastPortalStatus().find("Suppressed") != std::string::npos);
    assertAuditsPass(*h.shell, *h.ctx, 1280U, 800U, "resume");
    assertAuditsPass(*h.shell, *h.ctx, 1024U, 680U, "resume_compact");
    h.shell->triageView().queueTable().selectMessageId(rows[1].msg_id);
    CHECK(inspector.lastPortalStatus().find("Deferred") != std::string::npos);
    CHECK(retry.visible && retry.accessibleName == "Retry Failed (1)");

    // Dry runs count composed ARFs as skipped and leave failed decisions unchanged.
    auto verifyScope = [&](nuski::ui::Button& button, std::size_t expected) {
        auto done = std::make_shared<std::promise<std::size_t>>();
        auto result = done->get_future();
        cli::EngineObservers observers;
        observers.on_batch_complete = [done](const cli::BatchDispatchSummary& summary) {
            done->set_value(summary.skipped_count);
        };
        h.engine->setObservers(std::move(observers));
        clickWidget(*h.ctx, *h.shell, button);
        const auto ready = result.wait_for(std::chrono::seconds(3));
        CHECK(ready == std::future_status::ready);
        if (ready == std::future_status::ready) CHECK(result.get() == expected);
    };
    verifyScope(retry, 1U);
    verifyScope(resume, 2U);
    clickWidget(*h.ctx, *h.shell, *all);
    CHECK(!retry.visible && resume.accessibleName == "Resume Failed (1)");
    h.shell->triageView().queueTable().selectMessageId(rows[0].msg_id);
    clickWidget(*h.ctx, *h.shell, *all);
    CHECK(!retry.visible && !resume.visible);
}

void testNuskiAgentAudits(const nuski::gfx::FontFace& font) {
    TestHarness h("audits", font);

    h.engine->ingestRawBytes(buildSyntheticSpamEmail(30, "Audit One"), core::IngestSource::Cli);
    h.engine->ingestRawBytes(buildSyntheticSpamEmail(31, "Audit Two"), core::IngestSource::Cli);
    CHECK(h.engine->waitUntilIdle(std::chrono::seconds(10)));
    pumpHeadless(h.loop, 60);

    CHECK(h.engine->addWhitelist("audit.example", "domain"));
    CHECK(h.engine->addWhitelist("person@mail.example", "address"));

    nuski::agent::SweepConfig config;
    config.themes = {nuski::Theme::Midnight, nuski::Theme::Daylight, nuski::Theme::Graphite,
                     nuski::Theme::Nord, nuski::Theme::SolarizedDark, nuski::Theme::Paper,
                     nuski::Theme::Sage, nuski::Theme::Amber};
    config.widths = {1024U, 1280U};
    config.height = 720U;
    const auto sweep = nuski::agent::runAuditSweep(*h.shell, *h.ctx, config);
    if (!sweep.passed) {
        std::cerr << "[AUDIT SWEEP FAIL] " << sweep.toJson().serialize() << "\n";
    }
    CHECK(!sweep.truncated);
    CHECK(sweep.configsEvaluated == config.themes.size() * config.widths.size());
    CHECK(sweep.failures.empty());
    CHECK(sweep.passed);

    const std::pair<unsigned, unsigned> sizes[] = {{1024U, 680U}, {1280U, 800U}, {1920U, 1080U}};
    const char* inspector_tabs[] = {"targets", "hops", "campaign", "raw", "transcript"};

    for (const auto& [w, hgt] : sizes) {
        // Main cockpit across all 5 inspector tabs (Midnight theme)
        h.shell->setTheme(nuski::Theme::Midnight);
        for (const char* tab : inspector_tabs) {
            h.shell->inspectorTabs().selectTab(tab);
            const std::string label = std::string("cockpit/") + tab;
            assertAuditsPass(*h.shell, *h.ctx, w, hgt, label.c_str());
        }

        const auto id = h.shell->selectedMessageId();
        CHECK(id);
        if (!id) return;
        h.shell->ignoreMessage(*id);
        CHECK(h.shell->isUndoBannerVisible());
        CHECK(h.shell->inspectorTabs().progressBadge().accessibleName == "IGNORED / OK");
        for (const char* tab : inspector_tabs) {
            h.shell->inspectorTabs().selectTab(tab);
            const std::string label = std::string("cockpit/ignored/") + tab;
            assertAuditsPass(*h.shell, *h.ctx, w, hgt, label.c_str());
        }
        h.shell->inspectorTabs().selectTab("targets");
        h.shell->inspectorTabs().setInferredMailhostHint("mx.mycorp.example");
        assertAuditsPass(*h.shell, *h.ctx, w, hgt, "cockpit/undo_and_mailhost");
        CHECK(h.shell->undoLastAction());

        // Also audit Report tab with the inline Trust Mailhost banner visible!
        h.shell->inspectorTabs().selectTab("targets");
        h.shell->inspectorTabs().setInferredMailhostHint("mx.mycorp.example");
        assertAuditsPass(*h.shell, *h.ctx, w, hgt, "cockpit/targets_with_mailhost_banner");
        h.shell->inspectorTabs().setInferredMailhostHint(std::nullopt);

        // Main cockpit (Daylight theme)
        h.shell->setTheme(nuski::Theme::Daylight);
        h.shell->inspectorTabs().selectTab("targets");
        assertAuditsPass(*h.shell, *h.ctx, w, hgt, "cockpit/daylight");
        h.shell->setTheme(nuski::Theme::Midnight);

        // PasteDrawer open
        auto* drawer = h.shell->openPasteDrawer();
        CHECK(drawer != nullptr);
        assertAuditsPass(*h.shell, *h.ctx, w, hgt, "paste_drawer");
        if (drawer != nullptr) {
            drawer->reject();
            h.ctx->flushDeferred();
        }

        // SettingsDialog open across all 4 tabs
        auto* dlg = h.shell->openSettingsDialog();
        CHECK(dlg != nullptr);
        if (dlg != nullptr) {
            const char* stabs[] = {"profiles", "mailhosts", "automation", "whitelist"};
            for (const char* stab : stabs) {
                dlg->selectTab(stab);
                CHECK(dlg->currentTabKey() == stab);
                const std::string label = std::string("settings/") + stab;
                assertAuditsPass(*h.shell, *h.ctx, w, hgt, label.c_str());
            }
            dlg->accept();
            h.ctx->flushDeferred();
        }
    }
}

void testSmtpTestButtonAndSendProgress(const nuski::gfx::FontFace& font) {
    const auto cert = test::generateSelfSignedCert(
        "mail.test.local", "DNS:localhost,DNS:mail.test.local,IP:127.0.0.1", 401);
    test::LoopbackSmtpConfig scfg;
    scfg.cert = cert;
    scfg.tls_mode = core::TlsMode::StartTls;
    scfg.expected_username = "reporter@mycorp.example";
    scfg.expected_password = "V3rify!Pass#42";
    scfg.data_replies = {"__DELAY_MS:650__"};
    test::LoopbackSmtpServer server(scfg);

    dispatch::TlsClientConfig tls_cfg;
    tls_cfg.ca_pem = cert.cert_pem;
    tls_cfg.use_default_verify_paths = false;
    tls_cfg.verify_hostname = "mail.test.local";

    TestHarness h("smtp_test_and_progress", font, tls_cfg);

    auto waitUntil = [&](auto pred, int max_ms = 5000) -> bool {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(max_ms);
        while (std::chrono::steady_clock::now() < deadline) {
            pumpHeadless(h.loop, 20);
            if (pred()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        pumpHeadless(h.loop, 40);
        return pred();
    };

    // 1. SettingsDialog Test Connection button: bad password -> SMTP Failed; good password -> SMTP OK;
    //    saved profile without re-typing password -> SMTP OK via SecretVault fallback.
    auto* dlg = h.shell->openSettingsDialog("profiles");
    CHECK(dlg != nullptr);
    if (dlg != nullptr) {
        nuski::gfx::DrawList dl;
        h.ctx->RenderFrame(*h.shell, dl, 1280.f, 800.f);

        CHECK(dlg->profileTestBadge().accessibleName == "Untested");
        CHECK(dlg->profileTestBadge().tone == nuski::ui::StatusPill::Tone::Neutral);

        dlg->profileLabelEdit().setText("Loopback Test Relay");
        dlg->profileHostEdit().setText("127.0.0.1");
        dlg->profilePortEdit().setText(std::to_string(server.port()));
        dlg->profileUsernameEdit().setText(scfg.expected_username);

        const std::string bad_secret = "Wr0ng!Pass#00";
        h.ctx->focus(&dlg->passwordEdit());
        sendText(*h.ctx, *h.shell, bad_secret);

        clickWidget(*h.ctx, *h.shell, dlg->testProfileButton());
        CHECK(dlg->testProfileButton().loading());
        CHECK(waitUntil([&]() {
            return dlg->testProfileButton().states.enabled &&
                   dlg->profileTestBadge().accessibleName != "Testing";
        }));
        CHECK(dlg->profileTestBadge().accessibleName == "SMTP Failed");
        CHECK(!dlg->testProfileButton().loading());
        CHECK(dlg->profileTestBadge().tone == nuski::ui::StatusPill::Tone::Danger);
        CHECK(dlg->profileStatusText().find("authentication failed") != std::string::npos);
        CHECK(dlg->profileStatusText().find(bad_secret) == std::string::npos);
        CHECK(server.receivedMessages().empty());

        // Zero secret bytes in AgentBridge::tree.query even with redactValues=false
        nuski::agent::AgentBridge bridge(*h.shell, *h.ctx, 1280, 800, /*redactValues=*/false);
        const JsonValue qresp = bridge.handleRequest(JsonValue::Object{
            {"jsonrpc", "2.0"},
            {"id", int64_t{99}},
            {"method", "tree.query"},
            {"params", JsonValue::Object{}},
        });
        const std::string qser = qresp.serialize();
        CHECK(qser.find("settings/profiles/test_badge") != std::string::npos);
        CHECK(qser.find(bad_secret) == std::string::npos);

        // Replacing password resets test badge immediately to Untested
        dlg->passwordEdit().clearSecret();
        h.ctx->focus(&dlg->passwordEdit());
        sendText(*h.ctx, *h.shell, scfg.expected_password);
        CHECK(dlg->profileTestBadge().accessibleName == "Untested");

        // Re-test with valid password -> SMTP OK without sending any email
        clickWidget(*h.ctx, *h.shell, dlg->testProfileButton());
        CHECK(waitUntil([&]() {
            return dlg->testProfileButton().states.enabled &&
                   dlg->profileTestBadge().accessibleName != "Testing";
        }));
        CHECK(dlg->profileTestBadge().accessibleName == "SMTP OK");
        CHECK(dlg->profileTestBadge().tone == nuski::ui::StatusPill::Tone::Success);
        CHECK(dlg->profileStatusText().find("Connected & authenticated") != std::string::npos);
        CHECK(dlg->profileStatusText().find(scfg.expected_password) == std::string::npos);
        CHECK(server.receivedMessages().empty());

        // Audit SettingsDialog with live "SMTP OK" badge visible
        assertAuditsPass(*h.shell, *h.ctx, 1280U, 800U, "settings/profiles_smtp_ok");

        // Save profile (clears SecretLineEdit) and test again using encrypted SecretVault fallback
        clickWidget(*h.ctx, *h.shell, dlg->saveProfileButton());
        CHECK(dlg->passwordEdit().secretEmpty());

        clickWidget(*h.ctx, *h.shell, dlg->testProfileButton());
        CHECK(waitUntil([&]() {
            return dlg->testProfileButton().states.enabled &&
                   dlg->profileTestBadge().accessibleName != "Testing";
        }));
        CHECK(dlg->profileTestBadge().accessibleName == "SMTP OK");
        CHECK(dlg->profileTestBadge().tone == nuski::ui::StatusPill::Tone::Success);
        CHECK(server.receivedMessages().empty());

        dlg->accept();
        h.ctx->flushDeferred();
    }

    // 2. Visual send-status progress on QueueTableView row AND InspectorTabs recipient pills + progress bar!
    h.engine->ingestRawBytes(buildSyntheticSpamEmail(90, "SendProgress"), core::IngestSource::Cli);
    CHECK(h.engine->waitUntilIdle(std::chrono::seconds(10)));
    pumpHeadless(h.loop, 60);

    auto& table = h.shell->triageView().queueTable();
    auto& insp = h.shell->inspectorTabs();
    CHECK(table.rowCount() == 1U);
    CHECK(table.cellText(0, 1) == "READY 1/1");
    CHECK(insp.progressBadge().accessibleName == "READY");
    CHECK(insp.progressBadge().tone == nuski::ui::StatusPill::Tone::Info);
    CHECK(insp.progressBar().progress() == 0.f);
    if (auto* pill0 = dynamic_cast<nuski::ui::StatusPill*>(h.shell->find("inspector/targets/pill_0"))) {
        CHECK(pill0->accessibleName == "READY");
        CHECK(pill0->tone == nuski::ui::StatusPill::Tone::Info);
    } else {
        CHECK(false);
    }

    // Dispatch over real loopback SMTP and verify immediate visual transition to SENT!
    h.shell->setDryRunDispatch(false);
    clickWidget(*h.ctx, *h.shell, insp.sendReportsButton());
    CHECK(insp.sendReportsButton().loading());
    auto* delivery = h.shell->find("delivery");
    auto* progress = h.shell->find("toolbar/progress");
    CHECK(delivery && delivery->visible && progress && progress->visible);
    CHECK(!h.shell->find("shell/splitter")->visible);
    clickWidget(*h.ctx, *h.shell, *h.shell->find("delivery/collapse"));
    CHECK(!delivery->visible && progress->visible && h.shell->find("shell/splitter")->visible);
    CHECK(!h.shell->find("toolbar/send_batch")->states.enabled);
    clickWidget(*h.ctx, *h.shell, *progress);
    CHECK(delivery->visible);

    CHECK(h.shell->find("workflow/state")->accessibleName == "Sending");
    h.shell->triggerSendBatch();
    CHECK(h.shell->sendBatchInvocationCount() == 1);
    auto* recipients = dynamic_cast<nuski::ui::TableView*>(h.shell->find("delivery/recipients"));
    CHECK(waitUntil([&]() {
        return !server.receivedMessages().empty() && progress->tooltip.find("1 Sending") != std::string::npos;
    }));
    CHECK(recipients && recipients->rowCount() == 1U);
    if (!recipients) return;
    // The server has the DATA bytes but has not accepted the message yet.
    // Compare only the recipient lane, excluding animated toolbar controls.
    auto lanePositions = [&] {
        nuski::gfx::DrawList frame;
        h.ctx->RenderFrame(*h.shell, frame, 1280.f, 800.f);
        const auto column = recipients->headerCellBounds(3);
        const auto row = recipients->rowBounds(0);
        std::vector<float> positions;
        for (const auto& item : frame.prims()) {
            if (item.x0 >= column.x && item.x1 <= column.right() &&
                item.y0 >= row.y && item.y1 <= row.bottom()) positions.push_back(item.x0);
        }
        return positions;
    };
    pumpHeadless(h.loop, 60);
    const auto firstFrame = lanePositions();
    pumpHeadless(h.loop, 160);
    CHECK(!firstFrame.empty() && firstFrame != lanePositions());
    h.ctx->reducedMotion = true;
    const auto still = lanePositions();
    pumpHeadless(h.loop, 160);
    CHECK(!still.empty() && still == lanePositions());
    h.ctx->reducedMotion = false;
    CHECK(waitUntil([&]() {
        return !server.receivedMessages().empty() &&
               !insp.sendReportsButton().loading() &&
               insp.progressBadge().accessibleName == "ALL SENT";
    }));
    CHECK(!insp.sendReportsButton().states.enabled);
    CHECK(h.shell->find("workflow/state")->accessibleName == "Sent");
    CHECK(h.shell->toastHost().count() == 1U);
    CHECK(server.receivedMessages().size() == 1U);

    CHECK(table.cellText(0, 1).rfind("SENT ", 0) == 0U);
    CHECK(table.selectedSummary().has_value() && table.selectedSummary()->sent_count >= 1U);
    CHECK(insp.progressBadge().accessibleName == "ALL SENT");
    CHECK(insp.progressBadge().tone == nuski::ui::StatusPill::Tone::Success);
    CHECK(insp.progressBar().progress() >= 0.99f);
    if (auto* pill0 = dynamic_cast<nuski::ui::StatusPill*>(h.shell->find("inspector/targets/pill_0"))) {
        CHECK(pill0->accessibleName == "SENT");
        CHECK(pill0->tone == nuski::ui::StatusPill::Tone::Success);
    } else {
        CHECK(false);
    }
    CHECK(delivery->visible);
    CHECK(recipients && recipients->rowCount() == 1U);
    CHECK(h.shell->find("delivery/overview")->value == "0 Waiting, 0 Sending, 1 Accepted, 0 Check delivery, 0 Skipped");
    CHECK(progress->tooltip == h.shell->find("delivery/overview")->value);
    assertAuditsPass(*h.shell, *h.ctx, 1024U, 680U, "delivery/compact");
    clickWidget(*h.ctx, *h.shell, *progress);
    CHECK(!delivery->visible);
    clickWidget(*h.ctx, *h.shell, *progress);
    CHECK(delivery->visible && recipients->rowCount() == 1U);
    assertAuditsPass(*h.shell, *h.ctx, 1280U, 800U, "cockpit/all_sent_progress");
    auto* action = h.shell->find("workflow/action");
    CHECK(action && action->accessibleName == "View Transcript");
    if (action) {
        clickWidget(*h.ctx, *h.shell, *action);
        CHECK(insp.currentTabKey() == "transcript");
        CHECK(!delivery->visible && h.shell->find("shell/splitter")->visible);
        CHECK(action->accessibleName == "Back to Report");
        clickWidget(*h.ctx, *h.shell, *action);
        CHECK(insp.currentTabKey() == "targets");
    }

    // A rejected desk with a verified form should offer it in the delivery
    // results even if the inspector is looking at another message.
    h.shell->clearToasts();
    const auto first_id = table.selectedMessageId();
    CHECK(first_id);
    h.engine->ingestRawBytes(buildSyntheticSpamEmail(92, "RejectedHost"), core::IngestSource::Cli);
    CHECK(h.engine->waitUntilIdle(std::chrono::seconds(10)));
    pumpHeadless(h.loop, 60);
    const auto second_id = h.engine->listRowSummaries().back().msg_id;
    auto targets = h.engine->listTargetsForMessage(second_id);
    if (targets.empty() || !first_id) { CHECK(false); return; }
    h.engine->holdTarget(targets[0].id, "Test the other desk");
    auto desk = targets[0];
    desk.id = 0;
    desk.operator_name = "DigitalOcean";
    desk.abuse_contact = "abuse@digitalocean.com";
    const auto rejected_id = h.engine->store().insertTarget(desk);
    if (!rejected_id) { CHECK(false); return; }
    h.engine->approveTarget(*rejected_id);
    pumpHeadless(h.loop, 60);
    table.selectMessageId(*first_id);
    server.pushRcptReply("550 5.1.1 No longer accepts email\r\n");
    h.shell->triggerSendBatch();
    auto* confirm = h.shell->find("batch/confirm");
    CHECK(confirm && confirm->states.enabled);
    if (!confirm) return;
    assertAuditsPass(*h.shell, *h.ctx, 1024, 680, "batch/review");
    clickWidget(*h.ctx, *h.shell, *h.shell->find("batch/clear"));
    CHECK(!confirm->states.enabled);
    clickWidget(*h.ctx, *h.shell, *h.shell->find("batch/all"));
    CHECK(confirm->states.enabled);
    clickWidget(*h.ctx, *h.shell, *confirm);
    CHECK(waitUntil([&]() {
        return action && action->accessibleName == "Open form" && delivery->visible;
    }));
    CHECK(table.selectedMessageId() == first_id);
    CHECK(h.shell->find("workflow/hint")->accessibleName.find("DigitalOcean") != std::string::npos);
    CHECK(h.shell->find("delivery/overview")->value.find("1 Check delivery") != std::string::npos);
    CHECK(h.engine->isContactPermanentlySuppressed("abuse@digitalocean.com"));
    CHECK(!h.shell->resumeFailedButton().visible);
    assertAuditsPass(*h.shell, *h.ctx, 1024, 680, "delivery/rejected_form");
    std::vector<std::string> launches;
    insp.setPortalSpawnOverride([&](const std::vector<std::string>& argv) {
        CHECK(argv.size() == 2U);
        launches.push_back(argv.back());
        return 0;
    });
    h.ctx->copy("Existing clipboard");
    if (action) clickWidget(*h.ctx, *h.shell, *action);
    CHECK(launches.size() == 1 && launches[0] == "https://www.digitalocean.com/company/contact/abuse");
    CHECK(h.ctx->paste() == "Existing clipboard");
    CHECK(h.shell->top() && h.shell->top() == h.shell->find("form"));
    if (auto* copy = h.shell->find("form/copy/url_0")) {
        clickWidget(*h.ctx, *h.shell, *copy);
        CHECK(h.ctx->paste() == "https://spamorigin.example/claim/92");
    } else CHECK(false);
    auto* submitted = h.shell->find("form/submitted");
    CHECK(submitted && submitted->states.enabled);
    if (submitted) clickWidget(*h.ctx, *h.shell, *submitted);
    h.ctx->flushDeferred();
    pumpHeadless(h.loop, 80);
    CHECK(h.engine->store().getTargetById(*rejected_id)->form_submitted);
    CHECK(!h.engine->needsReportForm(*h.engine->store().getTargetById(*rejected_id)));
    CHECK(delivery->visible && server.receivedMessages().size() == 1U);
    CHECK(h.engine->store().getTargetById(*rejected_id)->decision_state == core::DecisionState::Rejected);
    clickWidget(*h.ctx, *h.shell, *progress);
    CHECK(!delivery->visible);

    // Future reports to this bounced mailbox use the form without another SMTP attempt.
    auto future_target = desk;
    future_target.msg_id = *first_id;
    future_target.decision_state = core::DecisionState::Suppressed;
    CHECK(h.engine->needsReportForm(future_target));
    future_target.decision_state = core::DecisionState::DeliveryUnknown;
    CHECK(!h.engine->needsReportForm(future_target));

    // A profile deleted outside this window must not leave the send controls busy.
    h.shell->clearToasts();
    h.engine->ingestRawBytes(buildSyntheticSpamEmail(91, "MissingProfile"), core::IngestSource::Cli);
    CHECK(h.engine->waitUntilIdle(std::chrono::seconds(10)));
    pumpHeadless(h.loop, 60);
    CHECK(h.engine->deleteProfile(h.shell->selectedSmtpProfileId()));
    h.shell->triggerSendBatch();
    CHECK(waitUntil([&]() { return h.shell->selectedSmtpProfileId() == 0; }));
    CHECK(h.shell->find("workflow/state")->accessibleName != "Sending");
    CHECK(h.shell->toastHost().count() == 1U);
    if (h.shell->toastHost().count()) {
        CHECK(h.shell->toastHost().children().back()->accessibleName == "Sending stopped");
    }
    CHECK(server.receivedMessages().size() == 1U);

    // 3. Verify mixed Partial / Failed / Sending row formatting & multi-pill inspector audits
    core::RowSummary r_sending;
    r_sending.msg_id = 101;
    r_sending.state = core::MessageState::Sending;
    r_sending.target_count = 4;
    r_sending.sent_count = 1;
    r_sending.sending_count = 1;
    r_sending.approved_count = 2;

    core::RowSummary r_partial_fail;
    r_partial_fail.msg_id = 102;
    r_partial_fail.state = core::MessageState::Reported;
    r_partial_fail.target_count = 3;
    r_partial_fail.sent_count = 2;
    r_partial_fail.failed_count = 1;

    core::RowSummary r_failed;
    r_failed.msg_id = 103;
    r_failed.state = core::MessageState::Failed;
    r_failed.target_count = 2;
    r_failed.failed_count = 2;

    table.setSummaries({r_sending, r_partial_fail, r_failed});
    CHECK(table.cellText(0, 1) == "SENDING 1/4");
    CHECK(table.cellText(1, 1) == "SENT 2/3 (1!)");
    CHECK(table.cellText(2, 1) == "FAILED 2/2");

    core::MessageDetail mixed;
    mixed.message.id = 102;
    mixed.message.subject_utf8 = "Mixed Delivery Status";
    mixed.message.injection_ip = "198.51.100.42";
    core::TargetRecord t1;
    t1.id = 501;
    t1.msg_id = 102;
    t1.abuse_contact = "abuse@isp-one.example";
    t1.operator_name = "ISP One";
    t1.decision_state = core::DecisionState::Accepted;
    core::TargetRecord t2;
    t2.id = 502;
    t2.msg_id = 102;
    t2.abuse_contact = "abuse@isp-two.example";
    t2.operator_name = "ISP Two";
    t2.decision_state = core::DecisionState::Rejected;
    core::TargetRecord t3;
    t3.id = 503;
    t3.msg_id = 102;
    t3.abuse_contact = "abuse@registrar.example";
    t3.operator_name = "Registrar";
    t3.decision_state = core::DecisionState::Approved;
    mixed.targets = {t1, t2, t3};
    insp.setMessageDetail(mixed);

    CHECK(insp.progressBadge().accessibleName == "PARTIAL / FAIL");
    CHECK(insp.progressBadge().tone == nuski::ui::StatusPill::Tone::Warning);
    CHECK(insp.progressBar().progress() > 0.30f && insp.progressBar().progress() < 0.36f);
    if (auto* p0 = dynamic_cast<nuski::ui::StatusPill*>(h.shell->find("inspector/targets/pill_0"))) {
        CHECK(p0->accessibleName == "SENT" && p0->tone == nuski::ui::StatusPill::Tone::Success);
    }
    if (auto* p1 = dynamic_cast<nuski::ui::StatusPill*>(h.shell->find("inspector/targets/pill_1"))) {
        CHECK(p1->accessibleName == "FAILED" && p1->tone == nuski::ui::StatusPill::Tone::Danger);
    }
    if (auto* p2 = dynamic_cast<nuski::ui::StatusPill*>(h.shell->find("inspector/targets/pill_2"))) {
        CHECK(p2->accessibleName == "READY" && p2->tone == nuski::ui::StatusPill::Tone::Info);
    }
    assertAuditsPass(*h.shell, *h.ctx, 1280U, 800U, "cockpit/mixed_progress_1280");
    assertAuditsPass(*h.shell, *h.ctx, 1920U, 1080U, "cockpit/mixed_progress_1920");
    mixed.targets[1].decision_state = core::DecisionState::DeliveryUnknown;
    insp.setMessageDetail(mixed);
    CHECK(insp.progressBadge().accessibleName == "UNCONFIRMED");
    CHECK(insp.progressBadge().tone == nuski::ui::StatusPill::Tone::Warning);
    assertAuditsPass(*h.shell, *h.ctx, 1024U, 680U, "cockpit/unconfirmed");

    // 4. Verify WebformDossier portal targets render as PORTAL (Info), uncheckable, and never
    //    penalize email ALL SENT progress!
    core::RowSummary r_portal_only;
    r_portal_only.msg_id = 104;
    r_portal_only.state = core::MessageState::Analyzed;
    r_portal_only.target_count = 0;
    r_portal_only.portal_count = 1;
    table.setSummaries({r_portal_only});
    CHECK(table.cellText(0, 1) == "PORTAL (1)");
    CHECK(table.cellText(0, 5) == "P:1");

    core::MessageDetail with_portal;
    with_portal.message.id = 105;
    with_portal.message.subject_utf8 = "Email Sent Plus Portal Target";
    with_portal.message.injection_ip = "198.51.100.42";
    core::TargetRecord t_sent;
    t_sent.id = 601;
    t_sent.msg_id = 105;
    t_sent.abuse_contact = "abuse@isp-one.example";
    t_sent.operator_name = "ISP One";
    t_sent.contact_kind = core::ContactKind::EmailArf;
    t_sent.decision_state = core::DecisionState::Accepted;
    core::TargetRecord t_portal;
    t_portal.id = 602;
    t_portal.msg_id = 105;
    t_portal.abuse_contact = "https://porkbun.com/abuse";
    t_portal.operator_name = "Porkbun (spam.example)";
    t_portal.contact_kind = core::ContactKind::WebformDossier;
    t_portal.decision_state = core::DecisionState::Draft;
    with_portal.targets = {t_sent, t_portal};
    insp.setMessageDetail(with_portal);

    CHECK(insp.progressBadge().accessibleName == "ALL SENT");
    CHECK(insp.progressBadge().tone == nuski::ui::StatusPill::Tone::Success);
    CHECK(insp.progressBar().progress() >= 0.99f);
    if (auto* p1 = dynamic_cast<nuski::ui::StatusPill*>(h.shell->find("inspector/targets/pill_1"))) {
        CHECK(p1->accessibleName == "PORTAL" && p1->tone == nuski::ui::StatusPill::Tone::Info);
    } else {
        CHECK(false);
    }
    if (auto* cb1 = dynamic_cast<nuski::ui::CheckBox*>(h.shell->find("inspector/targets/check_1"))) {
        CHECK(!cb1->states.enabled);
        CHECK(!cb1->states.checked);
    } else {
        CHECK(false);
    }
    assertAuditsPass(*h.shell, *h.ctx, 1280U, 800U, "cockpit/portal_progress_1280");
    assertAuditsPass(*h.shell, *h.ctx, 1920U, 1080U, "cockpit/portal_progress_1920");
}

} // namespace

int main() {
    core::initProcessRuntime();
    const auto font = nuski::gfx::FontFace::loadFile(test::stringToUtf8Path(NUSKI_TEST_FONT));
    if (!font.has_value()) {
        std::cerr << "[FATAL] Failed to load NUSKI_TEST_FONT: " << NUSKI_TEST_FONT << "\n";
        return 1;
    }

    testCliPaths();
    testStatisticsDashboard(*font);
    testWorkspaceTools(*font);
    testReplyFolder(*font);
    testAboutAndThemes(*font);
    testFileDropAndPasteIngest(*font);
    testForensicEditorReflow(*font);
    testCoalescing500And5000Rows(*font);
    testFocusScopedShortcutsUndoAndGlobals(*font);
    testIgnoreAndDelete(*font);
    testWhitelistActionsAndSettings(*font);
    testInspectorTabsAndPortals(*font);
    testSettingsSecretIsolationAndCrud(*font);
    testUiEngineIntegrationFixes(*font);
    testDirectReportForms(*font);
    testBulkArchive(*font);
    testResumeFailed(*font);
    testNuskiAgentAudits(*font);
    testSmtpTestButtonAndSendProgress(*font);

    if (g_failures != 0) {
        std::cerr << "test_ui_agent FAILED with " << g_failures << " failure(s).\n";
        return 1;
    }
    std::cout << "test_ui_agent PASSED (all headless UI, secret isolation, and nuski_agent audits clean).\n";
    return 0;
}
