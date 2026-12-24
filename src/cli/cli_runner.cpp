#include "cli/cli_runner.h"

#include "cli/engine_facade.h"
#include "dispatch/oauth.h"
#include "core/app_info.h"
#include "core/paths.h"
#include "core/sanitize.h"

#include <nuski/core/cli.h>
#include <nuski/core/json.h>

#include <atomic>
#include <charconv>
#include <chrono>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#include <csignal>
#endif

namespace spamsheriff::cli {

namespace {

using nuski::core::JsonValue;

std::atomic<bool> g_watch_stop_requested{false};

#ifdef _WIN32
BOOL WINAPI handleWatchStopSignal(DWORD event) noexcept {
    if (event != CTRL_C_EVENT && event != CTRL_BREAK_EVENT) {
        return FALSE;
    }
    g_watch_stop_requested.store(true, std::memory_order_release);
    return TRUE;
}
#else
void handleWatchStopSignal(int /*sig*/) noexcept {
    g_watch_stop_requested.store(true, std::memory_order_release);
}
#endif

class WatchStopHandler {
public:
    WatchStopHandler() {
        g_watch_stop_requested.store(false, std::memory_order_release);
#ifdef _WIN32
        installed = ::SetConsoleCtrlHandler(handleWatchStopSignal, TRUE) != FALSE;
#else
        prev_int_ = std::signal(SIGINT, handleWatchStopSignal);
        prev_term_ = std::signal(SIGTERM, handleWatchStopSignal);
        installed = prev_int_ != SIG_ERR && prev_term_ != SIG_ERR;
#endif
    }

    ~WatchStopHandler() {
#ifdef _WIN32
        if (installed) (void)::SetConsoleCtrlHandler(handleWatchStopSignal, FALSE);
#else
        if (prev_int_ != SIG_ERR) (void)std::signal(SIGINT, prev_int_);
        if (prev_term_ != SIG_ERR) (void)std::signal(SIGTERM, prev_term_);
#endif
    }

    WatchStopHandler(const WatchStopHandler&) = delete;
    WatchStopHandler& operator=(const WatchStopHandler&) = delete;

    bool installed = false;

private:
#ifndef _WIN32
    void (*prev_int_)(int) = SIG_ERR;
    void (*prev_term_)(int) = SIG_ERR;
#endif
};

std::optional<int64_t> parsePositiveInt64(std::string_view sv) noexcept {
    if (sv.empty()) {
        return std::nullopt;
    }
    int64_t val = 0;
    const auto res = std::from_chars(sv.data(), sv.data() + sv.size(), val);
    if (res.ec != std::errc{} || res.ptr != sv.data() + sv.size() || val <= 0) {
        return std::nullopt;
    }
    return val;
}

JsonValue::Array toJsonStringArray(const std::vector<std::string>& items) {
    JsonValue::Array arr;
    arr.reserve(items.size());
    for (const auto& s : items) {
        arr.emplace_back(core::sanitizeUtf8(s));
    }
    return arr;
}

} // namespace

void printCliUsage(std::ostream& out, std::string_view program_name) {
    out << "SpamSheriff " << SPAMSHERIFF_VERSION << " — Native Forensic Email Abuse Investigator\n"
        << "Usage: " << program_name << " [options] [paths...]\n"
        << "Options:\n"
        << "  --analyze <path>              Analyze .eml/.mbox file or directory\n"
        << "  --include-chain               Include a recipient-specific chain summary in reports\n"
        << "  --dry-run                     Skip SMTP delivery (analysis can still use the network)\n"
        << "  --resume                      Retry eligible reports and send approved reports\n"
        << "  --send                        Dispatch approved reports via configured SMTP profile\n"
        << "  --imap-pull                   Pull messages from configured IMAP profile\n"
        << "  --watch                       Monitor configured watch folder\n"
        << "  --calibrate-mailhosts <dir>   Calibrate trusted ingress mailhosts from good samples\n"
        << "  --arf-out <dir>               Write composed RFC 5965 ARF .eml drafts to directory\n"
        << "  --data-dir <dir>              Override runtime state directory\n"
        << "  --json                        Emit machine-readable JSON output\n"
        << "  --opsec <passive|active>      Set OpSec mode (default: passive)\n"
        << "  --smtp-profile <id>           Select SMTP profile ID for --send or --resume\n"
        << "  --imap-profile <id>           Select IMAP profile ID for --imap-pull\n"
        << "  --imap-folder <name>          IMAP folder name for --imap-pull (default: INBOX)\n"
        << "  --watch-dir <dir>             Override the watched directory (requires --watch)\n"
        << "  --smtp-ca-file <path>         Custom PEM CA bundle for SMTP/IMAP TLS verification\n"
        << "  --smtp-verify-host <host>     Expected TLS verification hostname for SMTP/IMAP\n"
        << "  --help                        Show this help message\n"
        << "  --version                     Show version information\n\n"
        << core::kCopyright << " (AGPL-3.0-only)\n"
        << core::kWebsite << "\n" << core::kWarrantyNotice << "\n";
}

CliOptions parseCliArgs(const std::vector<std::string>& args) {
    CliOptions opts;

    nuski::CliParser parser;
    parser.addFlag("dry-run");
    parser.addFlag("include-chain");
    parser.addFlag("json");
    parser.addFlag("send");
    parser.addFlag("resume");
    parser.addFlag("oauth-import");
    parser.addFlag("imap-pull");
    parser.addFlag("watch");

    parser.addOption("analyze");
    parser.addOption("calibrate-mailhosts");
    parser.addOption("arf-out");
    parser.addOption("data-dir");
    parser.addOption("opsec");
    parser.addOption("smtp-profile");
    parser.addOption("imap-profile");
    parser.addOption("imap-folder");
    parser.addOption("watch-dir");
    parser.addOption("smtp-ca-file");
    parser.addOption("smtp-verify-host");

    std::vector<std::string_view> options;
    for (std::size_t i = 0; i < args.size(); ++i) {
        const auto& arg = args[i];
        if (arg.find('\0') != arg.npos || !core::isValidUtf8(arg)) {
            opts.parse_error = "expected UTF-8 command-line arguments";
            return opts;
        }
        if (i == 0) {
            auto name = core::utf8ToPath(arg).filename();
            if (core::toLowerAscii(core::pathToUtf8(name.extension())) == ".exe") {
                name.replace_extension();
            }
            if (!name.empty()) {
                opts.program_name = core::pathToUtf8(name);
            }
#ifdef __APPLE__
            if (opts.program_name == "SpamSheriff") opts.program_name = "spamsheriff";
#endif
        } else {
            options.emplace_back(arg);
        }
    }
    const nuski::CliResult parsed = parser.parse(options);
    if (parsed.helpRequested()) {
        opts.help_requested = true;
        return opts;
    }
    if (parsed.versionRequested()) {
        opts.version_requested = true;
        return opts;
    }
    if (!parsed) {
        opts.parse_error = parsed.error;
        return opts;
    }

    opts.dry_run = parsed.has("dry-run");
    opts.include_chain = parsed.has("include-chain");
    opts.json_output = parsed.has("json");
    opts.send = parsed.has("send");
    opts.resume = parsed.has("resume");
    opts.oauth_import = parsed.has("oauth-import");
    opts.imap_pull = parsed.has("imap-pull");
    opts.watch = parsed.has("watch");

    if (const auto v = parsed.value("analyze"); v.has_value()) {
        opts.analyze_path = core::utf8ToPath(*v);
    }
    if (const auto v = parsed.value("calibrate-mailhosts"); v.has_value()) {
        opts.calibrate_mailhosts_dir = core::utf8ToPath(*v);
    }
    if (const auto v = parsed.value("arf-out"); v.has_value()) {
        opts.arf_out_dir = core::utf8ToPath(*v);
    }
    if (const auto v = parsed.value("data-dir"); v.has_value()) {
        opts.data_dir = core::utf8ToPath(*v);
    }
    if (const auto v = parsed.value("watch-dir"); v.has_value()) {
        if (!opts.watch) {
            opts.parse_error = "--watch-dir requires --watch";
            return opts;
        }
        opts.watch_dir = core::utf8ToPath(*v);
    }
    if (const auto v = parsed.value("smtp-ca-file"); v.has_value()) {
        opts.smtp_ca_file = core::utf8ToPath(*v);
    }
    if (const auto v = parsed.value("smtp-verify-host"); v.has_value()) {
        opts.smtp_verify_host = std::string(*v);
    }
    if (const auto v = parsed.value("imap-folder"); v.has_value()) {
        opts.imap_folder = std::string(*v);
    }

    if (const auto v = parsed.value("opsec"); v.has_value()) {
        const std::string low = core::toLowerAscii(*v);
        if (low == "passive") {
            opts.opsec_mode = core::OpSecMode::Passive;
        } else if (low == "active") {
            opts.opsec_mode = core::OpSecMode::Active;
        } else {
            opts.parse_error = "invalid --opsec value (expected 'passive' or 'active'): " + std::string(*v);
            return opts;
        }
    }

    if (const auto v = parsed.value("smtp-profile"); v.has_value()) {
        const auto id = parsePositiveInt64(*v);
        if (!id.has_value()) {
            opts.parse_error = "invalid --smtp-profile ID: " + std::string(*v);
            return opts;
        }
        opts.smtp_profile_id = *id;
    }

    if (const auto v = parsed.value("imap-profile"); v.has_value()) {
        const auto id = parsePositiveInt64(*v);
        if (!id.has_value()) {
            opts.parse_error = "invalid --imap-profile ID: " + std::string(*v);
            return opts;
        }
        opts.imap_profile_id = *id;
    }

    for (const auto& pos : parsed.positionals) {
        opts.positional_paths.push_back(core::utf8ToPath(pos));
    }

    return opts;
}

int runCli(
    const CliOptions& opts,
    std::ostream& stdout_stream,
    std::ostream& stderr_stream) {
    if (opts.help_requested) {
        printCliUsage(stdout_stream, opts.program_name);
        return 0;
    }
    if (opts.version_requested) {
        stdout_stream << "SpamSheriff " << SPAMSHERIFF_VERSION << "\n";
        return 0;
    }
    if (!opts.ok()) {
        stderr_stream << "Error: " << opts.parse_error << "\n";
        return 2;
    }

    const bool needs_analysis =
        opts.analyze_path.has_value() ||
        !opts.positional_paths.empty() ||
        opts.imap_pull ||
        opts.watch;

    EngineOptions eopts;
    if (opts.data_dir.has_value()) {
        eopts.data_dir = *opts.data_dir;
    }
    eopts.initial_opsec_mode = opts.opsec_mode;
    eopts.include_chain = opts.include_chain;
    eopts.auto_start_whodis = needs_analysis;

    if (opts.smtp_ca_file.has_value() || opts.smtp_verify_host.has_value()) {
        dispatch::TlsClientConfig tls_cfg;
        if (opts.smtp_ca_file.has_value()) {
            tls_cfg.ca_file = core::pathToUtf8(*opts.smtp_ca_file);
            tls_cfg.use_default_verify_paths = false;
        }
        if (opts.smtp_verify_host.has_value()) {
            tls_cfg.verify_hostname = *opts.smtp_verify_host;
        }
        eopts.smtp_tls_override = tls_cfg;
        eopts.imap_tls_override = tls_cfg;
    }

    EngineFacade engine(std::move(eopts));
    std::string init_err;
    if (!engine.initialize(&init_err)) {
        stderr_stream << "Error: engine initialization failed: " << init_err << "\n";
        return 1;
    }

    if (opts.oauth_import) {
        // Private stdin pipe from the browser sign-in helper. Never read credentials from argv.
        std::string provider, address, expiry, token;
        if (!std::getline(std::cin, provider) || !std::getline(std::cin, address) ||
            !std::getline(std::cin, expiry) || !std::getline(std::cin, token) || token.size() > 32768) {
            core::cleanseString(token);
            return 2;
        }
        std::string entry =
            std::string(dispatch::oauth::marker) + provider + "\n" + address + "\n" + expiry + "\n" + token;
        core::cleanseString(token);
        bool ok = true;
        for (auto kind : {core::ProfileKind::Imap, core::ProfileKind::Smtp}) {
            auto p = dispatch::oauth::profile(provider, address, kind);
            if (!p) {
                ok = false;
                break;
            }
            auto check = dispatch::oauth::encode(*p, entry);
            if (check.empty()) {
                ok = false;
                break;
            }
            core::cleanseString(check);
            for (auto& old : engine.listProfiles(kind)) {
                if (old.label == p->label && old.host == p->host && old.username == p->username &&
                    old.tls_mode == p->tls_mode && old.port == p->port) {
                    p->id = old.id;
                    p->rate_preset = old.rate_preset;
                    break;
                }
            }
            ok = p->id ? engine.updateProfile(*p, entry) : engine.saveProfile(*p, entry).has_value();
            if (!ok) break;
        }
        core::cleanseString(entry);
        if (!ok) stderr_stream << "Could not save all OAuth profiles. Check the account and sign in again.\n";
        return ok ? 0 : 1;
    }

    int exit_code = 0;
    std::optional<forensics::MailhostCalibrationResult> cal_result;
    std::optional<dispatch::ImapPullResult> imap_result;
    std::vector<DispatchItemResult> dispatch_results;
    std::size_t arf_written = 0U;

    // 1. Optional mailhost calibration
    if (opts.calibrate_mailhosts_dir.has_value()) {
        cal_result = engine.calibrateMailhostsFromDir(*opts.calibrate_mailhosts_dir, true);
        if (!cal_result->ok) {
            stderr_stream << "Error: mailhost calibration failed: " << cal_result->error << "\n";
            exit_code = 1;
        }
    }

    // 2. Optional IMAP pull
    if (exit_code == 0 && opts.imap_pull) {
        std::string imap_err;
        imap_result = engine.pullImapFolderSync(
            opts.imap_profile_id, opts.imap_folder, false, true, &imap_err);
        if (!imap_result->ok) {
            stderr_stream << "Error: IMAP pull failed: " << imap_err << "\n";
            exit_code = 1;
        } else if (!engine.waitUntilIdle(std::chrono::seconds(60))) {
            stderr_stream << "Error: timed out waiting for pulled messages to finish analysis\n";
            exit_code = 1;
        }
    }

    // 3. Optional local file/directory analysis
    if (exit_code == 0 && (opts.analyze_path.has_value() || !opts.positional_paths.empty())) {
        std::vector<std::filesystem::path> paths;
        if (opts.analyze_path.has_value()) {
            paths.push_back(*opts.analyze_path);
        }
        for (const auto& p : opts.positional_paths) {
            paths.push_back(p);
        }

        for (const auto& p : paths) {
            std::error_code ec;
            if (!std::filesystem::exists(p, ec) || ec) {
                stderr_stream << "Error: input path does not exist: " << core::pathToUtf8(p) << "\n";
                exit_code = 1;
                break;
            }
        }

        if (exit_code == 0) {
            engine.ingestFiles(std::move(paths), core::IngestSource::Cli);
            if (!engine.waitUntilIdle(std::chrono::seconds(60))) {
                stderr_stream << "Error: analysis timed out before reaching idle\n";
                exit_code = 1;
            }
        }
    }

    // 4. Optional ARF draft export
    if (exit_code == 0 && opts.arf_out_dir.has_value()) {
        std::string arf_err;
        arf_written = engine.writeArfDraftsToDir(*opts.arf_out_dir, std::nullopt, &arf_err);
        if (!arf_err.empty()) {
            stderr_stream << "Error: ARF draft export failed: " << arf_err << "\n";
            exit_code = 1;
        }
    }

    // 5. Optional SMTP dispatch
    BatchDispatchSummary batch;
    std::string resume_hint;
    if (exit_code == 0 && (opts.send || opts.resume)) {
        EngineObservers observers;
        observers.on_batch_complete = [&](const BatchDispatchSummary& result) { batch = result; };
        engine.setObservers(std::move(observers));
        std::string send_err;
        const bool ok = opts.resume
            ? engine.resumeFailedBatchSync(opts.smtp_profile_id, opts.dry_run, true, &dispatch_results, &send_err)
            : engine.sendApprovedBatchSync(opts.smtp_profile_id, opts.dry_run, &dispatch_results, &send_err);
        engine.setObservers({});
        if (batch.quota_exceeded || batch.profile_paused) {
            resume_hint = batch.quota_exceeded
                ? "After the quota resets, run --resume --smtp-profile "
                : "After reviewing the SMTP rejection, run --resume --smtp-profile ";
            resume_hint += std::to_string(batch.profile_id);
        }
        if (!ok) {
            stderr_stream << "Error: dispatch failed: " << send_err << "\n";
            exit_code = 1;
        }
    }

    // 6. Optional watch folder loop (--watch)
    if (exit_code == 0 && opts.watch) {
        const std::filesystem::path wdir = opts.watch_dir.has_value()
            ? *opts.watch_dir
            : ((opts.data_dir.has_value() ? *opts.data_dir : core::defaultDataDir()) / "watch");
        std::string werr;
        const WatchStopHandler handler;
        if (!handler.installed) {
            stderr_stream << "Error: cannot install watch stop handler\n";
            exit_code = 1;
        } else if (!engine.startWatchFolder(wdir, &werr)) {
            stderr_stream << "Error: failed to start watch folder: " << werr << "\n";
            exit_code = 1;
        } else {
            while (!g_watch_stop_requested.load(std::memory_order_acquire)) {
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
            }
            engine.stopWatchFolder();
            (void)engine.waitUntilIdle(std::chrono::seconds(30));
        }
    }

    // 7. Emit output
    const auto rows = engine.listRowSummaries();
    const auto metrics = engine.whodisMetrics();

    if (opts.json_output) {
        JsonValue::Object root;
        root.emplace("version", std::string(SPAMSHERIFF_VERSION));
        root.emplace("ok", exit_code == 0);
        root.emplace("opsec_mode", std::string(core::toString(opts.opsec_mode)));
        root.emplace("dry_run", opts.dry_run);
        root.emplace("arf_written", static_cast<int64_t>(arf_written));

        if (cal_result.has_value()) {
            JsonValue::Object cal;
            cal.emplace("ok", cal_result->ok);
            cal.emplace("error", core::sanitizeUtf8(cal_result->error));
            cal.emplace("sample_count", static_cast<int64_t>(cal_result->sample_count));
            cal.emplace("matched_samples", static_cast<int64_t>(cal_result->matched_samples));
            cal.emplace("consensus_ratio", cal_result->consensus_ratio);
            cal.emplace("mailhost_id", cal_result->mailhost.id);
            cal.emplace("trusted_domains", toJsonStringArray(cal_result->mailhost.trusted_domains));
            cal.emplace("trusted_cidrs", toJsonStringArray(cal_result->mailhost.trusted_cidrs));
            cal.emplace("authserv_ids", toJsonStringArray(cal_result->mailhost.authserv_ids));
            root.emplace("calibration", std::move(cal));
        }

        if (imap_result.has_value()) {
            JsonValue::Object im;
            im.emplace("ok", imap_result->ok);
            im.emplace("uidvalidity", static_cast<int64_t>(imap_result->uidvalidity));
            im.emplace("new_last_uid", static_cast<int64_t>(imap_result->new_last_uid));
            im.emplace("fetched_count", static_cast<int64_t>(imap_result->messages.size()));
            root.emplace("imap_pull", std::move(im));
        }

        JsonValue::Array msgs_arr;
        msgs_arr.reserve(rows.size());
        for (const auto& row : rows) {
            const auto detail = engine.getMessageDetail(row.msg_id);
            JsonValue::Object mo;
            mo.emplace("id", row.msg_id);
            mo.emplace("cluster_id", core::sanitizeUtf8(row.cluster_id));
            mo.emplace("arrived_at", row.arrived_at);
            mo.emplace("subject", core::sanitizeUtf8(row.subject_utf8));
            mo.emplace("from_domain", core::sanitizeUtf8(row.from_domain));
            mo.emplace("injection_ip", core::sanitizeUtf8(row.injection_ip));
            mo.emplace("origin_asn", static_cast<int64_t>(row.origin_asn));
            mo.emplace("state", std::string(core::toString(row.state)));

            if (detail.has_value()) {
                mo.emplace("sha256", core::sanitizeUtf8(detail->message.sha256));
                JsonValue::Object auth_obj;
                auth_obj.emplace("spf", std::string(core::toString(detail->auth.spf_verdict)));
                auth_obj.emplace("dkim", std::string(core::toString(detail->auth.dkim_verdict)));
                auth_obj.emplace("dmarc", std::string(core::toString(detail->auth.dmarc_verdict)));
                auth_obj.emplace("arc", std::string(core::toString(detail->auth.arc_verdict)));
                mo.emplace("auth", std::move(auth_obj));

                JsonValue::Array t_arr;
                t_arr.reserve(detail->targets.size());
                for (const auto& t : detail->targets) {
                    JsonValue::Object to;
                    to.emplace("id", t.id);
                    to.emplace("role", std::string(core::toString(t.role)));
                    to.emplace("operator_name", core::sanitizeUtf8(t.operator_name));
                    to.emplace("abuse_contact", core::sanitizeUtf8(t.abuse_contact));
                    to.emplace("contact_kind", std::string(core::toString(t.contact_kind)));
                    to.emplace("evidence_class", std::string(core::toString(t.evidence_class)));
                    to.emplace("confidence", t.confidence);
                    to.emplace("decision_state", std::string(core::toString(t.decision_state)));
                    to.emplace("eligibility_flags", static_cast<int64_t>(t.eligibility_flags));
                    to.emplace("reasons_json", core::sanitizeUtf8(t.reasons_json));
                    t_arr.emplace_back(std::move(to));
                }
                mo.emplace("targets", std::move(t_arr));
            }
            msgs_arr.emplace_back(std::move(mo));
        }
        root.emplace("messages", std::move(msgs_arr));

        JsonValue::Array disp_arr;
        disp_arr.reserve(dispatch_results.size());
        for (const auto& d : dispatch_results) {
            JsonValue::Object do_obj;
            do_obj.emplace("target_id", d.target_id);
            do_obj.emplace("msg_id", d.msg_id);
            do_obj.emplace("outbox_id", d.outbox_id);
            do_obj.emplace("abuse_contact", core::sanitizeUtf8(d.abuse_contact));
            do_obj.emplace("dry_run", d.dry_run);
            do_obj.emplace("final_state", std::string(core::toString(d.smtp_result.final_state)));
            do_obj.emplace("quota_exceeded", d.smtp_result.quota_exceeded);
            do_obj.emplace("retry_after_seconds", d.smtp_result.retry_after_seconds);
            do_obj.emplace("smtp_code", static_cast<int64_t>(d.smtp_result.smtp_code));
            do_obj.emplace("enhanced_code", core::sanitizeUtf8(d.smtp_result.enhanced_code));
            do_obj.emplace("error_detail", core::sanitizeUtf8(d.smtp_result.error_detail));
            disp_arr.emplace_back(std::move(do_obj));
        }
        root.emplace("dispatches", std::move(disp_arr));
        root.emplace("quota_exceeded", batch.quota_exceeded);
        root.emplace("profile_paused", batch.profile_paused);
        root.emplace("retry_after_seconds", batch.retry_after_seconds);
        root.emplace("deferred_count", static_cast<int64_t>(batch.deferred_count));
        root.emplace("pause_or_quota_detail", core::sanitizeUtf8(batch.pause_or_quota_detail));
        if (!resume_hint.empty()) root.emplace("resume_hint", resume_hint);

        JsonValue::Object wm;
        wm.emplace("total_ip_lookups", static_cast<int64_t>(metrics.total_ip_lookups));
        wm.emplace("cidr_cache_hits", static_cast<int64_t>(metrics.cidr_cache_hits));
        wm.emplace("whodis_batches_sent", static_cast<int64_t>(metrics.whodis_batches_sent));
        wm.emplace("whodis_targets_queried", static_cast<int64_t>(metrics.whodis_targets_queried));
        root.emplace("whodis_metrics", std::move(wm));

        stdout_stream << JsonValue(std::move(root)).serialize(2) << "\n";
    } else if (exit_code == 0) {
        stdout_stream << "SpamSheriff " << SPAMSHERIFF_VERSION
                      << " | messages=" << rows.size()
                      << " | arf_written=" << arf_written
                      << " | dispatches=" << dispatch_results.size();
        if (opts.send || opts.resume) {
            stdout_stream << " | quota_exceeded=" << (batch.quota_exceeded ? "true" : "false")
                          << " | retry_after_seconds=" << batch.retry_after_seconds
                          << " | deferred=" << batch.deferred_count;
        }
        stdout_stream << "\n";
        if (!resume_hint.empty()) {
            stdout_stream << batch.pause_or_quota_detail << "\n" << resume_hint << "\n";
        }
    }

    engine.shutdown();
    return exit_code;
}

} // namespace spamsheriff::cli
