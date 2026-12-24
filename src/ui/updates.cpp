#include "ui/tool_dialog.h"
#include "core/paths.h"
#include "core/platform_file.h"
#include "core/release.h"
#include <curl/curl.h>
#include <thread>

namespace spamsheriff::ui {
namespace {
struct Transfer {
    size_t limit;
    std::string data;
    std::stop_token stop;
    static size_t write(char* ptr, size_t size, size_t count, void* opaque) noexcept {
        auto& t = *static_cast<Transfer*>(opaque);
        if (!size || count > (t.limit - t.data.size()) / size || t.stop.stop_requested()) return 0;
        try {
            t.data.append(ptr, size * count);
            return size * count;
        } catch (...) {
            return 0;
        }
    }
    static int cancel(void* opaque, curl_off_t, curl_off_t, curl_off_t, curl_off_t) {
        return static_cast<Transfer*>(opaque)->stop.stop_requested();
    }
    bool fetch(const std::string& url) {
        auto* h = curl_easy_init();
        if (!h) return false;
        curl_easy_setopt(h, CURLOPT_URL, url.c_str());
        curl_easy_setopt(h, CURLOPT_USERAGENT, "SpamSheriff/" SPAMSHERIFF_VERSION);
        curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, &write);
        curl_easy_setopt(h, CURLOPT_WRITEDATA, this);
        curl_easy_setopt(h, CURLOPT_XFERINFOFUNCTION, &cancel);
        curl_easy_setopt(h, CURLOPT_XFERINFODATA, this);
        curl_easy_setopt(h, CURLOPT_NOPROGRESS, 0L);
        curl_easy_setopt(h, CURLOPT_NOSIGNAL, 1L);
        curl_easy_setopt(h, CURLOPT_CONNECTTIMEOUT, 8L);
        curl_easy_setopt(h, CURLOPT_TIMEOUT, 120L);
        curl_easy_setopt(h, CURLOPT_FAILONERROR, 1L);
#if LIBCURL_VERSION_NUM >= 0x075500
        const bool secure = curl_easy_setopt(h, CURLOPT_REDIR_PROTOCOLS_STR, "https") == CURLE_OK;
#else
        const bool secure =
            curl_easy_setopt(h, CURLOPT_REDIR_PROTOCOLS, static_cast<long>(CURLPROTO_HTTPS)) == CURLE_OK;
#endif
        curl_easy_setopt(h, CURLOPT_FOLLOWLOCATION, 1L);
        curl_easy_setopt(h, CURLOPT_MAXREDIRS, 4L);
        bool ok = secure && curl_easy_perform(h) == CURLE_OK;
        long status = 0;
        curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &status);
        curl_easy_cleanup(h);
        return ok && status == 200 && !stop.stop_requested();
    }
};
class Updates final : public ToolDialog {
public:
    explicit Updates(nuski::EventLoop& loop) : ToolDialog("updates", "Software updates"), poster_(loop.poster()) {
        preferred = {700, 368};
        label(body, "Installed version " SPAMSHERIFF_VERSION, 18);
        info_ = &label(
            body,
            "Check the latest public release on GitHub. No email, account or case data is sent. The installer is "
            "saved only if its SHA-256 matches the release metadata. Run it yourself after closing SpamSheriff.");
        start_ = button(buttonBar, "check", "Check now", [this] { check(); }, true);
        done();
    }

private:
    void check() {
        std::filesystem::path path;
        if (asset_) {
            if (!contextPtr()->window) return;
            nuski::window::FileDialogOptions opts;
            opts.title = "Save verified download";
            opts.defaultName = asset_->name;
            auto out = nuski::window::saveFileDialog(contextPtr()->window, opts);
            if (!out || out->empty()) return;
            path = core::utf8ToPath(*out);
        }
        start_->setLoading(true);
        feedback(asset_ ? "Downloading and checking file" : "Checking GitHub");
        worker_ = std::jthread([weak = nuski::WeakRef<Updates>(*this), poster = poster_, asset = asset_,
                                path](std::stop_token stop) mutable {
            std::string status;
            if (!asset) {
                Transfer t{2 * 1024 * 1024, {}, stop};
#if defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))
                const char* suffix = "-windows-amd64-setup.exe";
#elif defined(__APPLE__) && defined(__aarch64__)
                const char* suffix = "-macos-arm64.dmg";
#elif defined(__linux__) && defined(__x86_64__)
                const char* suffix = "-linux-x86_64.tar.gz";
#else
                const char* suffix = "";
#endif
                if (t.fetch("https://api.github.com/repos/masterhej/spamsheriff/releases/latest"))
                    asset = release::select(t.data, suffix);
                if (!asset)
                    status = "No verifiable build found. Check the connection and release page.";
                else if (release::version(asset->tag) <= release::version(SPAMSHERIFF_VERSION)) {
                    status = "You have the latest release.";
                    asset.reset();
                } else
                    status = "New release available.";
            } else {
                Transfer t{256 * 1024 * 1024, {}, stop};
                if (!t.fetch(asset->url))
                    status = "Could not download the file.";
                else if (!asset->matches(t.data))
                    status = "Digest mismatch. Download discarded.";
                else if (!core::writeFileAtomicallySecure(
                             path, {reinterpret_cast<const uint8_t*>(t.data.data()), t.data.size()}, false))
                    status = "Choose a new writable filename.";
                else
                    status = "Download verified and saved.";
            }
            if (stop.stop_requested()) return;
            poster.post(weak, [asset = std::move(asset), status](Updates& self) {
                self.start_->setLoading(false);
                self.feedback(status);
                self.asset_ = asset;
                if (asset) {
                    self.info_->accessibleName = asset->name + "\n" + asset->digest;
                    self.start_->accessibleName = "Download";
                }
            });
        });
    }
    nuski::EventLoop::Poster poster_;
    Label* info_{};
    Button* start_{};
    std::optional<release::Asset> asset_;
    std::jthread worker_;
};
} // namespace
void AppShell::openUpdates() {
    push(std::make_unique<Updates>(loop_), ctx_);
}
} // namespace spamsheriff::ui
