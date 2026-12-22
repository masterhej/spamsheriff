#pragma once

#include "cli/engine_facade.h"
#include "core/types.h"
#include "core/vault.h"

#include <nuski/core/event_loop.h>
#include <nuski/ui/controls.h>
#include <nuski/ui/desktop_controls.h>
#include <nuski/ui/layout.h>
#include <nuski/ui/overlays.h>
#include <nuski/ui/scroll_area.h>
#include <nuski/ui/text_controls.h>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace spamsheriff::ui {

// Password input control that keeps plaintext strictly inside a private core::SecureString
// (heap-backed and scrubbed with OPENSSL_cleanse) while keeping LineEdit::value strictly equal
// to std::string(char_count, '*'). Zero plaintext bytes ever appear in Widget::value,
// AgentBridge::tree.query output, or accessibility observers.
class SecretLineEdit : public nuski::ui::LineEdit {
public:
    SecretLineEdit();
    ~SecretLineEdit() override;

    void setSecret(std::string_view plaintext);
    void clearSecret();
    [[nodiscard]] std::string_view secretView() const noexcept { return secret_.view(); }
    [[nodiscard]] bool secretEmpty() const noexcept { return secret_.empty(); }
    [[nodiscard]] core::SecureString copySecret() const;

    bool onKey(const nuski::window::KeyEvent& e, nuski::ui::UiContext& c) override;
    bool onText(const nuski::window::TextInputEvent& e, nuski::ui::UiContext& c) override;
    bool onPreedit(const nuski::window::ImePreeditEvent& e, nuski::ui::UiContext& c) override;

    nuski::Signal<> secretChanged;

private:
    void replaceSecretRange(std::size_t mask_start, std::size_t mask_end, std::string_view replacement);

    core::SecureString secret_;
};

// 4-tab modal Settings dialog inside a ScrollArea:
//   Tab 0 ("profiles"):   SMTP / IMAP profile CRUD with SecretLineEdit
//   Tab 1 ("mailhosts"):  User identities, Trusted mailhosts, Auto-Calibrate
//   Tab 2 ("automation"): Canary Gate, Watch Folder, OpSec Mode & socks5h:// Proxy
//   Tab 3 ("whitelist"):  Trusted sender addresses and domains
class SettingsDialog : public nuski::ui::ModalDialog {
public:
    explicit SettingsDialog(cli::EngineFacade* engine, nuski::EventLoop* loop = nullptr);

    void selectTab(std::string_view key);
    [[nodiscard]] std::string_view currentTabKey() const noexcept;
    void refreshFromEngine();
    void showSendingSetupHint();

    [[nodiscard]] SecretLineEdit& passwordEdit() noexcept { return *prof_password_; }
    [[nodiscard]] nuski::ui::LineEdit& profileLabelEdit() noexcept { return *prof_label_; }
    [[nodiscard]] nuski::ui::LineEdit& profileHostEdit() noexcept { return *prof_host_; }
    [[nodiscard]] nuski::ui::LineEdit& profilePortEdit() noexcept { return *prof_port_; }
    [[nodiscard]] nuski::ui::LineEdit& profileUsernameEdit() noexcept { return *prof_username_; }
    [[nodiscard]] nuski::ui::Button& saveProfileButton() noexcept { return *prof_save_btn_; }
    [[nodiscard]] nuski::ui::Button& testProfileButton() noexcept { return *prof_test_btn_; }
    [[nodiscard]] nuski::ui::StatusPill& profileTestBadge() noexcept { return *prof_test_badge_; }
    [[nodiscard]] std::string profileStatusText() const;
    [[nodiscard]] nuski::ui::Button& closeButton() noexcept { return *close_btn_; }

    [[nodiscard]] std::string proxyUrl() const noexcept { return configured_proxy_url_; }
    [[nodiscard]] std::string canaryStatusText() const;

    nuski::Signal<> profilesChanged;
    nuski::Signal<std::string> whitelistChanged;
    nuski::Signal<core::OpSecMode> opsecModeChanged;
    nuski::Signal<bool> autoSendEligibilityChanged;
    nuski::Signal<std::string> statusMessage;

private:
    void buildProfilesTab(nuski::ui::FlexBox& page);
    void buildMailhostsTab(nuski::ui::FlexBox& page);
    void buildAutomationTab(nuski::ui::FlexBox& page);

    void buildWhitelistTab(nuski::ui::FlexBox& page);
    void onAddWhitelist();
    void rebuildWhitelist();

    void rebuildProfileSelector();
    void loadProfileIntoForm(std::optional<int64_t> profile_id);
    void clearProfileForm();
    void resetProfileTestIndicator();
    void onSaveProfile();
    void onTestProfile();
    void onDeleteProfile();

    void onAddIdentity();
    void onAddMailhost();
    void onAutoCalibrate();
    void refreshMailhostsAndIdentitiesSummary();

    void onSendCanary();
    void onConfirmCanary();
    void onStartWatch();
    void onStopWatch();
    void onApplyOpSec();
    void refreshAutomationStatus();
    [[nodiscard]] int64_t resolveActiveSmtpProfileId() const;

    cli::EngineFacade* engine_ = nullptr;
    nuski::EventLoop* loop_ = nullptr;

    nuski::ui::TabBar* tab_bar_ = nullptr;
    nuski::ui::ScrollArea* scroll_ = nullptr;
    nuski::ui::StackBox* stack_ = nullptr;
    nuski::ui::Button* close_btn_ = nullptr;

    // Tab 0: Profiles
    nuski::ui::FlexBox* prof_selector_slot_ = nullptr;
    nuski::ui::ComboBox* prof_selector_ = nullptr;
    nuski::ui::SegmentedControl* prof_kind_ = nullptr;
    nuski::ui::SegmentedControl* prof_rate_ = nullptr;
    nuski::ui::LineEdit* prof_label_ = nullptr;
    nuski::ui::LineEdit* prof_host_ = nullptr;
    nuski::ui::LineEdit* prof_port_ = nullptr;
    nuski::ui::SegmentedControl* prof_tls_ = nullptr;
    nuski::ui::LineEdit* prof_username_ = nullptr;
    SecretLineEdit* prof_password_ = nullptr;
    nuski::ui::Button* prof_save_btn_ = nullptr;
    nuski::ui::Button* prof_test_btn_ = nullptr;
    nuski::ui::StatusPill* prof_test_badge_ = nullptr;
    nuski::ui::Label* prof_status_ = nullptr;
    std::vector<core::ProfileRecord> cached_profiles_;
    std::optional<int64_t> editing_profile_id_;
    uint64_t test_request_gen_ = 0;

    // Tab 1: Mailhosts & Identities
    nuski::ui::LineEdit* id_email_ = nullptr;
    nuski::ui::LineEdit* id_name_ = nullptr;
    nuski::ui::Label* id_summary_ = nullptr;
    nuski::ui::SegmentedControl* mh_kind_ = nullptr;
    nuski::ui::LineEdit* mh_label_ = nullptr;
    nuski::ui::LineEdit* mh_targets_ = nullptr;
    nuski::ui::Label* mh_summary_ = nullptr;
    nuski::ui::LineEdit* cal_dir_ = nullptr;
    nuski::ui::Label* mh_status_ = nullptr;

    // Tab 2: Automation & OpSec
    nuski::ui::LineEdit* canary_sender_ = nullptr;
    nuski::ui::Button* send_canary_btn_ = nullptr;
    nuski::ui::LineEdit* canary_target_ = nullptr;
    nuski::ui::LineEdit* canary_token_ = nullptr;
    nuski::ui::Label* canary_status_ = nullptr;
    nuski::ui::LineEdit* watch_dir_ = nullptr;
    nuski::ui::Label* watch_status_ = nullptr;
    nuski::ui::SegmentedControl* opsec_seg_ = nullptr;
    nuski::ui::LineEdit* proxy_edit_ = nullptr;
    nuski::ui::Label* auto_status_ = nullptr;
    std::string configured_proxy_url_;

    // Tab 3: Whitelist
    nuski::ui::LineEdit* whitelist_entry_ = nullptr;
    nuski::ui::Label* whitelist_status_ = nullptr;
    nuski::ui::Label* whitelist_summary_ = nullptr;
    nuski::ui::FlexBox* whitelist_list_ = nullptr;
};

} // namespace spamsheriff::ui
