#pragma once

#include "core/types.h"
#include "dispatch/arf_builder.h"

#include <nuski/ui/controls.h>
#include <nuski/ui/data_views.h>
#include <nuski/ui/desktop_controls.h>
#include <nuski/ui/layout.h>
#include <nuski/ui/scroll_area.h>
#include <nuski/ui/text_controls.h>

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace spamsheriff::ui {

[[nodiscard]] bool requiresIndividualReview(const core::TargetRecord& target);

// Right-pane 5-tab forensic inspector (opens directly on Report for 1-click workflow):
//   Tab 0 ("targets"):    1-click recipient checklist, Send Reports (N), privacy toggle, dossier/portal, ARF preview
//   Tab 1 ("hops"):       Received chain TreeView + Auth summary + Extracted artifacts
//   Tab 2 ("campaign"):   Campaign cluster metadata
//   Tab 3 ("raw"):        Read-only sanitized raw source preview
//   Tab 4 ("transcript"): Read-only redacted SMTP/IMAP wire transcript
class InspectorTabs : public nuski::ui::FlexBox {
public:
    using ArfPreviewBuilder =
        std::function<dispatch::ArfBuildResult(int64_t target_id, core::MungeMode mode)>;
    using DossierTextBuilder =
        std::function<std::string(int64_t target_id, core::MungeMode mode)>;
    using MungeModeProvider = std::function<std::optional<core::MungeMode>(int64_t target_id)>;
    using ResumableCountProvider = std::function<std::size_t(int64_t)>;
    using ReporterFromProvider = std::function<std::string()>;
    using UserIdentitiesProvider = std::function<std::vector<core::UserIdentityRecord>()>;

    InspectorTabs();

    void setMessageDetail(std::optional<core::MessageDetail> detail);
    void setDispatchBusy(bool busy);
    void setInferredMailhostHint(std::optional<std::string> hostname);
    void appendLiveTranscriptLine(std::string_view line);
    void clearLiveTranscript();

    void selectTab(std::string_view key);
    void focusFormTarget(int64_t target_id);
    [[nodiscard]] std::string_view currentTabKey() const noexcept;
    [[nodiscard]] core::MungeMode selectedMungeMode() const noexcept;
    void setMungeMode(core::MungeMode mode);
    [[nodiscard]] std::optional<core::TargetRecord> selectedTarget() const;
    [[nodiscard]] std::size_t approvedTargetCount() const noexcept;
    [[nodiscard]] std::string currentArfPreviewText() const;
    [[nodiscard]] std::string currentRawPreviewText() const;
    [[nodiscard]] std::string currentTranscriptText() const;
    [[nodiscard]] std::string lastPortalStatus() const;

    void setArfPreviewBuilder(ArfPreviewBuilder builder);
    void setDossierTextBuilder(DossierTextBuilder builder);
    void setMungeModeProvider(MungeModeProvider provider);
    void setResumableCountProvider(ResumableCountProvider provider);
    void setReporterFromProvider(ReporterFromProvider provider);
    void setUserIdentitiesProvider(UserIdentitiesProvider provider);
    void setCuratedPortalUrls(std::vector<std::string> urls);
    void setPortalSpawnOverride(dispatch::WebformDossierExporter::SpawnFn fn);
    using PortalProvider = std::function<std::string(const core::TargetRecord&)>;
    void setChainProvider(std::function<bool(int64_t)> enabled) { chain_provider_ = std::move(enabled); }
    nuski::Signal<int64_t, bool> chainChanged;
    using FormPredicate = std::function<bool(const core::TargetRecord&)>;
    void setPortalProvider(PortalProvider provider, FormPredicate suggested);
    [[nodiscard]] std::string portalFor(const core::TargetRecord& target) const;
    [[nodiscard]] std::string selectedPortal() const;
    [[nodiscard]] bool launchPortal(const std::string& url, std::string* error);

    [[nodiscard]] nuski::ui::TabBar& tabBar() noexcept { return *tab_bar_; }
    [[nodiscard]] nuski::ui::TreeView& hopsTree() noexcept { return *hops_tree_; }
    [[nodiscard]] nuski::ui::SegmentedControl& mungeControl() noexcept { return *munge_seg_; }
    [[nodiscard]] nuski::ui::Button& retryFailedButton() noexcept { return *retry_failed_btn_; }
    [[nodiscard]] nuski::ui::Button& sendReportsButton() noexcept { return *send_reports_btn_; }
    [[nodiscard]] nuski::ui::Button& ignoreMessageButton() noexcept { return *ignore_msg_btn_; }
    [[nodiscard]] nuski::ui::Button& whitelistMessageButton() noexcept { return *whitelist_msg_btn_; }
    [[nodiscard]] nuski::ui::Button& deleteMessageButton() noexcept { return *delete_msg_btn_; }
    [[nodiscard]] nuski::ui::StatusPill& progressBadge() noexcept { return *progress_badge_; }
    [[nodiscard]] nuski::ui::ProgressBar& progressBar() noexcept { return *progress_bar_; }

    nuski::Signal<int64_t> approveTargetRequested;
    nuski::Signal<int64_t> holdTargetRequested;
    nuski::Signal<int64_t> targetSelected;
    nuski::Signal<bool> formRequested; // true also opens the curated provider site
    nuski::Signal<int64_t> selectAllTargetsRequested;
    nuski::Signal<int64_t> selectNoTargetsRequested;
    nuski::Signal<int64_t> retryMessageFailedRequested;
    nuski::Signal<int64_t> sendMessageReportsRequested;
    nuski::Signal<int64_t> ignoreMessageRequested;
    nuski::Signal<int64_t> unignoreMessageRequested;
    nuski::Signal<int64_t> whitelistMessageRequested;
    nuski::Signal<int64_t> deleteMessageRequested;
    nuski::Signal<std::string> trustMailhostRequested;
    nuski::Signal<std::string> suppressContactRequested;
    nuski::Signal<int64_t, core::MungeMode> mungeModeChanged;
    nuski::Signal<std::string> statusNotification;

private:
    void rebuildHopsTab();
    void rebuildTargetsTab();
    void rebuildChecklist();
    void selectTargetIndex(std::size_t idx);
    void refreshSelectedTargetView();
    void rebuildCampaignTab();
    void rebuildRawTab();
    void rebuildTranscriptTab();

    void onCopyDossier();

    nuski::ui::Label* header_label_ = nullptr;
    nuski::ui::FlexBox* mailhost_banner_ = nullptr;
    nuski::ui::Label* mailhost_banner_label_ = nullptr;
    nuski::ui::Button* trust_mailhost_btn_ = nullptr;
    nuski::ui::TabBar* tab_bar_ = nullptr;
    nuski::ui::StackBox* stack_ = nullptr;

    struct ChecklistRowWidgets {
        int64_t target_id = 0;
        nuski::ui::CheckBox* check = nullptr;
        nuski::ui::Button* select_btn = nullptr;
        nuski::ui::StatusPill* status_pill = nullptr;
        nuski::ui::Button* open_form = nullptr;
    };
    void updateFormButton(ChecklistRowWidgets& row, const core::TargetRecord& target, bool inactive);

    // Tab 0: Report (Checklist + 1-click Send + ARF preview)
    nuski::ui::Label* recipients_header_label_ = nullptr;
    nuski::ui::StatusPill* progress_badge_ = nullptr;
    nuski::ui::ProgressBar* progress_bar_ = nullptr;
    nuski::ui::Label* progress_text_ = nullptr;
    nuski::ui::ScrollArea* checklist_scroll_ = nullptr;
    nuski::ui::FlexBox* checklist_items_ = nullptr;
    std::vector<ChecklistRowWidgets> checklist_rows_;
    nuski::ui::Button* retry_failed_btn_ = nullptr;
    nuski::ui::Button* send_reports_btn_ = nullptr;
    nuski::ui::Button* copy_dossier_btn_ = nullptr;
    nuski::ui::Button* form_btn_ = nullptr;
    nuski::ui::Button* open_portal_btn_ = nullptr;
    nuski::ui::Button* suppress_btn_ = nullptr;
    nuski::ui::Button* ignore_msg_btn_ = nullptr;
    nuski::ui::Button* whitelist_msg_btn_ = nullptr;
    nuski::ui::Button* delete_msg_btn_ = nullptr;
    nuski::ui::Button* check_all_btn_ = nullptr;
    nuski::ui::Button* check_none_btn_ = nullptr;
    nuski::ui::CheckBox* chain_box_ = nullptr;
    std::function<bool(int64_t)> chain_provider_;
    nuski::ui::Label* target_meta_label_ = nullptr;
    nuski::ui::SegmentedControl* munge_seg_ = nullptr;
    nuski::ui::Label* target_status_label_ = nullptr;
    nuski::ui::TextEdit* arf_preview_edit_ = nullptr;

    // Tab 1: Hops
    nuski::ui::Label* auth_summary_label_ = nullptr;
    nuski::ui::TreeView* hops_tree_ = nullptr;

    // Tab 2: Campaign
    nuski::ui::Label* camp_cluster_label_ = nullptr;
    nuski::ui::Label* camp_canonical_label_ = nullptr;
    nuski::ui::Label* camp_simhash_label_ = nullptr;
    nuski::ui::Label* camp_domhash_label_ = nullptr;
    nuski::ui::Label* camp_count_label_ = nullptr;
    nuski::ui::Label* camp_primary_label_ = nullptr;
    nuski::ui::Label* camp_seen_label_ = nullptr;

    // Tab 3: Raw
    nuski::ui::TextEdit* raw_edit_ = nullptr;

    // Tab 4: Transcript
    nuski::ui::TextEdit* transcript_edit_ = nullptr;

    std::optional<core::MessageDetail> detail_;
    std::optional<std::string> inferred_mailhost_;
    std::size_t selected_target_index_ = 0;
    bool syncing_munge_control_ = false;
    bool syncing_checklist_ = false;
    bool dispatch_busy_ = false;
    std::string live_transcript_lines_;

    ArfPreviewBuilder arf_builder_;
    DossierTextBuilder dossier_builder_;
    MungeModeProvider munge_mode_provider_;
    ResumableCountProvider resumable_count_provider_;
    ReporterFromProvider reporter_from_provider_;
    UserIdentitiesProvider user_identities_provider_;
    std::vector<std::string> curated_portal_urls_;
    PortalProvider portal_provider_;
    FormPredicate suggest_form_;
    dispatch::WebformDossierExporter::SpawnFn portal_spawn_override_;
};

} // namespace spamsheriff::ui
