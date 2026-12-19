#include "ui/inspector_tabs.h"

#include "ui/triage_view.h"

#include <cstdio>
#include <utility>

namespace spamkiller::ui {
namespace {

std::string formatHex64(uint64_t v) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "0x%016llx", static_cast<unsigned long long>(v));
    return std::string(buf);
}

std::string formatConfidence(double conf) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%.0f%%", conf * 100.0);
    return std::string(buf);
}

std::string formatTargetOption(const core::TargetRecord& t, std::size_t index) {
    std::string label = "#" + std::to_string(index + 1U) + " [" +
                        std::string(core::toString(t.role)) + "] ";
    if (!t.operator_name.empty()) {
        label += toSafeAsciiLine(t.operator_name, 32U) + " - ";
    }
    label += toSafeAsciiLine(t.abuse_contact.empty() ? "(no contact)" : t.abuse_contact, 48U);
    return label;
}

} // namespace

InspectorTabs::InspectorTabs()
    : nuski::ui::FlexBox(nuski::ui::Direction::Column, 8.f, 6.f) {
    semanticId = "inspector";
    accessibleName = "Message Inspector";
    curated_portal_urls_ = dispatch::WebformDossierExporter::loadCuratedPortalUrls();

    auto& hdr = emplace<nuski::ui::Label>("Select a message to inspect", 14.f, false);
    hdr.semanticId = "inspector/header";
    hdr.allowElide = true;
    hdr.flexShrink = 0.f;
    header_label_ = &hdr;

    auto& tabs = emplace<nuski::ui::TabBar>();
    tabs.semanticId = "inspector/tabs";
    tabs.flexShrink = 0.f;
    auto& t0 = tabs.addTab("hops", "Hops");
    t0.minSize = {48.f, 30.f};
    t0.flexShrink = 0.f;
    auto& t1 = tabs.addTab("targets", "Targets & ARF");
    t1.minSize = {96.f, 30.f};
    t1.flexShrink = 0.f;
    auto& t2 = tabs.addTab("campaign", "Campaign");
    t2.minSize = {72.f, 30.f};
    t2.flexShrink = 0.f;
    auto& t3 = tabs.addTab("raw", "Raw");
    t3.minSize = {44.f, 30.f};
    t3.flexShrink = 0.f;
    auto& t4 = tabs.addTab("transcript", "Transcript");
    t4.minSize = {76.f, 30.f};
    t4.flexShrink = 0.f;
    tab_bar_ = &tabs;

    auto& stack = emplace<nuski::ui::StackBox>();
    stack.semanticId = "inspector/stack";
    stack.flexGrow = 1.f;
    stack.minSize = {240.f, 180.f};
    stack_ = &stack;

    // --- Page 0: Hops & Infra ---
    {
        auto& page = stack.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Column, 6.f, 2.f);
        page.semanticId = "inspector/page_hops";

        auto& auth_lbl = page.emplace<nuski::ui::Label>(
            "Auth: SPF=none | DKIM=none | ARC=none | DMARC=none", 12.f, true);
        auth_lbl.semanticId = "inspector/hops/auth_summary";
        auth_lbl.allowElide = true;
        auth_lbl.flexShrink = 0.f;
        auth_summary_label_ = &auth_lbl;

        auto& tree = page.emplace<nuski::ui::TreeView>();
        tree.semanticId = "inspector/hops/tree";
        tree.accessibleName = "Received Hops and Artifacts";
        tree.flexGrow = 1.f;
        tree.minSize = {200.f, 140.f};
        hops_tree_ = &tree;
    }

    // --- Page 1: Targets & ARF ---
    {
        auto& page = stack.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Column, 8.f, 2.f);
        page.semanticId = "inspector/page_targets";

        auto& sel_row = page.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 6.f, 0.f);
        sel_row.semanticId = "inspector/targets/selector_row";
        sel_row.align = nuski::ui::Align::Center;
        sel_row.flexShrink = 0.f;

        auto& sel_lbl = sel_row.emplace<nuski::ui::Label>("Target:", 13.f, true);
        sel_lbl.semanticId = "inspector/targets/selector_label";
        sel_lbl.flexShrink = 0.f;

        auto& slot = sel_row.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 0.f, 0.f);
        slot.semanticId = "inspector/targets/selector_slot";
        slot.flexGrow = 1.f;
        slot.minSize = {140.f, 34.f};
        target_selector_slot_ = &slot;

        auto& meta_lbl = page.emplace<nuski::ui::Label>("No targets for selected message.", 12.f, true);
        meta_lbl.semanticId = "inspector/targets/meta";
        meta_lbl.allowElide = true;
        meta_lbl.flexShrink = 0.f;
        target_meta_label_ = &meta_lbl;

        auto& munge_row = page.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 8.f, 0.f);
        munge_row.semanticId = "inspector/targets/munge_row";
        munge_row.align = nuski::ui::Align::Center;
        munge_row.flexShrink = 0.f;

        auto& munge_lbl = munge_row.emplace<nuski::ui::Label>("Privacy:", 13.f, true);
        munge_lbl.semanticId = "inspector/targets/munge_label";
        munge_lbl.flexShrink = 0.f;

        auto& munge = munge_row.emplace<nuski::ui::SegmentedControl>(
            std::vector<std::string>{"DKIM-Safe", "Strict Privacy"}, 1U);
        munge.semanticId = "inspector/targets/munge";
        munge.accessibleName = "ARF Privacy Munge Mode";
        munge.flexShrink = 0.f;
        munge_seg_ = &munge;

        auto& triage_btns = page.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 6.f, 0.f);
        triage_btns.semanticId = "inspector/targets/triage_actions";
        triage_btns.align = nuski::ui::Align::Center;
        triage_btns.flexShrink = 0.f;

        auto& approve_btn = triage_btns.emplace<nuski::ui::Button>("Approve", nuski::ui::ButtonVariant::Primary);
        approve_btn.semanticId = "inspector/targets/approve";
        approve_btn.minSize = {76.f, 30.f};
        approve_btn.flexShrink = 0.f;

        auto& hold_btn = triage_btns.emplace<nuski::ui::Button>("Hold", nuski::ui::ButtonVariant::Tonal);
        hold_btn.semanticId = "inspector/targets/hold";
        hold_btn.minSize = {60.f, 30.f};
        hold_btn.flexShrink = 0.f;

        auto& suppress_btn = triage_btns.emplace<nuski::ui::Button>("Suppress", nuski::ui::ButtonVariant::Danger);
        suppress_btn.semanticId = "inspector/targets/suppress";
        suppress_btn.minSize = {82.f, 30.f};
        suppress_btn.flexShrink = 0.f;

        auto& portal_btns = page.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 6.f, 0.f);
        portal_btns.semanticId = "inspector/targets/portal_actions";
        portal_btns.align = nuski::ui::Align::Center;
        portal_btns.flexShrink = 0.f;

        auto& copy_btn = portal_btns.emplace<nuski::ui::Button>("Copy Dossier", nuski::ui::ButtonVariant::Tonal);
        copy_btn.semanticId = "inspector/targets/copy_dossier";
        copy_btn.minSize = {104.f, 30.f};
        copy_btn.flexShrink = 0.f;

        auto& open_btn = portal_btns.emplace<nuski::ui::Button>("Open Portal", nuski::ui::ButtonVariant::Tonal);
        open_btn.semanticId = "inspector/targets/open_portal";
        open_btn.minSize = {98.f, 30.f};
        open_btn.flexShrink = 0.f;

        auto& status_lbl = page.emplace<nuski::ui::Label>("Ready.", 12.f, true);
        status_lbl.semanticId = "inspector/targets/status";
        status_lbl.allowElide = true;
        status_lbl.flexShrink = 0.f;
        target_status_label_ = &status_lbl;

        auto& arf_edit = page.emplace<nuski::ui::TextEdit>();
        arf_edit.semanticId = "inspector/targets/arf_preview";
        arf_edit.accessibleName = "ARF Report Preview";
        arf_edit.placeholder = "ARF preview will appear here when a target is selected.";
        arf_edit.readOnly = true;
        arf_edit.flexGrow = 1.f;
        arf_edit.minSize = {200.f, 110.f};
        arf_preview_edit_ = &arf_edit;

        keep(munge.changed.connect(nuski::WeakRef<InspectorTabs>(*this),
                                   [](InspectorTabs& self, std::size_t) {
                                       if (!self.syncing_munge_control_) {
                                           if (auto t = self.selectedTarget(); t.has_value()) {
                                               self.mungeModeChanged.emit(t->id, self.selectedMungeMode());
                                           }
                                       }
                                       self.refreshSelectedTargetView();
                                   }));
        keep(approve_btn.clicked.connect(nuski::WeakRef<InspectorTabs>(*this),
                                         [](InspectorTabs& self) {
                                             if (auto t = self.selectedTarget(); t.has_value()) {
                                                 self.approveTargetRequested.emit(t->id);
                                             }
                                         }));
        keep(hold_btn.clicked.connect(nuski::WeakRef<InspectorTabs>(*this),
                                      [](InspectorTabs& self) {
                                          if (auto t = self.selectedTarget(); t.has_value()) {
                                              self.holdTargetRequested.emit(t->id);
                                          }
                                      }));
        keep(suppress_btn.clicked.connect(nuski::WeakRef<InspectorTabs>(*this),
                                          [](InspectorTabs& self) {
                                              if (auto t = self.selectedTarget();
                                                  t.has_value() && !t->abuse_contact.empty()) {
                                                  self.suppressContactRequested.emit(t->abuse_contact);
                                              }
                                          }));
        keep(copy_btn.clicked.connect(nuski::WeakRef<InspectorTabs>(*this),
                                      [](InspectorTabs& self) { self.onCopyDossier(); }));
        keep(open_btn.clicked.connect(nuski::WeakRef<InspectorTabs>(*this),
                                      [](InspectorTabs& self) { self.onOpenPortal(); }));
    }

    // --- Page 2: Campaign ---
    {
        auto& page = stack.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Column, 8.f, 6.f);
        page.semanticId = "inspector/page_campaign";

        auto addRow = [&](const char* id, const char* initial) -> nuski::ui::Label* {
            auto& lbl = page.emplace<nuski::ui::Label>(initial, 13.f, false);
            lbl.semanticId = id;
            lbl.allowElide = true;
            lbl.flexShrink = 0.f;
            return &lbl;
        };

        camp_cluster_label_ = addRow("inspector/campaign/cluster_id", "Cluster ID: -");
        camp_canonical_label_ = addRow("inspector/campaign/canonical_id", "Canonical ID: -");
        camp_simhash_label_ = addRow("inspector/campaign/simhash", "SimHash64: 0x0000000000000000");
        camp_domhash_label_ = addRow("inspector/campaign/dom_hash", "DOM Hash64: 0x0000000000000000");
        camp_count_label_ = addRow("inspector/campaign/msg_count", "Message Count: 0");
        camp_primary_label_ = addRow("inspector/campaign/primary_key", "Primary Key: -");
        camp_seen_label_ = addRow("inspector/campaign/seen", "First / Last Seen: -");
    }

    // --- Page 3: Raw ---
    {
        auto& page = stack.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Column, 6.f, 2.f);
        page.semanticId = "inspector/page_raw";

        auto& lbl = page.emplace<nuski::ui::Label>("Sanitized Raw Source (read-only)", 12.f, true);
        lbl.semanticId = "inspector/raw/label";
        lbl.allowElide = true;
        lbl.flexShrink = 0.f;

        auto& edit = page.emplace<nuski::ui::TextEdit>();
        edit.semanticId = "inspector/raw/editor";
        edit.accessibleName = "Sanitized Raw Source";
        edit.placeholder = "No message selected.";
        edit.readOnly = true;
        edit.flexGrow = 1.f;
        edit.minSize = {200.f, 140.f};
        raw_edit_ = &edit;
    }

    // --- Page 4: Transcript ---
    {
        auto& page = stack.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Column, 6.f, 2.f);
        page.semanticId = "inspector/page_transcript";

        auto& lbl = page.emplace<nuski::ui::Label>("Redacted SMTP / IMAP Wire Transcript (read-only)", 12.f, true);
        lbl.semanticId = "inspector/transcript/label";
        lbl.allowElide = true;
        lbl.flexShrink = 0.f;

        auto& edit = page.emplace<nuski::ui::TextEdit>();
        edit.semanticId = "inspector/transcript/editor";
        edit.accessibleName = "Redacted Wire Transcript";
        edit.placeholder = "No SMTP or IMAP transcript recorded yet.";
        edit.readOnly = true;
        edit.flexGrow = 1.f;
        edit.minSize = {200.f, 140.f};
        transcript_edit_ = &edit;
    }

    keep(tabs.changed.connect(nuski::WeakRef<InspectorTabs>(*this),
                              [](InspectorTabs& self, std::string key) {
                                  if (!self.stack_) return;
                                  if (key == "hops") self.stack_->active = 0;
                                  else if (key == "targets") self.stack_->active = 1;
                                  else if (key == "campaign") self.stack_->active = 2;
                                  else if (key == "raw") self.stack_->active = 3;
                                  else if (key == "transcript") self.stack_->active = 4;
                              }));

    rebuildTargetSelector();
    rebuildHopsTab();
}

void InspectorTabs::setMessageDetail(std::optional<core::MessageDetail> detail) {
    const std::optional<int64_t> prev_msg_id =
        detail_.has_value() ? std::optional<int64_t>(detail_->message.id) : std::nullopt;
    const std::optional<int64_t> prev_target_id =
        selectedTarget().has_value() ? std::optional<int64_t>(selectedTarget()->id) : std::nullopt;

    detail_ = std::move(detail);
    selected_target_index_ = 0;
    if (detail_.has_value() && prev_msg_id.has_value() &&
        detail_->message.id == *prev_msg_id && prev_target_id.has_value()) {
        for (std::size_t i = 0; i < detail_->targets.size(); ++i) {
            if (detail_->targets[i].id == *prev_target_id) {
                selected_target_index_ = i;
                break;
            }
        }
    }

    if (header_label_) {
        if (!detail_.has_value()) {
            header_label_->accessibleName = "Select a message to inspect";
        } else {
            const std::string subj = toSafeAsciiLine(detail_->message.subject_utf8, 80U);
            header_label_->accessibleName =
                "Msg #" + std::to_string(detail_->message.id) + " [" +
                std::string(core::toString(detail_->message.state)) + "] " +
                (subj.empty() ? std::string("(no subject)") : subj);
        }
    }

    rebuildHopsTab();
    rebuildTargetsTab();
    rebuildCampaignTab();
    rebuildRawTab();
    rebuildTranscriptTab();
}

void InspectorTabs::appendLiveTranscriptLine(std::string_view line) {
    if (line.empty()) {
        return;
    }
    if (!live_transcript_lines_.empty()) {
        live_transcript_lines_.push_back('\n');
    }
    live_transcript_lines_ += toSafeAsciiLine(line, 512U);
    constexpr std::size_t kMaxTranscriptChars = 32768U;
    if (live_transcript_lines_.size() > kMaxTranscriptChars) {
        live_transcript_lines_.erase(0, live_transcript_lines_.size() - kMaxTranscriptChars);
    }
    rebuildTranscriptTab();
}

void InspectorTabs::clearLiveTranscript() {
    live_transcript_lines_.clear();
    rebuildTranscriptTab();
}

void InspectorTabs::selectTab(std::string_view key) {
    if (tab_bar_) {
        (void)tab_bar_->selectKey(key);
    }
}

std::string_view InspectorTabs::currentTabKey() const noexcept {
    return tab_bar_ ? tab_bar_->currentKey() : std::string_view{};
}

core::MungeMode InspectorTabs::selectedMungeMode() const noexcept {
    if (munge_seg_ && munge_seg_->currentIndex() == 0U) {
        return core::MungeMode::DkimSafe;
    }
    return core::MungeMode::StrictPrivacy;
}

void InspectorTabs::setMungeMode(core::MungeMode mode) {
    if (!munge_seg_) {
        return;
    }
    const std::size_t idx = (mode == core::MungeMode::DkimSafe) ? 0U : 1U;
    if (munge_seg_->currentIndex() == idx) {
        if (!syncing_munge_control_) {
            if (auto t = selectedTarget(); t.has_value()) {
                mungeModeChanged.emit(t->id, mode);
            }
        }
        refreshSelectedTargetView();
        return;
    }
    munge_seg_->select(idx);
}

std::optional<core::TargetRecord> InspectorTabs::selectedTarget() const {
    if (!detail_.has_value() || selected_target_index_ >= detail_->targets.size()) {
        return std::nullopt;
    }
    return detail_->targets[selected_target_index_];
}

std::string InspectorTabs::currentArfPreviewText() const {
    return arf_preview_edit_ ? arf_preview_edit_->text() : std::string{};
}

std::string InspectorTabs::currentRawPreviewText() const {
    return raw_edit_ ? raw_edit_->text() : std::string{};
}

std::string InspectorTabs::currentTranscriptText() const {
    return transcript_edit_ ? transcript_edit_->text() : std::string{};
}

std::string InspectorTabs::lastPortalStatus() const {
    return target_status_label_ ? target_status_label_->accessibleName : std::string{};
}

void InspectorTabs::setArfPreviewBuilder(ArfPreviewBuilder builder) {
    arf_builder_ = std::move(builder);
    refreshSelectedTargetView();
}

void InspectorTabs::setMungeModeProvider(MungeModeProvider provider) {
    munge_mode_provider_ = std::move(provider);
    refreshSelectedTargetView();
}

void InspectorTabs::setReporterFromProvider(ReporterFromProvider provider) {
    reporter_from_provider_ = std::move(provider);
}

void InspectorTabs::setUserIdentitiesProvider(UserIdentitiesProvider provider) {
    user_identities_provider_ = std::move(provider);
}

void InspectorTabs::setCuratedPortalUrls(std::vector<std::string> urls) {
    curated_portal_urls_ = std::move(urls);
}

void InspectorTabs::setPortalSpawnOverride(dispatch::WebformDossierExporter::SpawnFn fn) {
    portal_spawn_override_ = std::move(fn);
}

void InspectorTabs::rebuildHopsTab() {
    if (!hops_tree_ || !auth_summary_label_) {
        return;
    }
    if (!detail_.has_value()) {
        auth_summary_label_->accessibleName = "Auth: SPF=none | DKIM=none | ARC=none | DMARC=none";
        hops_tree_->setRoots({
            {"hops_empty", "No message selected", "", {}, false},
        });
        return;
    }

    const auto& auth = detail_->auth;
    auth_summary_label_->accessibleName =
        "Auth: SPF=" + std::string(core::toString(auth.spf_verdict)) +
        " | DKIM=" + std::string(core::toString(auth.dkim_verdict)) +
        " | ARC=" + std::string(core::toString(auth.arc_verdict)) +
        " | DMARC=" + std::string(core::toString(auth.dmarc_verdict));

    std::vector<nuski::ui::TreeView::Node> roots;

    // Received hops node
    nuski::ui::TreeView::Node hops_node;
    hops_node.id = "hops_root";
    hops_node.label = "Received Chain";
    hops_node.detail = std::to_string(detail_->hops.size()) + " hops";
    hops_node.expanded = true;

    for (const auto& h : detail_->hops) {
        std::string label = "Hop #" + std::to_string(h.hop_index) + " [" +
                            std::string(core::toString(h.trust_class)) + "]";
        if (!h.from_ip.empty()) {
            label += " ip=" + toSafeAsciiLine(h.from_ip, 48U);
        }
        std::string det;
        if (!h.helo.empty()) det += "helo=" + toSafeAsciiLine(h.helo, 40U);
        if (!h.queue_id.empty()) {
            if (!det.empty()) det += " ";
            det += "qid=" + toSafeAsciiLine(h.queue_id, 32U);
        }
        if (!h.anomaly_flags.empty()) {
            if (!det.empty()) det += " ";
            det += "anomalies=" + std::to_string(h.anomaly_flags.size());
        }
        hops_node.children.push_back({
            "hop:" + std::to_string(h.hop_index),
            std::move(label),
            std::move(det),
            {},
            false,
        });
    }
    roots.push_back(std::move(hops_node));

    // Auth node
    nuski::ui::TreeView::Node auth_node;
    auth_node.id = "auth_root";
    auth_node.label = "Authentication";
    auth_node.detail = std::string(core::toString(auth.dmarc_verdict));
    auth_node.expanded = true;
    auth_node.children.push_back({
        "auth:spf",
        "SPF: " + std::string(core::toString(auth.spf_verdict)),
        toSafeAsciiLine(auth.spf_domain, 64U),
        {},
        false,
    });
    auth_node.children.push_back({
        "auth:dkim",
        "DKIM: " + std::string(core::toString(auth.dkim_verdict)),
        std::to_string(auth.dkim_sigs.size()) + " sig(s)",
        {},
        false,
    });
    auth_node.children.push_back({
        "auth:arc",
        "ARC: " + std::string(core::toString(auth.arc_verdict)),
        std::to_string(auth.arc_sets.size()) + " set(s)",
        {},
        false,
    });
    auth_node.children.push_back({
        "auth:dmarc",
        "DMARC: " + std::string(core::toString(auth.dmarc_verdict)),
        toSafeAsciiLine(auth.dmarc_domain + (auth.dmarc_policy.empty() ? "" : (" p=" + auth.dmarc_policy)), 64U),
        {},
        false,
    });
    roots.push_back(std::move(auth_node));

    // Artifacts node
    nuski::ui::TreeView::Node art_node;
    art_node.id = "artifacts_root";
    art_node.label = "Extracted Artifacts";
    art_node.detail = std::to_string(detail_->artifacts.size());
    art_node.expanded = true;
    for (std::size_t i = 0; i < detail_->artifacts.size(); ++i) {
        const auto& a = detail_->artifacts[i];
        art_node.children.push_back({
            "artifact:" + std::to_string(i),
            "[" + std::string(core::toString(a.kind)) + "] " + toSafeAsciiLine(a.canonical_value, 64U),
            std::string(core::toString(a.provenance_class)),
            {},
            false,
        });
    }
    roots.push_back(std::move(art_node));

    hops_tree_->setRoots(std::move(roots));
}

void InspectorTabs::rebuildTargetSelector() {
    if (!target_selector_slot_) {
        return;
    }
    if (target_selector_) {
        target_selector_slot_->take(*target_selector_);
        target_selector_ = nullptr;
    }

    std::vector<std::string> options;
    if (detail_.has_value() && !detail_->targets.empty()) {
        options.reserve(detail_->targets.size());
        for (std::size_t i = 0; i < detail_->targets.size(); ++i) {
            options.push_back(formatTargetOption(detail_->targets[i], i));
        }
        if (selected_target_index_ >= options.size()) {
            selected_target_index_ = 0;
        }
    } else {
        options.push_back("(no targets)");
        selected_target_index_ = 0;
    }

    auto& combo = target_selector_slot_->emplace<nuski::ui::ComboBox>(std::move(options), selected_target_index_);
    combo.semanticId = "inspector/targets/selector";
    combo.accessibleName = "Target Selector";
    combo.allowElide = true;
    combo.flexGrow = 1.f;
    combo.minSize = {140.f, 32.f};
    target_selector_ = &combo;

    combo.keep(combo.changed.connect(nuski::WeakRef<InspectorTabs>(*this),
                                     [](InspectorTabs& self, std::size_t idx) {
                                         self.selected_target_index_ = idx;
                                         if (auto t = self.selectedTarget();
                                             t.has_value() && self.munge_mode_provider_ && self.munge_seg_) {
                                             if (const auto stored = self.munge_mode_provider_(t->id);
                                                 stored.has_value()) {
                                                 self.syncing_munge_control_ = true;
                                                 self.munge_seg_->select(
                                                     *stored == core::MungeMode::DkimSafe ? 0U : 1U);
                                                 self.syncing_munge_control_ = false;
                                             }
                                         }
                                         self.refreshSelectedTargetView();
                                     }));
}

void InspectorTabs::rebuildTargetsTab() {
    rebuildTargetSelector();
    refreshSelectedTargetView();
}

void InspectorTabs::refreshSelectedTargetView() {
    if (!target_meta_label_ || !arf_preview_edit_) {
        return;
    }
    const auto t = selectedTarget();
    if (!t.has_value()) {
        target_meta_label_->accessibleName = "No targets available for this message.";
        arf_preview_edit_->setText("");
        return;
    }

    target_meta_label_->accessibleName =
        "State: " + std::string(core::toString(t->decision_state)) +
        " | Class: " + std::string(core::toString(t->evidence_class)) +
        " | Conf: " + formatConfidence(t->confidence) +
        " | Contact: " + toSafeAsciiLine(t->abuse_contact, 64U);

    if (arf_builder_) {
        const auto res = arf_builder_(t->id, selectedMungeMode());
        if (res.ok) {
            arf_preview_edit_->setText(toSafeAsciiMultiline(res.rfc5322_message, 32768U));
            if (target_status_label_) {
                target_status_label_->accessibleName =
                    "ARF ready (" +
                    std::string(res.effective_munge_mode == core::MungeMode::DkimSafe ? "DKIM-Safe" : "Strict Privacy") +
                    (res.used_headers_only_fallback ? ", headers-only fallback" : "") + ")";
            }
            return;
        }
        if (target_status_label_) {
            target_status_label_->accessibleName = "ARF preview unavailable: " + toSafeAsciiLine(res.error, 80U);
        }
    }

    if (detail_.has_value() && !detail_->arf_preview.empty()) {
        arf_preview_edit_->setText(toSafeAsciiMultiline(detail_->arf_preview, 32768U));
    } else {
        arf_preview_edit_->setText("(ARF preview unavailable for this target)");
    }
}

void InspectorTabs::rebuildCampaignTab() {
    if (!camp_cluster_label_) {
        return;
    }
    if (!detail_.has_value()) {
        camp_cluster_label_->accessibleName = "Cluster ID: -";
        camp_canonical_label_->accessibleName = "Canonical ID: -";
        camp_simhash_label_->accessibleName = "SimHash64: 0x0000000000000000";
        camp_domhash_label_->accessibleName = "DOM Hash64: 0x0000000000000000";
        camp_count_label_->accessibleName = "Message Count: 0";
        camp_primary_label_->accessibleName = "Primary Key: -";
        camp_seen_label_->accessibleName = "First / Last Seen: -";
        return;
    }

    const auto& c = detail_->campaign;
    const std::string cid = !c.cluster_id.empty() ? c.cluster_id : detail_->message.cluster_id;
    const std::string can = !c.canonical_cluster_id.empty() ? c.canonical_cluster_id : cid;

    camp_cluster_label_->accessibleName = "Cluster ID: " + (cid.empty() ? std::string("-") : toSafeAsciiLine(cid, 64U));
    camp_canonical_label_->accessibleName = "Canonical ID: " + (can.empty() ? std::string("-") : toSafeAsciiLine(can, 64U));
    camp_simhash_label_->accessibleName = "SimHash64: " + formatHex64(c.simhash64);
    camp_domhash_label_->accessibleName = "DOM Hash64: " + formatHex64(c.dom_hash64);
    camp_count_label_->accessibleName = "Message Count: " + std::to_string(c.msg_count);
    camp_primary_label_->accessibleName =
        "Primary Key: " + (c.primary_key.empty() ? std::string("-") : toSafeAsciiLine(c.primary_key, 80U));
    camp_seen_label_->accessibleName =
        "First / Last Seen: " + std::to_string(c.first_seen) + " / " + std::to_string(c.last_seen);
}

void InspectorTabs::rebuildRawTab() {
    if (!raw_edit_) {
        return;
    }
    if (!detail_.has_value()) {
        raw_edit_->setText("");
        return;
    }
    raw_edit_->setText(toSafeAsciiMultiline(detail_->sanitized_raw_preview, 32768U));
}

void InspectorTabs::rebuildTranscriptTab() {
    if (!transcript_edit_) {
        return;
    }
    std::string combined;
    if (detail_.has_value() && !detail_->redacted_transcript.empty()) {
        combined = toSafeAsciiMultiline(detail_->redacted_transcript, 32768U);
    }
    if (!live_transcript_lines_.empty()) {
        if (!combined.empty()) {
            combined += "\n--- Live Session ---\n";
        }
        combined += live_transcript_lines_;
    }
    transcript_edit_->setText(std::move(combined));
}

void InspectorTabs::onCopyDossier() {
    const auto t = selectedTarget();
    if (!detail_.has_value() || !t.has_value()) {
        if (target_status_label_) {
            target_status_label_->accessibleName = "Select a target before copying a dossier.";
        }
        return;
    }

    dispatch::ArfRequest req;
    req.reporter_from = reporter_from_provider_ ? reporter_from_provider_() : std::string{};
    if (req.reporter_from.empty()) {
        req.reporter_from = "abuse-reporter@spamkiller.local";
    }
    req.abuse_to = !t->abuse_contact.empty()
        ? t->abuse_contact
        : (!t->operator_name.empty() ? t->operator_name : std::string("abuse@unknown.invalid"));
    req.target_operator = t->operator_name;
    req.target_role = t->role;
    req.source_ip = detail_->message.injection_ip;
    req.arrival_time_utc = detail_->message.arrived_at;
    req.raw_original_email = detail_->sanitized_raw_preview;
    req.auth = detail_->auth;
    if (user_identities_provider_) {
        req.user_identities = user_identities_provider_();
    }
    req.requested_munge_mode = selectedMungeMode();
    for (const auto& a : detail_->artifacts) {
        if (a.kind == core::ArtifactKind::Url && !a.canonical_value.empty()) {
            req.reported_uris.push_back(a.canonical_value);
        }
    }

    const std::string dossier = dispatch::WebformDossierExporter::buildDossierText(req);
    if (dossier.empty()) {
        if (target_status_label_) {
            target_status_label_->accessibleName = "Unable to generate dossier for selected target.";
        }
        statusNotification.emit("Unable to generate dossier for selected target.");
        return;
    }
    if (auto* c = contextPtr()) {
        c->copy(dossier);
    }
    if (target_status_label_) {
        target_status_label_->accessibleName = "Dossier copied to clipboard.";
    }
    statusNotification.emit("Dossier copied to clipboard.");
}

void InspectorTabs::onOpenPortal() {
    const auto t = selectedTarget();
    if (!t.has_value()) {
        if (target_status_label_) {
            target_status_label_->accessibleName = "Select a target before opening a portal.";
        }
        return;
    }

    std::string portal_url;
    if (t->abuse_contact.rfind("https://", 0) == 0U) {
        portal_url = t->abuse_contact;
    }
    if (portal_url.empty()) {
        if (target_status_label_) {
            target_status_label_->accessibleName = "Selected target has no curated https:// portal URL.";
        }
        return;
    }

    std::string err;
    const bool ok = dispatch::WebformDossierExporter::openCuratedPortal(
        portal_url, curated_portal_urls_, &err, portal_spawn_override_);
    if (target_status_label_) {
        target_status_label_->accessibleName = ok
            ? "Opened curated abuse portal."
            : ("Portal blocked: " + toSafeAsciiLine(err, 80U));
    }
    statusNotification.emit(ok ? "Opened curated abuse portal." : ("Portal blocked: " + err));
}

} // namespace spamkiller::ui
