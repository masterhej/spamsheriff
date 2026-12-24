#include "ui/inspector_tabs.h"

#include "ui/triage_view.h"
#include "forensics/target_policy.h"

#include <nuski/core/json.h>

#include <algorithm>
#include <cstdio>
#include <utility>

namespace spamsheriff::ui {

bool requiresIndividualReview(const core::TargetRecord& target) {
    return target.decision_state == core::DecisionState::ReviewHold &&
           (target.role == core::TargetRole::Registrar ||
            target.evidence_class == core::EvidenceClass::ClassC_Unauthenticated ||
            (target.eligibility_flags & forensics::EligibilityFlags::kFlagProviderReview) != 0U);
}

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

std::string shortDecisionTag(core::DecisionState st) {
    switch (st) {
        case core::DecisionState::Approved: return "READY";
        case core::DecisionState::Accepted: return "SENT";
        case core::DecisionState::Queued: return "QUEUED";
        case core::DecisionState::Sending: return "SENDING";
        case core::DecisionState::Draft: return "DRAFT";
        case core::DecisionState::ReviewHold: return "HELD";
        case core::DecisionState::Suppressed: return "SUPPRESSED";
        case core::DecisionState::Deferred: return "RETRY";
        case core::DecisionState::Rejected: return "FAILED";
        case core::DecisionState::DeliveryUnknown: return "UNCONFIRMED";
        case core::DecisionState::Skipped: return "SKIPPED";
    }
    return "HELD";
}

nuski::ui::StatusPill::Tone decisionPillTone(core::DecisionState st) noexcept {
    switch (st) {
        case core::DecisionState::Accepted: return nuski::ui::StatusPill::Tone::Success;
        case core::DecisionState::Queued:
        case core::DecisionState::Sending:
        case core::DecisionState::Approved: return nuski::ui::StatusPill::Tone::Info;
        case core::DecisionState::ReviewHold:
        case core::DecisionState::Deferred:
        case core::DecisionState::DeliveryUnknown: return nuski::ui::StatusPill::Tone::Warning;
        case core::DecisionState::Rejected:
        case core::DecisionState::Suppressed: return nuski::ui::StatusPill::Tone::Danger;
        case core::DecisionState::Draft:
        case core::DecisionState::Skipped: return nuski::ui::StatusPill::Tone::Neutral;
    }
    return nuski::ui::StatusPill::Tone::Neutral;
}

std::string holdExplanation(const core::TargetRecord& target) {
    if (target.eligibility_flags & forensics::EligibilityFlags::kFlagProviderReview)
        return "Check instructions in Form Fields.";
    if (target.role == core::TargetRole::Registrar) return "Review for DNS abuse first.";
    using nuski::core::JsonValue;
    const auto reasons = JsonValue::parse(target.reasons_json);
    if (const auto* obj = reasons ? reasons->getIf<JsonValue::Object>() : nullptr) {
        if (const auto it = obj->find("operator_hold_reason"); it != obj->end()) {
            if (const auto* text = it->second.getIf<std::string>()) return toSafeAsciiLine(*text, 96U);
        }
    }
    return "Review this recipient before sending.";
}

std::string shortTargetTag(const core::TargetRecord& t) {
    if (t.form_submitted) return "FILED";
    if (t.contact_kind == core::ContactKind::WebformDossier &&
        t.decision_state == core::DecisionState::Draft) {
        return "PORTAL";
    }
    return shortDecisionTag(t.decision_state);
}

nuski::ui::StatusPill::Tone targetPillTone(const core::TargetRecord& t) noexcept {
    if (t.form_submitted) return nuski::ui::StatusPill::Tone::Success;
    if (t.contact_kind == core::ContactKind::WebformDossier &&
        t.decision_state == core::DecisionState::Draft) {
        return nuski::ui::StatusPill::Tone::Info;
    }
    return decisionPillTone(t.decision_state);
}

std::string formatChecklistRowLabel(const core::TargetRecord& t) {
    if (t.contact_kind == core::ContactKind::WebformDossier && !t.operator_name.empty()) {
        return toSafeAsciiLine(t.operator_name, 96U);
    }
    const std::string contact =
        toSafeAsciiLine(t.abuse_contact.empty() ? "(no contact)" : t.abuse_contact, 48U);
    std::string label = contact;
    if (!t.operator_name.empty()) {
        label += " - " + toSafeAsciiLine(t.operator_name, 72U);
    }
    return label;
}

bool isTargetCheckedInChecklist(const core::TargetRecord& t) noexcept {
    if (t.form_submitted) return false;
    if (t.contact_kind == core::ContactKind::WebformDossier) {
        return false;
    }
    return t.decision_state == core::DecisionState::Approved ||
           t.decision_state == core::DecisionState::Queued ||
           t.decision_state == core::DecisionState::Sending ||
           t.decision_state == core::DecisionState::Accepted;
}

bool isTargetCheckable(const core::TargetRecord& t) noexcept {
    if (t.form_submitted) return false;
    return !t.abuse_contact.empty() &&
           t.contact_kind != core::ContactKind::WebformDossier &&
           t.decision_state != core::DecisionState::Accepted &&
           t.decision_state != core::DecisionState::Queued &&
           t.decision_state != core::DecisionState::Sending &&
           t.decision_state != core::DecisionState::DeliveryUnknown;
}

} // namespace

InspectorTabs::InspectorTabs()
    : nuski::ui::FlexBox(nuski::ui::Direction::Column, 6.f, 6.f) {
    semanticId = "inspector";
    accessibleName = "Message Inspector";
    curated_portal_urls_ = dispatch::WebformDossierExporter::loadCuratedPortalUrls();

    auto& hdr = emplace<nuski::ui::Label>("Paste or drop spam to inspect & report", 14.f, false);
    hdr.semanticId = "inspector/header";
    hdr.allowElide = true;
    hdr.flexShrink = 0.f;
    header_label_ = &hdr;

    // Optional 1-click inline banner when SpamSheriff auto-detected the user's inbound MX on first run.
    auto& mh_bar = emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 8.f, 4.f);
    mh_bar.semanticId = "inspector/mailhost_banner";
    mh_bar.align = nuski::ui::Align::Center;
    mh_bar.flexShrink = 0.f;
    mh_bar.visible = false;
    mailhost_banner_ = &mh_bar;

    auto& mh_lbl = mh_bar.emplace<nuski::ui::Label>("", 12.f, true);
    mh_lbl.semanticId = "inspector/mailhost_banner/label";
    mh_lbl.allowElide = true;
    mh_lbl.flexGrow = 1.f;
    mailhost_banner_label_ = &mh_lbl;

    auto& trust_btn = mh_bar.emplace<nuski::ui::Button>("Trust Mailhost", nuski::ui::ButtonVariant::Tonal);
    trust_btn.semanticId = "inspector/trust_mailhost";
    trust_btn.minSize = {118.f, 28.f};
    trust_btn.flexShrink = 0.f;
    trust_mailhost_btn_ = &trust_btn;

    keep(trust_btn.clicked.connect(nuski::WeakRef<InspectorTabs>(*this),
                                   [](InspectorTabs& self) {
                                       if (self.inferred_mailhost_.has_value() &&
                                           !self.inferred_mailhost_->empty()) {
                                           self.trustMailhostRequested.emit(*self.inferred_mailhost_);
                                       }
                                   }));

    auto& tabs = emplace<nuski::ui::TabBar>();
    tabs.semanticId = "inspector/tabs";
    tabs.flexShrink = 0.f;
    auto& t0 = tabs.addTab("targets", "Report");
    t0.minSize = {64.f, 30.f};
    t0.flexShrink = 0.f;
    auto& t1 = tabs.addTab("hops", "Hops");
    t1.minSize = {48.f, 30.f};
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

    // --- Page 0: Report (Default Tab - SpamCop-simple 1-click checklist & Send) ---
    {
        auto& page = stack.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Column, 6.f, 2.f);
        page.semanticId = "inspector/page_targets";

        auto& list_hdr = page.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 6.f, 0.f);
        list_hdr.semanticId = "inspector/targets/checklist_header";
        list_hdr.align = nuski::ui::Align::Center;
        list_hdr.flexShrink = 0.f;

        auto& r_lbl = list_hdr.emplace<nuski::ui::Label>(
            "Paste or drop spam to identify abuse desks:", 13.f, false);
        r_lbl.semanticId = "inspector/targets/recipients_header";
        r_lbl.allowElide = true;
        r_lbl.flexGrow = 1.f;
        recipients_header_label_ = &r_lbl;

        auto& all_btn = list_hdr.emplace<nuski::ui::Button>("All", nuski::ui::ButtonVariant::Ghost);
        all_btn.semanticId = "inspector/targets/check_all";
        all_btn.minSize = {44.f, 28.f};
        all_btn.flexShrink = 0.f;
        check_all_btn_ = &all_btn;

        auto& none_btn = list_hdr.emplace<nuski::ui::Button>("None", nuski::ui::ButtonVariant::Ghost);
        none_btn.semanticId = "inspector/targets/check_none";
        none_btn.minSize = {52.f, 28.f};
        none_btn.flexShrink = 0.f;
        check_none_btn_ = &none_btn;

        auto& prog_row = page.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 8.f, 0.f);
        prog_row.semanticId = "inspector/targets/progress_row";
        prog_row.align = nuski::ui::Align::Center;
        prog_row.flexShrink = 0.f;

        auto& prog_badge = prog_row.emplace<nuski::ui::StatusPill>(
            "NO TARGETS", nuski::ui::StatusPill::Tone::Neutral);
        prog_badge.semanticId = "inspector/targets/progress_badge";
        prog_badge.flexShrink = 0.f;
        progress_badge_ = &prog_badge;

        auto& prog_bar = prog_row.emplace<nuski::ui::ProgressBar>(0.f);
        prog_bar.semanticId = "inspector/targets/progress_bar";
        prog_bar.accessibleName = "Report Send Progress";
        prog_bar.flexGrow = 1.f;
        prog_bar.preferred = {120.f, 12.f};
        prog_bar.minSize = {64.f, 10.f};
        progress_bar_ = &prog_bar;

        auto& prog_txt = prog_row.emplace<nuski::ui::Label>("0/0 sent", 12.f, true);
        prog_txt.semanticId = "inspector/targets/progress_text";
        prog_txt.allowElide = true;
        prog_txt.flexShrink = 0.f;
        progress_text_ = &prog_txt;

        auto& scroll = page.emplace<nuski::ui::ScrollArea>();
        scroll.semanticId = "inspector/targets/checklist_scroll";
        scroll.accessibleName = "Abuse Report Recipients";
        scroll.preferred.width = 320.f;
        scroll.minSize = {220.f, 42.f};
        checklist_scroll_ = &scroll;

        auto& items = scroll.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Column, 4.f, 4.f);
        items.semanticId = "inspector/targets/checklist_items";
        checklist_items_ = &items;

        auto& primary_row = page.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 6.f, 0.f);
        primary_row.semanticId = "inspector/targets/primary_actions";
        primary_row.align = nuski::ui::Align::Center;
        primary_row.flexShrink = 0.f;

        auto& send_btn = primary_row.emplace<nuski::ui::Button>(
            "Send Reports", nuski::ui::ButtonVariant::Primary);
        send_btn.semanticId = "inspector/targets/send_reports";
        send_btn.tooltip = "Send checked email reports for this message only";
        send_btn.minSize = {144.f, 34.f};
        send_btn.flexShrink = 0.f;
        send_reports_btn_ = &send_btn;

        auto& ignore = primary_row.emplace<nuski::ui::Button>("Ignore / OK");
        ignore.semanticId = "inspector/targets/ignore_msg";
        ignore.flexShrink = 0.f;
        ignore_msg_btn_ = &ignore;
        keep(ignore.clicked.connect(nuski::WeakRef<InspectorTabs>(*this), [](InspectorTabs& self) {
            if (!self.detail_) return;
            const auto& msg = self.detail_->message;
            if (msg.state == core::MessageState::Ignored) {
                self.unignoreMessageRequested.emit(msg.id);
            } else {
                self.ignoreMessageRequested.emit(msg.id);
            }
        }));

        auto& whitelist = primary_row.emplace<nuski::ui::Button>("Whitelist");
        whitelist.semanticId = "inspector/targets/whitelist_msg";
        whitelist.flexShrink = 0.f;
        whitelist_msg_btn_ = &whitelist;
        keep(whitelist.clicked.connect(nuski::WeakRef<InspectorTabs>(*this), [](InspectorTabs& self) {
            if (self.detail_) self.whitelistMessageRequested.emit(self.detail_->message.id);
        }));

        auto& del = primary_row.emplace<nuski::ui::Button>("Delete", nuski::ui::ButtonVariant::Danger);
        del.semanticId = "inspector/targets/delete_msg";
        del.flexShrink = 0.f;
        delete_msg_btn_ = &del;
        keep(del.clicked.connect(nuski::WeakRef<InspectorTabs>(*this), [](InspectorTabs& self) {
            if (self.detail_) self.deleteMessageRequested.emit(self.detail_->message.id);
        }));

        auto& tools = page.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 6.f, 0.f);
        tools.semanticId = "inspector/targets/tools";
        tools.flexShrink = 0.f;
        auto& fields = tools.emplace<nuski::ui::Button>(
            "Form Fields", nuski::ui::ButtonVariant::Tonal);
        fields.semanticId = "inspector/targets/form_fields";
        fields.tooltip = "Review and copy fields or save a redacted email for the selected provider";
        fields.flexShrink = 0.f;
        form_btn_ = &fields;
        keep(fields.clicked.connect(nuski::WeakRef<InspectorTabs>(*this),
                                    [](InspectorTabs& self) { self.formRequested.emit(false); }));
        auto& copy_btn = tools.emplace<nuski::ui::Button>(
            "Copy Dossier", nuski::ui::ButtonVariant::Tonal);
        copy_btn.semanticId = "inspector/targets/copy_dossier";
        copy_btn.tooltip = "Copy the combined report with Strict Privacy redactions";
        copy_dossier_btn_ = &copy_btn;
        copy_btn.minSize = {104.f, 30.f};
        copy_btn.flexShrink = 0.f;

        auto& open_btn = tools.emplace<nuski::ui::Button>(
            "Open form", nuski::ui::ButtonVariant::Tonal);
        open_btn.semanticId = "inspector/targets/open_portal";
        open_btn.visible = false;
        open_portal_btn_ = &open_btn;
        open_btn.minSize = {96.f, 30.f};
        open_btn.flexShrink = 0.f;

        auto& suppress_btn = tools.emplace<nuski::ui::Button>(
            "Suppress", nuski::ui::ButtonVariant::Danger);
        suppress_btn.semanticId = "inspector/targets/suppress";
        suppress_btn.tooltip = "Suppress reports to this contact";
        suppress_btn_ = &suppress_btn;
        suppress_btn.minSize = {82.f, 30.f};
        suppress_btn.flexShrink = 0.f;

        auto& retry = tools.emplace<nuski::ui::Button>("Retry Failed", nuski::ui::ButtonVariant::Tonal);
        retry.semanticId = "inspector/targets/retry_failed";
        retry.tooltip = "Retry eligible failures and send approved reports for this message";
        retry.visible = false;
        retry.flexShrink = 0.f;
        retry_failed_btn_ = &retry;
        for (auto* button : {&all_btn, &none_btn, &fields, &copy_btn, &open_btn, &suppress_btn, &retry}) {
            button->buttonSize = nuski::ui::ButtonSize::Compact;
        }
        keep(retry.clicked.connect(nuski::WeakRef<InspectorTabs>(*this), [](InspectorTabs& self) {
            if (self.detail_) {
                self.retryMessageFailedRequested.emit(self.detail_->message.id);
            }
        }));

        auto& munge_row = page.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 8.f, 0.f);
        munge_row.semanticId = "inspector/targets/munge_row";
        munge_row.align = nuski::ui::Align::Center;
        munge_row.flexShrink = 0.f;

        auto& munge_lbl = munge_row.emplace<nuski::ui::Label>("Privacy:", 12.f, true);
        munge_lbl.semanticId = "inspector/targets/munge_label";
        munge_lbl.flexShrink = 0.f;

        auto& munge = munge_row.emplace<nuski::ui::SegmentedControl>(
            std::vector<std::string>{"DKIM-Safe", "Strict Privacy"}, 0U);
        munge.semanticId = "inspector/targets/munge";
        munge.accessibleName = "ARF Privacy Munge Mode";
        munge.flexShrink = 0.f;
        munge_seg_ = &munge;

        auto& status_lbl = munge_row.emplace<nuski::ui::Label>("Ready.", 12.f, true);
        status_lbl.semanticId = "inspector/targets/status";
        status_lbl.allowElide = true;
        status_lbl.flexGrow = 1.f;
        target_status_label_ = &status_lbl;

        auto& meta = page.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 8.f, 0.f);
        meta.align = nuski::ui::Align::Center;
        meta.flexShrink = 0.f;
        auto& chain = meta.emplace<nuski::ui::CheckBox>("Include report chain", false);
        chain_box_ = &chain;
        chain.semanticId = "inspector/targets/chain";
        chain.tooltip = "Add a role-specific summary to every recipient's report for this message during this session";
        chain.flexShrink = 0.f;
        keep(chain.toggled.connect(nuski::WeakRef<InspectorTabs>(*this), [](InspectorTabs& self, bool enabled) {
            if (!self.detail_) return;
            self.chainChanged.emit(self.detail_->message.id, enabled);
            self.refreshSelectedTargetView();
        }));
        auto& meta_lbl = meta.emplace<nuski::ui::Label>("No target selected.", 12.f, true);
        meta_lbl.semanticId = "inspector/targets/meta";
        meta_lbl.allowElide = true;
        meta_lbl.flexGrow = 1.f;
        target_meta_label_ = &meta_lbl;

        auto& arf_edit = page.emplace<nuski::ui::TextEdit>();
        arf_edit.semanticId = "inspector/targets/arf_preview";
        arf_edit.accessibleName = "ARF Report Preview";
        arf_edit.placeholder = "Click any recipient above to preview the exact ARF abuse email.";
        arf_edit.readOnly = true;
        arf_edit.monospace = true;
        arf_edit.wordWrap = true;
        arf_edit.flexGrow = 1.f;
        arf_edit.minSize = {200.f, 88.f};
        arf_preview_edit_ = &arf_edit;

        keep(all_btn.clicked.connect(nuski::WeakRef<InspectorTabs>(*this),
                                     [](InspectorTabs& self) {
                                         if (self.detail_.has_value()) {
                                             self.selectAllTargetsRequested.emit(self.detail_->message.id);
                                         }
                                     }));
        keep(none_btn.clicked.connect(nuski::WeakRef<InspectorTabs>(*this),
                                      [](InspectorTabs& self) {
                                          if (self.detail_.has_value()) {
                                              self.selectNoTargetsRequested.emit(self.detail_->message.id);
                                          }
                                      }));
        keep(send_btn.clicked.connect(nuski::WeakRef<InspectorTabs>(*this),
                                      [](InspectorTabs& self) {
                                          if (self.detail_.has_value()) {
                                              self.sendMessageReportsRequested.emit(self.detail_->message.id);
                                          }
                                      }));
        keep(munge.changed.connect(nuski::WeakRef<InspectorTabs>(*this),
                                   [](InspectorTabs& self, std::size_t) {
                                       if (!self.syncing_munge_control_) {
                                           if (auto t = self.selectedTarget(); t.has_value()) {
                                               self.mungeModeChanged.emit(t->id, self.selectedMungeMode());
                                           }
                                       }
                                       self.refreshSelectedTargetView();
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
                                      [](InspectorTabs& self) { self.formRequested.emit(true); }));
    }

    // --- Page 1: Hops & Infra ---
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
        edit.monospace = true;
        edit.wordWrap = true;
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
        edit.monospace = true;
        edit.wordWrap = true;
        edit.flexGrow = 1.f;
        edit.minSize = {200.f, 140.f};
        transcript_edit_ = &edit;
    }

    keep(tabs.changed.connect(nuski::WeakRef<InspectorTabs>(*this),
                              [](InspectorTabs& self, std::string key) {
                                  if (!self.stack_) return;
                                  if (key == "targets") self.stack_->active = 0;
                                  else if (key == "hops") self.stack_->active = 1;
                                  else if (key == "campaign") self.stack_->active = 2;
                                  else if (key == "raw") self.stack_->active = 3;
                                  else if (key == "transcript") self.stack_->active = 4;
                              }));

    rebuildTargetsTab();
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
            header_label_->accessibleName = "No message selected";
        } else {
            const std::string subj = toSafeAsciiLine(detail_->message.subject_utf8, 80U);
            const std::string ip_part = detail_->message.injection_ip.empty()
                ? std::string{}
                : (" | IP " + toSafeAsciiLine(detail_->message.injection_ip, 45U));
            header_label_->accessibleName =
                "#" + std::to_string(detail_->message.id) + " " +
                (subj.empty() ? std::string("(no subject)") : subj) + ip_part;
        }
    }

    rebuildTargetsTab();
    rebuildHopsTab();
    rebuildCampaignTab();
    rebuildRawTab();
    rebuildTranscriptTab();
}

void InspectorTabs::setInferredMailhostHint(std::optional<std::string> hostname) {
    inferred_mailhost_ = std::move(hostname);
    if (!mailhost_banner_ || !mailhost_banner_label_) {
        return;
    }
    if (inferred_mailhost_.has_value() && !inferred_mailhost_->empty()) {
        mailhost_banner_label_->accessibleName =
            "Auto-detected mail server: " + toSafeAsciiLine(*inferred_mailhost_, 64U);
        mailhost_banner_->visible = true;
    } else {
        mailhost_banner_label_->accessibleName.clear();
        mailhost_banner_->visible = false;
    }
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

std::size_t InspectorTabs::approvedTargetCount() const noexcept {
    if (!detail_.has_value()) {
        return 0U;
    }
    std::size_t count = 0U;
    for (const auto& t : detail_->targets) {
        if (t.contact_kind != core::ContactKind::WebformDossier &&
            t.decision_state == core::DecisionState::Approved && !t.abuse_contact.empty()) {
            ++count;
        }
    }
    return count;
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

void InspectorTabs::setDossierTextBuilder(DossierTextBuilder builder) {
    dossier_builder_ = std::move(builder);
    refreshSelectedTargetView();
}

void InspectorTabs::setMungeModeProvider(MungeModeProvider provider) {
    munge_mode_provider_ = std::move(provider);
    refreshSelectedTargetView();
}

void InspectorTabs::setResumableCountProvider(ResumableCountProvider provider) {
    resumable_count_provider_ = std::move(provider);
    rebuildChecklist();
}

void InspectorTabs::setReporterFromProvider(ReporterFromProvider provider) {
    reporter_from_provider_ = std::move(provider);
}

void InspectorTabs::setUserIdentitiesProvider(UserIdentitiesProvider provider) {
    user_identities_provider_ = std::move(provider);
}

void InspectorTabs::setCuratedPortalUrls(std::vector<std::string> urls) {
    curated_portal_urls_ = std::move(urls);
    if (detail_) rebuildTargetsTab();
}

void InspectorTabs::setPortalProvider(PortalProvider provider, FormPredicate suggested) {
    portal_provider_ = std::move(provider);
    suggest_form_ = std::move(suggested);
    if (detail_) rebuildTargetsTab();
}

std::string InspectorTabs::portalFor(const core::TargetRecord& target) const {
    std::string url;
    if (target.contact_kind == core::ContactKind::WebformDossier) url = target.abuse_contact;
    else if (portal_provider_) url = portal_provider_(target);
    return dispatch::WebformDossierExporter::isAllowedCuratedPortalUrl(url, curated_portal_urls_)
        ? url : std::string{};
}

std::string InspectorTabs::selectedPortal() const {
    const auto target = selectedTarget();
    return target ? portalFor(*target) : std::string{};
}

void InspectorTabs::updateFormButton(
    ChecklistRowWidgets& row, const core::TargetRecord& target, bool inactive) {
    const auto url = !inactive && suggest_form_ && suggest_form_(target) ? portalFor(target) : std::string{};
    row.open_form->visible = row.open_form->states.enabled = !url.empty();
    row.open_form->tooltip = url.empty() ? "" : "Open " + url + " and prepare redacted fields for this recipient";
    row.check->visible = target.contact_kind != core::ContactKind::WebformDossier;
    row.select_btn->tooltip = toSafeAsciiLine(target.abuse_contact);
    if (row.open_form->visible && target.contact_kind != core::ContactKind::WebformDossier) {
        row.select_btn->accessibleName = toSafeAsciiLine(target.abuse_contact);
        row.select_btn->tooltip = formatChecklistRowLabel(target);
    }
}

bool InspectorTabs::launchPortal(const std::string& url, std::string* error) {
    return dispatch::WebformDossierExporter::openCuratedPortal(
        url, curated_portal_urls_, error, portal_spawn_override_);
}

void InspectorTabs::setPortalSpawnOverride(dispatch::WebformDossierExporter::SpawnFn fn) {
    portal_spawn_override_ = std::move(fn);
}

void InspectorTabs::setDispatchBusy(bool busy) {
    if (dispatch_busy_ == busy) return;
    dispatch_busy_ = busy;
    chain_box_->states.enabled = !busy && selectedTarget().has_value();
    rebuildChecklist();
}

void InspectorTabs::rebuildChecklist() {
    if (!checklist_items_) {
        return;
    }

    const bool archived = detail_ && detail_->message.archived;
    const bool ignored = detail_ && detail_->message.state == core::MessageState::Ignored;
    const bool inactive = archived || ignored;
    ignore_msg_btn_->accessibleName = ignored ? "Restore" : "Ignore / OK";
    ignore_msg_btn_->states.enabled = detail_.has_value() && !archived;
    whitelist_msg_btn_->states.enabled = detail_.has_value() && !archived;
    delete_msg_btn_->states.enabled = detail_.has_value();

    const std::size_t approved = approvedTargetCount();
    std::size_t email_total = 0U;
    std::size_t portal_total = 0U;
    std::size_t sent_n = 0U;
    std::size_t sending_n = 0U;
    std::size_t resumable = 0U;
    std::size_t failed_n = 0U;
    std::size_t unconfirmed_n = 0U;
    std::size_t checkable = 0U;
    if (detail_.has_value()) {
        for (const auto& t : detail_->targets) {
            if (t.form_submitted || t.contact_kind == core::ContactKind::WebformDossier) {
                ++portal_total;
                continue;
            }
            ++email_total;
            if (isTargetCheckable(t) && !requiresIndividualReview(t)) ++checkable;
            switch (t.decision_state) {
                case core::DecisionState::Accepted:
                    ++sent_n;
                    break;
                case core::DecisionState::Queued:
                case core::DecisionState::Sending:
                    ++sending_n;
                    break;
                case core::DecisionState::Deferred:
                case core::DecisionState::Rejected:
                    ++resumable;
                    ++failed_n;
                    break;
                case core::DecisionState::DeliveryUnknown:
                    ++unconfirmed_n;
                    ++failed_n;
                    break;
                default:
                    break;
            }
        }
    }

    // Give unused recipient space to the preview. Narrow windows can still
    // scroll the list when both the mailhost and undo banners are present.
    const auto visible_rows = std::clamp<std::size_t>(email_total + portal_total, 1U, 3U);
    checklist_scroll_->preferred.height = 4.f + 38.f * static_cast<float>(visible_rows);
    check_all_btn_->states.enabled = !inactive && checkable > approved;
    check_none_btn_->states.enabled = !inactive && approved > 0;
    send_reports_btn_->states.enabled = !dispatch_busy_ && !inactive && approved > 0 && !sending_n;
    retry_failed_btn_->states.enabled = !dispatch_busy_ && !sending_n;
    if (recipients_header_label_) {
        if (!detail_.has_value()) {
            recipients_header_label_->accessibleName = "Select a message to review recipients";
        } else if (archived) {
            recipients_header_label_->accessibleName = "Archived message";
        } else if (ignored) {
            recipients_header_label_->accessibleName = "Ignored message";
        } else if (email_total == 0U && portal_total == 0U) {
            recipients_header_label_->accessibleName = "No abuse contacts found";
        } else if (email_total == 0U) {
            recipients_header_label_->accessibleName =
                "Web forms for manual submission";
        } else if (sent_n == email_total) {
            recipients_header_label_->accessibleName =
                "All email reports sent" + std::string(portal_total ? " (web forms are manual)" : "");
        } else if (sent_n > 0U) {
            recipients_header_label_->accessibleName =
                "Recipients (" + std::to_string(sent_n) + " sent, " +
                std::to_string(approved) + " ready of " + std::to_string(email_total) +
                (portal_total > 0U ? (", +" + std::to_string(portal_total) + " portal") : "") + ")";
        } else {
            recipients_header_label_->accessibleName =
                "Report recipients (" + std::to_string(approved) + " of " +
                std::to_string(email_total) + " selected" +
                (portal_total > 0U ? (", +" + std::to_string(portal_total) + " portal") : "") + ")";
        }
    }

    if (progress_badge_ && progress_bar_ && progress_text_) {
        if (archived) {
            progress_badge_->accessibleName = "ARCHIVED";
            progress_badge_->tone = nuski::ui::StatusPill::Tone::Neutral;
            progress_bar_->setProgress(email_total ? static_cast<float>(sent_n) / static_cast<float>(email_total) : 0.f);
            progress_text_->accessibleName = std::to_string(sent_n) + " sent. No further reports.";
        } else if (ignored) {
            progress_badge_->accessibleName = "IGNORED / OK";
            progress_badge_->tone = nuski::ui::StatusPill::Tone::Info;
            progress_bar_->setProgress(0.f);
            progress_text_->accessibleName = "Marked OK (will not report)";
        } else if (!detail_.has_value() || (email_total == 0U && portal_total == 0U)) {
            progress_badge_->accessibleName = "NO TARGETS";
            progress_badge_->tone = nuski::ui::StatusPill::Tone::Neutral;
            progress_bar_->setProgress(0.f);
            progress_text_->accessibleName = "No email to send";
        } else if (email_total == 0U) {
            progress_badge_->accessibleName = "PORTAL ONLY";
            progress_badge_->tone = nuski::ui::StatusPill::Tone::Info;
            progress_bar_->setProgress(0.f);
            progress_text_->accessibleName = std::to_string(portal_total) + (portal_total == 1 ? " portal" : " portals");
        } else {
            progress_bar_->setProgress(static_cast<float>(sent_n) / static_cast<float>(email_total));
            if (sending_n > 0U) {
                progress_badge_->accessibleName = "SENDING";
                progress_badge_->tone = nuski::ui::StatusPill::Tone::Info;
            } else if (sent_n >= email_total) {
                progress_badge_->accessibleName = "ALL SENT";
                progress_badge_->tone = nuski::ui::StatusPill::Tone::Success;
            } else if (unconfirmed_n > 0U) {
                progress_badge_->accessibleName = "UNCONFIRMED";
                progress_badge_->tone = nuski::ui::StatusPill::Tone::Warning;
            } else if (sent_n > 0U && failed_n > 0U) {
                progress_badge_->accessibleName = "PARTIAL / FAIL";
                progress_badge_->tone = nuski::ui::StatusPill::Tone::Warning;
            } else if (sent_n > 0U) {
                progress_badge_->accessibleName = "PARTIAL";
                progress_badge_->tone = nuski::ui::StatusPill::Tone::Warning;
            } else if (failed_n > 0U) {
                progress_badge_->accessibleName = "FAILED";
                progress_badge_->tone = nuski::ui::StatusPill::Tone::Danger;
            } else if (approved > 0U) {
                progress_badge_->accessibleName = "READY";
                progress_badge_->tone = nuski::ui::StatusPill::Tone::Info;
            } else {
                progress_badge_->accessibleName = "REVIEW";
                progress_badge_->tone = nuski::ui::StatusPill::Tone::Neutral;
            }
            std::string ptxt = std::to_string(sent_n) + "/" + std::to_string(email_total) + " sent";
            if (sending_n > 0U) {
                ptxt += " (" + std::to_string(sending_n) + " sending)";
            } else if (unconfirmed_n > 0U) {
                ptxt += " (" + std::to_string(unconfirmed_n) + " unconfirmed)";
            } else if (failed_n > 0U) {
                ptxt += " (" + std::to_string(failed_n) + " failed)";
            } else if (portal_total > 0U) {
                ptxt += " (+" + std::to_string(portal_total) + " portal)";
            }
            progress_text_->accessibleName = std::move(ptxt);
        }
    }

    if (!inactive && detail_ && resumable_count_provider_) {
        resumable = resumable_count_provider_(detail_->message.id);
    }
    retry_failed_btn_->visible = !inactive && resumable > 0;
    retry_failed_btn_->accessibleName = "Retry Failed (" + std::to_string(resumable) + ")";

    if (send_reports_btn_) {
        if (archived) {
            send_reports_btn_->accessibleName = "Archived";
        } else if (ignored) {
            send_reports_btn_->accessibleName = "Ignored (OK)";
        } else if (sending_n > 0U) {
            send_reports_btn_->accessibleName = "Sending";
        } else if (approved > 0U) {
            send_reports_btn_->accessibleName = "Send Reports (" + std::to_string(approved) + ")";
        } else if (email_total > 0U && sent_n >= email_total) {
            send_reports_btn_->accessibleName = "All Reports Sent";
        } else {
            send_reports_btn_->accessibleName = "Send Reports";
        }
    }

    if (detail_.has_value() && !detail_->targets.empty() &&
        selected_target_index_ >= detail_->targets.size()) {
        selected_target_index_ = 0U;
    }

    // Fast path: when target IDs are unchanged (e.g. checkbox toggled or state updated),
    // update existing row widgets in place — avoids re-entrant widget destruction during
    // CheckBox::activate() and preserves keyboard focus + scroll offset!
    if (detail_.has_value() && !detail_->targets.empty() &&
        checklist_rows_.size() == detail_->targets.size()) {
        bool same_ids = true;
        for (std::size_t i = 0; i < detail_->targets.size(); ++i) {
            if (checklist_rows_[i].target_id != detail_->targets[i].id) {
                same_ids = false;
                break;
            }
        }
        if (same_ids) {
            syncing_checklist_ = true;
            for (std::size_t i = 0; i < detail_->targets.size(); ++i) {
                const auto& t = detail_->targets[i];
                if (auto* cb = checklist_rows_[i].check) {
                    cb->states.checked = isTargetCheckedInChecklist(t);
                    cb->states.enabled = !inactive && isTargetCheckable(t);
                }
                if (auto* btn = checklist_rows_[i].select_btn) {
                    btn->accessibleName = formatChecklistRowLabel(t);
                    btn->states.selected = (i == selected_target_index_);
                }
                updateFormButton(checklist_rows_[i], t, inactive);
                if (auto* pill = checklist_rows_[i].status_pill) {
                    pill->accessibleName = shortTargetTag(t);
                    pill->tone = targetPillTone(t);
                }
            }
            syncing_checklist_ = false;
            return;
        }
    }

    checklist_rows_.clear();
    if (auto* c = contextPtr()) {
        auto clearSemanticIds = [](auto&& self, nuski::ui::Widget& w) -> void {
            w.semanticId.clear();
            for (const auto& ch : w.children()) {
                self(self, *ch);
            }
        };
        for (const auto& child : checklist_items_->children()) {
            if (child->visible) {
                clearSemanticIds(clearSemanticIds, *child);
                c->destroyLater(*child);
            }
        }
    } else {
        while (!checklist_items_->children().empty()) {
            (void)checklist_items_->take(*checklist_items_->children().back());
        }
    }

    if (!detail_.has_value() || detail_->targets.empty()) {
        auto& empty_lbl = checklist_items_->emplace<nuski::ui::Label>(
            detail_.has_value()
                ? "No abuse contacts found. Inspect Hops or Raw tabs for details."
                : "Choose All Messages to see the full queue.",
            12.f,
            true);
        empty_lbl.semanticId = "inspector/targets/checklist_empty";
        empty_lbl.allowElide = true;
        empty_lbl.flexShrink = 0.f;
        return;
    }

    syncing_checklist_ = true;
    for (std::size_t i = 0; i < detail_->targets.size(); ++i) {
        const auto& t = detail_->targets[i];
        const int64_t tid = t.id;

        auto& row = checklist_items_->emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 6.f, 0.f);
        row.semanticId = "inspector/targets/row_" + std::to_string(i);
        row.align = nuski::ui::Align::Center;
        row.minSize = {200.f, 32.f};
        row.flexShrink = 0.f;

        auto& cb = row.emplace<nuski::ui::CheckBox>(
            "Report " + toSafeAsciiLine(t.abuse_contact, 48U),
            isTargetCheckedInChecklist(t));
        cb.semanticId = "inspector/targets/check_" + std::to_string(i);
        cb.showLabel = false;
        cb.minSize = {28.f, 28.f};
        cb.preferred = {28.f, 28.f};
        cb.flexShrink = 0.f;
        cb.states.enabled = !inactive && isTargetCheckable(t);

        cb.keep(cb.toggled.connect(nuski::WeakRef<InspectorTabs>(*this),
                                   [tid](InspectorTabs& self, bool checked) {
                                       if (self.syncing_checklist_) {
                                           return;
                                       }
                                       if (checked) {
                                           self.approveTargetRequested.emit(tid);
                                       } else {
                                           self.holdTargetRequested.emit(tid);
                                       }
                                   }));

        auto& item_btn = row.emplace<nuski::ui::Button>(
            formatChecklistRowLabel(t), nuski::ui::ButtonVariant::Ghost);
        item_btn.semanticId = "inspector/targets/item_" + std::to_string(i);
        item_btn.centered = false;
        item_btn.allowElide = true;
        item_btn.flexGrow = 1.f;
        item_btn.minSize = {100.f, 30.f};
        item_btn.states.selected = (i == selected_target_index_);

        auto& pill = row.emplace<nuski::ui::StatusPill>(
            shortTargetTag(t), targetPillTone(t));
        pill.semanticId = "inspector/targets/pill_" + std::to_string(i);
        pill.flexShrink = 0.f;

        auto& open = row.emplace<nuski::ui::Button>("Open form", nuski::ui::ButtonVariant::Primary);
        open.semanticId = "inspector/targets/open_form_" + std::to_string(i);
        open.buttonSize = nuski::ui::ButtonSize::Compact;
        open.flexShrink = 0;
        open.keep(open.clicked.connect(nuski::WeakRef<InspectorTabs>(*this), [i, tid](InspectorTabs& self) {
            if (!self.detail_ || i >= self.detail_->targets.size() || self.detail_->targets[i].id != tid) return;
            self.selectTargetIndex(i);
            self.formRequested.emit(true);
        }));
        checklist_rows_.push_back(ChecklistRowWidgets{tid, &cb, &item_btn, &pill, &open});
        updateFormButton(checklist_rows_.back(), t, inactive);

        item_btn.keep(item_btn.clicked.connect(nuski::WeakRef<InspectorTabs>(*this),
                                               [i](InspectorTabs& self) {
                                                   self.selectTargetIndex(i);
                                               }));
    }
    syncing_checklist_ = false;
}

void InspectorTabs::focusFormTarget(int64_t target_id) {
    const auto it = std::ranges::find(checklist_rows_, target_id, &ChecklistRowWidgets::target_id);
    if (it == checklist_rows_.end() || !it->open_form->visible) return;
    const auto index = static_cast<std::size_t>(it - checklist_rows_.begin());
    selectTab("targets");
    if (selected_target_index_ != index) selectTargetIndex(index);
    const auto item = it->open_form->bounds;
    const auto view = checklist_scroll_->bounds;
    if (item.y < view.y || item.bottom() > view.bottom()) {
        checklist_scroll_->scrollTo(checklist_scroll_->offset() + item.y - view.y - 4.f);
    }
}

void InspectorTabs::selectTargetIndex(std::size_t idx) {
    if (!detail_.has_value() || idx >= detail_->targets.size()) {
        return;
    }
    selected_target_index_ = idx;
    for (std::size_t i = 0; i < checklist_rows_.size(); ++i) {
        if (checklist_rows_[i].select_btn) {
            checklist_rows_[i].select_btn->states.selected = (i == selected_target_index_);
        }
    }
    if (auto t = selectedTarget(); t.has_value() && munge_mode_provider_ && munge_seg_) {
        if (const auto stored = munge_mode_provider_(t->id); stored.has_value()) {
            syncing_munge_control_ = true;
            munge_seg_->select(*stored == core::MungeMode::DkimSafe ? 0U : 1U);
            syncing_munge_control_ = false;
        }
    }
    refreshSelectedTargetView();
    targetSelected.emit(detail_->targets[idx].id);
}

void InspectorTabs::rebuildTargetsTab() {
    rebuildChecklist();
    if (auto t = selectedTarget(); t.has_value() && munge_mode_provider_ && munge_seg_) {
        if (const auto stored = munge_mode_provider_(t->id); stored.has_value()) {
            syncing_munge_control_ = true;
            munge_seg_->select(*stored == core::MungeMode::DkimSafe ? 0U : 1U);
            syncing_munge_control_ = false;
        }
    }
    refreshSelectedTargetView();
}

void InspectorTabs::refreshSelectedTargetView() {
    if (!target_meta_label_ || !arf_preview_edit_) {
        return;
    }
    const auto t = selectedTarget();
    copy_dossier_btn_->states.enabled = t.has_value();
    form_btn_->states.enabled = t.has_value();
    const auto portal = selectedPortal();
    const bool direct_form = t && suggest_form_ && suggest_form_(*t) && !portal.empty() &&
        !detail_->message.archived && detail_->message.state != core::MessageState::Ignored;
    // Optional alternatives remain in the tools row. A required form always
    // sits next to its recipient, even when Retry Failed takes this space.
    open_portal_btn_->visible =
        !retry_failed_btn_->visible && !direct_form && !portal.empty() && t && !t->form_submitted &&
        (t->decision_state == core::DecisionState::Draft || t->decision_state == core::DecisionState::Approved ||
         t->decision_state == core::DecisionState::ReviewHold) &&
        !detail_->message.archived && detail_->message.state != core::MessageState::Ignored;
    open_portal_btn_->states.enabled = open_portal_btn_->visible;
    open_portal_btn_->tooltip = portal;
    suppress_btn_->states.enabled = t && !detail_->message.archived && !t->abuse_contact.empty() &&
                                    t->contact_kind != core::ContactKind::WebformDossier;
    chain_box_->states.enabled = t.has_value() && !dispatch_busy_;
    chain_box_->states.checked = detail_ && chain_provider_ && chain_provider_(detail_->message.id);
    munge_seg_->states.enabled = t && t->contact_kind != core::ContactKind::WebformDossier;
    if (!t.has_value()) {
        target_meta_label_->accessibleName = "No target selected.";
        arf_preview_edit_->setText("");
        if (target_status_label_) {
            target_status_label_->accessibleName = "";
        }
        return;
    }

    target_meta_label_->accessibleName =
        "To: " + toSafeAsciiLine(t->abuse_contact.empty() ? "(none)" : t->abuse_contact, 48U) +
        " | Role: " + std::string(core::toString(t->role)) +
        " | State: " + shortTargetTag(*t) +
        " | Conf: " + formatConfidence(t->confidence);

    const bool is_portal = (t->contact_kind == core::ContactKind::WebformDossier);
    if (is_portal) {
        if (target_status_label_) {
            target_status_label_->accessibleName =
                direct_form ? "Open form to report online."
                            : "Review the report in Form Fields.";
        }
        if (dossier_builder_) {
            const std::string dossier = dossier_builder_(t->id, core::MungeMode::StrictPrivacy);
            if (!dossier.empty()) {
                arf_preview_edit_->setText(toSafeAsciiMultiline(dossier, 32768U));
                return;
            }
        }
        if (arf_builder_) {
            const auto res = arf_builder_(t->id, selectedMungeMode());
            if (res.ok) {
                arf_preview_edit_->setText(toSafeAsciiMultiline(res.part1_brief, 32768U));
                return;
            }
        }
        arf_preview_edit_->setText(
            "Use Form Fields to review the evidence and open the provider's form.");
        return;
    }

    const bool retry_hint = isTargetCheckable(*t) &&
        (t->decision_state == core::DecisionState::Deferred ||
         t->decision_state == core::DecisionState::Rejected ||
         t->decision_state == core::DecisionState::Suppressed);
    if (retry_hint) {
        const char* state = t->decision_state == core::DecisionState::Deferred ? "Deferred" :
                            t->decision_state == core::DecisionState::Rejected ? "Rejected" : "Suppressed";
        target_status_label_->accessibleName = direct_form
            ? "Open form to report online."
            : std::string(state) + " - check box to re-enable";
    }

    if (arf_builder_) {
        const auto res = arf_builder_(t->id, selectedMungeMode());
        if (res.ok) {
            arf_preview_edit_->setText(toSafeAsciiMultiline(res.rfc5322_message, 32768U));
            if (!retry_hint && target_status_label_) {
                if (t->decision_state == core::DecisionState::ReviewHold) {
                    target_status_label_->accessibleName = holdExplanation(*t);
                } else if (res.used_headers_only_fallback) {
                    target_status_label_->accessibleName = "Headers only";
                } else if (res.effective_munge_mode != selectedMungeMode()) {
                    target_status_label_->accessibleName = "No valid DKIM. Using Strict Privacy.";
                } else {
                    target_status_label_->accessibleName = "Preview ready";
                }
            }
            return;
        }
        if (!retry_hint && target_status_label_) {
            target_status_label_->accessibleName = "Preview unavailable: " + toSafeAsciiLine(res.error, 64U);
        }
    }

    if (detail_.has_value() && !detail_->arf_preview.empty()) {
        arf_preview_edit_->setText(toSafeAsciiMultiline(detail_->arf_preview, 32768U));
    } else {
        arf_preview_edit_->setText("(ARF preview unavailable for this target)");
    }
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

    std::string dossier;
    if (dossier_builder_) {
        dossier = dossier_builder_(t->id, core::MungeMode::StrictPrivacy);
    }
    if (!dossier_builder_) {
        dispatch::ArfRequest req;
        req.reporter_from = reporter_from_provider_ ? reporter_from_provider_() : std::string{};
        if (req.reporter_from.empty()) {
            req.reporter_from = "abuse-reporter@spamsheriff.local";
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
        req.requested_munge_mode = core::MungeMode::StrictPrivacy;
        dossier = dispatch::WebformDossierExporter::buildDossierText(req);
    }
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

} // namespace spamsheriff::ui
