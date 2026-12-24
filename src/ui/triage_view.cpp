#include "ui/triage_view.h"

#include <algorithm>
#include <cctype>
#include <unordered_map>
#include <utility>

namespace spamsheriff::ui {

std::string toSafeAsciiLine(std::string_view input, std::size_t max_chars) {
    std::string out;
    out.reserve(std::min(input.size(), max_chars));
    bool prev_space = false;
    for (unsigned char ch : input) {
        if (out.size() >= max_chars) {
            break;
        }
        if (ch == '\r' || ch == '\n' || ch == '\t' || ch == ' ') {
            if (!out.empty() && !prev_space) {
                out.push_back(' ');
                prev_space = true;
            }
            continue;
        }
        if (ch >= 0x20U && ch <= 0x7EU) {
            out.push_back(static_cast<char>(ch));
            prev_space = false;
        } else if (ch >= 0x80U) {
            // Collapse multi-byte UTF-8 continuation bytes into a single ASCII '?' marker.
            if ((ch & 0xC0U) != 0x80U) {
                out.push_back('?');
                prev_space = false;
            }
        }
    }
    while (!out.empty() && out.back() == ' ') {
        out.pop_back();
    }
    return out;
}

std::string toSafeAsciiMultiline(std::string_view input, std::size_t max_chars) {
    std::string out;
    out.reserve(std::min(input.size(), max_chars));
    for (unsigned char ch : input) {
        if (out.size() >= max_chars) {
            break;
        }
        if (ch == '\r') {
            continue;
        }
        if (ch == '\n') {
            out.push_back('\n');
        } else if (ch == '\t') {
            out.append("  ");
        } else if (ch >= 0x20U && ch <= 0x7EU) {
            out.push_back(static_cast<char>(ch));
        } else if (ch >= 0x80U) {
            if ((ch & 0xC0U) != 0x80U) {
                out.push_back('?');
            }
        }
    }
    return out;
}

namespace {

bool isReadyRow(const core::RowSummary& r) noexcept {
    if (r.state == core::MessageState::Ignored) return false;
    return r.approved_count > 0U ||
           (!r.submitted_count && r.state == core::MessageState::Approved && r.sent_count == 0U);
}

bool isHoldRow(const core::RowSummary& r) noexcept {
    if (r.state == core::MessageState::Ignored) return false;
    return (!r.submitted_count && r.state == core::MessageState::Held) || r.held_count > 0U;
}

bool isReportedRow(const core::RowSummary& r) noexcept {
    return r.state == core::MessageState::Reported || r.sent_count > 0U || r.submitted_count > 0U;
}

bool isFailedRow(const core::RowSummary& r) noexcept {
    if (r.state == core::MessageState::Ignored) return false;
    return (!r.submitted_count && r.state == core::MessageState::Failed) || r.failed_count > 0U;
}

int progressSortRank(const core::RowSummary& r) noexcept {
    if (r.state == core::MessageState::Ignored) return 8;
    if (r.sending_count > 0U || r.state == core::MessageState::Sending || r.state == core::MessageState::Queued) return 0;
    if (r.failed_count > 0U && r.sent_count == 0U) return 1;
    if (r.sent_count > 0U && r.failed_count > 0U) return 2;
    if (r.sent_count > 0U && r.sent_count < r.target_count) return 3;
    if (r.approved_count > 0U) return 4;
    if (isHoldRow(r)) return 5;
    if (isReportedRow(r)) return 6;
    if (r.state == core::MessageState::Failed) return 1;
    return 7;
}

std::string formatSendProgressCell(const core::RowSummary& r) {
    if (r.archived) return "ARCHIVED";
    if (r.state == core::MessageState::Ignored) return "IGNORED / OK";
    if (r.sending_count > 0U || r.state == core::MessageState::Sending || r.state == core::MessageState::Queued) {
        if (r.target_count > 0U) {
            return "SENDING " + std::to_string(r.sent_count) + "/" + std::to_string(r.target_count);
        }
        return "SENDING";
    }
    if (r.target_count > 0U && r.sent_count >= r.target_count) {
        return "SENT " + std::to_string(r.sent_count) + "/" + std::to_string(r.target_count);
    }
    if (r.sent_count > 0U && r.failed_count > 0U) {
        return "SENT " + std::to_string(r.sent_count) + "/" + std::to_string(r.target_count) +
               " (" + std::to_string(r.failed_count) + "!)";
    }
    if (r.sent_count > 0U) {
        return "PARTIAL " + std::to_string(r.sent_count) + "/" + std::to_string(r.target_count);
    }
    if (r.failed_count > 0U) {
        return "FAILED " + std::to_string(r.failed_count) + "/" + std::to_string(r.target_count);
    }
    if (r.submitted_count && !r.target_count && !r.portal_count)
        return "FILED " + std::to_string(r.submitted_count);
    if (r.state == core::MessageState::Reported && !r.submitted_count) {
        return "SENT";
    }
    if (isFailedRow(r)) {
        return "FAILED";
    }
    if (r.approved_count > 0U) {
        return "READY " + std::to_string(r.approved_count) + "/" + std::to_string(r.target_count);
    }
    if (isHoldRow(r)) {
        if (r.target_count > 0U) {
            return "HELD 0/" + std::to_string(r.target_count);
        }
        return "HELD";
    }
    if (r.target_count == 0U && r.portal_count > 0U) {
        return "PORTAL (" + std::to_string(r.portal_count) + ")";
    }
    if (r.state == core::MessageState::Ingested ||
        r.state == core::MessageState::Parsing ||
        r.state == core::MessageState::Enriching) {
        return "SCANNING";
    }
    return r.target_count ? "REVIEW" : "NO CONTACTS";
}

} // namespace

// --- QueueTableView ---

QueueTableView::QueueTableView() {
    semanticId = "triage/queue_table";
    accessibleName = "Triage Queue";
    flexGrow = 1.f;
    minSize = {240.f, 160.f};

    setColumns({
        {"id", "ID", 54.f, 44.f, true, true},
        {"state", "Status", 116.f, 88.f, true, true},
        {"subject", "Subject", 196.f, 100.f, true, true},
        {"from", "From", 136.f, 80.f, true, true},
        {"ip", "Injection IP", 120.f, 80.f, true, true},
        {"targets", "Targets", 104.f, 68.f, true, true},
        {"auth", "Auth", 104.f, 68.f, true, true},
    });

    keep(selectionChanged.connect(nuski::WeakRef<QueueTableView>(*this),
                                  [](QueueTableView& self, std::size_t row) {
                                      if (self.suppress_selection_signal_) {
                                          return;
                                      }
                                      if (row < self.rows_.size()) {
                                          self.messageSelected.emit(self.rows_[row].msg_id);
                                      }
                                  }));

    keep(sortChanged.connect(nuski::WeakRef<QueueTableView>(*this),
                             [](QueueTableView& self, std::size_t col, nuski::ui::SortOrder order) {
                                 self.applySort(col, order);
                             }));

    rebindVirtualModel();
}

void QueueTableView::setSummaries(std::vector<core::RowSummary> rows) {
    const auto prev_id = selectedMessageId();
    const auto prev_row = prev_id ? selectedRow() : 0U;
    rows_ = std::move(rows);

    if (active_sort_col_ != kNone && active_sort_order_ != nuski::ui::SortOrder::None) {
        const auto col = active_sort_col_;
        const auto ord = active_sort_order_;
        std::stable_sort(rows_.begin(), rows_.end(), [col, ord](const core::RowSummary& a, const core::RowSummary& b) {
            int cmp = 0;
            switch (col) {
                case 0: cmp = (a.msg_id < b.msg_id) ? -1 : (a.msg_id > b.msg_id ? 1 : 0); break;
                case 1: {
                    const int ra = progressSortRank(a);
                    const int rb = progressSortRank(b);
                    cmp = (ra < rb) ? -1 : (ra > rb ? 1 : 0);
                    if (cmp == 0) {
                        cmp = (a.sent_count < b.sent_count) ? -1 : (a.sent_count > b.sent_count ? 1 : 0);
                    }
                    break;
                }
                case 2: cmp = a.subject_utf8.compare(b.subject_utf8); break;
                case 3: cmp = a.from_domain.compare(b.from_domain); break;
                case 4: cmp = a.injection_ip.compare(b.injection_ip); break;
                case 5: cmp = (a.target_count < b.target_count) ? -1 : (a.target_count > b.target_count ? 1 : 0); break;
                case 6: {
                    const int sa = (a.has_dkim_pass ? 2 : 0) + (a.has_spf_pass ? 1 : 0);
                    const int sb = (b.has_dkim_pass ? 2 : 0) + (b.has_spf_pass ? 1 : 0);
                    cmp = (sa < sb) ? -1 : (sa > sb ? 1 : 0);
                    break;
                }
                default: break;
            }
            return ord == nuski::ui::SortOrder::Ascending ? (cmp < 0) : (cmp > 0);
        });
    }

    suppress_selection_signal_ = true;
    rebindVirtualModel();
    if (rows_.empty()) {
        clearSelection();
        suppress_selection_signal_ = false;
        if (prev_id) selectionCleared.emit();
        return;
    }

    auto next_row = std::min(prev_row, rows_.size() - 1U);
    if (prev_id) {
        const auto it =
            std::find_if(rows_.begin(), rows_.end(), [&](const auto& row) { return row.msg_id == *prev_id; });
        if (it != rows_.end()) next_row = static_cast<std::size_t>(it - rows_.begin());
    }
    selectRow(next_row);
    suppress_selection_signal_ = false;
    if (rows_[next_row].msg_id != prev_id) messageSelected.emit(rows_[next_row].msg_id);
}

void QueueTableView::applySort(std::size_t col, nuski::ui::SortOrder order) {
    active_sort_col_ = col;
    active_sort_order_ = order;
    auto copy = rows_;
    setSummaries(std::move(copy));
}

void QueueTableView::rebindVirtualModel() {
    setVirtualModel(rows_.size(), [this](std::size_t row, std::size_t col) -> std::string {
        return formatCell(row, col);
    });
}

std::string QueueTableView::formatCell(std::size_t row, std::size_t col) const {
    if (row >= rows_.size()) {
        return {};
    }
    const auto& r = rows_[row];
    switch (col) {
        case 0:
            return std::to_string(r.msg_id);
        case 1:
            return formatSendProgressCell(r);
        case 2: {
            std::string subj = toSafeAsciiLine(r.subject_utf8, 120U);
            return subj.empty() ? std::string("(no subject)") : subj;
        }
        case 3: {
            std::string dom = toSafeAsciiLine(r.from_domain, 80U);
            return dom.empty() ? std::string("-") : dom;
        }
        case 4: {
            std::string ip = toSafeAsciiLine(r.injection_ip, 64U);
            return ip.empty() ? std::string("-") : ip;
        }
        case 5: {
            if (r.state == core::MessageState::Ignored) return "IGNORED";
            std::string t;
            if (r.target_count == 0U && r.portal_count > 0U) {
                t = "P:" + std::to_string(r.portal_count);
            } else {
                t = "S:" + std::to_string(r.sent_count) + "/" + std::to_string(r.target_count);
                if (r.approved_count > 0U) {
                    t += " R:" + std::to_string(r.approved_count);
                }
                if (r.failed_count > 0U) {
                    t += " F:" + std::to_string(r.failed_count);
                } else if (r.held_count > 0U) {
                    t += " H:" + std::to_string(r.held_count);
                }
                if (r.portal_count > 0U) {
                    t += " P:" + std::to_string(r.portal_count);
                }
            }
            return t;
        }
        case 6: {
            std::string auth;
            auth += r.has_dkim_pass ? "DKIM:OK " : "DKIM:- ";
            auth += r.has_spf_pass ? "SPF:OK" : "SPF:-";
            return auth;
        }
        default:
            return {};
    }
}

std::optional<core::RowSummary> QueueTableView::selectedSummary() const {
    const std::size_t idx = selectedRow();
    if (idx >= rows_.size()) {
        return std::nullopt;
    }
    return rows_[idx];
}

std::optional<int64_t> QueueTableView::selectedMessageId() const {
    const auto s = selectedSummary();
    if (!s.has_value()) {
        return std::nullopt;
    }
    return s->msg_id;
}

void QueueTableView::selectMessageId(int64_t msg_id) {
    for (std::size_t i = 0; i < rows_.size(); ++i) {
        if (rows_[i].msg_id == msg_id) {
            selectRow(i);
            return;
        }
    }
}

bool QueueTableView::onKey(const nuski::window::KeyEvent& e, nuski::ui::UiContext& c) {
    // Focus-scoped bare triage shortcuts ONLY when QueueTableView itself has focus and no modifiers are held.
    if (e.pressed && e.mods == nuski::window::ModNone && states.focused && interactive()) {
        const auto sel_id = selectedMessageId();
        if (sel_id.has_value()) {
            switch (e.key) {
                case nuski::window::Key::A:
                    approveRequested.emit(*sel_id);
                    return true;
                case nuski::window::Key::H:
                    holdRequested.emit(*sel_id);
                    return true;
                case nuski::window::Key::S:
                    suppressRequested.emit(*sel_id);
                    return true;
                case nuski::window::Key::I:
                    if (!e.repeat) ignoreRequested.emit(*sel_id);
                    return true;
                case nuski::window::Key::W:
                    if (!e.repeat) whitelistRequested.emit(*sel_id);
                    return true;
                case nuski::window::Key::Delete:
                    if (!e.repeat) deleteRequested.emit(*sel_id);
                    return true;
                case nuski::window::Key::Space:
                    toggleApproveHoldRequested.emit(*sel_id);
                    return true;
                default:
                    break;
            }
        }
    }
    return TableView::onKey(e, c);
}

// --- TriageView ---

TriageView::TriageView()
    : nuski::ui::Splitter(nuski::ui::Direction::Row, 0.27f) {
    semanticId = "triage/splitter";
    accessibleName = "Triage Splitter";
    minPaneSize = 180.f;

    // Left pane: Queue filters & Campaigns TreeView
    auto& left = emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Column, 6.f, 6.f);
    left.semanticId = "triage/left_pane";

    auto& left_hdr = left.emplace<nuski::ui::Label>("Queues & Campaigns", 13.f, true);
    left_hdr.semanticId = "triage/left_header";
    left_hdr.allowElide = true;
    left_hdr.flexShrink = 0.f;

    auto& tree = left.emplace<nuski::ui::TreeView>();
    tree.semanticId = "triage/filter_tree";
    tree.accessibleName = "Filter and Campaign Tree";
    tree.flexGrow = 1.f;
    tree.minSize = {150.f, 120.f};
    filter_tree_ = &tree;

    // Center pane: Queue header + virtualized QueueTableView
    auto& center = emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Column, 6.f, 6.f);
    center.semanticId = "triage/center_pane";

    auto& center_hdr_row = center.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 8.f, 0.f);
    center_hdr_row.semanticId = "triage/queue_header_row";
    center_hdr_row.align = nuski::ui::Align::Center;
    center_hdr_row.flexShrink = 0.f;

    auto& q_hdr = center_hdr_row.emplace<nuski::ui::Label>("Triage Queue (0)", 13.f, true);
    q_hdr.semanticId = "triage/queue_header";
    q_hdr.allowElide = true;
    q_hdr.flexGrow = 1.f;
    queue_header_label_ = &q_hdr;

    archive_btn_ = &center_hdr_row.emplace<nuski::ui::Button>("Archive", nuski::ui::ButtonVariant::Tonal);
    archive_btn_->buttonSize = nuski::ui::ButtonSize::Compact;
    archive_btn_->semanticId = "triage/archive";
    archive_btn_->flexShrink = 0;
    keep(archive_btn_->clicked.connect(nuski::WeakRef<TriageView>(*this),
        [](TriageView& self) { self.archiveRequested.emit(); }));

    auto& hint =
        center.emplace<nuski::ui::Label>("A:Approve H:Hold S:Suppress I:OK W:Whitelist Del:Delete", 11.f, true);
    hint.semanticId = "triage/shortcut_hint";
    hint.allowElide = true;
    hint.flexShrink = 0.f;

    auto& table = center.emplace<QueueTableView>();
    queue_table_ = &table;

    keep(tree.selectionChanged.connect(nuski::WeakRef<TriageView>(*this),
                                       [](TriageView& self, std::string id) {
                                           if (id.empty() || id == "campaigns") {
                                               return;
                                           }
                                           self.setActiveFilter(std::move(id));
                                       }));

    keep(table.messageSelected.connect(nuski::WeakRef<TriageView>(*this),
                                       [](TriageView& self, int64_t msg_id) {
                                           self.messageSelected.emit(msg_id);
                                       }));
    keep(table.selectionCleared.connect(nuski::WeakRef<TriageView>(*this),
                                        [](TriageView& self) {
                                            self.selectionCleared.emit();
                                        }));
    keep(table.approveRequested.connect(nuski::WeakRef<TriageView>(*this),
                                        [](TriageView& self, int64_t msg_id) {
                                            self.approveRequested.emit(msg_id);
                                        }));
    keep(table.holdRequested.connect(nuski::WeakRef<TriageView>(*this),
                                     [](TriageView& self, int64_t msg_id) {
                                         self.holdRequested.emit(msg_id);
                                     }));
    keep(table.suppressRequested.connect(nuski::WeakRef<TriageView>(*this),
                                         [](TriageView& self, int64_t msg_id) {
                                             self.suppressRequested.emit(msg_id);
                                         }));
    keep(table.ignoreRequested.connect(nuski::WeakRef<TriageView>(*this),
                                       [](TriageView& self, int64_t id) { self.ignoreRequested.emit(id); }));
    keep(table.whitelistRequested.connect(nuski::WeakRef<TriageView>(*this),
                                          [](TriageView& self, int64_t id) { self.whitelistRequested.emit(id); }));
    keep(table.deleteRequested.connect(nuski::WeakRef<TriageView>(*this),
                                       [](TriageView& self, int64_t id) { self.deleteRequested.emit(id); }));
    keep(table.toggleApproveHoldRequested.connect(nuski::WeakRef<TriageView>(*this),
                                                  [](TriageView& self, int64_t msg_id) {
                                                      self.toggleApproveHoldRequested.emit(msg_id);
                                                  }));

    rebuildFilterTree();
}

void TriageView::updateData(
    std::vector<core::RowSummary> all_rows,
    std::vector<core::CampaignSummary> campaigns) {
    all_rows_ = std::move(all_rows);
    campaigns_ = std::move(campaigns);
    rebuildFilterTree();
    applyFilter();
}

void TriageView::setActiveFilter(std::string filter_id) {
    if (filter_id.empty()) {
        filter_id = std::string(kFilterAll);
    }
    if (active_filter_ == filter_id) {
        return;
    }
    active_filter_ = std::move(filter_id);
    if (filter_tree_) {
        filter_tree_->selectId(active_filter_);
    }
    applyFilter();
    filterChanged.emit(active_filter_);
}

std::string TriageView::activeFilterLabel() const {
    if (active_filter_ == kFilterAll) return "All Messages";
    if (active_filter_ == kFilterReady) return "Ready / Approved";
    if (active_filter_ == kFilterHold) return "Review Hold";
    if (active_filter_ == kFilterReported) return "Sent / Reported";
    if (active_filter_ == kFilterFailed) return "Failed";
    if (active_filter_ == kFilterForms) return "Report forms";
    if (active_filter_ == kFilterArchived) return "Archived";
    if (active_filter_ == kFilterIgnored) return "Ignored / OK";
    if (active_filter_.rfind("campaign:", 0) == 0U) {
        return "Campaign " + toSafeAsciiLine(active_filter_.substr(9U), 48U);
    }
    return "All Messages";
}

void TriageView::rebuildFilterTree() {
    if (!filter_tree_) {
        return;
    }
    std::size_t ready_n = 0;
    std::size_t hold_n = 0;
    std::size_t reported_n = 0;
    std::size_t failed_n = 0;
    std::size_t ignored_n = 0;
    std::size_t forms_n = 0;
    std::size_t archived_n = 0;
    std::unordered_map<std::string, int32_t> archived_by_cluster;
    for (const auto& r : all_rows_) {
        if (r.archived) {
            ++archived_n;
            ++archived_by_cluster[r.cluster_id];
            continue;
        }
        if (!r.forms.empty() && r.state != core::MessageState::Ignored) ++forms_n;
        if (isReadyRow(r)) ++ready_n;
        if (isHoldRow(r)) ++hold_n;
        if (isReportedRow(r)) ++reported_n;
        if (isFailedRow(r)) ++failed_n;
        if (r.state == core::MessageState::Ignored) ++ignored_n;
    }

    std::vector<nuski::ui::TreeView::Node> roots;
    roots.push_back({std::string(kFilterAll), "All Messages", std::to_string(all_rows_.size() - archived_n), {}, false});
    roots.push_back({std::string(kFilterReady), "Ready", std::to_string(ready_n), {}, false});
    roots.push_back({std::string(kFilterHold), "Review Hold", std::to_string(hold_n), {}, false});
    roots.push_back({std::string(kFilterReported), "Reported", std::to_string(reported_n), {}, false});
    roots.push_back({std::string(kFilterFailed), "Failed", std::to_string(failed_n), {}, false});
    roots.push_back({std::string(kFilterForms), "Report forms", std::to_string(forms_n), {}, false});
    roots.push_back({std::string(kFilterIgnored), "Ignored / OK", std::to_string(ignored_n), {}, false});
    roots.push_back({std::string(kFilterArchived), "Archived", std::to_string(archived_n), {}, false});

    nuski::ui::TreeView::Node camp_root;
    camp_root.id = "campaigns";
    camp_root.label = "Campaigns";
    camp_root.expanded = true;

    for (const auto& c : campaigns_) {
        const std::string cid = !c.canonical_cluster_id.empty() ? c.canonical_cluster_id : c.cluster_id;
        if (cid.empty()) {
            continue;
        }
        std::string label = toSafeAsciiLine(!c.primary_key.empty() ? c.primary_key : cid, 40U);
        if (label.empty()) {
            label = toSafeAsciiLine(cid, 40U);
        }
        const auto archived = archived_by_cluster[cid];
        if (archived && archived >= c.msg_count) continue;
        camp_root.children.push_back({
            "campaign:" + cid,
            std::move(label),
            std::to_string(c.msg_count - archived),
            {},
            false,
        });
    }
    camp_root.detail = std::to_string(camp_root.children.size());
    roots.push_back(std::move(camp_root));

    filter_tree_->setRoots(std::move(roots));
    filter_tree_->selectId(active_filter_);
}

void TriageView::applyFilter() {
    std::vector<core::RowSummary> filtered;
    filtered.reserve(all_rows_.size());

    const bool archive = active_filter_ == kFilterArchived;
    const auto matches = [&](const core::RowSummary& r) {
        if (archive || r.archived) return archive && r.archived;
        if (active_filter_ == kFilterForms) return !r.forms.empty() && r.state != core::MessageState::Ignored;
        if (active_filter_ == kFilterReady) return isReadyRow(r);
        if (active_filter_ == kFilterHold) return isHoldRow(r);
        if (active_filter_ == kFilterReported) return isReportedRow(r);
        if (active_filter_ == kFilterIgnored) return r.state == core::MessageState::Ignored;
        if (active_filter_ == kFilterFailed) return isFailedRow(r);
        if (active_filter_.starts_with("campaign:")) return r.cluster_id == std::string_view(active_filter_).substr(9);
        return true;
    };
    for (const auto& r : all_rows_) {
        if (matches(r)) filtered.push_back(r);
    }
    archive_btn_->accessibleName = archive ? "Restore" : "Archive";
    archive_btn_->tooltip = archive ? "Restore messages to the active queue" :
        "Archive selected messages, partly sent messages or the whole view";
    archive_btn_->states.enabled = !filtered.empty();

    if (queue_header_label_) {
        std::size_t sent_msgs = 0U;
        std::size_t forms = 0;
        for (const auto& r : filtered) {
            forms += r.forms.size();
            if (isReportedRow(r)) {
                ++sent_msgs;
            }
        }
        std::string hdr = activeFilterLabel() + " (" + std::to_string(filtered.size()) + ")";
        if (active_filter_ == kFilterForms) {
            hdr = std::to_string(filtered.size()) + (filtered.size() == 1 ? " message" : " messages") +
                  "  /  " + std::to_string(forms) + (forms == 1 ? " form" : " forms");
        } else if (!filtered.empty()) {
            hdr += " | " + std::to_string(sent_msgs) + "/" +
                   std::to_string(filtered.size()) + " sent";
        }
        queue_header_label_->accessibleName = std::move(hdr);
    }

    if (queue_table_) {
        queue_table_->setSummaries(std::move(filtered));
    }
}

} // namespace spamsheriff::ui
