#pragma once

#include "core/types.h"

#include <nuski/ui/controls.h>
#include <nuski/ui/data_views.h>
#include <nuski/ui/desktop_controls.h>
#include <nuski/ui/layout.h>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace spamsheriff::ui {

// Sanitizes untrusted display strings to printable ASCII so every rendered glyph is
// guaranteed present in standard Latin fonts (zero missing-glyph tofu).
[[nodiscard]] std::string toSafeAsciiLine(std::string_view input, std::size_t max_chars = 256U);
[[nodiscard]] std::string toSafeAsciiMultiline(std::string_view input, std::size_t max_chars = 65536U);

// Virtualized queue table backed by lightweight RowSummary snapshots.
// Bare triage shortcuts (A, H, S, I, W, Delete, Space) fire ONLY when this widget has keyboard focus
// and no modifier keys are held.
class QueueTableView : public nuski::ui::TableView {
public:
    QueueTableView();

    void setSummaries(std::vector<core::RowSummary> rows);
    [[nodiscard]] const std::vector<core::RowSummary>& visibleSummaries() const noexcept {
        return rows_;
    }

    [[nodiscard]] std::optional<core::RowSummary> selectedSummary() const;
    [[nodiscard]] std::optional<int64_t> selectedMessageId() const;
    [[nodiscard]] std::string cellText(std::size_t row, std::size_t col) const {
        return formatCell(row, col);
    }
    void selectMessageId(int64_t msg_id);

    nuski::Signal<int64_t> messageSelected;
    nuski::Signal<> selectionCleared;
    nuski::Signal<int64_t> approveRequested;
    nuski::Signal<int64_t> holdRequested;
    nuski::Signal<int64_t> suppressRequested;
    nuski::Signal<int64_t> ignoreRequested;
    nuski::Signal<int64_t> whitelistRequested;
    nuski::Signal<int64_t> deleteRequested;
    nuski::Signal<int64_t> toggleApproveHoldRequested;

    bool onKey(const nuski::window::KeyEvent& e, nuski::ui::UiContext& c) override;

private:
    void applySort(std::size_t col, nuski::ui::SortOrder order);
    void rebindVirtualModel();
    [[nodiscard]] std::string formatCell(std::size_t row, std::size_t col) const;

    std::vector<core::RowSummary> rows_;
    std::size_t active_sort_col_ = kNone;
    nuski::ui::SortOrder active_sort_order_ = nuski::ui::SortOrder::None;
    bool suppress_selection_signal_ = false;
};

// Left (Campaign & Filter TreeView) + Center (QueueTableView) triage panes.
class TriageView : public nuski::ui::Splitter {
public:
    static constexpr std::string_view kFilterAll = "filter:all";
    static constexpr std::string_view kFilterReady = "filter:ready";
    static constexpr std::string_view kFilterHold = "filter:hold";
    static constexpr std::string_view kFilterReported = "filter:reported";
    static constexpr std::string_view kFilterFailed = "filter:failed";
    static constexpr std::string_view kFilterForms = "filter:forms";
    static constexpr std::string_view kFilterArchived = "filter:archived";
    static constexpr std::string_view kFilterIgnored = "filter:ignored";

    TriageView();

    void updateData(
        std::vector<core::RowSummary> all_rows,
        std::vector<core::CampaignSummary> campaigns);

    void setActiveFilter(std::string filter_id);
    [[nodiscard]] const std::string& activeFilter() const noexcept { return active_filter_; }
    [[nodiscard]] std::string activeFilterLabel() const;

    [[nodiscard]] QueueTableView& queueTable() noexcept { return *queue_table_; }
    [[nodiscard]] const QueueTableView& queueTable() const noexcept { return *queue_table_; }
    [[nodiscard]] nuski::ui::TreeView& filterTree() noexcept { return *filter_tree_; }
    [[nodiscard]] const std::vector<core::RowSummary>& allSummaries() const noexcept {
        return all_rows_;
    }

    nuski::Signal<int64_t> messageSelected;
    nuski::Signal<> selectionCleared;
    nuski::Signal<int64_t> approveRequested;
    nuski::Signal<int64_t> holdRequested;
    nuski::Signal<int64_t> suppressRequested;
    nuski::Signal<int64_t> ignoreRequested;
    nuski::Signal<int64_t> whitelistRequested;
    nuski::Signal<int64_t> deleteRequested;
    nuski::Signal<int64_t> toggleApproveHoldRequested;
    nuski::Signal<> archiveRequested;
    nuski::Signal<std::string> filterChanged;

private:
    void rebuildFilterTree();
    void applyFilter();

    nuski::ui::TreeView* filter_tree_ = nullptr;
    QueueTableView* queue_table_ = nullptr;
    nuski::ui::Button* archive_btn_ = nullptr;
    nuski::ui::Label* queue_header_label_ = nullptr;

    std::vector<core::RowSummary> all_rows_;
    std::vector<core::CampaignSummary> campaigns_;
    std::string active_filter_{kFilterAll};
};

} // namespace spamsheriff::ui
