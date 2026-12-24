#include "ui/app_shell.h"

#include "core/sanitize.h"

#include <algorithm>
#include <ctime>

namespace spamsheriff::ui {
namespace {

using namespace nuski::ui;
using Entry = forensics::VerifiedOperatorEntry;

std::string category(const Entry& entry) {
    const auto& role = entry.role;
    if (role == "esp") return "Email service";
    if (role == "freemail_dropbox") return "Mailbox provider";
    if (role == "saas") return "Online platform";
    if (role == "shortener") return "URL shortener";
    if (role == "registrar") return "Domain registrar";
    if (role.starts_with("cdn")) return "Content delivery and DNS";
    if (role == "registrar_isp" || role == "isp_registrar") return "Hosting and registration";
    if (role.starts_with("isp")) return "Network and hosting";
    return role;
}

std::string_view mailbox(const Entry& entry) {
    return entry.webform_only ? std::string_view{} : entry.abuse_email;
}

class ReportingGuide final : public ModalDialog {
public:
    explicit ReportingGuide(const cli::EngineFacade& engine)
        : ModalDialog("Reporting guide"), providers_(engine.providerDirectory()), channels_(engine.manualChannels()) {
        semanticId = "guide";
        preferred = {774.f, 512.f};
        body.gap = 12.f;
        auto& top = body.emplace<FlexBox>(Direction::Row, 12.f);
        top.flexShrink = 0.f;
        tabs_ = &top.emplace<SegmentedControl>(std::vector<std::string>{"Providers", "Other channels"}, 0);
        tabs_->semanticId = "guide/tabs";
        tabs_->accessibleName = "Directory section";
        tabs_->flexShrink = 0.f;
        search_ = &top.emplace<LineEdit>();
        search_->semanticId = "guide/search";
        search_->accessibleName = "Search reporting options";
        search_->flexGrow = 1.f;
        search_->minSize = {160.f, 34.f};
        search_->placeholder = "Search by provider, domain or email";

        auto& columns = body.emplace<FlexBox>(Direction::Row, 20.f);
        columns.flexGrow = 1.f;
        list_ = &columns.emplace<TableView>();
        list_->semanticId = "guide/list";
        list_->accessibleName = "Reporting options";
        list_->preferred.width = 290.f;
        list_->flexShrink = 0.f;
        auto& details = columns.emplace<FlexBox>(Direction::Column, 10.f);
        details.flexGrow = 1.f;
        details.preferred.width = 400.f;
        auto label = [&](const char* id, float size, bool muted = false) {
            auto& item = details.emplace<Label>("", size, muted);
            item.semanticId = id;
            item.wordWrap = true;
            item.flexShrink = 0.f;
            return &item;
        };
        title_ = label("guide/provider", 20.f);
        role_ = label("guide/role", 14.f, true);
        details.emplace<Divider>();
        auto& contact = details.emplace<FlexBox>(Direction::Row, 6.f);
        contact.align = Align::Center;
        contact.flexShrink = 0.f;
        address_ = &contact.emplace<Label>("", 14.f);
        address_->semanticId = "guide/address";
        address_->flexGrow = 1.f;
        address_->allowElide = true;
        copy_ = &contact.emplace<Button>("Copy email", ButtonVariant::Outline);
        copy_->semanticId = "guide/copy";
        copy_->buttonSize = ButtonSize::Compact;
        copy_->flexShrink = 0.f;
        guidance_ = label("guide/guidance", 15.f);
        auto& actions = details.emplace<FlexBox>(Direction::Row, 8.f);
        actions.flexShrink = 0.f;
        form_ = &actions.emplace<Button>("Open form", ButtonVariant::Primary);
        form_->semanticId = "guide/form";
        source_ = &actions.emplace<Button>("Official instructions", ButtonVariant::Outline);
        source_->semanticId = "guide/source";
        auto& space = details.emplace<FlexBox>(Direction::Column);
        space.flexGrow = 1.f;
        auto& notice = details.emplace<Label>(
            "Opening a link shares no message data. Check for an existing report before submitting.", 13.f, true);
        notice.wordWrap = true;
        notice.flexShrink = 0.f;

        status_ = &buttonBar.emplace<Label>("", 13.f, true);
        status_->semanticId = "guide/status";
        status_->flexGrow = 1.f;
        status_->allowElide = true;
        auto& done = buttonBar.emplace<Button>("Done", ButtonVariant::Tonal);
        done.semanticId = "guide/done";
        keep(done.clicked.connect(nuski::WeakRef<ModalDialog>(*this), &ModalDialog::accept));
        const auto weak = nuski::WeakRef<ReportingGuide>(*this);
        keep(copy_->clicked.connect(weak, [](ReportingGuide& self) {
            if (!self.selected_ || mailbox(*self.selected_).empty()) return;
            self.contextPtr()->copy(self.selected_->abuse_email);
            self.status_->accessibleName = "Email address copied.";
        }));
        keep(form_->clicked.connect(weak, [](ReportingGuide& self) { self.open(false); }));
        keep(source_->clicked.connect(weak, [](ReportingGuide& self) { self.open(true); }));
        keep(list_->selectionChanged.connect(weak, [](ReportingGuide& self, std::size_t row) { self.select(row); }));
        keep(search_->changed.connect(weak, [](ReportingGuide& self, const std::string& query) { self.filter(query); }));
        keep(tabs_->changed.connect(weak, [](ReportingGuide& self, std::size_t tab) {
            self.search_->placeholder = tab ? "Search by country, service or issue" : "Search by provider, domain or email";
            self.search_->setText("");
            self.filter("");
        }));
        initialFocus = nuski::WeakRef<Widget>(*search_);
        filter("");
    }

private:
    void filter(std::string_view query) {
        const bool manual = tabs_->currentIndex() == 1;
        const auto term = core::toLowerAscii(query);
        auto matches = [&](std::string_view text) { return core::toLowerAscii(text).find(term) != std::string::npos; };
        rows_.clear();
        for (const auto& entry : manual ? channels_ : providers_) {
            if (term.empty() || matches(entry.name) || matches(mailbox(entry)) || matches(category(entry)) ||
                (manual && matches(entry.report_guidance)) || std::ranges::any_of(entry.domains, matches))
                rows_.push_back(&entry);
        }
        if (!manual) std::ranges::sort(rows_, {}, [](const Entry* e) { return core::toLowerAscii(e->name); });
        std::vector<std::vector<std::string>> names;
        for (const auto* entry : rows_) names.push_back({entry->name});
        const std::string header = std::to_string(rows_.size()) + (manual ? " manual option" : " provider")
                                 + (rows_.size() == 1 ? "" : "s");
        list_->setColumns({{"name", header, 266.f, 170.f, false, false}});
        list_->clearSelection();
        list_->setRows(std::move(names));
        if (!rows_.empty()) list_->selectRow(0);
        else select(TableView::kNone);
    }

    void select(std::size_t row) {
        selected_ = row < rows_.size() ? rows_[row] : nullptr;
        const auto* e = selected_;
        title_->accessibleName = e ? e->name : "No matches";
        role_->accessibleName = e ? category(*e) : "Try a shorter name or another section.";
        if (e) {
            auto now = std::time(nullptr);
            auto cutoff = cases::timestamp(now - 180 * 86400).substr(0, 10);
            if (e->last_verified.size() != 10 || e->last_verified > cases::timestamp(now).substr(0, 10))
                role_->accessibleName += " / No review date. Check the source.";
            else
                role_->accessibleName +=
                    " / Verified " + e->last_verified + (e->last_verified < cutoff ? " / Recheck source" : "");
            role_->tooltip = role_->accessibleName;
        }
        copy_->visible = e && !mailbox(*e).empty();
        address_->accessibleName = !e ? "" : copy_->visible ? e->abuse_email :
            (e->webform_only ? "Web form required" : e->webform_url.empty() ? "Manual instructions" : "Online reporting");
        address_->tooltip = address_->accessibleName;
        guidance_->accessibleName = !e ? "" : !e->report_guidance.empty() ? e->report_guidance :
            "Verify the operator's role. Include the UTC time and the relevant headers for email, or the specific URL for a website.";
        form_->visible = e && !e->webform_url.empty();
        source_->visible = e && !e->source_url.empty() && e->source_url != e->webform_url;
        form_->tooltip = e ? e->webform_url : "";
        source_->tooltip = e ? e->source_url : "";
        status_->accessibleName = tabs_->currentIndex() == 1
            ? "Manual options never become automatic recipients."
            : "Use Report > Form Fields to copy evidence for a selected recipient.";
    }

    void open(bool instructions) {
        if (!selected_) return;
        // Links come only from the installed directory, never from a message or the search query.
        const auto& url = instructions ? selected_->source_url : selected_->webform_url;
        status_->accessibleName = dispatch::WebformDossierExporter::openCuratedPortal(
            url, {selected_->source_url, selected_->webform_url}, nullptr)
            ? "Opened in your browser." : "Could not open this link.";
    }

    const std::vector<Entry>& providers_;
    const std::vector<Entry>& channels_;
    std::vector<const Entry*> rows_;
    const Entry* selected_ = nullptr;
    SegmentedControl* tabs_ = nullptr;
    LineEdit* search_ = nullptr;
    TableView* list_ = nullptr;
    Label *title_ = nullptr, *role_ = nullptr, *address_ = nullptr, *guidance_ = nullptr, *status_ = nullptr;
    Button *copy_ = nullptr, *form_ = nullptr, *source_ = nullptr;
};

} // namespace

void AppShell::openReportingGuide() {
    push(std::make_unique<ReportingGuide>(engine_), ctx_);
}

} // namespace spamsheriff::ui
