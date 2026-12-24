#pragma once
#include "ui/app_shell.h"
#include <nuski/window/window.h>

namespace spamsheriff::ui {
class ToolDialog : public nuski::ui::ModalDialog {
public:
    ToolDialog(const char* id, std::string title) : ModalDialog(std::move(title)) {
        using namespace nuski::ui;
        semanticId = id;
        preferred = {902, 548};
        body.gap = 10;
        status = &buttonBar.emplace<Label>("", 13.f, true);
        status->semanticId = semanticId + "/status";
        status->flexGrow = 1;
        status->allowElide = true;
    }

protected:
    using Box = nuski::ui::FlexBox;
    using Button = nuski::ui::Button;
    using Label = nuski::ui::Label;
    using Editor = nuski::ui::TextEdit;
    using Field = nuski::ui::LineEdit;
    using Table = nuski::ui::TableView;
    using Choice = nuski::ui::ComboBox;
    Label* status{};
    Box& line(Box& parent) {
        auto& row = parent.emplace<Box>(nuski::ui::Direction::Row, 8.f);
        row.align = nuski::ui::Align::Center;
        row.flexShrink = 0;
        return row;
    }
    Label& label(Box& row, std::string text, float size = 14) {
        auto& l = row.emplace<Label>(std::move(text), size);
        l.wordWrap = true;
        l.flexShrink = 0;
        return l;
    }
    Button* button(Box& row, std::string id, std::string name, std::function<void()> click,
                   bool primary = false) {
        using namespace nuski::ui;
        auto& b = row.emplace<Button>(std::move(name), primary ? ButtonVariant::Primary : ButtonVariant::Outline);
        b.semanticId = semanticId + "/" + id;
        b.flexShrink = 0;
        keep(
            b.clicked.connect(nuski::WeakRef<ToolDialog>(*this), [fn = std::move(click)](ToolDialog&) { fn(); }));
        return &b;
    }
    Field* field(Box& row, std::string id, std::string hint) {
        auto& f = row.emplace<Field>();
        f.semanticId = semanticId + "/" + id;
        f.placeholder = f.accessibleName = std::move(hint);
        f.sensitiveData = true;
        f.flexGrow = 1;
        f.minSize = {124, 34};
        return &f;
    }
    Editor* reader(Box& parent, std::string id, std::string name) {
        auto& e = parent.emplace<Editor>();
        e.semanticId = semanticId + "/" + id;
        e.accessibleName = std::move(name);
        e.readOnly = true;
        e.wordWrap = true;
        e.sensitiveData = true;
        e.flexGrow = 1;
        e.minSize = {160, 90};
        return &e;
    }
    Choice* choice(Box& row, std::string id, std::string name, std::vector<std::string> options,
                   size_t selected = 0, float width = 190) {
        auto& c = row.emplace<Choice>(std::move(options), selected);
        c.semanticId = semanticId + "/" + id;
        c.accessibleName = std::move(name);
        c.allowElide = true;
        c.preferred.width = width;
        c.minSize.width = width;
        return &c;
    }
    void feedback(std::string message) { status->tooltip = status->accessibleName = std::move(message); }
    void done() {
        button(buttonBar, "done", "Done", [this] { accept(); });
    }
};
} // namespace spamsheriff::ui
