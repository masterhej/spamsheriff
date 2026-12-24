#pragma once
#include "core/sanitize.h"
#include <nuski/core/json.h>
#include <array>
#include <charconv>
#include <optional>
#include <string>

namespace spamsheriff::release {
using Version = std::array<unsigned, 3>;
inline std::optional<Version> version(std::string_view value) {
    if (value.starts_with('v')) value.remove_prefix(1);
    Version v{};
    for (size_t i = 0; i < v.size(); ++i) {
        auto end = value.find('.');
        if ((end == value.npos) != (i == v.size() - 1)) return {};
        auto part = value.substr(0, end);
        if (part.empty() || part.size() > 8) return {};
        auto result = std::from_chars(part.data(), part.data() + part.size(), v[i]);
        if (result.ec != std::errc{} || result.ptr != part.data() + part.size()) return {};
        if (end != value.npos) value.remove_prefix(end + 1);
    }
    return v;
}
struct Asset {
    std::string tag, name, url, digest;
    bool matches(std::string_view bytes) const {
        return !bytes.empty() && digest == "sha256:" + core::sha256Hex(bytes);
    }
};
inline std::optional<Asset> select(std::string_view json, std::string_view suffix) {
    using J = nuski::core::JsonValue;
    const auto data = J::parse(json);
    const auto* obj = data ? data->getIf<J::Object>() : nullptr;
    if (!obj || !obj->contains("assets")) return {};
    auto field = [](const J::Object& o, const char* key) -> std::string {
        auto it = o.find(key);
        if (it != o.end())
            if (auto v = it->second.getIf<std::string>()) return *v;
        return {};
    };
    auto tag = field(*obj, "tag_name");
    const auto* assets = obj->at("assets").getIf<J::Array>();
    if (!version(tag) || !tag.starts_with('v') || !assets) return {};
    auto name = "spamsheriff-" + tag.substr(1) + std::string(suffix);
    auto url = "https://github.com/masterhej/spamsheriff/releases/download/" + tag + "/" + name;
    for (const auto& a : *assets)
        if (auto entry = a.getIf<J::Object>()) {
            auto digest = field(*entry, "digest");
            if (field(*entry, "name") == name && field(*entry, "browser_download_url") == url &&
                digest.size() == 71 && digest.starts_with("sha256:") &&
                digest.find_first_not_of("0123456789abcdef", 7) == std::string::npos)
                return Asset{tag, name, url, digest};
        }
    return {};
}
} // namespace spamsheriff::release
