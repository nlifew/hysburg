#ifndef HYSBURG_HTTP_HEADERS_HPP
#define HYSBURG_HTTP_HEADERS_HPP

#include <algorithm>
#include <cctype>
#include <string_view>
#include <utility>
#include <vector>

#include "channel/ByteBuf.hpp"

namespace hysburg
{

class HttpDecoderBase;

class HttpHeaders
{
public:
    struct Header {
        std::string_view name;
        std::string_view value;
    };

private:
    friend class HttpDecoderBase;

    static constexpr size_t INVALID_OFFSET = (size_t) -1;

    struct StringRef {
        size_t off = INVALID_OFFSET;
        size_t len = 0;
        size_t cap = 0;

        [[nodiscard]]
        std::string_view get(const ByteBuf &buf) const {
            return off == INVALID_OFFSET ?
                std::string_view {} :
                std::string_view { (const char *) buf.data() + off, len };
        }
    };

    using HeaderRef = std::pair<StringRef, StringRef>;

    ByteBuf mRaw;
    std::vector<HeaderRef> mHeaders;

    static void trimKey(const StringRef &str, ByteBuf &buf) {
        trimKey(str, (char *) buf.data());
    }

    static void trimKey(const StringRef &str, char *buf) {
        auto *data = buf + str.off;
        for (size_t i = 0; i < str.len; ++i) {
            data[i] = (char) std::tolower((unsigned char) data[i]);
        }
    }

    static bool equalsIgnoreCase(std::string_view a, std::string_view b) {
        if (a.size() != b.size()) {
            return false;
        }
        for (size_t i = 0; i < a.size(); ++i) {
            if (std::tolower((unsigned char) a[i]) != std::tolower((unsigned char) b[i])) {
                return false;
            }
        }
        return true;
    }

    void update(StringRef *dest, const std::string_view &src) {
        if (dest->cap >= src.size()) {
            auto wIndex = mRaw.writeIndex();
            mRaw.writeIndex(dest->off);
            mRaw.writeBytes(src);
            mRaw.writeIndex(wIndex);
            dest->len = src.size();
            return;
        }
        auto wIndex = mRaw.writeIndex();
        mRaw.writeBytes(src);
        dest->off = wIndex;
        dest->len = src.size();
        dest->cap = src.size();
    }

    auto findHeader(std::string_view name) {
        return std::find_if(mHeaders.begin(), mHeaders.end(), [&](const HeaderRef &header) {
            return equalsIgnoreCase(header.first.get(mRaw), name);
        });
    }

    auto findHeader(std::string_view name) const {
        return std::find_if(mHeaders.begin(), mHeaders.end(), [&](const HeaderRef &header) {
            return equalsIgnoreCase(header.first.get(mRaw), name);
        });
    }

    void lowercaseKeys() {
        for (auto &header : mHeaders) {
            trimKey(header.first, mRaw);
        }
    }

public:
    HttpHeaders() = default;
    ~HttpHeaders() = default;
    NO_COPY(HttpHeaders)

    [[nodiscard]]
    bool hasHeader(std::string_view name) const {
        return findHeader(name) != mHeaders.end();
    }

    [[nodiscard]]
    std::string_view header(std::string_view name) const {
        auto it = findHeader(name);
        if (it == mHeaders.end()) {
            return {};
        }
        return it->second.get(mRaw);
    }

    [[nodiscard]]
    std::vector<Header> headers() const {
        std::vector<Header> vec;
        vec.reserve(mHeaders.size());
        for (const auto &header : mHeaders) {
            vec.push_back(Header{header.first.get(mRaw), header.second.get(mRaw)});
        }
        return vec;
    }

    HttpHeaders &header(std::string_view name, std::string_view value) {
        auto it = findHeader(name);
        if (it != mHeaders.end()) {
            update(&it->second, value);
            return *this;
        }
        StringRef newName;
        update(&newName, name);
        trimKey(newName, mRaw);

        StringRef newValue;
        update(&newValue, value);
        mHeaders.emplace_back(newName, newValue);
        return *this;
    }
};

} // namespace hysburg

#endif // HYSBURG_HTTP_HEADERS_HPP
