#ifndef HYSBURG_HTTP_MESSAGE_HPP
#define HYSBURG_HTTP_MESSAGE_HPP

#include <string>
#include <string_view>
#include <utility>

#include <llhttp.h>

#include "http/HttpHeaders.hpp"

namespace hysburg
{

class HttpDecoderBase;

class HttpRequest
{
    friend class HttpDecoderBase;

    HttpHeaders mHeaders;
    std::string mMethod;
    std::string mPath;

public:
    HttpRequest() = default;
    ~HttpRequest() = default;
    NO_COPY(HttpRequest)

    [[nodiscard]] HttpHeaders &headers() { return mHeaders; }
    [[nodiscard]] const HttpHeaders &headers() const { return mHeaders; }

    [[nodiscard]] bool hasHeader(std::string_view name) const {
        return mHeaders.hasHeader(name);
    }

    [[nodiscard]] std::string_view header(std::string_view name) const {
        return mHeaders.header(name);
    }

    HttpRequest &header(std::string_view name, std::string_view value) {
        mHeaders.header(name, value);
        return *this;
    }

    HttpRequest &method(std::string_view newMethod) {
        mMethod.assign(newMethod);
        return *this;
    }

    HttpRequest &path(std::string_view newPath) {
        mPath.assign(newPath);
        return *this;
    }

    [[nodiscard]] std::string_view method() const { return mMethod; }
    [[nodiscard]] std::string_view path() const { return mPath; }
};

class HttpResponse
{
    friend class HttpDecoderBase;

public:
    using HttpCode = llhttp_status_t;

private:
    HttpHeaders mHeaders;
    HttpCode mCode = HTTP_STATUS_OK;
    std::string mReason { "OK" };

public:
    HttpResponse() = default;
    ~HttpResponse() = default;
    NO_COPY(HttpResponse)

    [[nodiscard]] HttpHeaders &headers() { return mHeaders; }
    [[nodiscard]] const HttpHeaders &headers() const { return mHeaders; }

    [[nodiscard]] bool hasHeader(std::string_view name) const {
        return mHeaders.hasHeader(name);
    }

    [[nodiscard]] std::string_view header(std::string_view name) const {
        return mHeaders.header(name);
    }

    HttpResponse &header(std::string_view name, std::string_view value) {
        mHeaders.header(name, value);
        return *this;
    }

    static std::string_view getMessageByCode(HttpCode code) {
        auto *name = llhttp_status_name(code);
        return name != nullptr ? std::string_view{name} : std::string_view{};
    }

    [[nodiscard]] std::string_view message() const {
        return mReason.empty() ? getMessageByCode(mCode) : std::string_view{mReason};
    }

    [[nodiscard]] HttpCode code() const { return mCode; }

    HttpResponse &code(HttpCode newCode) {
        mCode = newCode;
        return *this;
    }

    HttpResponse &message(std::string_view newMessage) {
        mReason.assign(newMessage);
        return *this;
    }
};

class HttpBody
{
    friend class HttpDecoderBase;

    ByteBuf mData;
    HttpHeaders mTrailers;
    bool mLast = false;

public:
    explicit HttpBody(bool last = false): mLast(last) {
    }

    explicit HttpBody(ByteBuf &&data, bool last = false)
        : mData(std::move(data)), mLast(last) {
    }

    NO_COPY(HttpBody)
    ~HttpBody() = default;

    [[nodiscard]] ByteBuf &data() { return mData; }
    [[nodiscard]] const ByteBuf &data() const { return mData; }

    [[nodiscard]] std::string_view payload() const {
        if (mData.readableBytes() == 0) {
            return {};
        }
        return { static_cast<const char *>(mData.readData()), mData.readableBytes() };
    }

    [[nodiscard]] bool last() const { return mLast; }
    [[nodiscard]] bool isLast() const { return mLast; }
    HttpBody &setLast(bool last) {
        mLast = last;
        return *this;
    }

    [[nodiscard]] HttpHeaders &trailers() { return mTrailers; }
    [[nodiscard]] const HttpHeaders &trailers() const { return mTrailers; }
};

/**
 * 老实说放在这里有点奇怪，但是 HttpObjectAggregator 和 HttpObjectDecoder 都在用
 * 先放在这里吧
 */
struct HttpDecodeError {
    int code = 0;
    std::string reason;
};

/**
 * 这两个 FullHttpObject 对象，同时被 HttpObjectAggregator 和 HttpObjectEncoder 使用
 * 所以还是放在这里吧
 */
class FullHttpRequest: public HttpRequest
{
    ByteBuf mBody;

public:
    FullHttpRequest() = default;
    ~FullHttpRequest() = default;
    NO_COPY(FullHttpRequest)

    [[nodiscard]] ByteBuf &bodyBuf() { return mBody; }
    [[nodiscard]] const ByteBuf &bodyBuf() const { return mBody; }

    [[nodiscard]] std::string_view body() const {
        if (mBody.readableBytes() == 0) {
            return {};
        }
        return { static_cast<const char *>(mBody.readData()), mBody.readableBytes() };
    }

    FullHttpRequest &body(std::string_view newBody) {
        mBody.clear();
        mBody.writeBytes(newBody);
        return *this;
    }

    FullHttpRequest &body(ByteBuf &&newBody) {
        mBody = std::move(newBody);
        return *this;
    }
};

class FullHttpResponse: public HttpResponse
{
    ByteBuf mBody;

public:
    FullHttpResponse() = default;
    ~FullHttpResponse() = default;

    NO_COPY(FullHttpResponse)

    [[nodiscard]] ByteBuf &bodyBuf() { return mBody; }
    [[nodiscard]] const ByteBuf &bodyBuf() const { return mBody; }

    [[nodiscard]] std::string_view body() const {
        if (mBody.readableBytes() == 0) {
            return {};
        }
        return { static_cast<const char *>(mBody.readData()), mBody.readableBytes() };
    }

    FullHttpResponse &body(std::string_view newBody) {
        mBody.clear();
        mBody.writeBytes(newBody);
        return *this;
    }

    FullHttpResponse &body(ByteBuf &&newBody) {
        mBody = std::move(newBody);
        return *this;
    }
};


} // namespace hysburg

#endif // HYSBURG_HTTP_MESSAGE_HPP
