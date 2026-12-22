#ifndef HYSBURG_HTTP_OBJECT_ENCODER_HPP
#define HYSBURG_HTTP_OBJECT_ENCODER_HPP

#include <cctype>
#include <cstdint>
#include <string>
#include <string_view>

#include "channel/ChannelHandler.hpp"
#include "http/HttpMessage.hpp"

namespace hysburg
{

/**
 * 流式 HTTP/1.x 编码器基类。
 *
 * 编码序列：
 *   HttpRequest / HttpResponse  -> 0..N 个 HttpBody(last=false) -> 最后一个 HttpBody(last=true)
 * 或一次性编码 FullHttpRequest / FullHttpResponse。
 *
 * 帧模式：
 * - headers 带 Transfer-Encoding: chunked -> chunked 编码；
 * - 带 Content-Length -> 定长编码，并校验最后一个 Body 时长度匹配；
 * - 都没有 -> close-delimited，直接写 body 原始字节（通常用于 HTTP/1.0/无长度响应）。
 */
class HttpObjectEncoderBase: public ChannelOutboundHandler
{
public:
    enum class State {
        Idle,
        Fixed,
        Chunked,
        CloseDelimited,
    };

protected:
    bool mForRequest = false;
    State mState = State::Idle;
    uint64_t mRemaining = 0;

    static void setPromise(bool ok, const PromisePtr<void> &promise) {
        if (promise == nullptr) {
            return;
        }
        if (ok) {
            promise->setSuccess();
        } else {
            promise->setFailure();
        }
    }

    static bool containsIgnoreCase(std::string_view text, std::string_view needle) {
        if (needle.empty() || text.size() < needle.size()) {
            return false;
        }
        for (size_t i = 0; i + needle.size() <= text.size(); ++i) {
            bool match = true;
            for (size_t j = 0; j < needle.size(); ++j) {
                if (std::tolower((unsigned char) text[i + j]) !=
                    std::tolower((unsigned char) needle[j])) {
                    match = false;
                    break;
                }
            }
            if (match) {
                return true;
            }
        }
        return false;
    }

    static bool parseUint64(std::string_view text, uint64_t &out) {
        if (text.empty()) {
            return false;
        }
        uint64_t value = 0;
        for (char ch : text) {
            if (ch < '0' || ch > '9') {
                return false;
            }
            auto digit = static_cast<uint64_t>(ch - '0');
            if (value > (UINT64_MAX - digit) / 10) {
                return false;
            }
            value = value * 10 + digit;
        }
        out = value;
        return true;
    }

    static void writeHexSize(ByteBuf &out, uint64_t size) {
        char buf[32];
        int len = 0;
        do {
            auto digit = static_cast<unsigned>(size & 0xf);
            buf[len++] = static_cast<char>(digit < 10 ? '0' + digit : 'a' + (digit - 10));
            size >>= 4;
        } while (size != 0);
        while (len > 0) {
            out.writeByte(buf[--len]);
        }
    }

    static void writeChunk(ByteBuf &out, std::string_view data) {
        if (data.empty()) {
            return;
        }
        writeHexSize(out, data.size());
        out.writeBytes("\r\n", 2);
        out.writeBytes(data.data(), data.size());
        out.writeBytes("\r\n", 2);
    }

    static void writeTrailers(ByteBuf &out, const HttpHeaders &trailers) {
        for (const auto &header : trailers.headers()) {
            out.writeBytes(header.name);
            out.writeBytes(": ", 2);
            out.writeBytes(header.value);
            out.writeBytes("\r\n", 2);
        }
    }

    void writeHeaders(ByteBuf &out, const HttpHeaders &headers) {
        for (const auto &header : headers.headers()) {
            out.writeBytes(header.name);
            out.writeBytes(": ", 2);
            out.writeBytes(header.value);
            out.writeBytes("\r\n", 2);
        }
        out.writeBytes("\r\n", 2);
    }

    void writeRequestLine(ByteBuf &out, const HttpRequest &request) {
        auto method = request.method();
        auto path = request.path();
        out.writeBytes(method.empty() ? std::string_view{"GET"} : method);
        out.writeBytes(" ", 1);
        out.writeBytes(path.empty() ? std::string_view{"/"} : path);
        out.writeBytes(" HTTP/1.1\r\n", 11);
    }

    void writeResponseLine(ByteBuf &out, const HttpResponse &response) {
        out.writeBytes("HTTP/1.1 ", 9);
        out.writeBytes(std::to_string(static_cast<int>(response.code())));
        out.writeBytes(" ", 1);
        out.writeBytes(response.message());
        out.writeBytes("\r\n", 2);
    }

    bool prepareHeadersFraming(HttpHeaders &headers) {
        auto te = headers.header("transfer-encoding");
        if (containsIgnoreCase(te, "chunked")) {
            mState = State::Chunked;
            mRemaining = 0;
            return true;
        }
        if (!te.empty()) {
            mState = State::CloseDelimited;
            mRemaining = 0;
            return true;
        }
        if (headers.hasHeader("content-length")) {
            uint64_t length = 0;
            if (!parseUint64(headers.header("content-length"), length)) {
                return false;
            }
            mState = State::Fixed;
            mRemaining = length;
            return true;
        }
        mState = State::CloseDelimited;
        mRemaining = 0;
        return true;
    }

    bool encodeBody(ByteBuf &out, const HttpBody &body) {
        auto data = body.payload();
        switch (mState) {
            case State::Fixed:
                if (data.size() > mRemaining) {
                    mState = State::Idle;
                    mRemaining = 0;
                    return false;
                }
                if (!data.empty()) {
                    out.writeBytes(data.data(), data.size());
                }
                mRemaining -= data.size();
                if (body.last()) {
                    if (mRemaining != 0) {
                        mState = State::Idle;
                        mRemaining = 0;
                        return false;
                    }
                    mState = State::Idle;
                }
                return true;

            case State::Chunked:
                writeChunk(out, data);
                if (body.last()) {
                    out.writeBytes("0\r\n", 3);
                    writeTrailers(out, body.trailers());
                    out.writeBytes("\r\n", 2);
                    mState = State::Idle;
                }
                return true;

            case State::CloseDelimited:
                if (!data.empty()) {
                    out.writeBytes(data.data(), data.size());
                }
                if (body.last()) {
                    mState = State::Idle;
                }
                return true;

            case State::Idle:
                break;
        }
        return false;
    }

    void writeEncoded(ChannelHandlerContext &ctx, ByteBuf &out, PromisePtr<void> promise) {
        AnyPtr any = makeAny<ByteBuf>();
        any->as<ByteBuf>()->swap(out);
        ctx.write(std::move(any), std::move(promise));
    }

    void encodeFullRequest(ChannelHandlerContext &ctx, FullHttpRequest &request,
                           PromisePtr<void> promise) {
        auto body = request.body();
        auto te = request.header("transfer-encoding");
        bool chunked = containsIgnoreCase(te, "chunked");
        if (!chunked) {
            // Full 对象知道完整 body，沿用旧行为自动修正 content-length
            request.header("content-length", std::to_string(body.size()));
        }
        ByteBuf out;
        writeRequestLine(out, request);
        writeHeaders(out, request.headers());
        if (chunked) {
            writeChunk(out, body);
            out.writeBytes("0\r\n\r\n", 5);
        } else if (!body.empty()) {
            out.writeBytes(body.data(), body.size());
        }
        mState = State::Idle;
        mRemaining = 0;
        writeEncoded(ctx, out, std::move(promise));
    }

    void encodeFullResponse(ChannelHandlerContext &ctx, FullHttpResponse &response,
                            PromisePtr<void> promise) {
        auto body = response.body();
        auto te = response.header("transfer-encoding");
        bool chunked = containsIgnoreCase(te, "chunked");
        if (!chunked) {
            response.header("content-length", std::to_string(body.size()));
        }
        ByteBuf out;
        writeResponseLine(out, response);
        writeHeaders(out, response.headers());
        if (chunked) {
            writeChunk(out, body);
            out.writeBytes("0\r\n\r\n", 5);
        } else if (!body.empty()) {
            out.writeBytes(body.data(), body.size());
        }
        mState = State::Idle;
        mRemaining = 0;
        writeEncoded(ctx, out, std::move(promise));
    }

    void encodeRequestHeaders(ChannelHandlerContext &ctx, HttpRequest &request,
                              PromisePtr<void> promise) {
        if (mState != State::Idle || !prepareHeadersFraming(request.headers())) {
            setPromise(false, promise);
            return;
        }
        ByteBuf out;
        writeRequestLine(out, request);
        writeHeaders(out, request.headers());
        writeEncoded(ctx, out, std::move(promise));
    }

    void encodeResponseHeaders(ChannelHandlerContext &ctx, HttpResponse &response,
                               PromisePtr<void> promise) {
        if (mState != State::Idle || !prepareHeadersFraming(response.headers())) {
            setPromise(false, promise);
            return;
        }
        ByteBuf out;
        writeResponseLine(out, response);
        writeHeaders(out, response.headers());
        writeEncoded(ctx, out, std::move(promise));
    }

public:
    explicit HttpObjectEncoderBase(bool forRequest): mForRequest(forRequest) {
    }
    NO_COPY(HttpObjectEncoderBase)

    void write(ChannelHandlerContext &ctx, AnyPtr msg, PromisePtr<void> promise) override {
        if (auto *fullRequest = msg->is<FullHttpRequest>()) {
            if (!mForRequest || mState != State::Idle) {
                setPromise(false, promise);
                return;
            }
            encodeFullRequest(ctx, *fullRequest, std::move(promise));
            return;
        }
        if (auto *fullResponse = msg->is<FullHttpResponse>()) {
            if (mForRequest || mState != State::Idle) {
                setPromise(false, promise);
                return;
            }
            encodeFullResponse(ctx, *fullResponse, std::move(promise));
            return;
        }
        if (auto *request = msg->is<HttpRequest>()) {
            if (!mForRequest) {
                setPromise(false, promise);
                return;
            }
            encodeRequestHeaders(ctx, *request, std::move(promise));
            return;
        }
        if (auto *response = msg->is<HttpResponse>()) {
            if (mForRequest) {
                setPromise(false, promise);
                return;
            }
            encodeResponseHeaders(ctx, *response, std::move(promise));
            return;
        }
        if (auto *body = msg->is<HttpBody>()) {
            ByteBuf out;
            if (!encodeBody(out, *body)) {
                setPromise(false, promise);
                return;
            }
            if (out.readableBytes() == 0) {
                setPromise(true, promise);
                return;
            }
            writeEncoded(ctx, out, std::move(promise));
            return;
        }
        ctx.write(std::move(msg), std::move(promise));
    }
};

class HttpRequestEncoder: public HttpObjectEncoderBase
{
public:
    explicit HttpRequestEncoder(): HttpObjectEncoderBase(true) {
    }
    NO_COPY(HttpRequestEncoder)
};

class HttpResponseEncoder: public HttpObjectEncoderBase
{
public:
    explicit HttpResponseEncoder(): HttpObjectEncoderBase(false) {
    }
    NO_COPY(HttpResponseEncoder)
};

} // namespace hysburg

#endif // HYSBURG_HTTP_OBJECT_ENCODER_HPP
