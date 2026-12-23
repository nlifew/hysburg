#ifndef HYSBURG_HTTP_OBJECT_DECODER_HPP
#define HYSBURG_HTTP_OBJECT_DECODER_HPP

#include <cassert>
#include <cstddef>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <llhttp.h>

#include "Util.hpp"
#include "channel/ChannelHandler.hpp"
#include "http/HttpMessage.hpp"

namespace hysburg
{

/**
 * 流式 HTTP/1.x 解码器基类：
 * - headers 完整后立即输出 HttpRequest / HttpResponse（不含 body）；
 * - body 按收到的数据块输出 HttpBody（last=false）；
 * - 每条消息最后一定输出一个 last=true 的 HttpBody；无 body 的消息会输出一个空的 last body；
 * - Upgrade 时输出 headers + 空 last body，之后的剩余字节直接以 ByteBuf 输出。
 */
class HttpDecoderBase: public ByteToMessageDecoder
{
public:
    using StringRef = HttpHeaders::StringRef;
    using HeaderRef = HttpHeaders::HeaderRef;
    static constexpr size_t INVALID_OFFSET = HttpHeaders::INVALID_OFFSET;

protected:
    enum class Phase {
        Headers,
        Body,
        Upgraded,
        Failed,
    };

    struct BodySpan {
        size_t off = 0;
        size_t len = 0;
    };

    llhttp_t mHttpParser {};
    llhttp_settings_t mSettings {};

    std::vector<HeaderRef> mHeaders;
    std::vector<BodySpan> mBodySpans;
    StringRef mCurHeaderName;
    StringRef mCurHeaderValue;
    StringRef mMethod;
    StringRef mUrl;
    StringRef mStatus;

    size_t mHeaderStartOffset = INVALID_OFFSET;
    size_t mLastDecodedBytes = 0;
    size_t mMessageBodyBytes = 0;
    char *mData = nullptr;
    Phase mPhase = Phase::Headers;
    bool mNeedResume = false;
    bool mSuppressComplete = false;
    bool mHeadersEmitted = false;

    explicit HttpDecoderBase(llhttp_type_t type) {
        initSettings();
        llhttp_init(&mHttpParser, type, &mSettings);
        llhttp_set_lenient_optional_cr_before_lf(&mHttpParser, 1);
        mHttpParser.data = this;
    }

    void initSettings() {
        llhttp_settings_init(&mSettings);

#define XX(NAME) \
        mSettings.NAME = [](llhttp_t *parser) -> int { \
            auto self = static_cast<HttpDecoderBase*>(parser->data); \
            return self->NAME(); \
        };
        XX(on_message_begin)
        XX(on_message_complete)
        XX(on_headers_complete)
        XX(on_header_value_complete)
#undef XX

#define XX(NAME) \
        mSettings.NAME = [](llhttp_t *parser, const char *at, size_t length) -> int { \
            auto self = static_cast<HttpDecoderBase*>(parser->data); \
            return self->NAME(at, length); \
        };
        XX(on_header_field)
        XX(on_header_value)
        XX(on_body)
        XX(on_method)
        XX(on_url)
        XX(on_status)
#undef XX
    }

    size_t offsetOfData(const char *at) const {
        assert(mData != nullptr);
        return static_cast<size_t>(at - mData);
    }

    void updateString(StringRef *out, const char *at, size_t length) const {
        auto offset = offsetOfData(at);
        if (out->off == INVALID_OFFSET) {
            out->off = offset;
            out->len = length;
        } else {
            CHECK(out->off + out->len == offset,
                  "unexpected fragmented string: off=%zu len=%zu offset=%zu",
                  out->off, out->len, offset)
            out->len += length;
        }
        out->cap = out->len;
    }

    int on_method(const char *at, size_t length) {
        updateString(&mMethod, at, length);
        return 0;
    }

    int on_url(const char *at, size_t length) {
        updateString(&mUrl, at, length);
        return 0;
    }

    int on_status(const char *at, size_t length) {
        updateString(&mStatus, at, length);
        return 0;
    }

    int on_message_begin() {
        mHeaders.clear();
        mBodySpans.clear();
        mCurHeaderName = {};
        mCurHeaderValue = {};
        mMethod = {};
        mUrl = {};
        mStatus = {};
        mHeaderStartOffset = INVALID_OFFSET;
        mMessageBodyBytes = 0;
        mHeadersEmitted = false;
        return 0;
    }

    int on_header_field(const char *at, size_t length) {
        if (mHeadersEmitted) {
            // trailers：当前版本暂不向上传递 trailers，忽略即可
            return 0;
        }
        auto offset = offsetOfData(at);
        if (mCurHeaderName.off == INVALID_OFFSET) {
            if (mHeaders.size() >= maxHeaderNum) {
                llhttp_set_error_reason(&mHttpParser, "access max header num");
                return -1;
            }
            if (mHeaderStartOffset == INVALID_OFFSET) {
                mHeaderStartOffset = offset;
            }
        }
        if (mHeaderStartOffset != INVALID_OFFSET &&
            offset - mHeaderStartOffset + length > maxHeaderSize) {
            llhttp_set_error_reason(&mHttpParser, "access max header size");
            return -1;
        }
        updateString(&mCurHeaderName, at, length);
        return 0;
    }

    int on_header_value(const char *at, size_t length) {
        if (mHeadersEmitted) {
            return 0;
        }
        auto offset = offsetOfData(at);
        if (mHeaderStartOffset != INVALID_OFFSET &&
            offset - mHeaderStartOffset + length > maxHeaderSize) {
            llhttp_set_error_reason(&mHttpParser, "access max header size");
            return -1;
        }
        updateString(&mCurHeaderValue, at, length);
        return 0;
    }

    int on_header_value_complete() {
        if (mHeadersEmitted) {
            mCurHeaderName = {};
            mCurHeaderValue = {};
            return 0;
        }
        mHeaders.emplace_back(mCurHeaderName, mCurHeaderValue);
        mCurHeaderName = {};
        mCurHeaderValue = {};
        return 0;
    }

    int on_headers_complete() {
        if (maxBodySize > 0 && mHttpParser.content_length > maxBodySize) {
            llhttp_set_error_reason(&mHttpParser, "access max body size");
            return -1;
        }
        if (llhttp_get_upgrade(&mHttpParser)) {
            return 2; // on_headers_complete 返回 2 -> HPE_PAUSED_UPGRADE
        }
        return HPE_PAUSED;
    }

    int on_body(const char *at, size_t length) {
        if (length == 0) {
            return 0;
        }
        auto offset = offsetOfData(at);
        if (!mBodySpans.empty()) {
            auto &last = mBodySpans.back();
            if (last.off + last.len == offset) {
                last.len += length;
                return 0;
            }
        }
        mBodySpans.push_back(BodySpan{offset, length});
        return 0;
    }

    int on_message_complete() {
        if (llhttp_get_upgrade(&mHttpParser)) {
            return HPE_OK;
        }
        if (mSuppressComplete) {
            // 无 body 的消息在 headers 阶段已经发出了 last body，这里只负责让 parser 前进
            mSuppressComplete = false;
            return 0;
        }
        return HPE_PAUSED;
    }

    bool messageHasBody() const {
        if (llhttp_get_upgrade(const_cast<llhttp_t *>(&mHttpParser))) {
            return false;
        }
        if (mHttpParser.flags & F_SKIPBODY) {
            return false;
        }
        if (mHttpParser.type == HTTP_RESPONSE) {
            auto code = mHttpParser.status_code;
            if (code == 100 || code == 101 || code == 102 || code == 103 ||
                code == 204 || code == 304) {
                return false;
            }
        }
        if (mHttpParser.flags & F_CHUNKED) {
            return true;
        }
        if (mHttpParser.flags & F_TRANSFER_ENCODING) {
            return true;
        }
        if (mHttpParser.flags & F_CONTENT_LENGTH) {
            return mHttpParser.content_length > 0;
        }
        if (mHttpParser.type == HTTP_REQUEST) {
            return false;
        }
        return llhttp_message_needs_eof(&mHttpParser) != 0;
    }

    static void consumeInput(ByteBuf &in, size_t bytes) {
        if (bytes == 0) {
            return;
        }
        in.readIndex(in.readIndex() + bytes);
        in.discardReadBytes();
    }

    void fillHeaders(HttpHeaders &dst, ByteBuf &&raw) {
        dst.mRaw = std::move(raw);
        dst.mHeaders = std::move(mHeaders);
        dst.lowercaseKeys();
        mHeaders.clear();
    }

    virtual AnyPtr createHeadersMessage() = 0;

    AnyPtr makeHeadersMessage(ByteBuf &&raw) {
        auto any = createHeadersMessage();
        if (auto *request = any->is<HttpRequest>()) {
            request->mMethod.assign(mMethod.get(raw));
            request->mPath.assign(mUrl.get(raw));
            fillHeaders(request->mHeaders, std::move(raw));
        } else if (auto *response = any->is<HttpResponse>()) {
            response->mCode = static_cast<HttpResponse::HttpCode>(
                    llhttp_get_status_code(&mHttpParser)
            );
            response->mReason.assign(mStatus.get(raw));
            fillHeaders(response->mHeaders, std::move(raw));
        }
        return any;
    }

    AnyPtr makeEmptyLastBody() {
        auto any = makeAny<HttpBody>();
        any->as<HttpBody>()->setLast(true);
        return any;
    }

    void pushError(int code, std::string_view reason, std::vector<AnyPtr> &out) {
        auto any = makeAny<HttpDecodeError>();
        auto *error = any->as<HttpDecodeError>();
        error->code = code;
        error->reason.assign(reason.data(), reason.size());
        out.emplace_back(std::move(any));
        mPhase = Phase::Failed;
        mLastDecodedBytes = 0;
    }

    void emitLlmError(llhttp_errno_t err, ByteBuf &in, std::vector<AnyPtr> &out) {
        const char *reason = llhttp_get_error_reason(&mHttpParser);
        pushError(static_cast<int>(err),
                  reason != nullptr ? std::string_view{reason} : std::string_view{},
                  out);
        consumeInput(in, in.readableBytes());
    }

    AnyPtr makeBody(const char *base, bool last, ByteBuf &in, std::vector<AnyPtr> &out) {
        size_t total = 0;
        for (const auto &span : mBodySpans) {
            total += span.len;
        }
        if (maxBodySize > 0 && mMessageBodyBytes + total > maxBodySize) {
            pushError(HPE_USER, "access max body size", out);
            consumeInput(in, in.readableBytes());
            return nullptr;
        }

        auto any = makeAny<HttpBody>();
        auto *body = any->as<HttpBody>();
        body->setLast(last);
        for (const auto &span : mBodySpans) {
            body->data().writeBytes(base + span.off, span.len);
        }
        mMessageBodyBytes += total;
        mBodySpans.clear();
        return any;
    }

    AnyPtr takeHeaders(ByteBuf &in, size_t headerSize) {
        ByteBuf raw;
        if (headerSize == in.readableBytes()) {
            raw.swap(in);
        } else {
            raw.writeBytes(in.readData(), headerSize);
            consumeInput(in, headerSize);
        }
        mHeadersEmitted = true;
        return makeHeadersMessage(std::move(raw));
    }

    void decodeHeaders(ByteBuf &in, std::vector<AnyPtr> &out) {
        auto *base = static_cast<char *>(in.readData());
        auto avail = in.readableBytes();
        if (avail > maxBuffSize) {
            pushError(HPE_USER, "access max buff size", out);
            consumeInput(in, avail);
            return;
        }

        mBodySpans.clear();
        mData = base;
        auto err = llhttp_execute(
                &mHttpParser,
                base + mLastDecodedBytes,
                avail - mLastDecodedBytes
        );
        mData = nullptr;

        if (err == HPE_OK) {
            mLastDecodedBytes = avail;
            return;
        }

        if (err == HPE_PAUSED || err == HPE_PAUSED_UPGRADE) {
            auto *pos = llhttp_get_error_pos(&mHttpParser);
            CHECK(pos >= base && pos <= base + avail, "invalid header error_pos")
            size_t headerSize = static_cast<size_t>(pos - base);
            out.emplace_back(takeHeaders(in, headerSize));
            mLastDecodedBytes = 0;

            if (err == HPE_PAUSED_UPGRADE) {
                out.emplace_back(makeEmptyLastBody());
                mPhase = Phase::Upgraded;
                return;
            }

            if (messageHasBody()) {
                mPhase = Phase::Body;
                llhttp_resume(&mHttpParser);
                llhttp_set_error_reason(&mHttpParser, "");
            } else {
                out.emplace_back(makeEmptyLastBody());
                mSuppressComplete = true;
                mNeedResume = true;
                mPhase = Phase::Headers;
            }
            return;
        }

        emitLlmError(err, in, out);
    }

    void decodeBody(ByteBuf &in, std::vector<AnyPtr> &out) {
        auto *base = static_cast<char *>(in.readData());
        auto avail = in.readableBytes();
        if (avail <= mLastDecodedBytes) {
            return;
        }

        mBodySpans.clear();
        mData = base;
        auto err = llhttp_execute(
                &mHttpParser,
                base + mLastDecodedBytes,
                avail - mLastDecodedBytes
        );
        mData = nullptr;

        if (err == HPE_OK) {
            if (mBodySpans.empty()) {
                // 只有部分 chunk 头等非 body 字节，保留在缓冲区等待后续数据
                mLastDecodedBytes = avail;
                return;
            }
            auto body = makeBody(base, false, in, out);
            if (body == nullptr) {
                return;
            }
            out.emplace_back(std::move(body));
            // llhttp 已经消费了本次喂给它的所有字节（包括之前保留的前缀）
            consumeInput(in, avail);
            mLastDecodedBytes = 0;
            return;
        }

        if (err == HPE_PAUSED) {
            auto *pos = llhttp_get_error_pos(&mHttpParser);
            CHECK(pos >= base && pos <= base + avail, "invalid body error_pos")
            size_t consumed = static_cast<size_t>(pos - base);
            auto body = makeBody(base, true, in, out);
            if (body == nullptr) {
                return;
            }
            out.emplace_back(std::move(body));
            consumeInput(in, consumed);
            mLastDecodedBytes = 0;

            llhttp_resume(&mHttpParser);
            llhttp_set_error_reason(&mHttpParser, "");
            mPhase = Phase::Headers;
            mHeadersEmitted = false;
            mHeaders.clear();
            mCurHeaderName = {};
            mCurHeaderValue = {};
            mMethod = {};
            mUrl = {};
            mStatus = {};
            mHeaderStartOffset = INVALID_OFFSET;
            mMessageBodyBytes = 0;
            return;
        }

        emitLlmError(err, in, out);
    }

public:
    void decode(ChannelHandlerContext &ctx, ByteBuf &in, std::vector<AnyPtr> &out) override {
        (void) ctx;
        if (in.readableBytes() == 0 || mPhase == Phase::Failed) {
            return;
        }

        if (mPhase == Phase::Upgraded) {
            auto any = makeAny<ByteBuf>();
            any->as<ByteBuf>()->swap(in);
            out.emplace_back(std::move(any));
            return;
        }

        if (mNeedResume) {
            llhttp_resume(&mHttpParser);
            llhttp_set_error_reason(&mHttpParser, "");
            mNeedResume = false;
        }

        if (mPhase == Phase::Headers) {
            decodeHeaders(in, out);
            return;
        }
        if (mPhase == Phase::Body) {
            decodeBody(in, out);
            return;
        }
        CHECK(false, "impossible here")
    }

public:
    static constexpr size_t DEFAULT_MAX_HEADER_NUM = 64;
    static constexpr size_t DEFAULT_MAX_HEADER_SIZE = 32 * 1024;
    static constexpr size_t DEFAULT_MAX_BODY_SIZE = 0; // 0 表示不限制（流式转发场景）
    static constexpr size_t DEFAULT_MAX_BUFF_SIZE = 2 * 1024 * 1024;

    size_t maxHeaderSize = DEFAULT_MAX_HEADER_SIZE;
    size_t maxHeaderNum = DEFAULT_MAX_HEADER_NUM;
    size_t maxBodySize = DEFAULT_MAX_BODY_SIZE;
    size_t maxBuffSize = DEFAULT_MAX_BUFF_SIZE;

    NO_COPY(HttpDecoderBase)
    virtual ~HttpDecoderBase() = default;
};

class HttpRequestDecoder: public HttpDecoderBase
{
    AnyPtr createHeadersMessage() override {
        return makeAny<HttpRequest>();
    }

public:
    explicit HttpRequestDecoder(): HttpDecoderBase(HTTP_REQUEST) {
    }
    NO_COPY(HttpRequestDecoder)
};

class HttpResponseDecoder: public HttpDecoderBase
{
    AnyPtr createHeadersMessage() override {
        return makeAny<HttpResponse>();
    }

public:
    explicit HttpResponseDecoder(): HttpDecoderBase(HTTP_RESPONSE) {
    }
    NO_COPY(HttpResponseDecoder)
};

} // namespace hysburg

#endif // HYSBURG_HTTP_OBJECT_DECODER_HPP
