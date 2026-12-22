#ifndef HYSBURG_HTTP_OBJECT_AGGREGATOR_HPP
#define HYSBURG_HTTP_OBJECT_AGGREGATOR_HPP

#include <cstddef>
#include <memory>

#include "channel/ChannelHandler.hpp"
#include "http/HttpMessage.hpp"

namespace hysburg
{

/**
 * 把流式的 Headers + HttpBody 序列聚合成 FullHttpRequest / FullHttpResponse。
 * 方便不关心流式处理的 handler 继续按完整消息使用。
 */
class HttpObjectAggregator: public ChannelInboundHandler
{
    AnyPtr mCurrent;
    size_t mMaxBodySize = 0; // 0 表示不限制

    static void appendBody(ByteBuf &target, const ByteBuf &source) {
        if (source.readableBytes() > 0) {
            target.writeBytes(source.readData(), source.readableBytes());
        }
    }

    void failTooLarge(ChannelHandlerContext &ctx) {
        auto any = makeAny<HttpDecodeError>();
        auto *error = any->as<HttpDecodeError>();
        error->code = HPE_USER;
        error->reason = "access max body size";
        mCurrent.reset();
        ctx.fireChannelRead(std::move(any));
    }

public:
    explicit HttpObjectAggregator(size_t maxBodySize = 0)
        : mMaxBodySize(maxBodySize) {
    }
    NO_COPY(HttpObjectAggregator)

    void channelRead(ChannelHandlerContext &ctx, AnyPtr msg) override {
        if (auto *request = msg->is<HttpRequest>()) {
            mCurrent = makeAny<FullHttpRequest>(std::move(*request));
            return;
        }
        if (auto *response = msg->is<HttpResponse>()) {
            mCurrent = makeAny<FullHttpResponse>(std::move(*response));
            return;
        }
        if (auto *body = msg->is<HttpBody>()) {
            if (mCurrent == nullptr) {
                return;
            }
            if (mCurrent->is<FullHttpRequest>()) {
                auto *full = mCurrent->as<FullHttpRequest>();
                if (mMaxBodySize > 0 &&
                    full->bodyBuf().readableBytes() + body->data().readableBytes() > mMaxBodySize) {
                    failTooLarge(ctx);
                    return;
                }
                appendBody(full->bodyBuf(), body->data());
            } else if (mCurrent->is<FullHttpResponse>()) {
                auto *full = mCurrent->as<FullHttpResponse>();
                if (mMaxBodySize > 0 &&
                    full->bodyBuf().readableBytes() + body->data().readableBytes() > mMaxBodySize) {
                    failTooLarge(ctx);
                    return;
                }
                appendBody(full->bodyBuf(), body->data());
            }
            if (body->last()) {
                auto result = std::move(mCurrent);
                mCurrent.reset();
                ctx.fireChannelRead(std::move(result));
            }
            return;
        }
        if (msg->is<HttpDecodeError>()) {
            mCurrent.reset();
            ctx.fireChannelRead(std::move(msg));
            return;
        }
        ctx.fireChannelRead(std::move(msg));
    }

    void channelInactive(ChannelHandlerContext &ctx) override {
        mCurrent.reset();
        ctx.fireChannelInactive();
    }

    void handlerRemoved(ChannelHandlerContext &) override {
        mCurrent.reset();
    }
};

} // namespace hysburg

#endif // HYSBURG_HTTP_OBJECT_AGGREGATOR_HPP
