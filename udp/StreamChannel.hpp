#ifndef HYSBURG_QUIC_STREAM_CHANNEL_HPP
#define HYSBURG_QUIC_STREAM_CHANNEL_HPP

#include <cstdint>
#include <functional>
#include <map>
#include <memory>

#include "Log.hpp"
#include "Util.hpp"
#include "channel/Channel.hpp"
#include "channel/ChannelHandler.hpp"
#include "udp/Ngtcp2SocketChannel.hpp"

namespace hysburg
{

class StreamChannel;
using StreamChannelPtr = std::shared_ptr<StreamChannel>;

struct StreamFinEvent {
};

struct StreamResetEvent {
    uint64_t errorCode = 0;
};

/**
 * 一条 QUIC 流的语义化 Channel。
 *
 * 每个 StreamChannel 拥有自己的 ChannelPipeline，业务 handler 按普通 Channel 的方式
 * 监听 channelActive / channelRead(ByteBuf) / userEventTriggered(StreamFinEvent /
 * StreamResetEvent) / channelInactive。写入 ByteBuf 会转发为父连接上的 StreamMsg::WRITE，
 * flush 转发为连接级 doFlush()，close 发送 FIN（StreamMsg::CLOSE），reset 发送
 * StreamMsg::RESET。
 */
class StreamChannel: public Channel
{
    friend class QuicStreamChannelHandler;

    int64_t mStreamId = -1;
    bool mBidi = false;
    bool mLocal = false;
    bool mCloseRequested = false;
    bool mClosed = false;
    bool mReset = false;

    void start(const ChannelPtr &parent, const EventLoopPtr &executor,
               const std::function<void(const StreamChannelPtr &)> &initializer) {
        mExecutor = executor;
        mParent = parent;
        mCloseFuture = makePromise<void>(mExecutor);

        // 先让 pipeline 绑定 executor（进入 ADDED 状态），initializer 里 addLast 才能通过
        // ChannelPipeline::addLast 的 inEventLoop 检查；随后再激活 channelActive。
        mPipeline.addAllHandlers(mExecutor);
        if (initializer) {
            initializer(std::static_pointer_cast<StreamChannel>(shared_from_this()));
        }
        mPipeline.fireChannelActive();
    }

    void onData(ByteBuf &data, bool fin) {
        if (mClosed || !mPipeline.isActive()) {
            return;
        }
        if (data.readableBytes() > 0) {
            AnyPtr any = makeAny<ByteBuf>();
            any->as<ByteBuf>()->swap(data);
            mPipeline.fireChannelRead(std::move(any));
        }
        if (fin && !mClosed && mPipeline.isActive()) {
            AnyPtr event = makeAny<StreamFinEvent>();
            mPipeline.fireUserEvent(std::move(event));
        }
    }

    void onClosed(uint64_t errorCode, bool reset) {
        if (mClosed) {
            return;
        }
        mClosed = true;
        mReset = reset;

        if (mPipeline.isActive()) {
            if (reset) {
                AnyPtr event = makeAny<StreamResetEvent>(StreamResetEvent{errorCode});
                mPipeline.fireUserEvent(std::move(event));
            }
            if (mPipeline.isActive()) {
                mPipeline.fireChannelInactive();
            }
        }
        mPipeline.removeAllHandlers();
        if (mCloseFuture != nullptr && !mCloseFuture->retain().isDone()) {
            setResult(!reset, mCloseFuture);
        }
        mParent.reset();
    }

    void doRegister() override {}
    void doBind() override {}
    void doConnect() override {}
    void doOption(int, void *) override {}
    void doListen(int) override {}

    void doWrite(AnyPtr msg, PromisePtr<void> promise) override {
        if (mClosed || mReset || mCloseRequested) {
            setResult(false, promise);
            return;
        }
        auto parent = getParent();
        if (parent == nullptr || !parent->isActive()) {
            setResult(false, promise);
            return;
        }
        if (UNLIKELY(!msg->is<ByteBuf>())) {
            LOGE("StreamChannel only accepts ByteBuf, got '%s'", msg->type.name());
            setResult(false, promise);
            return;
        }
        AnyPtr out = makeAny<StreamMsg>();
        auto *streamMsg = out->as<StreamMsg>();
        streamMsg->type = StreamMsgType::WRITE;
        streamMsg->streamId = mStreamId;
        streamMsg->byteBuf = std::move(*msg->as<ByteBuf>());
        parent->pipeline().write(std::move(out), std::move(promise));
    }

    void doFlush() override {
        if (mClosed || mReset) {
            return;
        }
        auto parent = getParent();
        if (parent != nullptr && parent->isActive()) {
            parent->pipeline().flush();
        }
    }

    void doClose() override {
        if (mCloseRequested || mClosed) {
            return;
        }
        mCloseRequested = true;
        auto parent = getParent();
        if (parent == nullptr || !parent->isActive()) {
            onClosed(0, false);
            return;
        }
        AnyPtr out = makeAny<StreamMsg>();
        auto *streamMsg = out->as<StreamMsg>();
        streamMsg->type = StreamMsgType::CLOSE;
        streamMsg->streamId = mStreamId;
        parent->pipeline().write(std::move(out), nullptr);
    }

public:
    StreamChannel(int64_t streamId, bool bidi, bool local)
        : mStreamId(streamId), mBidi(bidi), mLocal(local) {
    }
    NO_COPY(StreamChannel)

    [[nodiscard]] int64_t streamId() const { return mStreamId; }
    [[nodiscard]] bool isBidi() const { return mBidi; }
    [[nodiscard]] bool isLocal() const { return mLocal; }
    [[nodiscard]] bool isClosed() const { return mClosed; }
    [[nodiscard]] bool isReset() const { return mReset; }

    /** 发送 RESET_STREAM，中止读写方向的流 */
    void reset(uint64_t errorCode = 0, PromisePtr<void> promise = nullptr) {
        if (mClosed || mReset) {
            setResult(false, promise);
            return;
        }
        auto parent = getParent();
        if (parent == nullptr || !parent->isActive()) {
            setResult(false, promise);
            return;
        }
        AnyPtr out = makeAny<StreamMsg>();
        auto *streamMsg = out->as<StreamMsg>();
        streamMsg->type = StreamMsgType::RESET;
        streamMsg->streamId = mStreamId;
        streamMsg->errorCode = errorCode;
        parent->pipeline().write(std::move(out), std::move(promise));
    }

    /** 便捷写入：写入一个 ByteBuf 到流上（flush 仍走 pipeline().flush() 或 writeAndFlush） */
    void write(ByteBuf data, PromisePtr<void> promise = nullptr) {
        mPipeline.write(makeAny<ByteBuf>(std::move(data)), std::move(promise));
    }

    void writeAndFlush(ByteBuf data, PromisePtr<void> promise = nullptr) {
        mPipeline.writeAndFlush(makeAny<ByteBuf>(std::move(data)), std::move(promise));
    }
};

/**
 * 挂载在 Ngtcp2SocketChannel 的 pipeline 上，承上启下：
 * - 入站把 StreamMsg 的 OPEN / READ / CLOSE / RESET 转换成对应 StreamChannel 的生命周期事件；
 * - 为每条新流执行 initializer（用于安装业务 handler），再触发 channelActive；
 * - 出站提供 openStream() 创建新的流。
 */
class QuicStreamChannelHandler: public ChannelInboundHandler
{
public:
    using StreamInitializer = std::function<void(const StreamChannelPtr &)>;

private:
    StreamInitializer mInitializer;
    std::map<int64_t, StreamChannelPtr> mStreams;
    Channel *mParent = nullptr;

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

    void handleOpen(ChannelHandlerContext &ctx, StreamMsg &msg) {
        if (mStreams.find(msg.streamId) != mStreams.end()) {
            return;
        }
        auto stream = std::make_shared<StreamChannel>(msg.streamId, msg.bidi, msg.local);
        auto parent = ctx.channel().shared_from_this();
        mStreams.emplace(msg.streamId, stream);
        stream->start(parent, ctx.channel().executor(), mInitializer);
    }

    void handleRead(StreamMsg &msg) {
        auto it = mStreams.find(msg.streamId);
        if (it == mStreams.end()) {
            return;
        }
        it->second->onData(msg.byteBuf, msg.fin);
    }

    void handleReset(StreamMsg &msg) {
        auto it = mStreams.find(msg.streamId);
        if (it == mStreams.end()) {
            return;
        }
        auto stream = it->second;
        mStreams.erase(it);
        stream->onClosed(msg.errorCode, true);
    }

    void handleClose(StreamMsg &msg) {
        auto it = mStreams.find(msg.streamId);
        if (it == mStreams.end()) {
            return;
        }
        auto stream = it->second;
        mStreams.erase(it);
        stream->onClosed(msg.errorCode, msg.errorCode != 0);
    }

    void closeAllStreams() {
        auto streams = std::move(mStreams);
        mStreams.clear();
        for (auto &[id, stream] : streams) {
            (void) id;
            stream->onClosed(0, true);
        }
    }

public:
    explicit QuicStreamChannelHandler(StreamInitializer initializer = {})
        : mInitializer(std::move(initializer)) {
    }
    NO_COPY(QuicStreamChannelHandler)

    /** 在事件循环线程调用：请求打开一条新的流 */
    void openStream(bool bidi = false, PromisePtr<void> promise = nullptr) {
        if (mParent == nullptr || !mParent->isActive()) {
            setPromise(false, promise);
            return;
        }
        AnyPtr out = makeAny<StreamMsg>();
        auto *streamMsg = out->as<StreamMsg>();
        streamMsg->type = StreamMsgType::OPEN;
        streamMsg->bidi = bidi;
        mParent->pipeline().write(std::move(out), std::move(promise));
    }

    void handlerAdded(ChannelHandlerContext &ctx) override {
        mParent = &ctx.channel();
    }

    void handlerRemoved(ChannelHandlerContext &) override {
        closeAllStreams();
        mParent = nullptr;
    }

    void channelRead(ChannelHandlerContext &ctx, AnyPtr msg) override {
        if (!msg->is<StreamMsg>()) {
            ctx.fireChannelRead(std::move(msg));
            return;
        }
        auto *streamMsg = msg->as<StreamMsg>();
        switch (streamMsg->type) {
            case StreamMsgType::OPEN:
                handleOpen(ctx, *streamMsg);
                break;
            case StreamMsgType::READ:
                handleRead(*streamMsg);
                break;
            case StreamMsgType::RESET:
                handleReset(*streamMsg);
                break;
            case StreamMsgType::CLOSE:
                handleClose(*streamMsg);
                break;
            default:
                break;
        }
    }

    void channelInactive(ChannelHandlerContext &ctx) override {
        closeAllStreams();
        ctx.fireChannelInactive();
    }
};

}

#endif // HYSBURG_QUIC_STREAM_CHANNEL_HPP
