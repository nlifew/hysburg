
#ifndef HYSBURG_NGTCP2_SOCKET_CHANNEL_HPP
#define HYSBURG_NGTCP2_SOCKET_CHANNEL_HPP

#include <cassert>
#include <openssl/rand.h>

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_boringssl.h>

#include "Util.hpp"
#include "util/LinkedList.hpp"
#include "channel/EventLoop.hpp"
#include "channel/Channel.hpp"
#include "udp/UdpSocket.h"

namespace hysburg {

// option 表：(类型，名字)
#define NGTCP2_OPTIONS(X) \
    X(SSL_CTX*,     SSL_CTX) \
    X(std::string,  ALPN) \
    X(int,          SEND_BUF_SIZE) \
    X(int,          RECV_BUF_SIZE)

enum class Ngtcp2ChannelOption {
#define X(TYPE, NAME) NAME,
    NGTCP2_OPTIONS(X)
#undef X
};

template<Ngtcp2ChannelOption K> struct Ngtcp2OptionTrait;
#define X(TYPE, NAME) \
    template<> struct Ngtcp2OptionTrait<Ngtcp2ChannelOption::NAME> { using type = TYPE; };
NGTCP2_OPTIONS(X)
#undef X

enum class StreamMsgType {
    OPEN, READ, WRITE, CLOSE, RESET
};

struct StreamMsg {
    StreamMsgType type = StreamMsgType::OPEN;
    int64_t streamId = INT64_MAX;
    ByteBuf byteBuf;
    uint64_t errorCode = 0;
    bool fin = false;
    bool bidi = false;  // OPEN 消息（请求或事件）使用：true 为双向流，false 为单向流
    bool local = false; // OPEN 事件使用：true 表示本地发起的流
};

namespace internal {

// 编译期雷达：在变长参数列表 Args... 中，找到第一个 void* 的索引位置
template <typename... Args>
constexpr size_t FIND_USER_DATA_IDX() {
    if constexpr (sizeof...(Args) == 0) {
        return static_cast<size_t>(-1);
    } else {
        // 展开所有参数的类型比较结果，比如 {false, false, false, true, false}
        bool match[] = { std::is_same_v<Args, void*>... };
        for (size_t i = 0; i < sizeof...(Args); ++i) {
            if (match[i]) return i; // 返回第一个匹配到的 void* 索引
        }
        return static_cast<size_t>(-1);
    }
}

template <auto MemFn>
struct Ngtcp2Thunk {};

// 偏特化：提取成员函数的返回值(R)、类类型(Class)和变长参数(Args...)
template <typename Class, typename R, typename... Args, R (Class::*MemFn)(Args...)>
struct Ngtcp2Thunk<MemFn> {
    static R invoke(Args... args) {
        // 1. 编译期算出 user_data 在参数包中的精准下标！零运行时开销。
        constexpr size_t idx = FIND_USER_DATA_IDX<Args...>();
        static_assert(
                idx != static_cast<size_t>(-1),
                "The callback signature must contain a 'void*' argument for user_data."
        );

        // 2. 将所有参数打包成 tuple
        auto t = std::forward_as_tuple(args...);
        // 3. 取出实例指针
        auto* self = static_cast<Class*>(std::get<idx>(t));
        // 4. 发起成员函数调用
        return (self->*MemFn)(args...);
    }
};


class ReferenceCounter {
    int mCount = 0;
    std::function<void()> mPending;
public:
    ReferenceCounter() = default;
    NO_COPY(ReferenceCounter)
    ~ReferenceCounter() { CHECK(mCount == 0, "invalid state") }

    template<typename T>
    void doWhenZero(T func) {
        if (mCount == 0) {
            func();
        } else {
            mPending = std::move(func);
        }
    }

    void operator()(int diff) {
        if ((mCount += diff) != 0) {
            return;
        }
        if (auto func = std::move(mPending); func != nullptr) {
            func();
        }
    }
};

}

class Ngtcp2SocketChannel: public Channel {

    /**
     * ngtcp2 相关
     */
    ngtcp2_conn *mConn = nullptr;
    ngtcp2_ccerr mCCError {};
    ngtcp2_settings mSettings {};
    ngtcp2_callbacks mCallbacks {};
    ngtcp2_transport_params mParams {};
    ngtcp2_cid mScid {}, mDicd {};
    ngtcp2_path mPath {};
    ngtcp2_crypto_conn_ref mConnRef {};

    /**
     * UDP 相关
     */
    UdpSocket mSocket;
    uv_timer_t mTimer {};
    uv_timer_t mScheduleWriteTimer {};
    internal::ReferenceCounter mUvCloser;

    struct {
        bool isBlocked = false;
        uint8_t ecn = 0;
        size_t geoSize = 0;
        /**
         * 当 UDP socket 发送缓冲区已满时，data 指向 blocked 中尚未发出的数据。
         * 随着发送继续 data 不断缩短，但 blocked 保持不变；全部发完后才释放 blocked 内存。
         */
        std::span<uint8_t> data;
        std::vector<uint8_t> blocked;
    } mTx;

    /**
     * SSL 相关
     */
    std::vector<uint8_t> mAlpn;
    SSL_CTX *mSSLCtx = nullptr;
    std::unique_ptr<SSL, void(*)(SSL*)> mSSL { nullptr, SSL_free };

    /**
     * stream 管理
     */
    struct WriteOnce {
        ByteBuf byteBuf;
        PromisePtr<void> promise;
        // byteBuf.readIndex() 始终保持在写入时的位置，以下三个大小均以 byteBuf.readData() 为起点
        size_t size = 0;  // 本条写入的总字节数
        size_t sent = 0;  // 已交给 ngtcp2 的字节数
        size_t acked = 0; // 已被对端 ACK 的字节数
    };

    struct Stream {
        static constexpr int FLAG_BLOCKED = 1;
        static constexpr int FLAG_FIN = 2;
        static constexpr int FLAG_FIN_SENT = 4;
        static constexpr int FLAG_RESET = 8;

        int64_t id = UINT64_MAX;
        Stream *mNext = nullptr, *mPrev = nullptr;
        int flags = 0;

        // [0, mFullySentCount) 的条目已全部交给 ngtcp2，其中部分可能尚未 ACK；
        // [mFullySentCount, mQueue.size) 的条目尚未全部交给 ngtcp2，
        // 且只有 mQueue[mFullySentCount] 可能处于部分发送（sent > 0）状态。
        // TODO: requeueStream 会把流放回队头，多流并发时同一流可能连续占用发送机会，后续可改为轮转调度。
        std::deque<WriteOnce> mQueue;
        size_t mFullySentCount = 0;

        [[nodiscard]] size_t pendingEntries() const { return mQueue.size() - mFullySentCount; }
        WriteOnce &getPending(size_t index) { return mQueue[mFullySentCount + index]; }

        void markFullySent() { mFullySentCount += 1; }
        void popAckedFront() { mQueue.pop_front(); mFullySentCount -= 1; }
        WriteOnce &pushPending() { return mQueue.emplace_back(); }

        [[nodiscard]] bool hasPendingData() const { return pendingEntries() > 0; }
        [[nodiscard]] bool finNeeded() const {
            return (flags & FLAG_FIN) && !(flags & FLAG_FIN_SENT) && !(flags & FLAG_RESET);
        }
    };

    enum class Lifecycle : uint8_t {
        Init,        // 构造完成，doRegister() 尚未完成
        Registered,  // handler 已安装，等待握手确认
        Activating,  // 已收到 handshake_confirmed，等待 drainDeferred() 派发 channelActive
        Active,      // channelActive 已派发，可正常收发和派发 pipeline 事件
        Closing,     // doClose() 已调用或 ngtcp2 已进入 closing/draining
        Closed,      // onConnClose() 已执行，清理完成
    };

    Lifecycle mLifecycle = Lifecycle::Init;

    [[nodiscard]] bool isRegistered() const { return mLifecycle != Lifecycle::Init; }
    [[nodiscard]] bool isActive() const { return mLifecycle == Lifecycle::Active; }
    [[nodiscard]] bool isClosing() const {
        return mLifecycle == Lifecycle::Closing || mLifecycle == Lifecycle::Closed;
    }
    [[nodiscard]] bool isClosed() const { return mLifecycle == Lifecycle::Closed; }

    void setLifecycle(Lifecycle next) {
        const auto cur = mLifecycle;
        bool valid = false;
        switch (cur) {
            case Lifecycle::Init:
                valid = next == Lifecycle::Registered || next == Lifecycle::Closed;
                break;
            case Lifecycle::Registered:
                valid = next == Lifecycle::Activating ||
                        next == Lifecycle::Closing ||
                        next == Lifecycle::Closed;
                break;
            case Lifecycle::Activating:
                valid = next == Lifecycle::Active ||
                        next == Lifecycle::Closing ||
                        next == Lifecycle::Closed;
                break;
            case Lifecycle::Active:
                valid = next == Lifecycle::Closing || next == Lifecycle::Closed;
                break;
            case Lifecycle::Closing:
                valid = next == Lifecycle::Closed;
                break;
            case Lifecycle::Closed:
                break;
        }
        CHECK(valid, "invalid lifecycle transition '%d' -> '%d'", (int) cur, (int) next)
        mLifecycle = next;
    }

    std::map<int64_t, Stream> mStreamMap;

    // ngtcp2 回调里不能直接触发 pipeline（handler 可能重入 ngtcp2），事件统一延迟到
    // ngtcp2 调用返回后再派发；Promise listener 由 Future 自身 post 到事件循环后续 turn。
    std::vector<AnyPtr> mPendingEvents;
    // drainDeferred() 重入保护，和生命周期状态正交
    bool mDraining = false;
    // closing/draining 阶段 3×PTO 定时器是否已经启动
    bool mClosingTimerArmed = false;

    // 用于与原始 h09 对照的性能/行为统计
    uint64_t mTimeoutCount = 0;
    uint64_t mWriteCount = 0;

    /**
     * 有数据待发送，或 FIN 尚未发出的 Stream 集合
     */
    LinkedList<Stream> mSendQueue;

    /**
     * 有数据待发送但暂时无法写的 Stream 集合，例如触发了 stream 级流控
     */
    LinkedList<Stream> mBlockedQueue;

    void initSettings() {
        ngtcp2_settings_default(&mSettings);
        mSettings.cc_algo = ngtcp2_cc_algo::NGTCP2_CC_ALGO_BBR;
        // initial_ts 在真正创建 ngtcp2_conn 时设置：handshake_timeout 的 deadline 是
        // initial_ts + handshake_timeout，不能在 register 时就固定住。
        mSettings.handshake_timeout = 10 * NGTCP2_SECONDS;

        // 高 RTT（如 140ms 单向延迟）下，固定的小窗口会把吞吐卡在 window / RTT。
        // 开启 ngtcp2 的接收窗口自动调优，让连接在消费数据后能放大窗口。
        mSettings.max_window = 128 * 1024 * 1024;
        mSettings.max_stream_window = 64 * 1024 * 1024;
    }

    void initParams() {
        ngtcp2_transport_params_default(&mParams);

        mParams.initial_max_stream_data_bidi_local = 64 * 1024 * 1024;
        mParams.initial_max_stream_data_bidi_remote = 0;
        mParams.initial_max_stream_data_uni = 64 * 1024 * 1024;
        mParams.initial_max_data = 64 * 1024 * 1024;
        mParams.initial_max_streams_bidi = 0;
        mParams.initial_max_streams_uni = 100;
//        mParams.active_connection_id_limit = 7;
        mParams.grease_quic_bit = 1;
        mParams.max_idle_timeout = 30 * NGTCP2_SECONDS;
    }

    void initCallback() {
#define ADD3(X, Y, Z) X##Y##Z
#define X(NAME) mCallbacks.NAME = ADD3(::ngtcp2_crypto_, NAME, _cb)
        X(client_initial);
        X(recv_crypto_data);
        X(encrypt);
        X(decrypt);
        X(hp_mask);
        X(recv_retry);
        X(update_key);
        X(delete_crypto_aead_ctx);
        X(delete_crypto_cipher_ctx);
        X(get_path_challenge_data2);
        X(version_negotiation);
#undef X
#undef ADD3
        mCallbacks.rand = [](uint8_t *dest, size_t destlen, const ngtcp2_rand_ctx *rand_ctx) {
            RAND_bytes(dest, destlen);
        };
        mCallbacks.get_new_connection_id2 = [](
                ngtcp2_conn *conn, ngtcp2_cid *cid, ngtcp2_stateless_reset_token *token,
                size_t cidlen, void *user_data
        ) -> int {
            cid->datalen = cidlen;
            RAND_bytes(cid->data, cidlen);
            RAND_bytes(token->data, NGTCP2_STATELESS_RESET_TOKENLEN);
            return 0;
        };

#define X(NAME) mCallbacks.NAME = (internal::Ngtcp2Thunk<&Ngtcp2SocketChannel::on_##NAME>::invoke)
        X(handshake_confirmed);
        X(recv_stream_data);
        X(stream_open);
        X(extend_max_stream_data);
        X(acked_stream_data_offset);
        X(stream_close);
        X(stream_reset);
#undef X
    }

    void settlePromise(PromisePtr<void> &promise, bool success) {
        if (promise == nullptr) {
            return;
        }
        auto p = std::move(promise);
        promise.reset();
        setResult(success, p);
    }

    void failStreamPromises(Stream &stream) {
        for (auto &once : stream.mQueue) {
            settlePromise(once.promise, false);
        }
    }

    void failAllStreamPromises() {
        for (auto &[id, stream] : mStreamMap) {
            failStreamPromises(stream);
        }
    }

    void queueEvent(AnyPtr msg) {
        mPendingEvents.emplace_back(std::move(msg));
    }

    void drainDeferred() {
        if (mDraining) {
            return;
        }
        mDraining = true;

        if (mLifecycle == Lifecycle::Activating && mConn != nullptr) {
            setLifecycle(Lifecycle::Active);
            mPipeline.fireChannelActive();
            setResult(true, mConnectPromise);
        }

        if (isClosing()) {
            mPendingEvents.clear();
        } else if (isActive() && mPipeline.isActive()) {
            auto events = std::move(mPendingEvents);
            mPendingEvents.clear();
            for (auto &ev : events) {
                if (isClosing() || !mPipeline.isActive()) {
                    break;
                }
                mPipeline.fireChannelRead(std::move(ev));
            }
        }

        mDraining = false;
    }

    int on_handshake_confirmed(ngtcp2_conn *conn, void *user_data) {
        LOGD("handshake confirmed");
        if (mLifecycle == Lifecycle::Registered) {
            setLifecycle(Lifecycle::Activating);
        }
        return 0;
    }

    int on_stream_open(ngtcp2_conn *conn, int64_t stream_id, void *user_data) {
        auto [it, inserted] = mStreamMap.emplace(stream_id, Stream{});
        if (!inserted) {
            return 0;
        }
        it->second.id = stream_id;

        AnyPtr any;
        auto msg = makeAnyIn<StreamMsg>(any);
        msg->streamId = stream_id;
        msg->type = StreamMsgType::OPEN;
        msg->bidi = ngtcp2_is_bidi_stream(stream_id) != 0;
        msg->local = ngtcp2_conn_is_local_stream(conn, stream_id) != 0;
        queueEvent(std::move(any));
        return 0;
    }

    int on_acked_stream_data_offset(
            ngtcp2_conn *conn, int64_t stream_id,
            uint64_t offset, uint64_t datalen,
            void *user_data, void *stream_user_data
    ) {
        auto stream = findStreamById(stream_id);
        if (stream == nullptr) {
            // stream 已关闭/重置，ngtcp2 之后不会再触碰其数据
            return 0;
        }
        while (datalen > 0 && !stream->mQueue.empty()) {
            auto &once = stream->mQueue.front();
            CHECK(once.acked <= once.sent && once.sent <= once.size,
                  "invalid write state: acked=%zu sent=%zu size=%zu",
                  once.acked, once.sent, once.size)
            auto remaining = once.size - once.acked;
            auto consumed = std::min(remaining, static_cast<size_t>(datalen));
            once.acked += consumed;
            datalen -= consumed;
            if (once.acked < once.size) {
                break;
            }
            CHECK(once.sent == once.size, "acked unsent data")
            CHECK(stream->mFullySentCount > 0, "acked data outside fully-sent entries")
            stream->popAckedFront();
        }
        CHECK(datalen == 0, "impossible here, datalen='%llu'", (unsigned long long) datalen)
        return 0;
    }

    int on_recv_stream_data(
            ngtcp2_conn *conn, uint32_t flags,
            int64_t stream_id, uint64_t offset,
            const uint8_t *data, size_t datalen,
            void *user_data, void *stream_user_data
    ) {
        AnyPtr any;
        auto msg = makeAnyIn<StreamMsg>(any);
        msg->streamId = stream_id;
        msg->type = StreamMsgType::READ;
        msg->fin = (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0;
        msg->byteBuf.writeBytes(data, datalen);
        queueEvent(std::move(any));

        ngtcp2_conn_extend_max_stream_offset(conn, stream_id, datalen);
        ngtcp2_conn_extend_max_offset(conn, datalen);
        return 0;
    }

    /**
     * 监听 extend_max_stream_data 回调，让被阻塞的流重新回到 sendQueue
     */
    int on_extend_max_stream_data(
            ngtcp2_conn *conn,
            int64_t stream_id,
            uint64_t max_data, void *user_data,
            void *stream_user_data
    ) {
        auto stream = findStreamById(stream_id);
        if (stream == nullptr) {
            return 0;
        }
        if (stream->flags & Stream::FLAG_BLOCKED) {
            unblockStream(stream);
            scheduleWrite();
        }
        return 0;
    }

    int on_stream_reset(
            ngtcp2_conn *conn, int64_t stream_id,
            uint64_t final_size, uint64_t app_error_code,
            void *user_data, void *stream_user_data
    ) {
        if (auto stream = findStreamById(stream_id); stream != nullptr) {
            if (stream->flags & Stream::FLAG_BLOCKED) {
                mBlockedQueue.remove(stream);
            } else if (mSendQueue.contains(stream)) {
                mSendQueue.remove(stream);
            }
            stream->flags |= Stream::FLAG_RESET;
            stream->flags &= ~Stream::FLAG_BLOCKED;
            failStreamPromises(*stream);
        }

        AnyPtr any;
        auto msg = makeAnyIn<StreamMsg>(any);
        msg->streamId = stream_id;
        msg->type = StreamMsgType::RESET;
        msg->errorCode = app_error_code;
        queueEvent(std::move(any));
        return 0;
    }

    int on_stream_close(
            ngtcp2_conn *conn, uint32_t flags,
            int64_t stream_id, uint64_t app_error_code,
            void *user_data, void *stream_user_data
    ) {
        if (auto stream = findStreamById(stream_id); stream != nullptr) {
            if (stream->flags & Stream::FLAG_BLOCKED) {
                mBlockedQueue.remove(stream);
            } else if (mSendQueue.contains(stream)) {
                mSendQueue.remove(stream);
            }
            failStreamPromises(*stream);
        }
        mStreamMap.erase(stream_id);

        AnyPtr any;
        auto msg = makeAnyIn<StreamMsg>(any);
        msg->streamId = stream_id;
        msg->type = StreamMsgType::CLOSE;
        if ((flags & NGTCP2_STREAM_CLOSE_FLAG_APP_ERROR_CODE_SET) != 0) {
            msg->errorCode = app_error_code;
        }
        queueEvent(std::move(any));
        return 0;
    }


    void doRegister() override {
        if (isClosed()) {
            setResult(false, mRegisterPromise);
            return;
        }
        mTimer.data = this;
        uv_timer_init(mExecutor->handle(), &mTimer);
        
        mScheduleWriteTimer.data = this;
        uv_timer_init(mExecutor->handle(), &mScheduleWriteTimer);

        // 先不着急初始化 socket fd，延迟初始化至 bind/connect

        initCallback();
        initSettings();
        initParams();

        mPipeline.addAllHandlers(mExecutor);
        setLifecycle(Lifecycle::Registered);
        setResult(true, mRegisterPromise);
    }

    void doBind() override {
        auto ret = mSocket.bind(mLocalAddress.storage);
        setResult(ret == 0, mBindPromise);
    }

    int sslConnect() {
        if (mSSLCtx == nullptr) {
            return -1;
        }
        if (ngtcp2_crypto_boringssl_configure_client_context(mSSLCtx) != 0) {
            return -2;
        }
        auto ssl = SSL_new(mSSLCtx);
        if (ssl == nullptr) {
            return -3;
        }
        mSSL.reset(ssl);
        SSL_set_connect_state(ssl);
        SSL_set_app_data(ssl, &mConnRef);
        SSL_set_alpn_protos(ssl, mAlpn.data(), mAlpn.size());
        SSL_set1_host(ssl, mConnectHost.c_str());
        SSL_set_tlsext_host_name(ssl, mConnectHost.c_str());
        mConnRef = {
                .get_conn = [](ngtcp2_crypto_conn_ref *conn_ref) -> ngtcp2_conn* {
                    return static_cast<Ngtcp2SocketChannel*>(conn_ref->user_data)->mConn;
                },
                .user_data = this,
        };
        return 0;
    }

    int udpConnect() {
        // 提前 connect 一次，拿到准确的 localAddress。
        // connect 对 udp client 确实很有好处，之后 udp socket 就只能收到来自这个地址的 udp 包了
        // 不过由于存在微小的时间差，udp socket 仍然有可能收到来自其他地址的 udp 包。
        if (auto ret = mSocket.connect(mRemoteAddress.storage); ret < 0) {
            return ret;
        }
        if (auto ret = mSocket.getLocalAddress(&mLocalAddress.storage); ret < 0) {
            return ret;
        }
        // 非阻塞 & mtu 路径发现 & ecn
        int ret = 0;
        ret |= mSocket.setNonBlocking(true);
        ret |= mSocket.setMtuDiscoverEnabled(true);
        ret |= mSocket.setPkiInfoEnabled(true);
        // ECN 不可用时退化为 NOT_ECT，不影响连接建立
        (void) mSocket.setEcnEnabled(true);

        // 初始化 udp 收消息逻辑
        ret |= mSocket.start(mExecutor->handle(), UdpSocket::FLAG_READABLE, [this](int flags) {
            if ((flags & UdpSocket::FLAG_READABLE)) {
                on_read();
            }
            if ((flags & UdpSocket::FLAG_WRITABLE)) {
                on_write();
            }
        });
        return ret;
    }

    int ngtcp2Connect() {
        // 见 ngtcp2_settings.initial_ts / handshake_timeout 文档
        mSettings.initial_ts = uv_hrtime();
        mScid.datalen = mDicd.datalen = NGTCP2_MAX_CIDLEN;
        RAND_bytes(mScid.data, NGTCP2_MAX_CIDLEN);
        RAND_bytes(mDicd.data, NGTCP2_MAX_CIDLEN);

        mPath = {
                .local = { .addr = &mLocalAddress.addr, .addrlen = Net::getSockLen(mLocalAddress.addr.sa_family) },
                .remote = { .addr = &mRemoteAddress.addr, .addrlen = Net::getSockLen(mRemoteAddress.addr.sa_family) },
                .user_data = nullptr,
        };
        return ngtcp2_conn_client_new(
                &mConn, &mDicd, &mScid,
                &mPath,
                NGTCP2_PROTO_VER_V1,
                &mCallbacks, &mSettings, &mParams,
                ngtcp2_mem_default(), this
        );
    }

    void doConnect() override {
        // TLS -> UDP -> ngtcp2_conn 依次初始化，任何一步失败都直接走统一清理流程
        if (sslConnect() != 0 || udpConnect() != 0 || ngtcp2Connect() != 0) {
            setResult(false, mConnectPromise);
            onConnClose();
            return;
        }
        ngtcp2_conn_set_tls_native_handle(mConn, mSSL.get());
        on_write();
    }

    void on_read() {
        // 准备 64KB 的收包缓冲区，最多一次从内核读取 32 个包，每个包按 2048 字节接收。
        // 超过 2048 字节的 UDP 包会被内核截断（MSG_TRUNC），下面会检测 FLAG_TRUNC 并丢弃。
        constexpr size_t PER_PACKET_SIZE = 2048;
        constexpr size_t PACKETS_NUM = 32;

        std::array<uint8_t, PACKETS_NUM * PER_PACKET_SIZE> dataArray;   // NOLINT(*-pro-type-member-init)
        std::array<UdpSocket::Packet, PACKETS_NUM> packetArray;         // NOLINT(*-pro-type-member-init)
        std::array<iovec, PACKETS_NUM> iovecArray;                      // NOLINT(*-pro-type-member-init)
        std::array<sockaddr_storage, PACKETS_NUM> srcArray;             // NOLINT(*-pro-type-member-init)

        for (size_t i = 0; i < PACKETS_NUM; ++i) {
            auto &vec = iovecArray[i] = {
                    .iov_base = dataArray.data() + i * PER_PACKET_SIZE,
                    .iov_len = PER_PACKET_SIZE,
            };
            packetArray[i] = {
                    .src = &srcArray[i],
                    .dest = nullptr,
                    .vec = { &vec, 1 },
                    .dataLen = 0,
                    .flag = 0,
            };
        }

        // 排干内核缓冲区后再写，尽可能多地收包批量 ACK，减少 ACK 数量。
        // 参考 b09client 的 on_read + 1ms BBR 友好时限。
        bool alreadyFeedData = false;
        const auto startTime = uv_hrtime();

        bool fatal = false;
        while (!fatal) {
            auto num = mSocket.recvFrom(packetArray);
            if (num <= 0) {
                // 当udp不可达时，内核会收到ICMP消息，libuv 会将其视为可读事件向上层回调
                break;
            }
            // recvFrom 一次会从内核取走 num 个包，必须整批处理完；
            // 1ms 时间预算只在批次之间检查，避免把已经取出的包丢掉。
            for (ssize_t i = 0; i < num; i ++) {
                std::span<uint8_t> data = {
                        static_cast<uint8_t*>(iovecArray[i].iov_base),
                        static_cast<size_t>(packetArray[i].dataLen),
                };
                if (!isRecvUdpDataOk(data, srcArray[i])) {
                    continue;
                }
                if ((packetArray[i].flag & UdpSocket::FLAG_TRUNC) != 0) {
                    LOGW("received truncated datagram, size='%zu'", data.size());
                    continue;
                }
                ngtcp2_pkt_info pi {};
                pi.ecn = static_cast<uint8_t>(
                        ((packetArray[i].flag & UdpSocket::FLAG_ECN_MASK) >> UdpSocket::FLAG_ECN_SHIFT)
                        & NGTCP2_ECN_MASK
                );
                if (feed_data(data, pi) < 0) {
                    drainDeferred();
                    fatal = true;
                    break;
                }
                drainDeferred();
                alreadyFeedData = true;
            }
            if (uv_hrtime() - startTime > NGTCP2_MILLISECONDS) {
                break;
            }
        }
        if (alreadyFeedData) {
            on_write();
        }
    }

    bool isRecvUdpDataOk(std::span<uint8_t> data, sockaddr_storage &srcAddr) {
        // 必须要做一个检查，udp 初始化早于 conn，销毁晚于 conn
        if (mConn == nullptr) {
            return false;
        }
        // 小于 21 字节的必不可能是 quic 包
        if (data.size() < 21) {
            return false;
        }
        // 注意 addr 并不一定就等于 mRemoteAddress：udp socket 初始化到 connect 之间
        // 仍可能收到其他地址的包。考虑到服务器地址不会改变，这里按远端 IP 做一次过滤。
        if (!Net::equals(&mRemoteAddress.storage, &srcAddr)) {
            return false;
        }
        return true;
    }

    int feed_data(std::span<uint8_t> data, const ngtcp2_pkt_info &pi) {
        auto ret = ngtcp2_conn_read_pkt(
                mConn, &mPath, &pi, data.data(), data.size(), uv_hrtime()
        );
        if (ret != 0) {
            LOGD("ngtcp2_conn_read_pkt()='%d'(%s)", ret, ngtcp2_strerror(ret));
        }
        switch (ret) {
            case NGTCP2_NO_ERROR:
            // 连接正在关闭/已经进入 draining，不需要再处理
            case NGTCP2_ERR_DRAINING:
            case NGTCP2_ERR_CLOSING:
                return 0;
            case NGTCP2_ERR_CRYPTO:
                ngtcp2_ccerr_set_tls_alert(
                        &mCCError, ngtcp2_conn_get_tls_alert(mConn), nullptr, 0
                );
                break;
            default:
                ngtcp2_ccerr_set_liberr(&mCCError, ret, nullptr, 0);
                break;
        }
        doClose();
        return -1;
    }

    Stream *findStreamById(int64_t id) {
        auto it = mStreamMap.find(id);
        return it == mStreamMap.end() ? nullptr : &it->second;
    }

    /**
     * 通过 0ms 一次性定时器把 drainDeferred() 和 on_write() 推迟到下一轮事件循环，
     * 避免在 pipeline/业务回调栈内重入 ngtcp2。
     */
    void scheduleWrite() {
        if (isClosed()) {
            return;
        }
        if (uv_is_active(reinterpret_cast<uv_handle_t*>(&mScheduleWriteTimer))) {
            return;
        }
        uv_timer_start(&mScheduleWriteTimer, [](uv_timer_t *timer) {
            uv_timer_stop(timer);
            auto self = static_cast<Ngtcp2SocketChannel*>(timer->data);
            if (self->isClosed()) {
                return;
            }
            self->drainDeferred();
            self->on_write();
        }, 0, 0);
    }

    void on_write() {
        if (isClosed() || mConn == nullptr) {
            return;
        }
        mWriteCount += 1;

        if (mTx.isBlocked) {
            send_blocked_packet();
            if (mTx.isBlocked) {
                update_timer();
                return;
            }
        }
        if (ngtcp2_conn_in_closing_period(mConn)) {
            write_close_frame();
        } else if (ngtcp2_conn_in_draining_period(mConn)) {
            LOGD("is in draining, nothing to do");
        } else {
            write_streams();
        }
        drainDeferred();
        if (!isClosed() && mConn != nullptr) {
            update_timer();
        }
    }

    void send_blocked_packet() {
        assert(mTx.isBlocked);

        auto rest = send_packet(mTx.data, mTx.geoSize, mTx.ecn);
        if (!rest.empty()) {
            // 走进这个分支说明这次只发送了一部分
            mTx.data = rest;
            // 发送失败，订阅 socket 可写事件
            // 这一步是必要的，因为 on_write() 并不一定就是从 socket 的可写事件里调用过来
            mSocket.start(UdpSocket::FLAG_READABLE | UdpSocket::FLAG_WRITABLE);
            return;
        }
        // 发送成功，取消 block 状态
        mTx.isBlocked = false;
        mTx.ecn = 0;
        mTx.data = {};
        mTx.blocked.clear();
        mTx.blocked.shrink_to_fit();
        mSocket.start(UdpSocket::FLAG_READABLE);
    }

    ssize_t write_close_frame() {
        // 准备生成 CLOSE 帧
        std::array<uint8_t, NGTCP2_MAX_UDP_PAYLOAD_SIZE> dataArray; // NOLINT(*-pro-type-member-init)
        ngtcp2_path_storage ps;
        ngtcp2_pkt_info pi {};
        ngtcp2_path_storage_zero(&ps);

        auto ret = ngtcp2_conn_write_connection_close(
                mConn, &ps.path, &pi,
                dataArray.data(), dataArray.size(), &mCCError,
                uv_hrtime()
        );
        if (ret < 0) {
            LOGD("send CLOSE frame failed (%s)", ngtcp2_strerror(ret));
        }
        if (ret > 0) {
            send_packet_or_blocked(
                    { dataArray.data(), static_cast<size_t>(ret) }, ret, pi.ecn
            );
            LOGD("send CLOSE frame ok (%td bytes)", ret);
        }
        if (ret == 0) {
            LOGD("no new CLOSE frame generated, ignore");
        }
        return ret;
    }

    ngtcp2_ssize write_streams() {
        auto ts = uv_hrtime();

        size_t gsoSize = 0;
        std::array<uint8_t, NGTCP2_MAX_TX_UDP_PAYLOAD_SIZE> dataArray;  // NOLINT(*-pro-type-member-init)

        std::span<uint8_t> data = dataArray;
        auto impl = [](
                ngtcp2_conn *conn, ngtcp2_path *path,
                ngtcp2_pkt_info *pi, uint8_t *dest,
                size_t destlen, ngtcp2_tstamp ts,
                void *user_data
        ) -> ngtcp2_ssize {
            auto self = static_cast<Ngtcp2SocketChannel*>(user_data);
            return self->write_pkt(path, pi, dest, destlen, ts);
        };
        ngtcp2_path_storage ps;
        ngtcp2_pkt_info pi {};
        ngtcp2_path_storage_zero(&ps);

        // ngtcp2_conn_write_aggregate_pkt() 内部会取 ngtcp2_conn_get_send_quantum() 和 bufSize 较小的那个
        auto bytes = ngtcp2_conn_write_aggregate_pkt(
                mConn, &ps.path, &pi,
                data.data(), data.size(), &gsoSize, impl, ts
        );
        if (bytes < 0) {
            LOGD("ngtcp2_conn_write_aggregate_pkt()=(%s)", ngtcp2_strerror(bytes));
            doClose();
            return -1;
        }
        if (bytes > 0) {
            send_packet_or_blocked(data.first(bytes), gsoSize, pi.ecn);
        }
        return bytes;
    }

    // ---- write_pkt 及其辅助函数 ----------------------------------------

    struct WritePktParam {
        Stream               *stream = nullptr;
        std::span<ngtcp2_vec> vec    = {};
        uint32_t              flags  = 0;
    };

    /**
     * 从 mSendQueue 取下一个可写的 stream，填好 iov 和 flags。
     * 队列空或连接级流控耗尽时返回 {nullptr, {}, 0}，表示本次只写 ACK/控制帧。
     */
    WritePktParam pickStream(std::span<ngtcp2_vec> vecArray) {
        if (mSendQueue.empty() || ngtcp2_conn_get_max_data_left(mConn) <= 0) {
            return {};
        }

        auto stream = mSendQueue.removeFirst();
        if ((stream->flags & Stream::FLAG_RESET) != 0) {
            return {};
        }

        auto pending = stream->pendingEntries();
        std::span<ngtcp2_vec> vec = {
                vecArray.data(),
                std::min(vecArray.size(), pending),
        };
        for (size_t i = 0; i < vec.size(); i++) {
            auto &once = stream->getPending(i);
            vec[i] = {
                    .base = reinterpret_cast<uint8_t*>(once.byteBuf.readData()) + once.sent,
                    .len = once.size - once.sent,
            };
        }

        uint32_t flag = NGTCP2_WRITE_STREAM_FLAG_MORE;
        if (stream->finNeeded() && vec.size() == pending) {
            flag |= NGTCP2_WRITE_STREAM_FLAG_FIN;
        }
        return { stream, vec, flag };
    }

    /** stream 还有剩余数据或 FIN 尚未发出时重新放回队头，等待下一轮写入。 */
    void requeueStream(Stream *stream) {
        if (stream == nullptr || (stream->flags & Stream::FLAG_RESET) != 0) {
            return;
        }
        if (stream->hasPendingData() || stream->finNeeded()) {
            mSendQueue.addFirst(stream);
        }
    }

    /** 标记 stream 为 blocked 并移入 mBlockedQueue。 */
    void blockStream(Stream *stream) {
        if (stream == nullptr) {
            return;
        }
        assert((stream->flags & Stream::FLAG_BLOCKED) == 0);
        stream->flags |= Stream::FLAG_BLOCKED;
        if (mSendQueue.contains(stream)) {
            mSendQueue.remove(stream);
        }
        mBlockedQueue.addLast(stream);
    }

    /** 取消标记 stream 为 blocked，并从 mBlockedQueue 移除 */
    void unblockStream(Stream *stream) {
        if (stream == nullptr || (stream->flags & Stream::FLAG_BLOCKED) == 0) {
            return;
        }
        stream->flags &= ~Stream::FLAG_BLOCKED;
        mBlockedQueue.remove(stream);
        if ((stream->flags & Stream::FLAG_RESET) == 0 &&
            !mSendQueue.contains(stream) &&
            (stream->hasPendingData() || stream->finNeeded())) {
            mSendQueue.addLast(stream);
        }
    }

    /**
     * 作为 ngtcp2_conn_write_aggregate_pkt 的回调写出一个完整 QUIC packet：
     * 内部通过 NGTCP2_WRITE_STREAM_FLAG_MORE 合入多个 stream 的数据，
     * 返回写入 dest 的字节数；返回 0 表示暂时无法产生 packet。
     */
    ngtcp2_ssize write_pkt(ngtcp2_path *path, ngtcp2_pkt_info *pi,
            uint8_t *dest, size_t destlen, ngtcp2_tstamp ts
    ) {
        std::array<ngtcp2_vec, 64> vecBuf; // NOLINT(*-pro-type-member-init)

        while (true) {
            auto [stream, vec, flags] = pickStream(vecBuf);
            const bool finPassed = (flags & NGTCP2_WRITE_STREAM_FLAG_FIN) != 0;

            ngtcp2_ssize datalen = 0;
            auto bytes = ngtcp2_conn_writev_stream(
                    mConn, path, pi, dest, destlen, &datalen, flags,
                    stream ? stream->id : -1,
                    vec.data(), vec.size(), ts
            );
            markBytesSent(stream, datalen);

            if (stream != nullptr && finPassed && stream->pendingEntries() == 0 &&
                (bytes == NGTCP2_ERR_WRITE_MORE || bytes > 0)) {
                stream->flags |= Stream::FLAG_FIN_SENT;
            }

            switch (bytes) {
                case NGTCP2_ERR_WRITE_MORE:
                    requeueStream(stream);
                    continue;

                case NGTCP2_ERR_STREAM_DATA_BLOCKED:
                    // 该 stream 被流控阻塞，换下一个
                    requeueStream(stream);
                    blockStream(stream);
                    continue;

                case NGTCP2_ERR_STREAM_SHUT_WR:
                    if (stream != nullptr) {
                        stream->flags |= Stream::FLAG_FIN_SENT;
                        failStreamPromises(*stream);
                    }
                    continue;

                case NGTCP2_ERR_STREAM_NOT_FOUND:
                    if (stream != nullptr) {
                        stream->flags |= Stream::FLAG_RESET;
                        failStreamPromises(*stream);
                    }
                    continue;

                case NGTCP2_ERR_CLOSING:
                case NGTCP2_ERR_DRAINING:
                    return 0;
                default: break;
            }
            if (bytes < 0) {
                LOGD("ngtcp2_conn_writev_stream() = %td(%s)", bytes, ngtcp2_strerror(bytes));
                ngtcp2_ccerr_set_liberr(&mCCError, bytes, nullptr, 0);
                return NGTCP2_ERR_CALLBACK_FAILURE;
            }
            requeueStream(stream);
            return bytes;
        }
    }

    // 推进 WriteOnce 的 sent 游标；条目全部交给 ngtcp2 后移入 fully-sent 前缀并完成写 Promise
    void markBytesSent(Stream *stream, ssize_t datalen) {
        if (datalen <= 0 || stream == nullptr) {
            return;
        }
        while (stream->pendingEntries() > 0) {
            auto &once = stream->getPending(0);
            CHECK(once.sent <= once.size, "invalid sent state")
            auto remaining = once.size - once.sent;
            auto consumed = std::min(remaining, static_cast<size_t>(datalen));
            once.sent += consumed;
            datalen -= consumed;

            if (once.sent < once.size) {
                break;
            }
            // 全部交给 ngtcp2：此时完成写 promise，但 buffer 本身要等 ACK 后才能回收
            stream->markFullySent();
            settlePromise(once.promise, true);
        }
        CHECK(datalen == 0, "impossible here, datalen='%td'", datalen)
    }


    /**
     * 按 GSO 段大小 geoSize 把聚合数据拆成多个 UDP datagram 并尝试发送
     */
    std::span<uint8_t> send_packet(std::span<uint8_t> data, size_t geoSize, uint8_t ecn) {
        assert(geoSize > 0);
        const int flag = (static_cast<int>(ecn) & NGTCP2_ECN_MASK) << UdpSocket::FLAG_ECN_SHIFT;

        std::array<iovec, 64> iovecArray;               // NOLINT(*-pro-type-member-init)
        std::array<UdpSocket::Packet, 64> packetArray;  // NOLINT(*-pro-type-member-init)

        for (size_t i = 0; i < iovecArray.size(); ++i) {
            packetArray[i] = {
                    .src = nullptr,
                    .dest = nullptr,
                    .vec = { &iovecArray[i], 1 },
                    .dataLen = 0,
                    .flag = flag,
            };
        }

        while (true) {
            auto n = static_cast<size_t>(std::min(std::ceil(1.0 * data.size() / geoSize), 64.0));
            if (n == 0) {
                break;
            }
            for (size_t i = 0; i < n; ++i) {
                iovecArray[i] = {
                        .iov_base = data.data() + i * geoSize,
                        .iov_len = std::min(geoSize, data.size() - i * geoSize),
                };
            }

            ssize_t bytes = 0;
            auto num = mSocket.sendTo({ packetArray.data(), n });
            for (ssize_t i = 0; i < num; i ++) {
                bytes += packetArray[i].dataLen;
            }
            if (bytes <= 0) break;
            data = data.subspan(bytes);
        }
        return data;
    }

    void send_packet_or_blocked(std::span<uint8_t> data, size_t geoSize, uint8_t ecn) {
        auto rest = send_packet(data, geoSize, ecn);
        if (!rest.empty()) {
            // 进入这个分支说明发送失败了，udp socket 写缓冲区已满
            assert(!mTx.isBlocked && geoSize > 0);

            // 把来自栈上缓冲区的数据拷贝到 mTx.blocked 缓冲区，以防止 rest 指针失效
            mTx.blocked.assign(rest.begin(), rest.end());
            mTx.data = mTx.blocked;
            mTx.isBlocked = true;
            mTx.geoSize = geoSize;
            mTx.ecn = ecn;
            mSocket.start(UdpSocket::FLAG_READABLE | UdpSocket::FLAG_WRITABLE);
        }
    }

    void update_timer() {
        // CLOSING/DRAINING 期间不再依赖 ngtcp2_conn_get_expiry() 驱动定时器；
        // 按 RFC 9000 §10.2 等待 3×PTO（至少 500ms）后直接调用 onConnClose() 清理连接状态。
        // 定时器只 arm 一次，收到对端包时不会无限推后关闭时间。
        if (isClosed() || mConn == nullptr) {
            return;
        }
        if (ngtcp2_conn_in_closing_period(mConn) || ngtcp2_conn_in_draining_period(mConn)) {
            if (mClosingTimerArmed) {
                return;
            }
            mClosingTimerArmed = true;
            auto delay = std::max(3 * ngtcp2_conn_get_pto(mConn) / NGTCP2_MILLISECONDS, (uint64_t) 500);
            LOGD("next tick: %llu ms. (conn is in closing/draining)", delay);

            uv_timer_start(&mTimer, [](uv_timer_t *handle) {
                static_cast<Ngtcp2SocketChannel*>(handle->data)->onConnClose();
            }, delay, 0);
            return;
        }

        const auto expiry = ngtcp2_conn_get_expiry(mConn);
        if (expiry == UINT64_MAX) {
            LOGD("ngtcp2_conn_get_expiry() == UINT64_MAX, cancel timer");
            uv_timer_stop(&mTimer);
            return;
        }

        auto now = uv_hrtime();
        uint64_t diff = 1;
        if (expiry > now) {
            diff = (expiry - now + NGTCP2_MILLISECONDS - 1) / NGTCP2_MILLISECONDS;
            diff = std::max(diff, (uint64_t) 1);
        }
        // [1]. 至少 1ms，防止 expired 状态反复 uv_timer_start(..., 0, 0) 导致 libuv 自旋
        // 以及同一批包被重复 on_write / 发送多余 ACK。
        uv_timer_start(&mTimer, [](uv_timer_t *handle) {
            static_cast<Ngtcp2SocketChannel*>(handle->data)->onTimeout();
        }, diff, 0);
    }

    void onTimeout() {
        if (isClosed() || mConn == nullptr) {
            return;
        }
        mTimeoutCount += 1;
        auto ts = uv_hrtime();
        auto ret = ngtcp2_conn_handle_expiry(mConn, ts);
        drainDeferred();
        if (ret == 0) {
            // 一切正常，调用 on_write() 发包并重置下次超时时间
            on_write();
            return;
        }
        LOGD("failed! ngtcp2_conn_handle_expiry() = %d(%s)", ret, ngtcp2_strerror(ret));
        if (ret == NGTCP2_ERR_IDLE_CLOSE) {
            // ngtcp2 文档要求 idle close 静默丢弃，不发送 CONNECTION_CLOSE
            onConnClose();
            return;
        }
        // 其余错误（包括 HANDSHAKE_TIMEOUT）按文档发送 terminal packet
        ngtcp2_ccerr_set_liberr(&mCCError, ret, nullptr, 0);
        doClose();
    }

    void doOption(int key, void *value) override { /* superseded by setOption<K>() */ }

    template<Ngtcp2ChannelOption K>
    void applyOption(typename Ngtcp2OptionTrait<K>::type value) {
        if constexpr (K == Ngtcp2ChannelOption::SSL_CTX) {
            mSSLCtx = value;
        }
        if constexpr (K == Ngtcp2ChannelOption::ALPN) {
            setAlpn(value);
        }
        if constexpr (K == Ngtcp2ChannelOption::SEND_BUF_SIZE) {
            mSocket.setSendBufSize(value);
        }
        if constexpr (K == Ngtcp2ChannelOption::RECV_BUF_SIZE) {
            mSocket.setRecvBufSize(value);
        }
    }

    int setAlpn(std::string_view alpn) {
        if (alpn.size() > UINT8_MAX) {
            return -1;
        }
        mAlpn.clear();
        mAlpn.push_back(static_cast<uint8_t>(alpn.size()));
        mAlpn.insert(mAlpn.end(), alpn.begin(), alpn.end());
        return 0;
    }

    void doListen(int backlog) override {
        setResult(false, mListenPromise);
    }

    void doWrite(AnyPtr msg, PromisePtr<void> promise) override {
        if (UNLIKELY(!msg->is<StreamMsg>())) {
            LOGE("unknown message type '%s', expected '%s'", msg->type.name(), typeid(StreamMsg).name());
            setResult(false, promise);
            return;
        }
        if (mConn == nullptr || isClosing()) {
            setResult(false, promise);
            return;
        }
        auto *streamMsg = msg->as<StreamMsg>();
        switch (streamMsg->type) {
            case StreamMsgType::OPEN:
                doOpenStream(promise, !streamMsg->bidi);
                break;
            case StreamMsgType::READ:
                setResult(false, promise);
                break;
            case StreamMsgType::WRITE:
                doWriteStream(streamMsg->streamId, streamMsg->byteBuf, promise);
                break;
            case StreamMsgType::CLOSE:
                doCloseStream(streamMsg->streamId, promise);
                break;
            case StreamMsgType::RESET:
                doResetStream(streamMsg->streamId, streamMsg->errorCode, promise);
                break;
        }
    }
public:
    int64_t doOpenStream(PromisePtr<void> &promise, bool uni) {
        if (mConn == nullptr || isClosing()) {
            setResult(false, promise);
            return INT64_MAX;
        }
        int64_t streamId = -1;
        auto ret = uni ?
                ngtcp2_conn_open_uni_stream(mConn, &streamId, nullptr) :
                ngtcp2_conn_open_bidi_stream(mConn, &streamId, nullptr);
        if (ret != 0) {
            setResult(false, promise);
            return INT64_MAX;
        }
        on_stream_open(mConn, streamId, this);
        setResult(true, promise);
        scheduleWrite();
        return streamId;
    }

    void doWriteStream(int64_t streamId, ByteBuf &msg, PromisePtr<void> &promise) {
        auto stream = findStreamById(streamId);
        if (stream == nullptr) {
            setResult(false, promise);
            return;
        }
        if ((stream->flags & (Stream::FLAG_FIN | Stream::FLAG_FIN_SENT | Stream::FLAG_RESET)) != 0) {
            setResult(false, promise);
            return;
        }
        if (msg.readableBytes() <= 0) {
            setResult(true, promise);
            return;
        }
        auto &once = stream->pushPending();
        once.promise = promise;
        once.byteBuf = std::move(msg);
        once.size = once.byteBuf.readableBytes();
        once.sent = 0;
        once.acked = 0;

        if ((stream->flags & Stream::FLAG_BLOCKED) == 0 && !mSendQueue.contains(stream)) {
            mSendQueue.addLast(stream);
        }
    }

    void doCloseStream(int64_t streamId, PromisePtr<void> &promise) {
        auto stream = findStreamById(streamId);
        if (stream == nullptr) {
            setResult(false, promise);
            return;
        }
        if ((stream->flags & Stream::FLAG_RESET) != 0) {
            setResult(false, promise);
            return;
        }
        stream->flags |= Stream::FLAG_FIN;
        if ((stream->flags & Stream::FLAG_BLOCKED) == 0 &&
            !mSendQueue.contains(stream) &&
            (stream->hasPendingData() || stream->finNeeded())) {
            mSendQueue.addLast(stream);
        }
        scheduleWrite();
        setResult(true, promise);
    }

    void doResetStream(int64_t streamId, uint64_t errorCode, PromisePtr<void> &promise) {
        if (mConn == nullptr || isClosing()) {
            setResult(false, promise);
            return;
        }
        auto stream = findStreamById(streamId);
        if (stream == nullptr) {
            setResult(false, promise);
            return;
        }
        if ((stream->flags & Stream::FLAG_RESET) != 0) {
            setResult(true, promise);
            return;
        }
        auto ret = ngtcp2_conn_shutdown_stream(mConn, 0, streamId, errorCode);
        if (ret != 0) {
            setResult(false, promise);
            return;
        }
        if (stream->flags & Stream::FLAG_BLOCKED) {
            mBlockedQueue.remove(stream);
        } else if (mSendQueue.contains(stream)) {
            mSendQueue.remove(stream);
        }
        stream->flags |= Stream::FLAG_RESET;
        stream->flags &= ~Stream::FLAG_BLOCKED;
        failStreamPromises(*stream);
        scheduleWrite();
        setResult(true, promise);
    }

    void doFlush() override {
        // QUIC 以连接为发送和聚合单位：flush 表示把当前连接上所有 stream 的已排队数据
        // 尽快交给 ngtcp2 打包发送，小块数据由 write_pkt / write_aggregate_pkt 合并到同一个
        // QUIC packet / GSO 批次里，不提供单 stream 的 flush 语义。
        if (mConn == nullptr || isClosing()) {
            return;
        }
        scheduleWrite();
    }

    void doClose() override {
        if (isClosed()) {
            return;
        }
        // 尚未创建 ngtcp2_conn（未 connect 或 connect 初始化失败），直接走统一清理
        if (mConn == nullptr) {
            LOGD("ngtcp2.conn == nullptr, close channel directly");
            onConnClose();
            return;
        }
        // 已经在 closing/draining 状态时不重复构造 CLOSE 帧，只确保关闭定时器已启动
        if (ngtcp2_conn_in_closing_period(mConn) || ngtcp2_conn_in_draining_period(mConn)) {
            if (mLifecycle != Lifecycle::Closing) {
                setLifecycle(Lifecycle::Closing);
            }
            update_timer();
            return;
        }
        if (mLifecycle != Lifecycle::Closing) {
            setLifecycle(Lifecycle::Closing);
        }
        // 关闭期间不会再发送这些尚未完成的写入
        failAllStreamPromises();
        if (mTx.isBlocked) {
            mTx.isBlocked = false;
            mTx.ecn = 0;
            mTx.data = {};
            mTx.blocked.clear();
            mSocket.start(UdpSocket::FLAG_READABLE);
        }
        write_close_frame();
        update_timer();
        drainDeferred();
    }

    void onConnClose() {
        if (isClosed()) {
            return;
        }
        const bool wasRegistered = isRegistered();
        setLifecycle(Lifecycle::Closed);
        mClosingTimerArmed = false;
        LOGD("onConnClose !");

        failAllStreamPromises();
        mPendingEvents.clear();

        if (mConn) {
            ngtcp2_conn_info info {};
            ngtcp2_conn_get_conn_info(mConn, &info);

            LOGI(
                    "\n# Connection Statistics (see ngtcp2_conn_info for details) \n"
                    "latest_rtt=%llums\n"
                    "min_rtt=%llums\n"
                    "smoothed_rtt=%llums\n"
                    "rttvar=%llums\n"
                    "cwnd=%llu\n"
                    "ssthresh=%llu\n"
                    "bytes_in_flight=%llu\n"
                    "pkt_sent=%llu\n"
                    "bytes_sent=%llu\n"
                    "pkt_recv=%llu\n"
                    "bytes_recv=%llu\n"
                    "pkt_lost=%llu\n"
                    "bytes_lost=%llu\n"
                    "ping_recv=%llu\n"
                    "pkt_discarded=%llu\n"
                    "timeout_count=%llu\n"
                    "write_count=%llu\n",
                    info.latest_rtt / NGTCP2_MILLISECONDS,
                    info.min_rtt / NGTCP2_MILLISECONDS,
                    info.smoothed_rtt / NGTCP2_MILLISECONDS,
                    info.rttvar / NGTCP2_MILLISECONDS,
                    info.cwnd, info.ssthresh, info.bytes_in_flight,
                    info.pkt_sent, info.bytes_sent,
                    info.pkt_recv, info.bytes_recv,
                    info.pkt_lost, info.bytes_lost,
                    info.ping_recv, info.pkt_discarded,
                    (unsigned long long) mTimeoutCount,
                    (unsigned long long) mWriteCount
            );

            ngtcp2_conn_del(mConn);
            mConn = nullptr;
        }
        mSocket.close();

        while (!mSendQueue.empty()) {
            mSendQueue.removeFirst();
        }
        while (!mBlockedQueue.empty()) {
            mBlockedQueue.removeFirst();
        }
        mStreamMap.clear();

        if (wasRegistered) {
            // 关闭定时器
            std::array<uv_timer_t*, 2> handles = { &mTimer, &mScheduleWriteTimer };
            mUvCloser(handles.size());
            mUvCloser.doWhenZero([this]() { mSelf.reset(); });
            for (const auto it : handles) {
                uv_timer_stop(it);
                uv_close(reinterpret_cast<uv_handle_t*>(it), [](uv_handle_t *handle) {
                    static_cast<Ngtcp2SocketChannel*>(handle->data)->mUvCloser(-1);
                });
            }

            // 关闭整条流水线：先通知 channelInactive，再移除所有 handler
            if (mPipeline.isActive()) {
                mPipeline.fireChannelInactive();
            }
            mPipeline.removeAllHandlers();
        } else if (mExecutor != nullptr) {
            // 还没完成 doRegister 就被关闭：把 registerIn 持有的自引用延后释放
            mExecutor->post([self = std::move(mSelf)]() mutable { self.reset(); });
        }

        // 未完成的写请求已由 failAllStreamPromises() 结算为失败，这里结算 connect/close future
        if (mConnectPromise != nullptr && !mConnectPromise->retain().isDone()) {
            setResult(false, mConnectPromise);
        }
        if (mCloseFuture != nullptr && !mCloseFuture->retain().isDone()) {
            setResult(true, mCloseFuture);
        }
    }

public:
    Ngtcp2SocketChannel() = default;
    NO_COPY(Ngtcp2SocketChannel)

    template<Ngtcp2ChannelOption K>
    void setOption(typename Ngtcp2OptionTrait<K>::type value) {
        if (mExecutor->inEventLoop()) {
            applyOption<K>(std::move(value));
            return;
        }
        mExecutor->post([_self = mSelf, v = std::move(value)]() mutable {
            auto self = static_cast<Ngtcp2SocketChannel*>(_self.get()); // NOLINT(*-pro-type-static-cast-downcast)
            self->template applyOption<K>(std::move(v));
        });
    }

    SSL *getSSL() { return mSSL.get(); }
    const SSL *getSSL() const { return mSSL.get(); }


};

}

#endif