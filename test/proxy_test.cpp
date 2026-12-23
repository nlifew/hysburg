
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <utility>
#include <vector>

#include "Log.hpp"
#include "Util.hpp"
#include "channel/Any.hpp"
#include "channel/Channel.hpp"
#include "channel/ChannelHandler.hpp"
#include "channel/EventLoop.hpp"
#include "channel/Future.hpp"
#include "channel/Socks5.hpp"
#include "channel/UVSocketChannel.hpp"


using namespace hysburg;

class Args {
    std::map<std::string, std::string> mArgs;

public:
    Args() = default;
    NO_COPY(Args)

    int initWith(int argc, const char *argv[]) {
        for (auto i = 1; i < argc; i ++) {
            auto tmp = std::string_view(argv[i]);
            if (!tmp.starts_with("--")) {
                fprintf(stderr, "invalid args oprion: '%s'\n", argv[i]);
                return -1;
            }
            auto idx = tmp.find('=');
            std::string_view name;
            std::string_view value;

            if (idx == tmp.npos) {
                name = tmp.substr(2);
            } else {
                name = tmp.substr(2, idx - 2);
                value = tmp.substr(idx + 1);
            }
            mArgs.emplace(name, value);
        }
        return 0;
    }

    std::string_view get(std::string_view name) const {
        const auto it = mArgs.find(std::string(name));
        static std::string empty;
        return it == mArgs.end() ? empty : it->second;
    }

    bool has(std::string_view name) const {
        return mArgs.contains(std::string(name));
    }

    int getInt(std::string_view name, int defValue) const {
        auto str = std::string(get(name));
        if (str.empty()) {
            return defValue;
        }
        errno = 0;
        char *pEnd = nullptr;
        auto ret = std::strtol(str.c_str(), &pEnd, 10);
        if (errno || *pEnd != '\0') {
            return defValue;
        }
        return static_cast<int>(ret);
    }
};

struct Socks5InitRequestHandler: SimpleInboundChannelHandler<Socks5InitialRequest> {
    void channelRead0(ChannelHandlerContext &ctx, Socks5InitialRequest &msg) override {
        if (!msg.success) {
            ctx.close();
            return;
        }
        auto any = makeAny<Socks5InitialResponse>();
        ctx.writeAndFlush(std::move(any));
    }
};

struct Socks5CommandRequestHandler: SimpleInboundChannelHandler<Socks5CommandRequest> {
    void channelRead0(ChannelHandlerContext &ctx, Socks5CommandRequest &msg) override {
        if (!msg.success) {
            ctx.close();
            return;
        }
        AnyPtr any;
        auto resp = makeAnyIn<Socks5CommandResponse>(any);
        if (msg.cmd == Socks5Command::CONNECT) {
            ctx.fireUserEvent(makeAny<Socks5CommandRequest>(msg));
        } else {
            resp->reply = Socks5Reply::COMMAND_NOT_SUPPORTED;
        }
        ctx.writeAndFlush(std::move(any)); // [1]
        // [1]. 这里其实破坏了 Socks5 的语义。对于 CONNECT，
        // 我们在实际链接之前就已经回复了 'ok'，这不是很重要
    }
};

class BridgeHandler: public ChannelInboundHandler {

    ChannelHandlerContext *mOther = nullptr;
    ChannelHandlerContext *mThis = nullptr;
    std::vector<AnyPtr> mTmpQueue;

public:
    explicit BridgeHandler() = default;

    void channelActive(ChannelHandlerContext &ctx) override {
        mThis = &ctx;
        if (!mTmpQueue.empty()) {
            for (auto &it : mTmpQueue) {
                ctx.write(std::move(it), nullptr);
            }
            ctx.flush();
            mTmpQueue.clear();
        }
        ctx.fireChannelActive();
    }

    void channelRead(ChannelHandlerContext &ctx, AnyPtr msg) override {
        if (mOther) {
            mOther->writeAndFlush(std::move(msg));
        }
    }

    void channelInactive(ChannelHandlerContext &ctx) override {
        mThis = nullptr;
        if (mOther) {
            mOther->close();
        }
        ctx.fireChannelInactive();
    }

    void attach(ChannelHandlerContext &ctx) {
        assert(mOther == nullptr);
        mOther = &ctx;
    }

    void detach(ChannelHandlerContext &ctx) {
        assert(mOther == &ctx);
        mOther = nullptr;
        if (mThis) {
            mThis->close();
        }
    }

    void send(ChannelHandlerContext &ctx, AnyPtr msg) {
        assert(mOther == &ctx);
        if (mThis) {
            mThis->writeAndFlush(std::move(msg));
        } else {
            mTmpQueue.emplace_back(std::move(msg));
        }
    }
};

struct ConnectHandler: ChannelInboundHandler {

    ChannelPtr mOtherChannel;
    int64_t mConnectListenerId = -1;
    std::shared_ptr<BridgeHandler> mBridgeHandler;

    void channelRead(ChannelHandlerContext &ctx, AnyPtr msg) override {
        if (mBridgeHandler) {
            mBridgeHandler->send(ctx, std::move(msg));
        }
    }

    void userEventTriggered(ChannelHandlerContext &ctx, AnyPtr msg) override {
        if (auto socks = msg->is<Socks5CommandRequest>()) {
            connectToServer(ctx, *socks);
        }
        ctx.fireUserEvent(std::move(msg));
    }

    void connectToServer(ChannelHandlerContext &ctx, Socks5CommandRequest &socks5) {
        LOGI("connect to '%s': start", socks5.toString().c_str());

        mBridgeHandler = std::make_shared<BridgeHandler>();
        mBridgeHandler->attach(ctx);

        {
            Bootstrap<UVSocketChannel> b;
            mOtherChannel = b.eventLoop(ctx.channel().executor())
                .handler(mBridgeHandler)
                .channel();
            
            if (socks5.type == Socks5AddressType::IPV4) {
                SocketAddress remote {};
                remote.in.sin_family = AF_INET;
                memcpy(&remote.in.sin_addr, socks5.ipv4, 4);
                remote.in.sin_port = htons(socks5.port);
                b.connect(remote);
            }
            if (socks5.type == Socks5AddressType::IPV6) {
                SocketAddress remote {};
                remote.in6.sin6_family = AF_INET6;
                memcpy(&remote.in6.sin6_addr, socks5.ipv6, 16);
                remote.in6.sin6_port = htons(socks5.port);
                b.connect(remote);
            }
            if (socks5.type == Socks5AddressType::DOMAIN_NAME) {
                b.connect(socks5.domain, socks5.port);
            }
        }
        if (mOtherChannel == nullptr) {
            ctx.close();
            return;
        }
        mConnectListenerId = mOtherChannel->connectFuture()->addListener([this, &ctx, socks5](Future<void> &future) {
            onConnectResult(ctx, future, socks5);
        });
    }

    void onConnectResult(ChannelHandlerContext &ctx, Future<void> &future, const Socks5CommandRequest &socks5) {
        LOGI("connect to '%s': %s", socks5.toString().c_str(), future.isSuccess() ? "ok" : "fail");

        if (!future.isSuccess()) {
            ctx.close();
            mOtherChannel->pipeline().close();
        }

        mConnectListenerId = -1;
        mOtherChannel = nullptr;
    }

    void channelInactive(ChannelHandlerContext &ctx) override {
        ctx.fireChannelInactive();

        if (auto otherChannel = std::move(mOtherChannel)) {
            // 说明 connect 结果还没回调，尝试取消
            bool removed = otherChannel->connectFuture()->removeListener(mConnectListenerId);
            // 理论上不可能出现这个 case，因为 ConnectHandler 和 BridgeHandler 跑在同一个
            // EventLoop实例上，执行到 channelInactive() 时必然没有走到 Future.Callback，
            // 所以 removeListener() 是肯定会成功的，不会有竞态
            CHECK(removed, "removeListener failed ?!")

            mConnectListenerId = -1;
            // 真正close这个channel
            otherChannel->pipeline().close();
        }
        if (mBridgeHandler) {
            mBridgeHandler->detach(ctx);
            mBridgeHandler = nullptr;
        }
    }
};

static int clientMain(const Args &args) {
    auto localAddr = args.get("local-addr");
    auto localPort = args.getInt("local-port", -1);

    CHECK(!localAddr.empty(), "no --local-addr option");
    CHECK(localPort >= 0 && localPort <= 65535, "invalid --local-port option");

    auto loop = std::make_shared<EventLoop>();

    ServerBootstrap<UVServerSocketChannel> b;
    b.eventLoop(loop)
        .childHandler<ChannelInitializer>([](Channel &ch) {
            ch.pipeline()
                .emplaceLast<Socks5MsgEncoder>("Socks5Encoder")
                .emplaceLast<Socks5InitRequestDecoder>("Socks5InitRequestDecoder")
                .emplaceLast<Socks5InitRequestHandler>("Socks5InitRequestHandler")
                .emplaceLast<Socks5CommandRequestDecoder>("Socks5CommandRequestDecoder")
                .emplaceLast<Socks5CommandRequestHandler>("Socks5CommandRequestHandler")
                .emplaceLast<ConnectHandler>("ConnectHandler");
            ;
        })
        .bind(localAddr, localPort);

    b.listen(16);
    loop->loop();
    return 0;
}

static int serverMain(const Args &args) {
    (void) args;
    return 0;
}

int main(int argc, const char *argv[]) {
    const char *fakeArgs[] = {
        "a.out",
        "--client",
        "--local-addr=127.0.0.1",
        "--local-port=8001",
        nullptr,
    };
    argc = sizeof(fakeArgs) / sizeof(fakeArgs[0]) - 1;
    argv = fakeArgs;

    Args args;
    if (auto ret = args.initWith(argc, argv); ret != 0) {
        return ret;
    }
    auto isClient = args.has("client");
    auto isServer = args.has("server");
    if (isClient && isServer) {
        fprintf(stderr, "conflict options: --client, --server\n");
        return 1;
    }
    if (!isClient && !isServer) {
        fprintf(stderr, "missing options: --client, or --server\n");
        return 1;
    }
    return isClient ? clientMain(args) : serverMain(args);
}
