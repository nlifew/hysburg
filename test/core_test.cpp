#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "Log.hpp"
#include "Util.hpp"
#include "TestSupport.hpp"
#include "channel/ByteBuf.hpp"
#include "channel/EventLoop.hpp"
#include "channel/Future.hpp"
#include "http/HttpObjectDecoder.hpp"
#include "channel/UVSocketChannel.hpp"
#include "util/LinkedList.hpp"

using namespace hysburg;

namespace {

bool waitUntil(const std::function<bool()> &pred, int timeoutMs = 2000) {
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(timeoutMs);
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return pred();
}

struct ListNode {
    int value = 0;
    ListNode *mPrev = nullptr;
    ListNode *mNext = nullptr;
};

} // namespace

TEST_CASE(FutureListenerDeferredAndOrdered) {
    auto loop = Thread().eventLoop();
    auto promise = makePromise<void>(loop);
    auto future = promise->future();

    std::atomic<int> calls{0};
    std::atomic<int> first{0};
    std::atomic<int> second{0};
    future->addListener([&](Future<void> &) { first = ++calls; });
    future->addListener([&](Future<void> &) { second = ++calls; });

    std::atomic<bool> notRunInline{false};
    loop->post([&]() {
        promise->setSuccess();
        notRunInline = (calls.load() == 0);
    });

    REQUIRE(waitUntil([&]() { return calls.load() == 2; }));
    REQUIRE(notRunInline.load());
    REQUIRE(first.load() == 1);
    REQUIRE(second.load() == 2);
}

TEST_CASE(FutureAddListenerOnDoneIsDeferred) {
    auto loop = Thread().eventLoop();
    auto promise = makePromise<void>(loop);
    auto future = promise->future();
    promise->setSuccess();

    std::atomic<bool> called{false};
    std::atomic<bool> calledInline{false};
    loop->post([&]() {
        future->addListener([&](Future<void> &) { called = true; });
        calledInline = called.load();
    });

    REQUIRE(waitUntil([&]() { return called.load(); }));
    REQUIRE(!calledInline.load());
}

TEST_CASE(FutureAwaitAndCancel) {
    auto loop = Thread().eventLoop();

    auto promise = makePromise<void>(loop);
    auto future = promise->future();
    loop->post([&]() { promise->setSuccess(); });
    future->await();
    REQUIRE(future->isSuccess());

    FuturePtr<void> canceled;
    {
        auto p = makePromise<void>(loop);
        canceled = p->future();
    }
    REQUIRE(canceled->isCanceled());
    REQUIRE(canceled->isDone());
}

TEST_CASE(FutureListenerRunsOnCanceled) {
    auto loop = Thread().eventLoop();
    FuturePtr<void> future;
    {
        auto p = makePromise<void>(loop);
        future = p->future();
    }
    // p 析构后 Future 已经是 CANCELED；再注册 listener 也应被延迟投递
    std::atomic<bool> called{false};
    std::atomic<bool> inlineCalled{false};
    loop->post([&]() {
        future->addListener([&](Future<void> &f) { called = f.isCanceled(); });
        inlineCalled = called.load();
    });
    REQUIRE(waitUntil([&]() { return called.load(); }));
    REQUIRE(!inlineCalled.load());
}

TEST_CASE(EventLoopPostOrderAndThreadCheck) {
    auto loop = Thread().eventLoop();
    std::mutex mu;
    std::vector<int> values;
    std::atomic<bool> inLoopTrue{false};

    loop->post([&]() {
        inLoopTrue = loop->inEventLoop();
        std::lock_guard lock(mu);
        values.push_back(1);
    });
    loop->post([&]() {
        std::lock_guard lock(mu);
        values.push_back(2);
    });

    REQUIRE(waitUntil([&]() {
        std::lock_guard lock(mu);
        return values.size() == 2;
    }));
    REQUIRE(inLoopTrue.load());
    REQUIRE(!loop->inEventLoop());
    REQUIRE(values[0] == 1);
    REQUIRE(values[1] == 2);
}

TEST_CASE(ByteBufBasic) {
    ByteBuf buf;
    buf.writeBytes("hello", 5);
    buf.writeInt(0x01020304);
    REQUIRE(buf.readableBytes() == 9);
    char out[5];
    REQUIRE(buf.readBytes(out, 5) == 5);
    REQUIRE(std::memcmp(out, "hello", 5) == 0);
    REQUIRE(buf.readInt() == 0x01020304);
    REQUIRE(buf.readableBytes() == 0);

    buf.writeBytes("abc");
    buf.discardReadBytes();
    REQUIRE(buf.readableBytes() == 3);
    REQUIRE(std::memcmp(buf.readData(), "abc", 3) == 0);
}

TEST_CASE(LinkedListBasic) {
    ListNode a{1}, b{2}, c{3};
    LinkedList<ListNode> list;
    REQUIRE(list.empty());
    list.addLast(&a);
    list.addFirst(&b);
    list.addLast(&c);
    REQUIRE(!list.empty());
    REQUIRE(list.first() == &b);
    REQUIRE(list.last() == &c);
    REQUIRE(list.contains(&a));
    REQUIRE(list.remove(&a) == &a);
    REQUIRE(!list.contains(&a));
    REQUIRE(list.removeFirst() == &b);
    REQUIRE(list.removeFirst() == &c);
    REQUIRE(list.empty());
}

TEST_CASE(HttpRequestDecoderBasic) {
    UVSocketChannel channel;
    ChannelHandlerContext ctx(&channel);
    HttpRequestDecoder decoder;

    ByteBuf in;
    in.writeBytes("POST /submit HTTP/1.1\r\n"
                  "Host: example.com\r\n"
                  "Content-Length: 5\r\n"
                  "\r\n"
                  "12345");
    std::vector<AnyPtr> out;
    for (int i = 0; i < 4 && in.readableBytes() > 0; ++i) {
        decoder.decode(ctx, in, out);
    }
    REQUIRE(out.size() == 2);
    auto *req = out[0]->is<HttpRequest>();
    REQUIRE(req != nullptr);
    REQUIRE(req->method() == "POST");
    REQUIRE(req->path() == "/submit");
    REQUIRE(req->header("host") == "example.com");
    auto *body = out[1]->is<HttpBody>();
    REQUIRE(body != nullptr);
    REQUIRE(body->payload() == "12345");
    REQUIRE(body->last());
}

TEST_MAIN()
