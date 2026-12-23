#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <future>
#include <memory>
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

TEST_CASE(FutureRemoveNextListenerInBatch) {
    auto promise = makePromise<void>(Thread().eventLoop());
    auto future = promise->future();
    auto done = std::make_shared<std::promise<std::string>>();
    std::string order;
    int next = 0;
    future->addListener([&](Future<void> &f) {
        order += f.removeListener(next) ? 'A' : '!';
        if (f.removeListener(next)) {
            order += '!';
        }
        f.addListener([&order, done](auto &) { done->set_value(order + 'D'); });
    });
    next = future->addListener([&](auto &) { order += 'B'; });
    future->addListener([&](auto &) { order += 'C'; });
    promise->setSuccess();
    REQUIRE(done->get_future().get() == "ACD");
}

TEST_CASE(FutureRemoveDuringDispatchFromAnotherThread) {
    auto loop = Thread().eventLoop();
    for (int i = 0; i < 100; ++i) {
        auto promise = makePromise<void>(loop);
        auto future = promise->future();
        std::promise<void> entered, resume;
        auto done = std::make_shared<std::promise<void>>();
        int canceledCalls = 0, racingCalls = 0;
        auto running = future->addListener([&](auto &) {
            entered.set_value();
            resume.get_future().wait();
        });
        auto pending = future->addListener([&](auto &) { ++canceledCalls; });
        auto racing = future->addListener([&](auto &) { ++racingCalls; });
        future->addListener([done](auto &) { done->set_value(); });
        promise->setSuccess();

        // 首个回调已进入，整个批次都已出队。放行后再与第三个回调竞争。
        entered.get_future().wait();
        bool removedRunning = future->removeListener(running);
        bool removedPending = future->removeListener(pending);
        resume.set_value();
        bool removedRacing = future->removeListener(racing);
        done->get_future().wait();
        REQUIRE(!removedRunning);
        REQUIRE(removedPending && canceledCalls == 0);
        REQUIRE(racingCalls == (removedRacing ? 0 : 1));
        REQUIRE(!future->removeListener(racing));
    }
}

TEST_CASE(FutureRemoveMiddleListenerBeforeCompletion) {
    auto promise = makePromise<void>(Thread().eventLoop());
    auto future = promise->future();
    auto order = std::make_shared<std::string>();
    auto token = std::make_shared<int>(0);
    std::weak_ptr<int> weak = token;
    future->addListener([order](auto &) { *order += 'A'; });
    const int middle = future->addListener([token = std::move(token)](auto &) { ++*token; });
    future->addListener([order](auto &) { *order += 'C'; });

    REQUIRE(!weak.expired());
    REQUIRE(future->removeListener(middle));
    REQUIRE(weak.expired());
    future->addListener([order](auto &) { *order += 'D'; });
    REQUIRE(!future->removeListener(middle));

    auto done = std::make_shared<std::promise<std::string>>();
    future->addListener([order, done](auto &) { done->set_value(*order); });
    promise->setSuccess();
    REQUIRE(done->get_future().get() == "ACD");
}

TEST_CASE(FutureRemoveReleasesCaptureOutsideLock) {
    auto promise = makePromise<void>(Thread().eventLoop());
    auto future = promise->future();
    auto reentered = std::make_shared<bool>(false);
    auto other = future->addListener([](auto &) {});
    auto capture = std::shared_ptr<void>(nullptr, [weak = std::weak_ptr(future), reentered, other](void *) {
        if (auto f = weak.lock()) {
            *reentered = f->removeListener(other);
        }
    });
    auto id = future->addListener([capture = std::move(capture)](auto &) {});
    REQUIRE(future->removeListener(id));
    REQUIRE(*reentered);
    REQUIRE(!future->removeListener(id));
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
