
#ifndef HYSBURG_FUTURE_HPP
#define HYSBURG_FUTURE_HPP

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

#include "EventLoop.hpp"

namespace hysburg {


template <typename T>
class Future;
template <typename T>
using FuturePtr = std::shared_ptr<Future<T>>;

template <typename T>
class Promise;
template <typename T>
using PromisePtr = std::shared_ptr<Promise<T>>;

template <typename T>
PromisePtr<T> makePromise(EventLoopPtr loop) {
    return std::make_shared<Promise<T>>(std::move(loop));
}

template <typename T>
class Future: public std::enable_shared_from_this<Future<T>> {
    enum class ListenerState : uint8_t {
        PENDING,
        RUNNING,
        CANCELED,
    };

    using Callback = std::function<void(Future<T>&)>;

    struct Listener {
        const int id;
        std::atomic<ListenerState> state { ListenerState::PENDING };
        Callback cb;

        Listener(int listenerId, Callback &&callback)
            : id(listenerId), cb(std::move(callback)) {
        }

        Listener(const Listener &) = delete;
        Listener &operator=(const Listener &) = delete;

        // mListeners 只在 mMutex 保护下扩容；mDispatchListeners 在派发期间不扩容。
        Listener(Listener &&other) noexcept
            : id(other.id),
              state(other.state.load(std::memory_order_relaxed)),
              cb(std::move(other.cb)) {
        }
        Listener &operator=(Listener &&) = delete;

        // CAS 只仲裁派发和取消；回调对象的发布由 mMutex 完成。
        bool tryClaim(ListenerState target) {
            auto expected = ListenerState::PENDING;
            return state.compare_exchange_strong(expected, target, std::memory_order_relaxed);
        }
    };

    enum State {
        INIT,
        SUCCESS,
        FAILURE,
        CANCELED,
    };

    std::atomic<State> mState { State::INIT };
    EventLoopPtr mExecutor;

    std::mutex mMutex;
    std::condition_variable mCond;
    int mListenerId = 1;
    std::vector<Listener> mListeners;
    std::vector<Listener> mDispatchListeners;
    bool mIsListenersScheduled = false;

    using ValueType = std::conditional_t<std::is_void_v<T>, std::monostate, T>;
    ValueType mValue {};

    // std::function 移动后源对象不保证为空（libc++ 可能复制小闭包）。
    // 扩容或取消时让调用方在解锁后回收旧缓冲区，不在锁内销毁旧闭包。
    void rebuildPendingLocked(std::vector<Listener> &retired, std::size_t capacity, int skipId = 0) {
        retired.reserve(capacity);
        for (auto &listener : mListeners) {
            if (listener.id != skipId) {
                retired.emplace_back(std::move(listener));
            }
        }
        retired.swap(mListeners);
    }

    void scheduleListenersLocked() {
        if (mListeners.empty() || mIsListenersScheduled) {
            return;
        }
        mIsListenersScheduled = true; // 在下一次 swap 之前注册的 listener 共用一次 post。

        // listener 总是在 Future 所属 EventLoop 线程上执行。
        // 即使当前已经是 EventLoop 线程，也统一 post 到下一轮再执行：
        // 1. setResult()/addListener() 不会同步重入调用方代码，
        //    方便在 ngtcp2 等禁止重入的第三方回调里安全地结算 Promise；
        // 2. 同步完成、跨线程完成、对已完成 Future 后注册 listener 三种路径
        //    的执行时机保持一致，listener 按注册顺序在事件循环的后续 turn 执行。
        mExecutor->post([
                self = Future<T>::shared_from_this()
        ]() {
            self->notifyListeners();
        });
    }

    void notifyListeners() {
        {
            std::unique_lock lock(mMutex);
            mDispatchListeners.swap(mListeners);
            mIsListenersScheduled = false;
        }
        if (mDispatchListeners.empty()) {
            return;
        }

        std::unique_ptr<Future<T>, void(*)(Future<T>*)> guard(
            this, [](Future<T> *self) {
                // 先从可查找的批次中移除，再在锁外析构闭包，允许析构函数重入。
                std::vector<Listener> retired;
                std::unique_lock lock(self->mMutex);
                retired.swap(self->mDispatchListeners);
            }
        );

        for (auto &listener : mDispatchListeners) {
            if (!listener.tryClaim(ListenerState::RUNNING)) {
                continue;
            }
            if (listener.cb) {
                listener.cb(*this);
            }
        }
    }

    bool trySetResult(State result, ValueType value) {
        // 快速返回，这是一个“写入前”的检查，不是“读取后”的消费
        if (mState.load(std::memory_order_relaxed) != State::INIT) {
            return false;
        }
        std::unique_lock lockGuard(mMutex);
        // double check
        if (mState.load(std::memory_order_relaxed) != State::INIT) {
            return false;
        }
        // 先设置 mValue，再使用 release 语义发布
        mValue = std::move(value);
        mState.store(result, std::memory_order_release);
        mCond.notify_all();
        scheduleListenersLocked();
        return true;
    }

    void setResult(State result, ValueType value) {
        if (!trySetResult(result, std::move(value))) {
            PLOGE("another value !");
        }
    }
    friend class Promise<T>;
public:
    explicit Future(EventLoopPtr eventLoop): mExecutor(std::move(eventLoop)) {
    }

    NO_COPY(Future)

    ~Future() = default; /* {
        std::unique_lock lockGuard(mMutex);
        CHECK(mListeners.empty(), "active listeners !")
    } */

    [[nodiscard]]
    bool isSuccess() const { return mState.load(std::memory_order_acquire) == State::SUCCESS; }

    [[nodiscard]]
    bool isFailure() const { return mState.load(std::memory_order_acquire) == State::FAILURE; }

    [[nodiscard]]
    bool isCanceled() const { return mState.load(std::memory_order_acquire) == State::CANCELED; }

    [[nodiscard]]
    bool isDone() const { return mState.load(std::memory_order_acquire) != State::INIT; }

    void await() {
        std::unique_lock lockGuard(mMutex);
        while (!isDone()) {
            mCond.wait(lockGuard);
        }
    }

    void sync() {
        await();
        CHECK(isSuccess(), "not success !")
    }

    template<typename E = T>
    std::enable_if_t<!std::is_void_v<E>, E> &get() {
        CHECK(isSuccess(), "no value available")
        return mValue;
    }

    int addListener(Callback cb) {
        std::vector<Listener> retired;
        std::unique_lock lockGuard(mMutex);
        CHECK(mListenerId < std::numeric_limits<int>::max(), "listener id exhausted")
        if (!mListeners.empty() && mListeners.size() == mListeners.capacity()) {
            rebuildPendingLocked(retired, mListeners.size() * 2);
        }
        const auto id = mListenerId++;
        mListeners.emplace_back(id, std::move(cb));
        if (isDone()) {
            scheduleListenersLocked();
        }
        return id;
    }

    /**
     * 任意线程均可取消。返回 true 表示本次取消成功，回调保证不会执行。
     * false 表示派发已取得执行权、已执行、已取消或 id 无效；不等待回调结束。
     * 等待队列中的闭包在解锁后释放；已进入派发批次的闭包由 EventLoop 在批末释放。
     */
    [[nodiscard]]
    bool removeListener(int id) {
        if (id <= 0) {
            return false;
        }

        std::vector<Listener> retired;
        std::unique_lock lockGuard(mMutex);
        // 尚未派发时 mMutex 已互斥；目标闭包留在旧缓冲区，其他回调保持顺序。
        for (const auto &listener : mListeners) {
            if (listener.id == id) {
                rebuildPendingLocked(retired, mListeners.size() - 1, id);
                return true;
            }
        }
        // EventLoop 正在锁外遍历该批次，不能摘除节点或触碰闭包。
        for (auto &listener : mDispatchListeners) {
            if (listener.id == id) {
                return listener.tryClaim(ListenerState::CANCELED);
            }
        }
        return false;
    }
};


template <typename T>
class Promise {
    FuturePtr<T> mFuture;
public:
    explicit Promise(EventLoopPtr eventLoop) {
        mFuture = std::make_shared<Future<T>>(std::move(eventLoop));
    }
    NO_COPY(Promise)

    ~Promise() {
        mFuture->trySetResult(Future<T>::CANCELED, typename Future<T>::ValueType());
    }

    template<typename ...Args>
    void setSuccess(Args&&... args) {
        typename Future<T>::ValueType value(std::forward<Args>(args)...);
        mFuture->setResult(Future<T>::SUCCESS, std::move(value));
    }

    void setFailure() {
        mFuture->setResult(Future<T>::FAILURE, typename Future<T>::ValueType());
    }

    void setCanceled() {
        mFuture->setResult(Future<T>::CANCELED, typename Future<T>::ValueType());
    }

    Future<T> &retain() { return *mFuture; }
    FuturePtr<T> future() { return mFuture; }
};


}

#endif
