# CLAUDE.md

本文件为 Claude Code (claude.ai/code) 在本仓库中工作时提供指引。

## 构建命令

```bash
# 配置（Debug 模式）
cmake -B cmake-build-debug -DCMAKE_BUILD_TYPE=Debug

# 构建所有目标
cmake --build cmake-build-debug

# 构建指定目标
cmake --build cmake-build-debug --target hysburg
cmake --build cmake-build-debug --target http_test
cmake --build cmake-build-debug --target udp_test
# 其他测试目标：tls_test、socks5_test、mitm_test

# 运行测试可执行文件
./cmake-build-debug/test/http_test
./cmake-build-debug/test/udp_test
```

第三方依赖（llhttp 9.3、libuv 1.51、BoringSSL 0.20251124、ngtcp2 1.22.1）在首次 cmake 配置时通过 `FetchContent` 自动下载，需要联网。

编译选项严格：`-Wall -Wextra -Werror -fno-exceptions`，**全项目禁用异常**。

## 架构概览

**hysburg** 是一个仿照 Netty 设计的 C++20 异步网络库，核心抽象是 Channel 流水线（Pipeline）。

### Channel / Pipeline / Handler

所有 I/O 对象都是 `Channel`（`channel/Channel.hpp`）。每个 Channel 拥有一个 `ChannelPipeline`，它是一条由 `ChannelHandlerContext` 节点构成的双向链表，每个节点包装一个 `ChannelHandler`。

- **入站事件**（数据到达）从头节点流向尾节点：`channelActive`、`channelRead`、`userEventTriggered`、`channelInactive`。
- **出站操作**（数据发出）从尾节点流向头节点：`write`、`flush`、`close`。
- Handler 通过 `FLAG_INBOUNDS`、`FLAG_OUTBOUNDS` 或两者兼有（`ChannelDuplexHandler`）声明其方向。
- Handler 通过在 context 上调用 `ctx.fireChannelRead(...)`（入站）或 `ctx.write(...)`（出站）来向下传递事件。

`Bootstrap<T>` 和 `ServerBootstrap<T>` 是创建客户端/服务端 Channel 的入口。

### EventLoop / 线程模型

`EventLoop` 封装了一个 `uv_loop_t`（libuv）。**所有 Channel 操作必须在该 Channel 所属的 EventLoop 线程中执行。** 跨线程任务通过 `eventLoop->post(lambda)` 提交。所有涉及 Pipeline 状态的方法均通过 `CHECK` 宏断言 `executor->inEventLoop()`。

`EventLoopGroup` 管理一组 `EventLoop` 实例，以轮询方式分配 Channel。`UVServerSocketChannel` 为每个新连接从 Group 中选取一个 EventLoop。

### 消息传递：`AnyPtr`

Handler 间的消息以 `AnyPtr`（即 `unique_ptr<Any>`，定义于 `channel/Any.hpp`）形式传递，实现类型擦除。每个 `Any` 内联存储了值的 `type_info` 和值本身，无额外堆分配。

```cpp
// 创建
AnyPtr msg = makeAny<ByteBuf>();
AnyPtr msg2; auto *p = makeAnyIn<HttpRequest>(msg2);

// 检查与访问
if (auto *buf = msg->is<ByteBuf>()) { /* buf 非空则类型匹配 */ }
auto *req = msg->as<HttpRequest>(); // 不检查类型的强制转换
```

### ByteBuf

`ByteBuf`（`channel/ByteBuf.hpp`）是一个可自动扩容的字节缓冲区，具有独立的 `readIndex` 和 `writeIndex`。整数以大端序读写。`cumulate()` 高效追加另一个 ByteBuf（若接收方为空则直接 swap）。

### Future / Promise

`Future<T>` / `Promise<T>`（`channel/Future.hpp`）表示异步结果。通过 `future->addListener(cb)` 注册的监听器**始终在 Future 所属的 EventLoop 线程上回调**。

```cpp
auto promise = makePromise<void>(executor);
auto future = promise->future();
future->addListener([](Future<void> &f) { /* 在 eventLoop 中执行 */ });
promise->setSuccess(); // 或 setFailure()
```

### 具体 Channel 类型

| 类 | 用途 |
|---|---|
| `UVSocketChannel` | TCP 客户端（libuv） |
| `UVServerSocketChannel` | TCP 服务端；接受的 fd 通过 `dup()` 跨线程传递 |
| `Ngtcp2SocketChannel` | QUIC 客户端（ngtcp2 + BoringSSL）；选项通过 `setOption<K>()` 设置 |
| `StreamChannel` | 代表一条 QUIC 流；底层依托 `Ngtcp2SocketChannel` |

### Handler 基类

| 类 | 适用场景 |
|---|---|
| `ByteToMessageDecoder` | 累积字节，实现 `decode()` 以产出消息 |
| `MessageToByteEncoder<T>` | 将出站消息 `T` 编码为 `ByteBuf` |
| `MessageToMessageCodec` | 双向消息转换 |
| `SimpleInboundChannelHandler<T>` | 类型化入站 Handler，实现 `channelRead0()` |
| `ChannelInitializer` | 在 `handlerAdded` 时执行一次，配置 Pipeline 后将自身移除 |
| `CombinedChannelDuplexHandler` | 将独立的入站和出站 Handler 组合成一个 |

### 协议 Codec

- **HTTP/1.1**（`channel/HttpObject.hpp`）：`HttpRequestDecoder`、`HttpResponseDecoder`、`HttpRequestEncoder`、`HttpResponseEncoder`。便捷组合：`HttpClientCodec`、`HttpServerCodec`。请求头以偏移量形式零拷贝存储在原始 `ByteBuf` 中，解析时 key 自动转为小写。
- **SOCKS5**（`channel/Socks5.hpp`）：`Socks5InitRequestDecoder`、`Socks5CommandRequestDecoder`、`Socks5MsgEncoder`（可编码所有 SOCKS5 消息类型）。
- **TLS**（`channel/TLSContext.hpp`）：`TLSContextHandler` 是一个双工 Handler，将 BoringSSL 封装在 BIO 内存缓冲区中。`TLSContextFactory` 持有 `SSL_CTX`，`TLSContext` 每个连接持有一个 `SSL` 对象。握手状态变化时触发 `TLSHandshakeEvent` 用户事件。

### QUIC 流多路复用

`Ngtcp2SocketChannel` 向 Pipeline 发送 `StreamMsg` 事件（类型：`OPEN`、`READ`、`CLOSE`）。`StreamDispatcherHandler`（`udp/StreamChannel.hpp`）位于该 Pipeline 中，将事件分发给各自独立的 `StreamChannel` 对象，每个 `StreamChannel` 拥有自己的 Pipeline。向 `StreamChannel` 写数据时，操作通过 `StreamDispatcherHandler` 委托回父 QUIC 连接。

### 关键工具

- `NO_COPY(T)` — 禁用拷贝构造和拷贝赋值（全项目广泛使用）。
- `CHECK(cond, fmt, ...)` — 断言宏；条件不满足时调用 `std::terminate()`（本项目无异常机制）。
- `PLOGE(fmt, ...)` — 带 errno 的致命错误日志，随后调用 `std::terminate()`。
- `LinkedList<T>`（`util/LinkedList.hpp`）— 侵入式双向链表；元素类型须暴露 `T *mPrev, *mNext` 字段。
- `Net::toString()`、`Net::getSockLen()` — 套接字地址辅助函数，位于 `Util.hpp`。
