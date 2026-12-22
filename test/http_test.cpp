#include <cassert>
#include <cstdio>
#include <string>
#include <vector>

#include "channel/ChannelHandler.hpp"
#include "channel/UVSocketChannel.hpp"
#include "http/HttpObjectDecoder.hpp"

using namespace hysburg;

static std::string toString(HttpRequest &req) {
    std::string str;
    str.append(req.method()).append(" ").append(req.path()).append(" HTTP/1.1\n");
    for (const auto &header : req.headers().headers()) {
        str.append(header.name).append(": ").append(header.value).append("\n");
    }
    str.append("\n");
    return str;
}

static std::string toString(HttpBody &body) {
    std::string str;
    if (body.payload().empty()) {
        str.append("<empty body>");
    } else {
        str.append(body.payload());
    }
    if (body.last()) {
        str.append(" [last]");
    }
    return str;
}

static std::string toString(ByteBuf &byteBuf) {
    return std::string(static_cast<char *>(byteBuf.readData()), byteBuf.readableBytes());
}

static std::string toString(Any &any) {
    if (any.is<ByteBuf>()) {
        return toString(*any.as<ByteBuf>());
    }
    if (any.is<HttpRequest>()) {
        return toString(*any.as<HttpRequest>());
    }
    if (any.is<HttpBody>()) {
        return toString(*any.as<HttpBody>());
    }
    if (auto *err = any.is<HttpDecodeError>()) {
        return "error(" + std::to_string(err->code) + "): " + err->reason;
    }
    return "<unknown>";
}

static void test(
        ChannelHandlerContext &ctx,
        HttpRequestDecoder &decoder,
        const std::vector<std::string> &vec
) {
    ByteBuf byteBuf;
    std::vector<AnyPtr> out;

    for (const auto &it : vec) {
        byteBuf.writeBytes(it);
        while (byteBuf.readableBytes() > 0) {
            const auto before = byteBuf.readableBytes();
            decoder.decode(ctx, byteBuf, out);
            if (byteBuf.readableBytes() == before) {
                break;
            }
        }
    }

    bool failed = out.empty();
    for (auto &it : out) {
        if (it->is<HttpDecodeError>()) {
            failed = true;
        }
        std::printf("--------------------------------------------------------\n");
        std::printf("%s\n", toString(*it).c_str());
    }
    assert(!failed);
}

int main() {
    UVSocketChannel channel;
    ChannelHandlerContext ctx(&channel);
    HttpRequestDecoder decoder;

    // 正常情况
    test(ctx, decoder, {
        "GET / HTTP/1.1\r\n"
        "Content-Length: 5\r\n"
        "\r\n"
        "12345"
    });

    // 按行拆包
    test(ctx, decoder, {
        "GET /a HTTP/1.1\r\n",
        "Content-Length: 5\r\n",
        "\r\n",
        "12345",
    });

    // 不规则拆包
    test(ctx, decoder, {
        "GET /b ", "HTTP/1.1\r\n",
        "Content-Length", ": ", "5\r\n",
        "\r\n",
        "123", "45"
    });

    // 多个 http 请求
    test(ctx, decoder, {
        "GET /c HTTP/1.1\r\n",
        "Content-Length: 5\r\n",
        "\r\n",
        "12345POST /d HTTP/1.1\r\n"
        "XX: second\r\n"
        "Content-Length: 0\r\n"
        "\r\n"
    });

    // upgrade
    test(ctx, decoder, {
        "GET /ws HTTP/1.1\r\n",
        "Connection: Upgrade\r\n"
        "Upgrade: websocket\r\n",
        "\r\n",
        "hello"
    });

    return 0;
}
