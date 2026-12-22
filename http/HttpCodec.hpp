#ifndef HYSBURG_HTTP_CODEC_HPP
#define HYSBURG_HTTP_CODEC_HPP

#include "channel/ChannelHandler.hpp"
#include "http/HttpObjectDecoder.hpp"
#include "http/HttpObjectEncoder.hpp"

namespace hysburg
{

class HttpClientCodec: public CombinedChannelDuplexHandler
{
public:
    explicit HttpClientCodec() {
        init(std::make_shared<HttpResponseDecoder>(),
             std::make_shared<HttpRequestEncoder>());
    }
    NO_COPY(HttpClientCodec)
};

class HttpServerCodec: public CombinedChannelDuplexHandler
{
public:
    explicit HttpServerCodec() {
        init(std::make_shared<HttpRequestDecoder>(),
             std::make_shared<HttpResponseEncoder>());
    }
    NO_COPY(HttpServerCodec)
};

} // namespace hysburg

#endif // HYSBURG_HTTP_CODEC_HPP
