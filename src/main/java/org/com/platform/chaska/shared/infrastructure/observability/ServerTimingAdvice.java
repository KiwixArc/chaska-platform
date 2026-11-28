package org.com.platform.chaska.shared.infrastructure.observability;

import org.springframework.core.MethodParameter;
import org.springframework.http.MediaType;
import org.springframework.http.converter.HttpMessageConverter;
import org.springframework.http.server.ServerHttpRequest;
import org.springframework.http.server.ServerHttpResponse;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.servlet.mvc.method.annotation.ResponseBodyAdvice;

/**
 * Emits accumulated {@link ServerTimingContext} metrics into the {@code Server-Timing}
 * HTTP header right before Jackson serializes the JSON response body.
 */
@RestControllerAdvice
public class ServerTimingAdvice implements ResponseBodyAdvice<Object> {

    @Override
    public boolean supports(MethodParameter returnType, Class<? extends HttpMessageConverter<?>> converterType) {
        return true;
    }

    @Override
    public Object beforeBodyWrite(
            Object body,
            MethodParameter returnType,
            MediaType selectedContentType,
            Class<? extends HttpMessageConverter<?>> selectedConverterType,
            ServerHttpRequest request,
            ServerHttpResponse response
    ) {
        String header = ServerTimingContext.formatHeaderValue();
        if (!header.isEmpty()) {
            response.getHeaders().set("Server-Timing", header);
        }
        return body;
    }
}
