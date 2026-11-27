package io.sade.requestid;

import java.net.URI;
import org.springframework.core.Ordered;
import org.springframework.web.server.*;
import org.springframework.web.reactive.HandlerMapping;
import reactor.core.publisher.Mono;

/** Includes Spring Cloud Gateway's existing Netty forwarding path without creating another gateway. */
final class ReactiveRequestIdFilter implements WebFilter, Ordered {
    private final RequestLog log;
    private final boolean replaceIncoming;
    ReactiveRequestIdFilter(RequestLog log, boolean replaceIncoming) { this.log = log; this.replaceIncoming = replaceIncoming; }
    @Override public int getOrder() { return Ordered.HIGHEST_PRECEDENCE + 20; }
    @Override public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        var values = exchange.getRequest().getHeaders().getValuesAsList(RequestIds.HEADER);
        String id = RequestIds.resolve(values != null && values.size() == 1 ? values.get(0) : null, replaceIncoming);
        double start = RequestLog.now();
        var request = exchange.getRequest().mutate().headers(h -> h.set(RequestIds.HEADER, id)).build();
        var current = exchange.mutate().request(request).build();
        current.getResponse().beforeCommit(() -> {
            current.getResponse().getHeaders().set(RequestIds.HEADER, id);
            return Mono.empty();
        });
        return Mono.defer(() -> chain.filter(current)).doFinally(signal -> {
            Object route = current.getAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE);
            URI target = current.getAttribute("org.springframework.cloud.gateway.support.ServerWebExchangeUtils.gatewayRequestUrl");
            String client = request.getRemoteAddress() == null ? null : request.getRemoteAddress().getAddress().getHostAddress();
            log.write(id, "server", request.getMethod().name(), route == null ? request.getURI().getRawPath() : route.toString(),
                current.getResponse().getStatusCode() == null ? (current.getResponse().isCommitted() ? 200 : null) : current.getResponse().getStatusCode().value(), start, client, target);
        }).contextWrite(context -> context.put(RequestIds.KEY, id));
    }
}
