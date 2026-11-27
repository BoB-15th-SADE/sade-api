package io.sade.requestid;

import jakarta.servlet.*;
import jakarta.servlet.http.*;
import java.io.IOException;
import java.util.Collections;
import java.util.concurrent.atomic.AtomicBoolean;
import org.slf4j.MDC;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.HandlerMapping;
import org.springframework.core.Ordered;

final class ServletRequestIdFilter extends OncePerRequestFilter implements Ordered {
    private static final String STATE = ServletRequestIdFilter.class.getName();
    private final RequestLog log;
    private final boolean replaceIncoming;
    ServletRequestIdFilter(RequestLog log, boolean replaceIncoming) { this.log = log; this.replaceIncoming = replaceIncoming; }
    private record State(String id, double start, AtomicBoolean logged, AtomicBoolean failed) {}
    @Override public int getOrder() { return Ordered.HIGHEST_PRECEDENCE + 20; }
    @Override protected boolean shouldNotFilterAsyncDispatch() { return false; }
    @Override protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        State state = (State) request.getAttribute(STATE);
        if (state == null) {
            var headers = Collections.list(request.getHeaders(RequestIds.HEADER));
            state = new State(RequestIds.resolve(headers.size() == 1 ? headers.get(0) : null, replaceIncoming), RequestLog.now(), new AtomicBoolean(), new AtomicBoolean());
            request.setAttribute(STATE, state);
        }
        State active = state;
        String previous = MDC.get(RequestIds.KEY);
        MDC.put(RequestIds.KEY, active.id());
        response.setHeader(RequestIds.HEADER, active.id());
        try { chain.doFilter(request, response); }
        catch (IOException | ServletException | RuntimeException failure) { active.failed().set(true); throw failure; }
        finally {
            if (previous == null) MDC.remove(RequestIds.KEY); else MDC.put(RequestIds.KEY, previous);
            if (!request.isAsyncStarted()) complete(request, response, active);
            else {
                AsyncListener listener = new AsyncListener() {
                    public void onComplete(AsyncEvent e) { complete(request, response, active); }
                    public void onError(AsyncEvent e) {}
                    public void onTimeout(AsyncEvent e) {}
                    public void onStartAsync(AsyncEvent e) { e.getAsyncContext().addListener(this); }
                };
                try { request.getAsyncContext().addListener(listener); }
                catch (IllegalStateException finished) { complete(request, response, active); }
            }
        }
    }
    private void complete(HttpServletRequest request, HttpServletResponse response, State state) {
        if (!state.logged().compareAndSet(false, true)) return;
        Object route = request.getAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE);
        log.write(state.id(), "server", request.getMethod(), route == null ? request.getRequestURI() : route.toString(),
                  state.failed().get() ? null : response.getStatus(), state.start(), request.getRemoteAddr(), null);
    }
}
