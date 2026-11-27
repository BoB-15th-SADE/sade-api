package io.sade.requestid;

import java.util.Map;
import org.slf4j.MDC;
import org.springframework.core.task.TaskDecorator;

/** Captures on submission and restores the worker's original MDC in every exit path. */
public final class RequestIdTaskDecorator implements TaskDecorator {
    @Override public Runnable decorate(Runnable task) {
        Map<String, String> captured = MDC.getCopyOfContextMap();
        return () -> {
            Map<String, String> previous = MDC.getCopyOfContextMap();
            try { restore(captured); task.run(); }
            finally { restore(previous); }
        };
    }
    private static void restore(Map<String, String> context) {
        if (context == null) MDC.clear(); else MDC.setContextMap(context);
    }
}
