package io.sade.requestid;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URI;
import java.util.LinkedHashMap;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** Metadata only. Does not read body streams, query strings, credentials or arbitrary headers. */
final class RequestLog {
    private static final Logger LOG = LoggerFactory.getLogger("io.sade.requestid.http");
    private static final ObjectMapper JSON = new ObjectMapper();
    final String service;
    final boolean enabled;
    RequestLog(String service, boolean enabled) { this.service = service; this.enabled = enabled; }
    static double now() { return System.currentTimeMillis() / 1000.0; }
    static String peer(URI uri) {
        if (uri == null || uri.getHost() == null) return null;
        return uri.getHost() + (uri.getPort() < 0 ? "" : ":" + uri.getPort());
    }
    void write(String id, String direction, String method, String path, Integer status,
               double start, String client, URI target) {
        if (!enabled || id == null) return;
        try {
            double end = now();
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("timestamp", end); row.put("service", service); row.put("request_id", id);
            row.put("event_type", direction); row.put("method", method); row.put("request_path", path);
            row.put("status", status); row.put("request_start", start); row.put("request_end", end);
            row.put("duration_ms", Math.max(0, (end - start) * 1000));
            if (client != null) row.put("client_ip", client);
            if (target != null && peer(target) != null) {
                row.put("destination", peer(target));
                if ("server".equals(direction)) row.put("upstream_path", target.getRawPath());
            }
            LOG.info(JSON.writeValueAsString(row));
        } catch (Exception ignored) { /* Telemetry serialization must not fail an application request. */ }
    }
}
