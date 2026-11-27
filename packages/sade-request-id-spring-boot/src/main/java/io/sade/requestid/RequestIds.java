package io.sade.requestid;

import java.util.UUID;
import org.slf4j.MDC;

public final class RequestIds {
    public static final String HEADER = "X-Request-ID";
    public static final String KEY = "request_id";
    private RequestIds() {}
    public static String valid(String value) {
        return value != null && value.matches("[A-Za-z0-9_.:-]{1,128}") ? value : null;
    }
    public static String current() { return valid(MDC.get(KEY)); }
    public static String resolve(String incoming, boolean replaceIncoming) {
        String id = replaceIncoming ? null : valid(incoming);
        return id == null ? UUID.randomUUID().toString() : id;
    }
}
