package com.shop.common;

import lombok.Data;

/** Common response envelope. */
@Data
public class ApiResponse<T> {
    private boolean success;
    /** Payload. */
    private T data;
    private String message;
}
