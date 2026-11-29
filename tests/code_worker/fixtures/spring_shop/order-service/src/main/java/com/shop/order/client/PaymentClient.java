package com.shop.order.client;

import org.springframework.cloud.openfeign.FeignClient;
import org.springframework.web.bind.annotation.*;

@FeignClient(name = "payment-service", path = "/payments")
public interface PaymentClient {
    @PostMapping("/{orderId}/capture")
    String capture(@PathVariable String orderId);
}
