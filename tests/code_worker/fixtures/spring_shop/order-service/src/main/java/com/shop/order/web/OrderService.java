package com.shop.order.web;

import com.shop.common.ApiResponse;
import com.shop.order.dto.*;
import org.springframework.data.domain.Page;

public interface OrderService {
    ApiResponse<OrderDto> find(String id);
    OrderDto create(CreateOrderRequest request);
    Page<OrderDto> search(OrderSearch filter);
}
