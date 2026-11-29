package com.shop.order.api;

import com.shop.common.ApiPaths;
import com.shop.common.ApiResponse;
import com.shop.order.dto.*;
import org.springframework.web.bind.annotation.*;

@RequestMapping(ApiPaths.Orders.BASE)
public interface OrderApi {
    /** Get one order by id. Returns 404 when missing.
     * @param id order identifier */
    @GetMapping("/{id:[0-9a-f-]+}")
    ApiResponse<OrderDto> get(@PathVariable("id") String id);
}
