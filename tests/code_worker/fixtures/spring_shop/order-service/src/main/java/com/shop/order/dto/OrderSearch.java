package com.shop.order.dto;

import lombok.Data;

@Data
public class OrderSearch {
    private OrderStatus status;
    private String keyword;
}
