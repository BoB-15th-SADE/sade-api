package com.shop.order.dto;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.time.OffsetDateTime;
import java.util.UUID;

public record OrderDto(UUID id, @JsonProperty("orderNo") String orderNumber, OrderStatus status,
                       OffsetDateTime createdAt, OrderDto parent) {}
