package com.shop.order.dto;

import com.fasterxml.jackson.annotation.JsonProperty;

public enum OrderStatus { CREATED, @JsonProperty("paid") PAID, SHIPPED }
