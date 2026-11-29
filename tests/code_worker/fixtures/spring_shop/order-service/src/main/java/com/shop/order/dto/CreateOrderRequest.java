package com.shop.order.dto;

import jakarta.validation.constraints.*;
import java.math.BigDecimal;
import java.util.List;
import java.util.UUID;
import lombok.Getter;
import lombok.Setter;

@Getter @Setter
public class CreateOrderRequest {
    /** Customer that places the order. */
    @NotNull
    private UUID customerId;
    @NotEmpty @Size(max = 20)
    private List<OrderLine> lines;
    @Email
    private String contactEmail;
    @Size(min = 2, max = 200)
    private String memo;
    @com.fasterxml.jackson.annotation.JsonIgnore
    private String internalFlag;

    @Getter @Setter
    public static class OrderLine {
        @NotBlank private String sku;
        @Min(1) @Max(99) private int quantity;
        @PositiveOrZero private BigDecimal unitPrice;
    }
}
