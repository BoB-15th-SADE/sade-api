package com.shop.order.web;

import com.shop.common.ApiResponse;
import com.shop.order.api.OrderApi;
import com.shop.order.dto.*;
import jakarta.validation.Valid;
import java.util.List;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

/** Orders. */
@RestController
public class OrderController extends BaseCrudController<OrderDto, String> implements OrderApi {
    private final OrderService service;

    public OrderController(OrderService service) { this.service = service; }

    @Override
    public ApiResponse<OrderDto> get(String id) {
        if (id.isEmpty()) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "missing");
        return service.find(id);
    }

    /** Create an order. */
    @PostMapping(value = "", consumes = "application/json")
    public ResponseEntity<?> create(@Valid @RequestBody CreateOrderRequest request,
                                    @RequestHeader(value = "X-Request-Id", required = false) String requestId) {
        OrderDto created = service.create(request);
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @GetMapping("/search")
    @PreAuthorize("isAuthenticated()")
    public Page<OrderDto> search(OrderSearch filter, Pageable pageable, @RequestParam(defaultValue = "false") boolean archived) {
        return service.search(filter);
    }

    @AdminPost("/{id}/attachments")
    public ResponseEntity<Void> attach(@PathVariable String id, @RequestPart("file") MultipartFile file) {
        return ResponseEntity.noContent().build();
    }

    @GetMapping(path = "/legacy/export", produces = "text/csv")
    public String export() { return ""; }
}
