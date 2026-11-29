package com.shop.order.web;

import java.util.List;
import org.springframework.web.bind.annotation.*;

public abstract class BaseCrudController<T, ID> {
    @GetMapping
    public List<T> list() { return null; }

    @DeleteMapping("/{id}")
    @ResponseStatus(org.springframework.http.HttpStatus.NO_CONTENT)
    public void delete(@PathVariable ID id) {}
}
