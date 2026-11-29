package com.shop.order.web;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/beta")
@ConditionalOnProperty(name = "features.beta", havingValue = "true")
public class BetaController {
    @RequestMapping("/ping")
    public java.util.Map<String, Object> ping(@RequestParam java.util.Optional<String> who) { return null; }
}
