package com.shop.order;
import org.springframework.web.bind.annotation.*;
@RestController class IgnoredTest { @GetMapping("/test-only") String t() { return ""; } }
