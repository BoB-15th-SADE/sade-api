package clash.orders;

import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/orders")
public class OrderController {
    @GetMapping("/{id}")
    public String get(@PathVariable Long id) {
        return "order " + id;
    }
}
