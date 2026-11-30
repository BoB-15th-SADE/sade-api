package shop.orders;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

@RestController
public class OrderController {
    private static final Logger log = LoggerFactory.getLogger(OrderController.class);
    private final JdbcTemplate jdbc;

    OrderController(JdbcTemplate jdbc) { this.jdbc = jdbc; }

    @PostMapping("/orders")
    public String create(@RequestBody OrderRequest request) {
        log.info("order for {}", request.getEmail());
        jdbc.update("INSERT INTO orders(email, item) VALUES (?, ?)", request.getEmail(), request.getItem());
        return "ok";
    }

    @GetMapping("/orders/{id}")
    public String find(@PathVariable String id) { return id; }

    @GetMapping("/ops/stats")
    public String stats() { return "0"; }
}
