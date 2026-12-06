package rules.members;

import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;

@RestController
@RequestMapping("/members")
public class MemberController {
    private final RestTemplate restTemplate = new RestTemplate();

    @GetMapping("/{id}")
    public String get(@PathVariable Long id) {
        return "member " + id;
    }

    @GetMapping("/{id}/orders")
    public String orders(@PathVariable Long id) {
        return restTemplate.getForObject("http://order-api:8080/orders/{id}", String.class, id);
    }

    @GetMapping("/{id}/latest-order")
    public String latest(@PathVariable Long id) {
        return restTemplate.getForObject("http://order-svc:8080/orders/{id}", String.class, id);
    }
}
