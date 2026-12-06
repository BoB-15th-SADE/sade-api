package shop.order;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;

@RestController
@RequestMapping("/api/orders")
public class OrderController {
    private final MemberClient memberClient;
    private final RestTemplate restTemplate = new RestTemplate();

    @Value("${payment.url}")
    private String paymentUrl;

    public OrderController(MemberClient memberClient) {
        this.memberClient = memberClient;
    }

    @PostMapping
    public String create(@RequestBody CreateOrder body) {
        memberClient.get(body.getMemberId());
        memberClient.register(new MemberRequest(body.getEmail()));
        restTemplate.postForObject(paymentUrl + "/v1/charges", body.getCardNumber(), String.class);
        return "created";
    }

    @PreAuthorize("isAuthenticated()")
    @GetMapping("/{id}")
    public String get(@PathVariable Long id) {
        return "order";
    }
}
