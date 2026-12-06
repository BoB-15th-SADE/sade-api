package poly.member;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;

@RestController
@RequestMapping("/members")
public class MemberController {
    private final RestTemplate restTemplate = new RestTemplate();

    @Value("${bff.url}")
    private String bffUrl;

    @GetMapping("/{id}")
    public String get(@PathVariable Long id) {
        return restTemplate.getForObject(bffUrl + "/api/carts/" + id, String.class);
    }
}
