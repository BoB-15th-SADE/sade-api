package shop.member;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/members")
public class MemberController {
    private static final Logger log = LoggerFactory.getLogger(MemberController.class);

    @GetMapping("/{id}")
    public String get(@PathVariable Long id) {
        return "member";
    }

    @PostMapping
    public String signup(@RequestBody SignupRequest request) {
        log.info("signup {}", request.getEmail());
        return "ok";
    }
}
