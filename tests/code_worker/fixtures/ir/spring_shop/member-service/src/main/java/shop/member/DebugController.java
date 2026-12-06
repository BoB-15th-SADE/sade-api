package shop.member;

import org.springframework.context.annotation.Profile;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@Profile("dev")
@RestController
public class DebugController {
    @GetMapping("/debug/members")
    public String dump() {
        return "all";
    }
}
