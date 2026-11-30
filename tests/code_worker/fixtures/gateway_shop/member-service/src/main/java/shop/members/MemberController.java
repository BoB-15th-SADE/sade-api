package shop.members;

import org.springframework.web.bind.annotation.*;

@RestController
public class MemberController {
    @GetMapping("/members/{id}")
    public MemberResponse find(@PathVariable String id) { return new MemberResponse(id, "010"); }
}
