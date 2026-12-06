package shop.order;

import org.springframework.cloud.openfeign.FeignClient;
import org.springframework.web.bind.annotation.*;

@FeignClient(name = "member-service", url = "${member.url}")
public interface MemberClient {
    @GetMapping("/api/members/{id}")
    String get(@PathVariable("id") Long id);

    @PostMapping("/api/members")
    String register(@RequestBody MemberRequest request);
}
