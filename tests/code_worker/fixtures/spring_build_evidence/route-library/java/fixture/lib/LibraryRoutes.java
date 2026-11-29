package fixture.lib;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class LibraryRoutes {
    @GetMapping("/fixture/library")
    public String read() {
        return "test fixture";
    }
}
