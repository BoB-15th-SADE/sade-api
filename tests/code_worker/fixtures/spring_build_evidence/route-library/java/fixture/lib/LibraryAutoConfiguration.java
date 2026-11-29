package fixture.lib;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Profile;

@AutoConfiguration
@Profile("library-on")
@Import(LibraryRoutes.class)
public class LibraryAutoConfiguration {}
