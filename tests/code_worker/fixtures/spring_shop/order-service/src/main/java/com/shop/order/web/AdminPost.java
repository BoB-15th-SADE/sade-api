package com.shop.order.web;

import java.lang.annotation.*;
import org.springframework.core.annotation.AliasFor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@Target(ElementType.METHOD) @Retention(RetentionPolicy.RUNTIME)
@RequestMapping(method = RequestMethod.POST)
@PreAuthorize("hasRole('ADMIN')")
public @interface AdminPost {
    @AliasFor(annotation = RequestMapping.class, attribute = "path")
    String[] value() default {};
}
