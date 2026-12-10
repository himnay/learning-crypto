package com.org.learning.caas.server.security;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marks a controller whose endpoints need the admin API key. {@link ApiKeyInterceptor} decides by this marker on
 * the handler Spring actually picked, not by the request path, so no spelling of a URL can change which key is
 * checked.
 */
@Documented
@Target(ElementType.TYPE)
@Retention(RetentionPolicy.RUNTIME)
public @interface AdminApi {
}
