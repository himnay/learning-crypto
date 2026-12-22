package com.org.learning.caas.console.config;

import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import com.org.learning.caas.console.web.LoopbackHostGuard;
import com.org.learning.caas.console.web.SameOriginGuard;

@Configuration(proxyBeanMethods = false)
public class WebConfig implements WebMvcConfigurer {

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(new LoopbackHostGuard());
        registry.addInterceptor(new SameOriginGuard());
    }
}
