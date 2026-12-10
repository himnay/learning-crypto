package com.org.learning.caas.console.web;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.servlet.ModelAndView;

import com.org.learning.caas.console.client.CaasServerException;
import com.org.learning.caas.console.client.CaasServerUnavailableException;
import com.org.learning.caas.console.config.ConsoleProperties;

/** Turns CaaS server failures into console pages instead of error stack traces. */
@ControllerAdvice
public class ConsoleErrorAdvice {

    private static final Logger log = LoggerFactory.getLogger(ConsoleErrorAdvice.class);

    private final ConsoleProperties properties;

    public ConsoleErrorAdvice(ConsoleProperties properties) {
        this.properties = properties;
    }

    @ExceptionHandler(CaasServerUnavailableException.class)
    public ModelAndView unavailable(CaasServerUnavailableException e) {
        log.warn("{}", e.getMessage());
        ModelAndView page = new ModelAndView("unavailable", HttpStatus.SERVICE_UNAVAILABLE);
        page.addObject("serverBaseUrl", properties.serverBaseUrl());
        return page;
    }

    /** The page answers with the server's own status, so an unknown application is a 404 here too. */
    @ExceptionHandler(CaasServerException.class)
    public ModelAndView problem(CaasServerException e) {
        ModelAndView page = new ModelAndView("problem", HttpStatusCode.valueOf(e.status()));
        page.addObject("status", e.status());
        page.addObject("code", e.code());
        page.addObject("detail", e.detail());
        return page;
    }
}
