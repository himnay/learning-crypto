package com.org.learning.caas.server.error;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.context.request.WebRequest;
import org.springframework.web.servlet.mvc.method.annotation.ResponseEntityExceptionHandler;

/**
 * Every error leaves as an RFC 9457 problem detail ({@code application/problem+json}). A {@link CaasException}
 * becomes its code's status, with {@code title} and a top-level {@code code} set to the code's name. Spring MVC's own
 * 400s (unreadable JSON, a bad path variable, a failed validation, a missing parameter) get the code
 * {@code INVALID_REQUEST}. Anything unexpected is a 500 whose body says nothing about the cause.
 */
@RestControllerAdvice
public class ProblemDetailsAdvice extends ResponseEntityExceptionHandler {

    @ExceptionHandler(CaasException.class)
    public ResponseEntity<ProblemDetail> handleCaas(CaasException e) {
        HttpStatusCode status = HttpStatusCode.valueOf(e.code().httpStatus());
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(status, e.getMessage());
        problem.setTitle(e.code().name());
        e.properties().forEach(problem::setProperty);
        problem.setProperty("code", e.code().name());
        return ResponseEntity.status(status).contentType(MediaType.APPLICATION_PROBLEM_JSON).body(problem);
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<ProblemDetail> handleUnexpected(Exception e) {
        logger.error("Unexpected error", e);
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(HttpStatus.INTERNAL_SERVER_ERROR,
                "unexpected error; the server log has the details");
        return ResponseEntity.internalServerError().contentType(MediaType.APPLICATION_PROBLEM_JSON).body(problem);
    }

    @Override
    protected ResponseEntity<Object> handleExceptionInternal(Exception ex, Object body, HttpHeaders headers,
            HttpStatusCode statusCode, WebRequest request) {
        ResponseEntity<Object> response = super.handleExceptionInternal(ex, body, headers, statusCode, request);
        if (response != null && statusCode.value() == 400 && response.getBody() instanceof ProblemDetail problem) {
            problem.setTitle(ErrorCode.INVALID_REQUEST.name());
            problem.setProperty("code", ErrorCode.INVALID_REQUEST.name());
        }
        return response;
    }
}
