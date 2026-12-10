package com.org.learning.caas.server.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.web.method.HandlerMethod;

import com.org.learning.caas.server.config.CaasProperties;
import com.org.learning.caas.server.error.CaasException;
import com.org.learning.caas.server.error.ErrorCode;

class ApiKeyInterceptorTest {

    /** A controller someone forgot to mark as admin or application API. */
    static class Unmarked {
        public void handle() {
        }
    }

    @Test
    void handlersWithoutAMarkerAreRefusedEvenWithTheAdminKey() throws Exception {
        var interceptor = new ApiKeyInterceptor(new CaasProperties("admin-key", null), null);
        var request = new MockHttpServletRequest("GET", "/api/v1/unmarked");
        request.addHeader(ApiKeyInterceptor.HEADER, "admin-key");
        var unmarked = new HandlerMethod(new Unmarked(), Unmarked.class.getMethod("handle"));
        for (Object handler : new Object[] {unmarked, new Object()}) {
            assertThatThrownBy(() -> interceptor.preHandle(request, new MockHttpServletResponse(), handler))
                    .isInstanceOfSatisfying(CaasException.class,
                            e -> assertThat(e.code()).isEqualTo(ErrorCode.UNAUTHORIZED));
        }
    }
}
