package com.org.learning.caas.server.error;

import java.io.Serial;
import java.util.Map;
import java.util.Objects;

/**
 * A failure the API reports as a problem detail: an {@link ErrorCode}, a human-readable detail (the message) and
 * optional extra members. Neither the detail nor the members may ever contain key material, a plaintext or an API
 * key.
 */
public class CaasException extends RuntimeException {

    @Serial
    private static final long serialVersionUID = 1L;

    private final ErrorCode code;
    private final transient Map<String, Object> properties;

    public CaasException(ErrorCode code, String detail) {
        this(code, detail, Map.of());
    }

    public CaasException(ErrorCode code, String detail, Map<String, Object> properties) {
        super(detail);
        this.code = Objects.requireNonNull(code, "code");
        this.properties = Map.copyOf(properties);
    }

    public ErrorCode code() {
        return code;
    }

    /** Extra problem-detail members, such as the alias a rotated key now points to. */
    public Map<String, Object> properties() {
        return properties == null ? Map.of() : properties;
    }
}
