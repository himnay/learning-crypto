package com.org.learning.caas.server.persistence;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;

/** pgjdbc maps {@code timestamptz} to {@link OffsetDateTime}, not to {@link Instant}; these convert both ways. */
final class Timestamps {

    private Timestamps() {
    }

    static OffsetDateTime write(Instant instant) {
        return instant == null ? null : OffsetDateTime.ofInstant(instant, ZoneOffset.UTC);
    }

    static Instant read(ResultSet rs, String column) throws SQLException {
        OffsetDateTime value = rs.getObject(column, OffsetDateTime.class);
        return value == null ? null : value.toInstant();
    }
}
