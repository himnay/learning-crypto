package com.org.learning.caas.server.persistence;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import com.org.learning.caas.server.domain.Application;

/** The {@code application} table. Names are unique ignoring case; a clash surfaces as {@code DuplicateKeyException}. */
@Repository
public class ApplicationRepository {

    private static final String COLUMNS =
            "id, name, owner, description, api_key_hash, api_key_prefix, created_at, updated_at";

    private final JdbcClient jdbc;

    public ApplicationRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    public void insert(Application app) {
        jdbc.sql("insert into application (" + COLUMNS + ") values (:id, :name, :owner, :description, :apiKeyHash,"
                        + " :apiKeyPrefix, :createdAt, :updatedAt)")
                .param("id", app.id())
                .param("name", app.name())
                .param("owner", app.owner())
                .param("description", app.description())
                .param("apiKeyHash", app.apiKeyHash())
                .param("apiKeyPrefix", app.apiKeyPrefix())
                .param("createdAt", Timestamps.write(app.createdAt()))
                .param("updatedAt", Timestamps.write(app.updatedAt()))
                .update();
    }

    public Optional<Application> findById(UUID id) {
        return jdbc.sql("select " + COLUMNS + " from application where id = :id")
                .param("id", id)
                .query(ApplicationRepository::map)
                .optional();
    }

    public Optional<Application> findByApiKeyHash(String apiKeyHash) {
        return jdbc.sql("select " + COLUMNS + " from application where api_key_hash = :hash")
                .param("hash", apiKeyHash)
                .query(ApplicationRepository::map)
                .optional();
    }

    /** Newest first. */
    public List<Application> findAll() {
        return jdbc.sql("select " + COLUMNS + " from application order by created_at desc, name")
                .query(ApplicationRepository::map)
                .list();
    }

    private static Application map(ResultSet rs, int row) throws SQLException {
        return new Application(rs.getObject("id", UUID.class), rs.getString("name"), rs.getString("owner"),
                rs.getString("description"), rs.getString("api_key_hash"), rs.getString("api_key_prefix"),
                Timestamps.read(rs, "created_at"), Timestamps.read(rs, "updated_at"));
    }
}
