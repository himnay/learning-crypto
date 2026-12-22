package com.org.learning.caas.server.persistence;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import com.org.learning.caas.server.domain.Environment;
import com.org.learning.caas.server.domain.KeyProfile;
import com.org.learning.caas.server.domain.KeyRecord;

/** The {@code crypto_key} table. Key material is stored only as wrapped under the master key. */
@Repository
public class CryptoKeyRepository {

    private static final String COLUMNS = "alias, application_id, profile, environment, description, effective_at,"
            + " expires_at, validity_years, disabled, rotated_from, rotated_to, rotated_at, wrapped_material,"
            + " master_key_alias, created_at, updated_at";

    private final JdbcClient jdbc;

    public CryptoKeyRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    public void insert(KeyRecord key) {
        jdbc.sql("insert into crypto_key (" + COLUMNS + ") values (:alias, :applicationId, :profile, :environment,"
                        + " :description, :effectiveAt, :expiresAt, :validityYears, :disabled, :rotatedFrom, :rotatedTo,"
                        + " :rotatedAt, :wrappedMaterial, :masterKeyAlias, :createdAt, :updatedAt)")
                .param("alias", key.alias())
                .param("applicationId", key.applicationId())
                .param("profile", key.profile().code())
                .param("environment", key.environment().name())
                .param("description", key.description())
                .param("effectiveAt", Timestamps.write(key.effectiveAt()))
                .param("expiresAt", Timestamps.write(key.expiresAt()))
                .param("validityYears", key.validityYears())
                .param("disabled", key.disabled())
                .param("rotatedFrom", key.rotatedFrom())
                .param("rotatedTo", key.rotatedTo())
                .param("rotatedAt", Timestamps.write(key.rotatedAt()))
                .param("wrappedMaterial", key.wrappedMaterial())
                .param("masterKeyAlias", key.masterKeyAlias())
                .param("createdAt", Timestamps.write(key.createdAt()))
                .param("updatedAt", Timestamps.write(key.updatedAt()))
                .update();
    }

    public Optional<KeyRecord> findByAlias(String alias) {
        return jdbc.sql("select " + COLUMNS + " from crypto_key where alias = :alias")
                .param("alias", alias)
                .query(CryptoKeyRepository::map)
                .optional();
    }

    /** Most recently changed first; aliases break ties, newest first. */
    public List<KeyRecord> findByApplication(UUID applicationId) {
        return jdbc.sql("select " + COLUMNS + " from crypto_key where application_id = :applicationId"
                        + " order by updated_at desc, alias desc")
                .param("applicationId", applicationId)
                .query(CryptoKeyRepository::map)
                .list();
    }

    /**
     * Points {@code alias} at its successor and sets when its grace ends, only if it has no successor yet. Two
     * concurrent rotations of one key can't both win: the second finds {@code rotated_to} already set and gets
     * {@code false}.
     */
    public boolean markRotated(String alias, String rotatedTo, Instant expiresAt, Instant at) {
        return jdbc.sql("update crypto_key set rotated_to = :rotatedTo, expires_at = :expiresAt, rotated_at = :at,"
                        + " updated_at = :at where alias = :alias and rotated_to is null")
                .param("rotatedTo", rotatedTo)
                .param("expiresAt", Timestamps.write(expiresAt))
                .param("at", Timestamps.write(at))
                .param("alias", alias)
                .update() == 1;
    }

    /** The keys wrapped by the master key {@code masterKeyAlias}, oldest first. */
    public List<KeyRecord> findByMasterKeyAlias(String masterKeyAlias) {
        return jdbc.sql("select " + COLUMNS + " from crypto_key where master_key_alias = :masterKeyAlias"
                        + " order by created_at, alias")
                .param("masterKeyAlias", masterKeyAlias)
                .query(CryptoKeyRepository::map)
                .list();
    }

    /**
     * Stores a key's material wrapped again, by another master key or a newer version of it, only if the row still
     * holds {@code oldWrapped}: of two servers starting at once, only one moves it. {@code updated_at} stays, since the
     * key and its material are the same.
     */
    public boolean replaceWrappedMaterial(String alias, byte[] oldWrapped, byte[] newWrapped, String masterKeyAlias) {
        return jdbc.sql("update crypto_key set wrapped_material = :newWrapped, master_key_alias = :masterKeyAlias"
                        + " where alias = :alias and wrapped_material = :oldWrapped")
                .param("newWrapped", newWrapped)
                .param("masterKeyAlias", masterKeyAlias)
                .param("alias", alias)
                .param("oldWrapped", oldWrapped)
                .update() == 1;
    }

    public void setDisabled(String alias, boolean disabled, Instant at) {
        jdbc.sql("update crypto_key set disabled = :disabled, updated_at = :at where alias = :alias")
                .param("disabled", disabled)
                .param("at", Timestamps.write(at))
                .param("alias", alias)
                .update();
    }

    private static KeyRecord map(ResultSet rs, int row) throws SQLException {
        return new KeyRecord(rs.getString("alias"), rs.getObject("application_id", UUID.class),
                KeyProfile.fromCode(rs.getString("profile")), Environment.fromName(rs.getString("environment")),
                rs.getString("description"), Timestamps.read(rs, "effective_at"), Timestamps.read(rs, "expires_at"),
                rs.getInt("validity_years"), rs.getBoolean("disabled"), rs.getString("rotated_from"),
                rs.getString("rotated_to"), Timestamps.read(rs, "rotated_at"), rs.getBytes("wrapped_material"),
                rs.getString("master_key_alias"), Timestamps.read(rs, "created_at"), Timestamps.read(rs, "updated_at"));
    }
}
