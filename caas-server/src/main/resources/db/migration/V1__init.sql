-- One calling service. Only the SHA-256 of its API key is stored, plus a short prefix to recognise it by.
create table application (
    id             uuid        primary key,
    name           text        not null,
    owner          text        not null,
    description    text,
    api_key_hash   char(64)    not null unique,
    api_key_prefix text        not null,
    created_at     timestamptz not null,
    updated_at     timestamptz not null
);
create unique index application_name_lower_idx on application (lower(name));

-- One key in the inventory. Status (Active, Grace, Expired, Disabled) is computed from these columns and the
-- current time, never stored. The key material is stored wrapped under the master key (AES Key Wrap).
create table crypto_key (
    alias            varchar(32) primary key,
    application_id   uuid        not null references application (id),
    profile          text        not null,
    environment      text        not null,
    description      text,
    effective_at     timestamptz not null,
    expires_at       timestamptz not null,
    validity_years   int         not null,
    disabled         boolean     not null default false,
    rotated_from     varchar(32) references crypto_key (alias),
    rotated_to       varchar(32) references crypto_key (alias),
    rotated_at       timestamptz,
    wrapped_material bytea       not null,
    master_key_alias text        not null,
    created_at       timestamptz not null,
    updated_at       timestamptz not null,
    constraint crypto_key_environment_check check (environment in ('DEV', 'SIT', 'UAT', 'PROD')),
    constraint crypto_key_validity_check check (validity_years in (1, 2))
);
create index crypto_key_application_idx on crypto_key (application_id);
