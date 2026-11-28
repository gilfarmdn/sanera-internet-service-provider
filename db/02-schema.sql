-- Sanera Network Intelligence — skema minggu 1
-- Dijalankan sekali oleh image postgres (docker-entrypoint-initdb.d) sebagai superuser.
-- Prinsip: setiap tabel milik tenant punya tenant_id dan Row-Level Security.
-- Aplikasi tersambung sebagai role sanera_app (bukan superuser, tanpa BYPASSRLS),
-- jadi tanpa SET app.tenant_id, query tidak melihat baris apa pun (gagal tertutup).

BEGIN;

-- Tenant aktif untuk transaksi ini, diisi aplikasi lewat set_config('app.tenant_id', ..., true)
CREATE FUNCTION current_tenant() RETURNS uuid
LANGUAGE sql STABLE AS $$
  SELECT nullif(current_setting('app.tenant_id', true), '')::uuid
$$;

CREATE TABLE tenants (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name        text NOT NULL,
  is_active   boolean NOT NULL DEFAULT true,
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE users (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id     uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  email         text NOT NULL,
  full_name     text NOT NULL DEFAULT '',
  password_hash text NOT NULL,
  role          text NOT NULL CHECK (role IN ('owner', 'admin', 'teknisi', 'cs')),
  is_active     boolean NOT NULL DEFAULT true,
  created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX users_email_uq ON users (lower(email));

CREATE TABLE sites (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name        text NOT NULL,
  address     text NOT NULL DEFAULT '',
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (id, tenant_id)
);

CREATE TABLE devices (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id        uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  site_id          uuid,
  name             text NOT NULL,
  host             inet NOT NULL,
  api_port         integer NOT NULL DEFAULT 8728 CHECK (api_port BETWEEN 1 AND 65535),
  username         text NOT NULL,
  password_enc     text NOT NULL,            -- terenkripsi (Fernet), tidak pernah dikirim ke API
  identity         text,
  routeros_version text,
  board_name       text,
  status           text NOT NULL DEFAULT 'unknown'
                   CHECK (status IN ('unknown', 'up', 'unreachable', 'auth_failed')),
  last_seen_at     timestamptz,
  last_error       text,
  is_active        boolean NOT NULL DEFAULT true,
  created_at       timestamptz NOT NULL DEFAULT now(),
  UNIQUE (id, tenant_id),
  -- site harus milik tenant yang sama
  FOREIGN KEY (site_id, tenant_id) REFERENCES sites(id, tenant_id) ON DELETE SET NULL (site_id)
);
CREATE UNIQUE INDEX devices_tenant_host_uq ON devices (tenant_id, host, api_port);

-- Metrik perangkat, satu baris per polling. Bisa diubah jadi hypertable TimescaleDB nanti.
CREATE TABLE device_metrics (
  tenant_id     uuid NOT NULL,
  device_id     uuid NOT NULL,
  ts            timestamptz NOT NULL,
  cpu_load      smallint,
  free_memory   bigint,
  total_memory  bigint,
  uptime_s      bigint,
  temperature_c real,
  voltage_v     real,
  PRIMARY KEY (device_id, ts),
  FOREIGN KEY (device_id, tenant_id) REFERENCES devices(id, tenant_id) ON DELETE CASCADE
);

CREATE TABLE interface_metrics (
  tenant_id   uuid NOT NULL,
  device_id   uuid NOT NULL,
  ts          timestamptz NOT NULL,
  name        text NOT NULL,
  running     boolean,
  rx_bps      bigint,          -- null pada polling pertama atau saat counter reset
  tx_bps      bigint,
  rx_bytes    bigint,
  tx_bytes    bigint,
  link_downs  integer,
  PRIMARY KEY (device_id, name, ts),
  FOREIGN KEY (device_id, tenant_id) REFERENCES devices(id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX interface_metrics_ts_idx ON interface_metrics (device_id, ts DESC);

-- Log audit: hanya bisa ditambah, tidak bisa diubah atau dihapus oleh aplikasi
CREATE TABLE audit_log (
  id          bigserial PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  user_id     uuid,
  action      text NOT NULL,
  target      text,
  detail      jsonb NOT NULL DEFAULT '{}'::jsonb,
  ts          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_log_tenant_ts_idx ON audit_log (tenant_id, ts DESC);

-- Row-Level Security --------------------------------------------------------
ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_self ON tenants USING (id = current_tenant());

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['users','sites','devices','device_metrics','interface_metrics','audit_log'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_isolation ON %I USING (tenant_id = current_tenant()) '
                   'WITH CHECK (tenant_id = current_tenant())', t);
  END LOOP;
END $$;

-- Fungsi khusus yang memang perlu melintasi tenant --------------------------
-- Login: mencari user berdasarkan email sebelum tenant diketahui.
CREATE FUNCTION auth_lookup(p_email text)
RETURNS TABLE (user_id uuid, tenant_id uuid, password_hash text, role text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT u.id, u.tenant_id, u.password_hash, u.role
  FROM users u JOIN tenants t ON t.id = u.tenant_id
  WHERE lower(u.email) = lower(p_email) AND u.is_active AND t.is_active
$$;

-- Kolektor: daftar router aktif semua tenant. Tulis metrik tetap lewat RLS per tenant.
CREATE FUNCTION collector_targets()
RETURNS TABLE (device_id uuid, tenant_id uuid, host text, api_port integer,
               username text, password_enc text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT d.id, d.tenant_id, host(d.host), d.api_port, d.username, d.password_enc
  FROM devices d JOIN tenants t ON t.id = d.tenant_id
  WHERE d.is_active AND t.is_active
$$;

-- Retensi data mentah (dipanggil harian oleh scheduler)
CREATE FUNCTION purge_old_metrics(p_days integer)
RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
  DELETE FROM device_metrics    WHERE ts < now() - make_interval(days => p_days);
  DELETE FROM interface_metrics WHERE ts < now() - make_interval(days => p_days);
$$;

-- Hak akses role aplikasi ---------------------------------------------------
REVOKE ALL ON FUNCTION auth_lookup(text), collector_targets(), purge_old_metrics(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_lookup(text), collector_targets(), purge_old_metrics(integer),
                          current_tenant() TO sanera_app;

GRANT USAGE ON SCHEMA public TO sanera_app;
GRANT SELECT ON tenants TO sanera_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON users, sites, devices TO sanera_app;
GRANT SELECT, INSERT ON device_metrics, interface_metrics TO sanera_app;
GRANT SELECT, INSERT ON audit_log TO sanera_app;
GRANT USAGE ON SEQUENCE audit_log_id_seq TO sanera_app;

COMMIT;
