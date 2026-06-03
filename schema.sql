-- ============================================================
-- Aprovação TI — Mission Control: Schema PostgreSQL
-- ============================================================
-- Execute este arquivo no seu banco (Neon / Supabase / Railway)
-- psql $DATABASE_URL -f schema.sql
-- ============================================================

-- Extensão para UUIDs
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ─── USERS ───────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS users (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email         TEXT UNIQUE NOT NULL,
  senha_hash    TEXT NOT NULL,
  nome          TEXT NOT NULL DEFAULT '',
  concurso_ativo TEXT NOT NULL DEFAULT 'iss',
  preferencias  JSONB NOT NULL DEFAULT '{}',  -- cam_theme, cam_fontscale, cam_comfort, etc.
  criado_em     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ─── DADOS BULK (um JSON por usuário, formato idêntico ao backup) ─
-- Cada linha armazena todo o estado serializado como string,
-- exatamente igual ao backup exportado pelo app.
-- Isso permite zero re-escrita no frontend: GET retorna isso,
-- PUT recebe isso.
CREATE TABLE IF NOT EXISTS dados_usuario (
  user_id       UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  cam_sessoes   TEXT NOT NULL DEFAULT '[]',
  cam_sims      TEXT NOT NULL DEFAULT '[{"nota":"","data":"","banca":""},{"nota":"","data":"","banca":""},{"nota":"","data":"","banca":""},{"nota":"","data":"","banca":""},{"nota":"","data":"","banca":""},{"nota":"","data":"","banca":""}]',
  cam_cron2     TEXT NOT NULL DEFAULT '{}',
  cam_dias      TEXT NOT NULL DEFAULT '[true,true,true,true,true,true,false]',
  cam_edital    TEXT NOT NULL DEFAULT '{}',
  cam_flash     TEXT NOT NULL DEFAULT '[]',
  cam_erros     TEXT NOT NULL DEFAULT '[]',
  cam_pom       TEXT NOT NULL DEFAULT '[]',
  cam_metas     TEXT NOT NULL DEFAULT '{}',
  cam_revisoes  TEXT NOT NULL DEFAULT '[]',
  cam_ciclo     TEXT NOT NULL DEFAULT 'null',
  atualizado_em TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ─── ÍNDICES ─────────────────────────────────────────────────
CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);

-- ─── FUNÇÃO: atualiza timestamp automaticamente ───────────────
CREATE OR REPLACE FUNCTION touch_atualizado_em()
RETURNS TRIGGER AS $$
BEGIN
  NEW.atualizado_em = now();
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE TRIGGER trg_dados_atualizado
BEFORE UPDATE ON dados_usuario
FOR EACH ROW EXECUTE FUNCTION touch_atualizado_em();
