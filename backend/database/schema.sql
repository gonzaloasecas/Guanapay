-- Guanapay schema for PostgreSQL
-- Ejecutar en una base vacía (por ejemplo: TFG)

CREATE TABLE IF NOT EXISTS usuarios (
  id SERIAL PRIMARY KEY,
  nombre VARCHAR(100) UNIQUE NOT NULL,
  password TEXT NOT NULL,
  rol VARCHAR(20) NOT NULL CHECK (rol IN ('Admin', 'Usuario')),
  nivel_tlp VARCHAR(10) NOT NULL CHECK (nivel_tlp IN ('WHITE', 'GREEN', 'RED')),
  estado VARCHAR(20) NOT NULL DEFAULT 'ACTIVO' CHECK (estado IN ('ACTIVO', 'INACTIVO')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS documentos (
  id SERIAL PRIMARY KEY,
  uuid UUID NOT NULL UNIQUE,
  nombre TEXT NOT NULL,
  hash_original CHAR(128) NOT NULL,
  nivel_tlp VARCHAR(10) NOT NULL CHECK (nivel_tlp IN ('WHITE', 'GREEN', 'RED')),
  id_token UUID NOT NULL UNIQUE,
  estado VARCHAR(25) NOT NULL DEFAULT 'ACTIVO' CHECK (estado IN ('ACTIVO', 'COMPROMETIDO', 'REVOCADO')),
  ruta_original TEXT NOT NULL,
  ruta_tokenizado TEXT NOT NULL,
  id_usuario_propietario INTEGER REFERENCES usuarios(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS usuarios_documentos (
  id SERIAL PRIMARY KEY,
  id_usuario INTEGER NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
  id_documento INTEGER NOT NULL REFERENCES documentos(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (id_usuario, id_documento)
);

CREATE TABLE IF NOT EXISTS equipos (
  id SERIAL PRIMARY KEY,
  id_usuario INTEGER REFERENCES usuarios(id),
  hostname VARCHAR(150) NOT NULL,
  ultima_ip INET,
  api_key VARCHAR(128) UNIQUE NOT NULL,
  estado VARCHAR(20) NOT NULL DEFAULT 'ACTIVO' CHECK (estado IN ('ACTIVO', 'INACTIVO')),
  last_seen TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS endpoint_documentos (
  id SERIAL PRIMARY KEY,
  id_equipo INTEGER NOT NULL REFERENCES equipos(id) ON DELETE CASCADE,
  id_documento INTEGER NOT NULL REFERENCES documentos(id) ON DELETE CASCADE,
  ruta_local TEXT NOT NULL,
  hash_actual CHAR(128) NOT NULL,
  tampered BOOLEAN NOT NULL DEFAULT FALSE,
  estado VARCHAR(20) NOT NULL DEFAULT 'ACTIVO' CHECK (estado IN ('ACTIVO', 'ENCRYPTED', 'REMOVED')),
  last_check_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (id_equipo, id_documento)
);

CREATE TABLE IF NOT EXISTS comandos_agente (
  id SERIAL PRIMARY KEY,
  id_equipo INTEGER NOT NULL REFERENCES equipos(id) ON DELETE CASCADE,
  id_documento INTEGER REFERENCES documentos(id) ON DELETE CASCADE,
  tipo VARCHAR(30) NOT NULL CHECK (tipo IN ('HASH_CHECK', 'ENCRYPT_FILE')),
  payload JSONB NOT NULL DEFAULT '{}'::jsonb,
  estado VARCHAR(20) NOT NULL DEFAULT 'PENDING' CHECK (estado IN ('PENDING', 'RUNNING', 'SUCCESS', 'ERROR')),
  resultado JSONB,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  started_at TIMESTAMPTZ,
  finished_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS eventos (
  id SERIAL PRIMARY KEY,
  id_documento INTEGER NOT NULL REFERENCES documentos(id) ON DELETE CASCADE,
  id_usuario INTEGER REFERENCES usuarios(id),
  ip INET,
  tipo VARCHAR(50) NOT NULL,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  fecha TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS incidentes (
  id SERIAL PRIMARY KEY,
  id_documento INTEGER NOT NULL REFERENCES documentos(id) ON DELETE CASCADE,
  id_equipo INTEGER REFERENCES equipos(id) ON DELETE SET NULL,
  severidad VARCHAR(20) NOT NULL CHECK (severidad IN ('BAJA', 'MEDIA', 'ALTA', 'CRITICA')),
  motivo TEXT NOT NULL,
  estado VARCHAR(20) NOT NULL DEFAULT 'ABIERTO' CHECK (estado IN ('ABIERTO', 'EN_PROGRESO', 'CERRADO')),
  datos JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_documentos_token ON documentos(id_token);
CREATE INDEX IF NOT EXISTS idx_eventos_fecha ON eventos(fecha DESC);
CREATE INDEX IF NOT EXISTS idx_comandos_agente_estado ON comandos_agente(id_equipo, estado);
CREATE INDEX IF NOT EXISTS idx_endpoint_documentos_doc ON endpoint_documentos(id_documento);
CREATE INDEX IF NOT EXISTS idx_incidentes_fecha ON incidentes(created_at DESC);

-- Usuario admin de ejemplo para entorno local
INSERT INTO usuarios (nombre, password, rol, nivel_tlp, estado)
VALUES ('admin', 'admin123', 'Admin', 'RED', 'ACTIVO')
ON CONFLICT (nombre) DO NOTHING;
