# Guanapay

Plataforma de control documental en intranet con:
- TLP (`WHITE`, `GREEN`, `RED`)
- tokenización Canary
- hash SHA-512 del original en servidor
- verificación periódica en endpoints mediante agente
- respuesta automática (incidente + cifrado remoto)

## 1) Estructura

- backend/server.js: API principal + scheduler hash checks
- backend/database/schema.sql: esquema PostgreSQL
- frontend/: interfaz web (index, admin, user)
- agent/agent.js: agente de endpoint para comprobación/cifrado

## 2) Instalación local

1. Instala dependencias:
   - `npm install`
2. Crea BD en PostgreSQL (ej. `TFG`)
3. Ejecuta SQL:
   - `backend/database/schema.sql`
4. Arranca backend:
   - `npm start`
5. Sirve frontend en estático (Live Server o servidor simple)

## 3) Variables opcionales del backend

- `PORT` (default `3000`)
- `PGHOST`, `PGPORT`, `PGUSER`, `PGPASSWORD`, `PGDATABASE`
- `STORAGE_DIR` (default `backend/storage`)
- `HASH_CHECK_INTERVAL_MS` (default `120000`)
- `AGENT_ENROLL_TOKEN` (default `guanapay-enroll-local`)

## 4) Flujo operativo recomendado

1. Login admin (`admin/admin123`)
2. Crear usuarios (`WHITE/GREEN/RED`)
3. Login usuario
4. Subir PDF con TLP <= nivel del usuario
5. Descargar PDF tokenizado
6. Registrar agente del equipo en pestaña "Registro Agente"
7. Configurar `agent/config.json` (copiar de `config.example.json`)
8. Ejecutar agente: `npm run agent`
9. En admin, usar "Forzar verificación de hash"

## 5) Prueba de incidente por hash alterado

1. Con el agente activo, edita manualmente un PDF gestionado en endpoint
2. Espera ciclo de verificación o fuerza desde panel admin
3. Se detecta `HASH_MISMATCH`
4. Se crea incidente crítico
5. Se encolan comandos `ENCRYPT_FILE` para endpoints que tengan el documento
6. El agente cifra localmente a `.guanapay.locked`

## 6) Prueba de red local con VMs

Topología mínima:
- VM1: servidor (Node + PostgreSQL)
- VM2: admin
- VM3: usuario A (GREEN)
- VM4: usuario B (WHITE)

Pasos:
1. Red host-only o red interna
2. IPs fijas por VM
3. Ejecutar backend en VM1
4. Abrir frontend desde VM2/3/4 apuntando a VM1:3000
5. Registrar agentes en VM3 y VM4
6. Subir documento `RED` con usuario `RED`
7. Simular manipulación de hash en VM3
8. Verificar incidencia/cifrado desde panel admin

## 7) Notas

- Es un entorno funcional para laboratorio intranet.
- La contraseña está en texto plano por simplicidad del PoC.
- Para producción: hash de contraseñas, TLS, JWT, rotación de claves y hardening del agente.
