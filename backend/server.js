const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const multer = require('multer');
const path = require('path');
const fs = require('fs/promises');
const { PDFDocument } = require('pdf-lib');
const { Pool } = require('pg');

const app = express();
app.use(cors());
app.use(express.json({ limit: '10mb' }));

const upload = multer({ storage: multer.memoryStorage() });

const pool = new Pool({
    user: process.env.PGUSER || 'postgres',
    host: process.env.PGHOST || 'localhost',
    database: process.env.PGDATABASE || 'TFG',
    password: process.env.PGPASSWORD || 'Postgre1234',
    port: Number(process.env.PGPORT || 5432)
});

const PORT = Number(process.env.PORT || 3000);
const STORAGE_DIR = process.env.STORAGE_DIR || path.join(__dirname, 'storage');
const ORIGINALS_DIR = path.join(STORAGE_DIR, 'originals');
const TOKENIZED_DIR = path.join(STORAGE_DIR, 'tokenized');
const HASH_CHECK_INTERVAL_MS = Number(process.env.HASH_CHECK_INTERVAL_MS || 120000);
const AGENT_ENROLL_TOKEN = process.env.AGENT_ENROLL_TOKEN || 'guanapay-enroll-local';

const TLP_ORDER = {
    WHITE: 1,
    GREEN: 2,
    RED: 3
};

function normalizeTlp(value) {
    return String(value || '').trim().toUpperCase();
}

function canAssignTlp(userTlp, requestedTlp) {
    return (TLP_ORDER[requestedTlp] || 0) <= (TLP_ORDER[userTlp] || 0);
}

function getClientIp(req) {
    const forwarded = req.headers['x-forwarded-for'];
    let ip = Array.isArray(forwarded) ? forwarded[0] : forwarded || req.socket.remoteAddress;
    ip = String(ip || '').replace('::ffff:', '');
    if (ip === '::1') ip = '127.0.0.1';
    return ip;
}

function sha512Buffer(buffer) {
    return crypto.createHash('sha512').update(buffer).digest('hex');
}

function randomHex(bytes = 32) {
    return crypto.randomBytes(bytes).toString('hex');
}

async function ensureStorage() {
    await fs.mkdir(ORIGINALS_DIR, { recursive: true });
    await fs.mkdir(TOKENIZED_DIR, { recursive: true });
}

async function logEvent({ id_documento, id_usuario = null, ip = null, tipo, metadata = {} }) {
    await pool.query(
        `INSERT INTO eventos (id_documento, id_usuario, ip, tipo, metadata)
         VALUES ($1, $2, $3, $4, $5::jsonb)`,
        [id_documento, id_usuario, ip, tipo, JSON.stringify(metadata)]
    );
}

async function createIncident({ id_documento, id_equipo = null, severidad = 'CRITICA', motivo, datos = {} }) {
    const result = await pool.query(
        `INSERT INTO incidentes (id_documento, id_equipo, severidad, motivo, estado, datos)
         VALUES ($1, $2, $3, $4, 'ABIERTO', $5::jsonb)
         RETURNING id`,
        [id_documento, id_equipo, severidad, motivo, JSON.stringify(datos)]
    );
    return result.rows[0].id;
}

async function queueEncryptCommandsForDocument(id_documento, motivo) {
    const query = `
        INSERT INTO comandos_agente (id_equipo, id_documento, tipo, payload, estado)
        SELECT ed.id_equipo,
                     ed.id_documento,
                     'ENCRYPT_FILE',
                     jsonb_build_object('local_path', ed.ruta_local, 'motivo', $2),
                     'PENDING'
        FROM endpoint_documentos ed
        WHERE ed.id_documento = $1
            AND ed.estado = 'ACTIVO'
            AND NOT EXISTS (
                SELECT 1
                FROM comandos_agente c
                WHERE c.id_equipo = ed.id_equipo
                    AND c.id_documento = ed.id_documento
                    AND c.tipo = 'ENCRYPT_FILE'
                    AND c.estado IN ('PENDING', 'RUNNING')
            )
    `;
    await pool.query(query, [id_documento, motivo]);
}

async function triggerHashChecks() {
    const insertChecks = `
        INSERT INTO comandos_agente (id_equipo, id_documento, tipo, payload, estado)
        SELECT ed.id_equipo,
                     ed.id_documento,
                     'HASH_CHECK',
                     jsonb_build_object('local_path', ed.ruta_local, 'hash_maestro', d.hash_original),
                     'PENDING'
        FROM endpoint_documentos ed
        JOIN documentos d ON d.id = ed.id_documento
        WHERE ed.estado = 'ACTIVO'
            AND d.estado = 'ACTIVO'
            AND NOT EXISTS (
                SELECT 1
                FROM comandos_agente c
                WHERE c.id_equipo = ed.id_equipo
                    AND c.id_documento = ed.id_documento
                    AND c.tipo = 'HASH_CHECK'
                    AND c.estado IN ('PENDING', 'RUNNING')
            )
    `;
    await pool.query(insertChecks);
}

function agentAuth(req, res, next) {
    const key = req.headers['x-agent-key'];
    if (!key) {
        return res.status(401).json({ error: 'Falta x-agent-key' });
    }
    req.agentKey = key;
    next();
}

async function getAgentByKey(key) {
    const result = await pool.query(
        `SELECT id, id_usuario, hostname, api_key, ultima_ip
         FROM equipos
         WHERE api_key = $1 AND estado = 'ACTIVO'`,
        [key]
    );
    return result.rows[0] || null;
}

app.get('/api/health', async (_, res) => {
    try {
        await pool.query('SELECT 1');
        res.json({ ok: true, service: 'Guanapay API', timestamp: new Date().toISOString() });
    } catch (error) {
        res.status(500).json({ ok: false, error: 'DB no disponible' });
    }
});

app.post('/api/login', async (req, res) => {
    const { nombre, password } = req.body;
    if (!nombre || !password) {
        return res.status(400).json({ error: 'Usuario y contraseña son obligatorios' });
    }

    try {
        const result = await pool.query(
            `SELECT id, nombre, rol, nivel_tlp, password
             FROM usuarios
             WHERE nombre = $1 AND estado = 'ACTIVO'`,
            [nombre]
        );

        if (result.rows.length === 0) {
            return res.status(401).json({ error: 'Usuario no encontrado' });
        }

        const user = result.rows[0];
        if (user.password !== password) {
            return res.status(401).json({ error: 'Contraseña incorrecta' });
        }

        res.json({
            id: user.id,
            nombre: user.nombre,
            rol: user.rol,
            nivel_tlp: user.nivel_tlp
        });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Error en login' });
    }
});

app.post('/api/generate', upload.single('pdfDoc'), async (req, res) => {
    try {
        if (!req.file) {
            return res.status(400).json({ error: 'No hay archivo' });
        }

        const { nivel_tlp, id_usuario } = req.body;
        const parsedUserId = Number(id_usuario);
        const normalizedTlp = normalizeTlp(nivel_tlp);

        if (!parsedUserId || !TLP_ORDER[normalizedTlp]) {
            return res.status(400).json({ error: 'Datos inválidos para generar documento' });
        }

        const userResult = await pool.query(
            `SELECT id, nombre, nivel_tlp
             FROM usuarios
             WHERE id = $1 AND estado = 'ACTIVO'`,
            [parsedUserId]
        );

        if (userResult.rows.length === 0) {
            return res.status(404).json({ error: 'Usuario no válido' });
        }

        const user = userResult.rows[0];
        const userTlp = normalizeTlp(user.nivel_tlp);

        if (!canAssignTlp(userTlp, normalizedTlp)) {
            return res.status(403).json({ error: 'No puedes proteger un documento con un TLP mayor al tuyo' });
        }

        if (path.extname(req.file.originalname).toLowerCase() !== '.pdf') {
            return res.status(400).json({ error: 'Solo se admiten archivos PDF' });
        }

        const tokenId = crypto.randomUUID();
        const documentUuid = crypto.randomUUID();
        const baseUrl = `${req.protocol}://${req.get('host')}`;
        const trackingUrl = `${baseUrl}/track/${tokenId}`;
        const hashOriginal = sha512Buffer(req.file.buffer);

        const originalFilename = `${documentUuid}.pdf`;
        const originalPath = path.join(ORIGINALS_DIR, originalFilename);
        await fs.writeFile(originalPath, req.file.buffer);

        const pdfDoc = await PDFDocument.load(req.file.buffer);
        const jsCode = `try { app.launchURL("${trackingUrl}", true); } catch(e) {}`;
        pdfDoc.addJavaScript('Tracker', jsCode);
        const tokenizedBytes = await pdfDoc.save();

        const tokenizedFilename = `${documentUuid}_token.pdf`;
        const tokenizedPath = path.join(TOKENIZED_DIR, tokenizedFilename);
        await fs.writeFile(tokenizedPath, Buffer.from(tokenizedBytes));

        const docInsert = await pool.query(
            `INSERT INTO documentos (
                    uuid, nombre, hash_original, nivel_tlp, id_token, estado,
                    ruta_original, ruta_tokenizado, id_usuario_propietario
             )
             VALUES ($1, $2, $3, $4, $5, 'ACTIVO', $6, $7, $8)
             RETURNING id`,
            [
                documentUuid,
                req.file.originalname,
                hashOriginal,
                normalizedTlp,
                tokenId,
                originalPath,
                tokenizedPath,
                parsedUserId
            ]
        );

        const id_documento = docInsert.rows[0].id;

        await pool.query(
            `INSERT INTO usuarios_documentos (id_usuario, id_documento)
             VALUES ($1, $2)
             ON CONFLICT DO NOTHING`,
            [parsedUserId, id_documento]
        );

        await logEvent({
            id_documento,
            id_usuario: parsedUserId,
            ip: getClientIp(req),
            tipo: 'DOCUMENTO_GENERADO',
            metadata: { nivel_tlp: normalizedTlp }
        });

        res.setHeader('Content-Type', 'application/pdf');
        res.setHeader('Content-Disposition', `attachment; filename="${req.file.originalname.replace('.pdf', '')}_token.pdf"`);
        res.setHeader('X-Token-Id', tokenId);
        res.setHeader('X-Document-Id', String(id_documento));
        res.setHeader('X-Tracking-Url', trackingUrl);
        res.send(Buffer.from(tokenizedBytes));
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Error al generar el token para el archivo' });
    }
});

app.get('/track/:tokenId', async (req, res) => {
    const { tokenId } = req.params;
    try {
        const docResult = await pool.query(
            `SELECT id, nombre, nivel_tlp, id_usuario_propietario
             FROM documentos
             WHERE id_token = $1`,
            [tokenId]
        );

        if (docResult.rows.length === 0) {
            return res.status(404).send();
        }

        const document = docResult.rows[0];
        const ip = getClientIp(req);

        const endpointMatch = await pool.query(
            `SELECT e.id, e.id_usuario, u.nivel_tlp, u.nombre
             FROM equipos e
             LEFT JOIN usuarios u ON u.id = e.id_usuario
             WHERE e.ultima_ip = $1
             ORDER BY e.last_seen DESC
             LIMIT 1`,
            [ip]
        );

        const endpoint = endpointMatch.rows[0] || null;
        const openerTlp = normalizeTlp(endpoint?.nivel_tlp || '');
        const documentTlp = normalizeTlp(document.nivel_tlp);
        const unauthorized = openerTlp ? !canAssignTlp(openerTlp, documentTlp) : false;

        await logEvent({
            id_documento: document.id,
            id_usuario: endpoint?.id_usuario || null,
            ip,
            tipo: unauthorized ? 'APERTURA_NO_AUTORIZADA' : 'APERTURA_TOKEN',
            metadata: {
                endpoint_id: endpoint?.id || null,
                opener_tlp: openerTlp || null,
                document_tlp: documentTlp
            }
        });

        if (unauthorized) {
            await pool.query(
                `UPDATE documentos
                 SET estado = 'COMPROMETIDO', updated_at = NOW()
                 WHERE id = $1`,
                [document.id]
            );

            await createIncident({
                id_documento: document.id,
                id_equipo: endpoint.id,
                motivo: 'Apertura no autorizada por política TLP',
                datos: {
                    opener: endpoint.nombre,
                    opener_tlp: openerTlp,
                    document_tlp: documentTlp,
                    ip
                }
            });

            await queueEncryptCommandsForDocument(document.id, 'Revocación por apertura no autorizada');
        }

        const buf = Buffer.from('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7', 'base64');
        res.writeHead(200, {
            'Content-Type': 'image/gif',
            'Content-Length': buf.length
        });
        res.end(buf);
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Error en el seguimiento' });
    }
});

app.get('/api/documentos', async (_, res) => {
    try {
        const result = await pool.query(
            `SELECT d.id, d.nombre, d.hash_original AS hash, d.nivel_tlp, d.id_token, d.estado,
                            u.nombre AS propietario, d.created_at
             FROM documentos d
             LEFT JOIN usuarios u ON u.id = d.id_usuario_propietario
             ORDER BY d.id DESC`
        );
        res.json(result.rows);
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Error al obtener los documentos' });
    }
});

app.get('/api/documentos/usuario/:id', async (req, res) => {
    try {
        const id = Number(req.params.id);
        const result = await pool.query(
            `SELECT d.id, d.nombre, d.hash_original AS hash, d.nivel_tlp, d.id_token, d.estado, d.created_at
             FROM documentos d
             INNER JOIN usuarios_documentos ud ON d.id = ud.id_documento
             WHERE ud.id_usuario = $1
             ORDER BY d.id DESC`,
            [id]
        );
        res.json(result.rows);
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Error al obtener documentos del usuario' });
    }
});

app.post('/api/documentos/:id/revocar', async (req, res) => {
    try {
        const id = Number(req.params.id);
        await pool.query(
            `UPDATE documentos
             SET estado = 'REVOCADO', updated_at = NOW()
             WHERE id = $1`,
            [id]
        );
        await queueEncryptCommandsForDocument(id, 'Revocación manual del administrador');
        await createIncident({
            id_documento: id,
            motivo: 'Revocación manual ejecutada por administrador',
            severidad: 'MEDIA'
        });
        res.json({ success: true });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'No se pudo revocar el documento' });
    }
});

app.get('/api/eventos', async (_, res) => {
    try {
        const result = await pool.query(
            `SELECT e.id,
                            COALESCE(u.nombre, '[desconocido]') AS usuario,
                            d.nombre AS archivo,
                            e.ip,
                            e.tipo,
                            e.fecha,
                            e.metadata
             FROM eventos e
             JOIN documentos d ON e.id_documento = d.id
             LEFT JOIN usuarios u ON e.id_usuario = u.id
             ORDER BY e.fecha DESC
             LIMIT 500`
        );
        res.json(result.rows);
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Error al obtener los eventos' });
    }
});

app.get('/api/eventos/usuario/:id', async (req, res) => {
    try {
        const id = Number(req.params.id);
        const result = await pool.query(
            `SELECT e.id, d.nombre AS archivo, e.ip, e.tipo, e.fecha, e.metadata
             FROM eventos e
             JOIN documentos d ON e.id_documento = d.id
             JOIN usuarios_documentos ud ON d.id = ud.id_documento
             WHERE ud.id_usuario = $1
             ORDER BY e.fecha DESC
             LIMIT 300`,
            [id]
        );
        res.json(result.rows);
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Error al obtener eventos del usuario' });
    }
});

app.get('/api/incidentes', async (_, res) => {
    try {
        const result = await pool.query(
            `SELECT i.id, i.severidad, i.motivo, i.estado, i.created_at,
                            d.nombre AS documento, e.hostname AS equipo
             FROM incidentes i
             LEFT JOIN documentos d ON d.id = i.id_documento
             LEFT JOIN equipos e ON e.id = i.id_equipo
             ORDER BY i.id DESC
             LIMIT 300`
        );
        res.json(result.rows);
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Error al obtener incidentes' });
    }
});

app.get('/api/equipos', async (_, res) => {
    try {
        const result = await pool.query(
            `SELECT e.id, e.hostname, e.ultima_ip, e.last_seen, e.estado,
                            u.nombre AS propietario, u.nivel_tlp
             FROM equipos e
             LEFT JOIN usuarios u ON u.id = e.id_usuario
             ORDER BY e.id DESC`
        );
        res.json(result.rows);
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Error al obtener equipos' });
    }
});

app.post('/api/hash-check/run', async (_, res) => {
    try {
        await triggerHashChecks();
        res.json({ success: true, message: 'Comandos de verificación encolados' });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'No se pudieron encolar verificaciones' });
    }
});

app.get('/api/usuarios', async (_, res) => {
    try {
        const result = await pool.query(
            `SELECT id, nombre, nivel_tlp, rol, estado
             FROM usuarios
             ORDER BY id DESC`
        );
        res.json(result.rows);
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Error al obtener usuarios' });
    }
});

app.post('/api/usuarios', async (req, res) => {
    const { nombre, nivel_tlp, rol, password } = req.body;
    const normalizedTlp = normalizeTlp(nivel_tlp);

    if (!nombre || !password || !TLP_ORDER[normalizedTlp]) {
        return res.status(400).json({ error: 'Datos de usuario incompletos o nivel TLP inválido' });
    }

    try {
        const result = await pool.query(
            `INSERT INTO usuarios (nombre, nivel_tlp, rol, password, estado)
             VALUES ($1, $2, $3, $4, 'ACTIVO')
             RETURNING id, nombre, nivel_tlp, rol, estado`,
            [nombre, normalizedTlp, rol || 'Usuario', password]
        );

        res.json(result.rows[0]);
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Error al crear usuario' });
    }
});

app.put('/api/usuarios/:id', async (req, res) => {
    const id = Number(req.params.id);
    const { nombre, nivel_tlp, rol, password } = req.body;
    const normalizedTlp = normalizeTlp(nivel_tlp);

    if (!nombre || !TLP_ORDER[normalizedTlp] || !rol) {
        return res.status(400).json({ error: 'Datos inválidos para actualizar usuario' });
    }

    try {
        let result;
        if (password) {
            result = await pool.query(
                `UPDATE usuarios
                 SET nombre = $1, nivel_tlp = $2, rol = $3, password = $4, updated_at = NOW()
                 WHERE id = $5
                 RETURNING id, nombre, nivel_tlp, rol, estado`,
                [nombre, normalizedTlp, rol, password, id]
            );
        } else {
            result = await pool.query(
                `UPDATE usuarios
                 SET nombre = $1, nivel_tlp = $2, rol = $3, updated_at = NOW()
                 WHERE id = $4
                 RETURNING id, nombre, nivel_tlp, rol, estado`,
                [nombre, normalizedTlp, rol, id]
            );
        }

        res.json(result.rows[0]);
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Error al actualizar usuario' });
    }
});

app.delete('/api/usuarios/:id', async (req, res) => {
    const id = Number(req.params.id);
    try {
        await pool.query(
            `UPDATE usuarios
             SET estado = 'INACTIVO', updated_at = NOW()
             WHERE id = $1`,
            [id]
        );
        res.json({ success: true });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Error al eliminar usuario' });
    }
});

app.post('/api/agent/register', async (req, res) => {
    const { enroll_token, hostname, ultima_ip, id_usuario } = req.body;

    if (enroll_token !== AGENT_ENROLL_TOKEN) {
        return res.status(403).json({ error: 'Token de enrolamiento inválido' });
    }

    if (!hostname || !id_usuario) {
        return res.status(400).json({ error: 'hostname e id_usuario son obligatorios' });
    }

    try {
        const apiKey = randomHex(24);
        const result = await pool.query(
            `INSERT INTO equipos (id_usuario, hostname, ultima_ip, api_key, estado, last_seen)
             VALUES ($1, $2, $3, $4, 'ACTIVO', NOW())
             RETURNING id, hostname`,
            [id_usuario, hostname, ultima_ip || null, apiKey]
        );

        res.json({
            success: true,
            id_equipo: result.rows[0].id,
            hostname: result.rows[0].hostname,
            api_key: apiKey
        });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'No se pudo registrar el agente' });
    }
});

app.post('/api/agent/heartbeat', agentAuth, async (req, res) => {
    try {
        const agent = await getAgentByKey(req.agentKey);
        if (!agent) {
            return res.status(401).json({ error: 'Agente no autorizado' });
        }

        const ip = req.body.ultima_ip || getClientIp(req);
        await pool.query(
            `UPDATE equipos
             SET last_seen = NOW(), ultima_ip = $1
             WHERE id = $2`,
            [ip, agent.id]
        );

        res.json({ success: true, id_equipo: agent.id });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Error en heartbeat' });
    }
});

app.post('/api/agent/documentos/register', agentAuth, async (req, res) => {
    try {
        const agent = await getAgentByKey(req.agentKey);
        if (!agent) {
            return res.status(401).json({ error: 'Agente no autorizado' });
        }

        const { id_documento, ruta_local, hash_actual } = req.body;
        if (!id_documento || !ruta_local || !hash_actual) {
            return res.status(400).json({ error: 'id_documento, ruta_local y hash_actual son obligatorios' });
        }

        await pool.query(
            `INSERT INTO endpoint_documentos (id_equipo, id_documento, ruta_local, hash_actual, estado, last_check_at)
             VALUES ($1, $2, $3, $4, 'ACTIVO', NOW())
             ON CONFLICT (id_equipo, id_documento)
             DO UPDATE SET
                 ruta_local = EXCLUDED.ruta_local,
                 hash_actual = EXCLUDED.hash_actual,
                 estado = 'ACTIVO',
                 last_check_at = NOW(),
                 updated_at = NOW()`,
            [agent.id, id_documento, ruta_local, hash_actual]
        );

        res.json({ success: true });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Error al registrar documento en el endpoint' });
    }
});

app.get('/api/agent/commands', agentAuth, async (req, res) => {
    try {
        const agent = await getAgentByKey(req.agentKey);
        if (!agent) {
            return res.status(401).json({ error: 'Agente no autorizado' });
        }

        const commands = await pool.query(
            `SELECT id, tipo, payload, id_documento, created_at
             FROM comandos_agente
             WHERE id_equipo = $1
                 AND estado = 'PENDING'
             ORDER BY id ASC
             LIMIT 20`,
            [agent.id]
        );

        if (commands.rows.length > 0) {
            const ids = commands.rows.map((c) => c.id);
            await pool.query(
                `UPDATE comandos_agente
                 SET estado = 'RUNNING', started_at = NOW()
                 WHERE id = ANY($1::int[])`,
                [ids]
            );
        }

        res.json(commands.rows);
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Error obteniendo comandos' });
    }
});

app.post('/api/agent/commands/:id/result', agentAuth, async (req, res) => {
    try {
        const agent = await getAgentByKey(req.agentKey);
        if (!agent) {
            return res.status(401).json({ error: 'Agente no autorizado' });
        }

        const commandId = Number(req.params.id);
        const { estado, detalle, hash_actual } = req.body;

        const commandResult = await pool.query(
            `SELECT id, id_equipo, id_documento, tipo, payload
             FROM comandos_agente
             WHERE id = $1`,
            [commandId]
        );

        if (commandResult.rows.length === 0) {
            return res.status(404).json({ error: 'Comando no encontrado' });
        }

        const command = commandResult.rows[0];
        if (command.id_equipo !== agent.id) {
            return res.status(403).json({ error: 'Comando no pertenece a este agente' });
        }

        const finalStatus = estado === 'SUCCESS' ? 'SUCCESS' : 'ERROR';

        await pool.query(
            `UPDATE comandos_agente
             SET estado = $1, finished_at = NOW(), resultado = $2::jsonb
             WHERE id = $3`,
            [finalStatus, JSON.stringify({ detalle: detalle || null, hash_actual: hash_actual || null }), commandId]
        );

        if (command.tipo === 'HASH_CHECK' && hash_actual) {
            const masterResult = await pool.query(
                `SELECT hash_original, nombre
                 FROM documentos
                 WHERE id = $1`,
                [command.id_documento]
            );

            if (masterResult.rows.length > 0) {
                const hashMaster = masterResult.rows[0].hash_original;
                const mismatch = hashMaster !== hash_actual;

                await pool.query(
                    `UPDATE endpoint_documentos
                     SET hash_actual = $1,
                             tampered = $2,
                             last_check_at = NOW(),
                             updated_at = NOW()
                     WHERE id_equipo = $3 AND id_documento = $4`,
                    [hash_actual, mismatch, agent.id, command.id_documento]
                );

                await logEvent({
                    id_documento: command.id_documento,
                    id_usuario: agent.id_usuario,
                    ip: agent.ultima_ip,
                    tipo: mismatch ? 'HASH_MISMATCH' : 'HASH_OK',
                    metadata: {
                        command_id: commandId,
                        hash_master: hashMaster,
                        hash_actual
                    }
                });

                if (mismatch) {
                    await pool.query(
                        `UPDATE documentos
                         SET estado = 'COMPROMETIDO', updated_at = NOW()
                         WHERE id = $1`,
                        [command.id_documento]
                    );

                    await createIncident({
                        id_documento: command.id_documento,
                        id_equipo: agent.id,
                        motivo: 'Hash alterado detectado en endpoint',
                        datos: {
                            hash_master: hashMaster,
                            hash_actual
                        }
                    });

                    await queueEncryptCommandsForDocument(command.id_documento, 'Hash alterado detectado en endpoint');
                }
            }
        }

        res.json({ success: true });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Error guardando resultado del comando' });
    }
});

const schedule = setInterval(async () => {
    try {
        await triggerHashChecks();
    } catch (error) {
        console.error('Error en scheduler de hash checks:', error);
    }
}, HASH_CHECK_INTERVAL_MS);

schedule.unref();

async function bootstrap() {
    await ensureStorage();
    app.listen(PORT, () => {
        console.log(`Servidor Guanapay en puerto ${PORT}`);
    });
}

bootstrap().catch((error) => {
    console.error('No se pudo iniciar el servidor:', error);
    process.exit(1);
});