const fs = require('fs/promises');
const path = require('path');
const crypto = require('crypto');

const configPath = path.join(__dirname, 'config.json');

async function readConfig() {
  const raw = await fs.readFile(configPath, 'utf8');
  return JSON.parse(raw);
}

async function writeConfig(config) {
  await fs.writeFile(configPath, JSON.stringify(config, null, 2), 'utf8');
}

function normalizeUrl(url) {
  return String(url || '').replace(/\/$/, '');
}

async function sha512File(filePath) {
  const buffer = await fs.readFile(filePath);
  return crypto.createHash('sha512').update(buffer).digest('hex');
}

async function encryptFile(filePath, secret) {
  const input = await fs.readFile(filePath);
  const iv = crypto.randomBytes(16);
  const key = crypto.createHash('sha256').update(secret).digest();
  const cipher = crypto.createCipheriv('aes-256-cbc', key, iv);
  const encrypted = Buffer.concat([cipher.update(input), cipher.final()]);
  const outputPath = `${filePath}.guanapay.locked`;
  await fs.writeFile(outputPath, Buffer.concat([iv, encrypted]));
  await fs.unlink(filePath);
  return outputPath;
}

async function api(url, options = {}) {
  const res = await fetch(url, options);
  let data = {};
  try {
    data = await res.json();
  } catch (_) {
    data = {};
  }
  return { ok: res.ok, data, status: res.status };
}

async function registerAgent(config) {
  const url = `${normalizeUrl(config.serverUrl)}/api/agent/register`;
  const payload = {
    enroll_token: config.enrollToken,
    hostname: config.hostname,
    ultima_ip: config.ip,
    id_usuario: config.userId
  };

  const { ok, data } = await api(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  });

  if (!ok) {
    throw new Error(data.error || 'No se pudo registrar agente');
  }

  config.apiKey = data.api_key;
  await writeConfig(config);
  console.log('Agente registrado. API Key guardada en config.json');
}

async function sendHeartbeat(config) {
  const url = `${normalizeUrl(config.serverUrl)}/api/agent/heartbeat`;
  const { ok, data } = await api(url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-agent-key': config.apiKey
    },
    body: JSON.stringify({ ultima_ip: config.ip })
  });

  if (!ok) {
    throw new Error(data.error || 'Heartbeat fallido');
  }
}

async function registerManagedFiles(config) {
  for (const item of config.managedFiles || []) {
    try {
      const hash = await sha512File(item.path);
      const url = `${normalizeUrl(config.serverUrl)}/api/agent/documentos/register`;
      const { ok, data } = await api(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-agent-key': config.apiKey
        },
        body: JSON.stringify({
          id_documento: item.documentId,
          ruta_local: item.path,
          hash_actual: hash
        })
      });
      if (!ok) {
        console.error('No se pudo registrar documento en endpoint:', data.error);
      }
    } catch (error) {
      console.error(`No se pudo registrar ${item.path}:`, error.message);
    }
  }
}

async function sendCommandResult(config, commandId, payload) {
  const url = `${normalizeUrl(config.serverUrl)}/api/agent/commands/${commandId}/result`;
  await api(url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-agent-key': config.apiKey
    },
    body: JSON.stringify(payload)
  });
}

async function executeCommand(config, command) {
  const localPath = command.payload?.local_path;

  try {
    if (!localPath) {
      throw new Error('Comando sin local_path');
    }

    if (command.tipo === 'HASH_CHECK') {
      const hashActual = await sha512File(localPath);
      await sendCommandResult(config, command.id, {
        estado: 'SUCCESS',
        detalle: 'Hash calculado correctamente',
        hash_actual: hashActual
      });
      return;
    }

    if (command.tipo === 'ENCRYPT_FILE') {
      const outputPath = await encryptFile(localPath, `guanapay-${command.id_documento}`);
      await sendCommandResult(config, command.id, {
        estado: 'SUCCESS',
        detalle: `Archivo cifrado en ${outputPath}`
      });
      return;
    }

    await sendCommandResult(config, command.id, {
      estado: 'ERROR',
      detalle: `Tipo no soportado: ${command.tipo}`
    });
  } catch (error) {
    await sendCommandResult(config, command.id, {
      estado: 'ERROR',
      detalle: error.message
    });
  }
}

async function pollCommands(config) {
  const url = `${normalizeUrl(config.serverUrl)}/api/agent/commands`;
  const { ok, data } = await api(url, {
    method: 'GET',
    headers: {
      'x-agent-key': config.apiKey
    }
  });

  if (!ok) {
    throw new Error(data.error || 'No se pudieron obtener comandos');
  }

  for (const command of data) {
    await executeCommand(config, command);
  }
}

async function main() {
  let config;
  try {
    config = await readConfig();
  } catch (_) {
    console.error('No existe agent/config.json. Copia config.example.json a config.json y ajusta valores.');
    process.exit(1);
  }

  if (!config.apiKey) {
    await registerAgent(config);
  }

  await registerManagedFiles(config);

  setInterval(async () => {
    try {
      await sendHeartbeat(config);
    } catch (error) {
      console.error('Heartbeat error:', error.message);
    }
  }, Number(config.heartbeatIntervalMs || 30000));

  setInterval(async () => {
    try {
      await pollCommands(config);
    } catch (error) {
      console.error('Polling error:', error.message);
    }
  }, Number(config.pollIntervalMs || 10000));

  console.log('Agente Guanapay en ejecución...');
}

main().catch((error) => {
  console.error('Error fatal del agente:', error);
  process.exit(1);
});