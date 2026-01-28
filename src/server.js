'use strict';

require('dotenv').config();

const swaggerUi = require('swagger-ui-express');
const swaggerJSDoc = require('swagger-jsdoc');

const express = require('express');
const { createHash } = require('node:crypto');
const { hsm } = require('@dinamonetworks/hsm-dinamo');

process.env.HSM_LOG_LEVEL = process.env.HSM_LOG_LEVEL || '1';
if (process.env.HSM_LOG_DIR) process.env.HSM_LOG_DIR = process.env.HSM_LOG_DIR;

const app = express();
app.use(express.json({ limit: '2mb' }));

function isValidObjName(name) {
  // O SDK/HSM costuma restringir o nome do objeto (ex.: sem hífen).
  // Mantemos bem conservador para evitar ERR_INVALID_OBJ_NAME.
  return typeof name === 'string' && /^[A-Za-z0-9_]{1,64}$/.test(name);
}

function resolveAlgEnum(alg) {
  if (typeof alg === 'number' && Number.isInteger(alg)) return alg;
  if (typeof alg !== 'string' || !alg) throw new Error('algorithm must be a non-empty string or integer enum');

  const groups = [
    'SYMMETRICAL_KEYS',
    'HMAC_KEYS',
    'RSA_ASYMMETRIC_KEYS',
    'ECC_ASYMMETRIC_SWITCHES',
    'ECX_ASYMMETRIC_SWITCHES',
    'ECC_ASYMMETRIC_PBC_SWITCHES',
    'BLOCKCHAIN_KEYS',
  ];

  for (const g of groups) {
    const table = hsm?.enums?.[g];
    if (table && Object.prototype.hasOwnProperty.call(table, alg)) {
      return table[alg];
    }
  }

  throw new Error(`Unknown algorithm enum: ${alg}`);
}

function hsmOptionsFromEnv() {
  const host = process.env.HSM_HOST;
  if (!host) throw new Error('HSM_HOST not set');

  // Baseado nos exemplos: authUsernamePassword { username, password } :contentReference[oaicite:3]{index=3}
  return {
    host,
    authUsernamePassword: {
      username: process.env.HSM_USERNAME,
      password: process.env.HSM_PASSWORD,
    },
  };
}

// ---- Swagger / OpenAPI ----
const publicBaseUrl = process.env.PUBLIC_BASE_URL || `http://localhost:${process.env.PORT || 3000}`;

const swaggerDefinition = {
  openapi: '3.0.3',
  info: {
    title: 'Dinamo KMS REST API',
    version: '1.0.0',
    description: 'REST API para operações de KMS via Dinamo HSM Client (JS).',
  },
  servers: [{ url: publicBaseUrl }],
  paths: {
    '/health': {
      get: {
        summary: 'Healthcheck',
        responses: { 200: { description: 'OK' } },
      },
    },

    '/v1/objects': {
      get: {
        summary: 'List objects in partition',
        responses: {
          200: { description: 'Objects listed' },
          500: { description: 'Error' },
        },
      },
    },

    '/v1/keys': {
      post: {
        summary: 'Create a key',
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                required: ['name', 'algorithm'],
                properties: {
                  name: { type: 'string', example: 'mySymmetricKey' },
                  algorithm: { type: 'string', example: 'ALG_AES_256' },
                  exportable: { type: 'boolean', default: false },
                  temporary: { type: 'boolean', default: false },
                },
              },
            },
          },
        },
        responses: {
          201: { description: 'Created' },
          400: { description: 'Bad request' },
          500: { description: 'Error' },
        },
      },
    },

    '/v1/keys/{name}': {
      delete: {
        summary: 'Delete a key',
        parameters: [
          { name: 'name', in: 'path', required: true, schema: { type: 'string' } },
        ],
        responses: {
          200: { description: 'Deleted' },
          500: { description: 'Error' },
        },
      },
    },

    '/v1/keys/import': {
      post: {
        summary: 'Import symmetric key (base64)',
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                required: ['name', 'algorithm', 'keyBase64'],
                properties: {
                  name: { type: 'string', example: 'importedKey' },
                  algorithm: { type: 'string', example: 'ALG_AES_256' },
                  keyBase64: { type: 'string', example: 'AAECAwQFBgcICQoLDA0ODw==' },
                  exportable: { type: 'boolean', default: false },
                  temporary: { type: 'boolean', default: false },
                },
              },
            },
          },
        },
        responses: {
          201: { description: 'Imported' },
          400: { description: 'Bad request' },
          500: { description: 'Error' },
        },
      },
    },

    '/v1/keys/{name}/export/symmetric': {
      get: {
        summary: 'Export symmetric key (base64)',
        parameters: [
          { name: 'name', in: 'path', required: true, schema: { type: 'string' } },
        ],
        responses: {
          200: { description: 'Exported' },
          404: { description: 'Not found / not exportable' },
          500: { description: 'Error' },
        },
      },
    },

    '/v1/crypto/random': {
      post: {
        summary: 'Generate random bytes from HSM',
        requestBody: {
          required: false,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: {
                  length: { type: 'integer', default: 32, minimum: 1, maximum: 4096 },
                },
              },
            },
          },
        },
        responses: {
          200: { description: 'Random generated' },
          400: { description: 'Bad request' },
          500: { description: 'Error' },
        },
      },
    },
  },
};

const swaggerSpec = swaggerJSDoc({
  swaggerDefinition,
  apis: [], // depois você pode migrar pra JSDoc, se quiser
});

// JSON do OpenAPI
app.get('/openapi.json', (req, res) => res.json(swaggerSpec));

// UI
app.use('/docs', swaggerUi.serve, swaggerUi.setup(swaggerSpec, {
  swaggerOptions: {
    persistAuthorization: true,
  }
}));

async function withHsm(fn) {
  const options = hsmOptionsFromEnv();
  const conn = await hsm.connect(options);
  try {
    return await fn(conn);
  } finally {
    await conn.disconnect();
  }
}

// Mapeamento simples para hashing local (antes de chamar eccSign/eddsaSign/etc.)
function hashBuffer(dataBuf, hashAlg) {
  // Você pode expandir isso conforme seus usos.
  // Exemplo da doc usa SHA-256 antes do eccSign. :contentReference[oaicite:4]{index=4}
  const map = {
    SHA2_256: 'sha256',
    SHA2_384: 'sha384',
    SHA2_512: 'sha512',
  };
  const nodeAlg = map[hashAlg];
  if (!nodeAlg) throw new Error(`Unsupported hashAlg for local hashing: ${hashAlg}`);
  return createHash(nodeAlg).update(dataBuf).digest();
}

// -------------------- Health --------------------
app.get('/health', (req, res) => res.json({ ok: true }));

// -------------------- Objects (partition) --------------------
// Lista objetos na partição do usuário (conn.management.listObjs) :contentReference[oaicite:5]{index=5}
app.get('/v1/objects', async (req, res) => {
  try {
    const objs = await withHsm((conn) => conn.management.listObjs());
    res.json({ objects: objs });
  } catch (e) {
    res.status(500).json({ error: String(e?.message || e) });
  }
});

// -------------------- Keys: create/delete --------------------
// Cria chave: conn.key.create(name, algEnum, exportable, temporary) :contentReference[oaicite:6]{index=6}
app.post('/v1/keys', async (req, res) => {
  try {
    const { name, algorithm, exportable = false, temporary = false } = req.body || {};
    if (!name || !algorithm) return res.status(400).json({ error: 'name and algorithm are required' });

    if (!isValidObjName(name)) {
      return res.status(400).json({ error: 'invalid name (use only A-Z a-z 0-9 and _; max 64 chars)' });
    }

    const algEnum = resolveAlgEnum(algorithm);

    const ok = await withHsm((conn) => conn.key.create(name, algEnum, !!exportable, !!temporary));
    res.status(ok ? 201 : 500).json({ created: !!ok });
  } catch (e) {
    console.error('POST /v1/keys failed:', e);
    res.status(500).json({
      error: String(e?.message || e),
      errorCode: e?.errorCode,
    });
  }
});

app.delete('/v1/keys/:name', async (req, res) => {
  try {
    const ok = await withHsm((conn) => conn.key.delete(req.params.name));
    res.json({ deleted: !!ok });
  } catch (e) {
    res.status(500).json({ error: String(e?.message || e) });
  }
});

// -------------------- Keys: import/export symmetric --------------------
// Importa chave simétrica via conn.key.import(name, algEnum, Buffer, exportable, temporary) :contentReference[oaicite:7]{index=7}
app.post('/v1/keys/import', async (req, res) => {
  try {
    const { name, algorithm, keyBase64, exportable = false, temporary = false } = req.body || {};
    if (!name || !algorithm || !keyBase64) {
      return res.status(400).json({ error: 'name, algorithm and keyBase64 are required' });
    }

    if (!isValidObjName(name)) {
      return res.status(400).json({ error: 'invalid name (use only A-Z a-z 0-9 and _; max 64 chars)' });
    }

    const algEnum = resolveAlgEnum(algorithm);

    const keyBuf = Buffer.from(keyBase64, 'base64');
    const ok = await withHsm((conn) => conn.key.import(name, algEnum, keyBuf, !!exportable, !!temporary));
    res.status(ok ? 201 : 500).json({ imported: !!ok });
  } catch (e) {
    console.error('POST /v1/keys/import failed:', e);
    res.status(500).json({ error: String(e?.message || e) });
  }
});

// Exporta chave simétrica: conn.key.exportSymmetric(name) :contentReference[oaicite:8]{index=8}
app.get('/v1/keys/:name/export/symmetric', async (req, res) => {
  try {
    const buf = await withHsm((conn) => conn.key.exportSymmetric(req.params.name));
    if (!buf) return res.status(404).json({ error: 'not exported (missing key or not exportable)' });
    res.json({ keyBase64: Buffer.from(buf).toString('base64') });
  } catch (e) {
    res.status(500).json({ error: String(e?.message || e) });
  }
});

// Exporta chave “KEKed” (wrap) usando conn.key.exportKekWrap(...) :contentReference[oaicite:9]{index=9}
app.post('/v1/keys/:name/export/kek-wrap', async (req, res) => {
  try {
    const { kekKeyName, mode, padding, ivHex } = req.body || {};
    if (!kekKeyName || !mode || !padding || !ivHex) {
      return res.status(400).json({ error: 'kekKeyName, mode, padding, ivHex are required' });
    }

    const wrapped = await withHsm((conn) =>
      conn.key.exportKekWrap(
        mode,
        padding,
        req.params.name,
        kekKeyName,
        ivHex
      )
    );

    if (!wrapped || !wrapped.length) return res.status(500).json({ error: 'wrap failed' });
    res.json({ wrappedHex: Buffer.from(wrapped).toString('hex') });
  } catch (e) {
    res.status(500).json({ error: String(e?.message || e) });
  }
});

// -------------------- Crypto: RNG --------------------
// Random bytes via conn.cryptography.genRand(n) :contentReference[oaicite:10]{index=10}
app.post('/v1/crypto/random', async (req, res) => {
  try {
    const { length = 32 } = req.body || {};
    const n = Number(length);
    if (!Number.isInteger(n) || n <= 0 || n > 4096) return res.status(400).json({ error: 'invalid length (1..4096)' });

    const buf = await withHsm((conn) => conn.cryptography.genRand(n));
    res.json({ randomBase64: Buffer.from(buf).toString('base64') });
  } catch (e) {
    res.status(500).json({ error: String(e?.message || e) });
  }
});

// -------------------- Crypto: ECC / EdDSA signing --------------------
// ECC sign: conn.cryptography.eccSign(keyName, HASH_ENUM, hashedData) :contentReference[oaicite:11]{index=11}
app.post('/v1/crypto/ecc/sign', async (req, res) => {
  try {
    const { keyName, hashAlgEnum, dataBase64, hashHex } = req.body || {};
    if (!keyName || !hashAlgEnum) return res.status(400).json({ error: 'keyName and hashAlgEnum are required' });

    let digest;
    if (hashHex) {
      digest = Buffer.from(hashHex, 'hex');
    } else if (dataBase64) {
      const dataBuf = Buffer.from(dataBase64, 'base64');
      // hashAlgEnum aqui é o enum do HSM; para hashear localmente precisamos de um “apelido”
      // então você passa também "hashAlgName" como "SHA2_256" por exemplo.
      // Para manter simples, reutilizamos o mesmo campo se você enviar "SHA2_256"/"SHA2_384"/"SHA2_512".
      digest = hashBuffer(dataBuf, hashAlgEnum);
    } else {
      return res.status(400).json({ error: 'provide hashHex OR dataBase64' });
    }

    const sig = await withHsm((conn) => conn.cryptography.eccSign(keyName, hashAlgEnum, digest));
    res.json({ signatureHex: Buffer.from(sig).toString('hex') });
  } catch (e) {
    res.status(500).json({ error: String(e?.message || e) });
  }
});

// EdDSA sign: conn.cryptography.eddsaSign(keyName, hashedData) :contentReference[oaicite:12]{index=12}
app.post('/v1/crypto/eddsa/sign', async (req, res) => {
  try {
    const { keyName, dataBase64, hashHex } = req.body || {};
    if (!keyName) return res.status(400).json({ error: 'keyName is required' });

    let digest;
    if (hashHex) digest = Buffer.from(hashHex, 'hex');
    else if (dataBase64) digest = createHash('sha256').update(Buffer.from(dataBase64, 'base64')).digest();
    else return res.status(400).json({ error: 'provide hashHex OR dataBase64' });

    const sig = await withHsm((conn) => conn.cryptography.eddsaSign(keyName, digest));
    res.json({ signatureHex: Buffer.from(sig).toString('hex') });
  } catch (e) {
    res.status(500).json({ error: String(e?.message || e) });
  }
});

app.listen(process.env.PORT || 3000, () => {
  console.log(`Dinamo KMS API listening on :${process.env.PORT || 3000}`);
});
