'use strict';
/*
 * Rota Livre — servidor pequeno de pagamentos Mercado Pago (Pix).
 *
 * O que ele faz:
 *   POST /payments              cria o Pix dinâmico de um pedido
 *                               (purchaseOrders) já criado no app;
 *   GET  /payments/{orderId}    consulta/reconcilia o pagamento;
 *   POST /webhook               aviso do Mercado Pago (também aceita
 *   POST /webhooks/mercadopago  /webhooks/mercadopago);
 *   GET  /health                só diz que está no ar (sem segredos).
 *
 * Segurança:
 *   - O Access Token do Mercado Pago mora SÓ em variável de ambiente
 *     (MP_ACCESS_TOKEN) do hospedeiro/cofre. Nunca no código, no app,
 *     no Firestore ou no chat.
 *   - A conta de serviço do Firebase mora só em
 *     GOOGLE_SERVICE_ACCOUNT_JSON (segredo do hospedeiro) ou num arquivo
 *     apontado por GOOGLE_APPLICATION_CREDENTIALS (chmod 600).
 *   - Quem chama POST/GET precisa mandar o ID token do Firebase
 *     (Authorization: Bearer ...); o servidor confere assinatura,
 *     projeto e validade, e só mexe em pedido do próprio usuário.
 *   - Webhook nunca é confiado: o servidor busca o pagamento direto na
 *     API do Mercado Pago e só libera se valor/referência baterem.
 *   - Liberação idempotente: transação no Firestore marca o pedido
 *     como confirmado e credita créditos/dias uma única vez, mesmo se
 *     o webhook chegar repetido ou junto da consulta.
 *
 * Sem dependências: só Node >= 18 (fetch nativo).
 */
const http = require('node:http');
const crypto = require('node:crypto');
const fs = require('node:fs');
const { spawn } = require('node:child_process');

const DEFAULT_PROJECT_ID = 'rota-livre-fc671';
const MP_API = 'https://api.mercadopago.com';

/* ---------------- utilidades ---------------- */
function nowMs() { return Date.now(); }
function isObj(v) { return !!v && typeof v === 'object' && !Array.isArray(v); }
function b64url(buf) {
  return Buffer.from(buf).toString('base64')
    .replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}
function fromB64url(s) {
  return Buffer.from(String(s).replace(/-/g, '+').replace(/_/g, '/'), 'base64');
}
function timingSafeEq(a, b) {
  const ba = Buffer.from(String(a || ''));
  const bb = Buffer.from(String(b || ''));
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}
class HttpError extends Error {
  constructor(status, code, message) {
    super(message || code);
    this.status = status; this.code = code;
  }
}

/* ---------------- configuração (só ambiente) ---------------- */
function loadConfig(env) {
  env = env || process.env;
  return {
    port: Number(env.PORT || 8080),
    projectId: env.FIREBASE_PROJECT_ID || DEFAULT_PROJECT_ID,
    mpAccessToken: env.MP_ACCESS_TOKEN || '',
    /* Alternativa nesta VM: helper do conector Muse (token no cofre,
       nunca lido pelo servidor). Caminho do mp_api.py. */
    mpHelper: env.MP_HELPER || '',
    mpWebhookSecret: env.MP_WEBHOOK_SECRET || '',
    publicBaseUrl: (env.PUBLIC_BASE_URL || '').replace(/\/+$/, ''),
    serviceAccountJson: env.GOOGLE_SERVICE_ACCOUNT_JSON || '',
    serviceAccountPath: env.GOOGLE_APPLICATION_CREDENTIALS || '',
    allowedOrigin: env.ALLOWED_ORIGIN || 'https://rota-livre-fc671.web.app',
  };
}
function loadServiceAccount(cfg) {
  if (cfg.serviceAccountJson) return JSON.parse(cfg.serviceAccountJson);
  if (cfg.serviceAccountPath) {
    return JSON.parse(fs.readFileSync(cfg.serviceAccountPath, 'utf8'));
  }
  return null;
}

/* ---------------- Firestore REST (conta de serviço) ---------------- */
/* Codificação/decodificação de valores do Firestore REST. */
function encodeValue(v) {
  if (v === null || v === undefined) return { nullValue: null };
  if (typeof v === 'boolean') return { booleanValue: v };
  if (typeof v === 'number') {
    return Number.isInteger(v) ? { integerValue: String(v) } : { doubleValue: v };
  }
  if (typeof v === 'string') return { stringValue: v };
  if (Array.isArray(v)) return { arrayValue: { values: v.map(encodeValue) } };
  if (isObj(v)) {
    const fields = {};
    for (const k of Object.keys(v)) fields[k] = encodeValue(v[k]);
    return { mapValue: { fields } };
  }
  return { stringValue: String(v) };
}
function decodeValue(v) {
  if (!isObj(v)) return null;
  if ('nullValue' in v) return null;
  if ('booleanValue' in v) return !!v.booleanValue;
  if ('integerValue' in v) return Number(v.integerValue);
  if ('doubleValue' in v) return Number(v.doubleValue);
  if ('stringValue' in v) return v.stringValue;
  if ('timestampValue' in v) return Date.parse(v.timestampValue);
  if ('arrayValue' in v) return ((v.arrayValue || {}).values || []).map(decodeValue);
  if ('mapValue' in v) return decodeFields((v.mapValue || {}).fields || {});
  return null;
}
function decodeFields(fields) {
  const out = {};
  for (const k of Object.keys(fields || {})) out[k] = decodeValue(fields[k]);
  return out;
}
function encodeFields(obj) {
  const fields = {};
  for (const k of Object.keys(obj)) fields[k] = encodeValue(obj[k]);
  return fields;
}

class Firestore {
  constructor(cfg, fetchImpl) {
    this.cfg = cfg;
    this.fetch = fetchImpl || globalThis.fetch;
    this.sa = loadServiceAccount(cfg);
    this.token = null;
    this.tokenExp = 0;
    this.base = 'https://firestore.googleapis.com/v1/projects/' +
      cfg.projectId + '/databases/(default)/documents';
  }
  docName(path) {
    return 'projects/' + this.cfg.projectId +
      '/databases/(default)/documents/' + path;
  }
  async accessToken() {
    if (!this.sa) throw new HttpError(503, 'sem_conta_servico',
      'Conta de serviço do Firebase não configurada no servidor.');
    if (this.token && nowMs() < this.tokenExp - 60000) return this.token;
    const iat = Math.floor(nowMs() / 1000);
    const header = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
    const claims = b64url(JSON.stringify({
      iss: this.sa.client_email,
      scope: 'https://www.googleapis.com/auth/datastore',
      aud: 'https://oauth2.googleapis.com/token',
      iat, exp: iat + 3600,
    }));
    const signer = crypto.createSign('RSA-SHA256');
    signer.update(header + '.' + claims);
    const jwt = header + '.' + claims + '.' +
      b64url(signer.sign(this.sa.private_key));
    const res = await this.fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'grant_type=' +
        encodeURIComponent('urn:ietf:params:oauth:grant-type:jwt-bearer') +
        '&assertion=' + encodeURIComponent(jwt),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data.access_token) {
      throw new HttpError(502, 'firebase_auth', 'Falha ao autenticar no Firebase.');
    }
    this.token = data.access_token;
    this.tokenExp = nowMs() + (Number(data.expires_in || 3600) * 1000);
    return this.token;
  }
  async req(method, url, body) {
    const token = await this.accessToken();
    const res = await this.fetch(url, {
      method,
      headers: {
        Authorization: 'Bearer ' + token,
        'Content-Type': 'application/json',
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const data = await res.json().catch(() => ({}));
    if (res.status === 404) return { status: 404, data: null };
    if (!res.ok) {
      throw new HttpError(502, 'firestore',
        'Firestore respondeu ' + res.status + '.');
    }
    return { status: res.status, data };
  }
  async getDoc(path, transaction) {
    let url = this.base + '/' + path;
    if (transaction) url += '?transaction=' + encodeURIComponent(transaction);
    const r = await this.req('GET', url);
    if (r.status === 404 || !r.data) return null;
    return decodeFields(r.data.fields || {});
  }
  async patchDoc(path, fields) {
    const mask = Object.keys(fields)
      .map((k) => 'updateMask.fieldPaths=' + encodeURIComponent(k)).join('&');
    await this.req('PATCH', this.base + '/' + path + '?' + mask,
      { fields: encodeFields(fields) });
  }
  async beginTransaction() {
    const r = await this.req('POST', this.base + ':beginTransaction',
      { options: { readWrite: {} } });
    return r.data.transaction;
  }
  async commit(transaction, writes) {
    await this.req('POST', this.base + ':commit', { transaction, writes });
  }
  async rollback(transaction) {
    try {
      await this.req('POST', this.base + ':rollback', { transaction });
    } catch (e) { /* transação já expirada: nada a fazer */ }
  }
  /* Escrita de atualização parcial dentro de transação. */
  updateWrite(path, fields) {
    return {
      update: { name: this.docName(path), fields: encodeFields(fields) },
      updateMask: { fieldPaths: Object.keys(fields) },
    };
  }
}

/* ---------------- ID token do Firebase ---------------- */
let certCache = { exp: 0, certs: null };
async function googleCerts(fetchImpl) {
  if (certCache.certs && nowMs() < certCache.exp) return certCache.certs;
  const res = await (fetchImpl || globalThis.fetch)(
    'https://www.googleapis.com/robot/v1/metadata/x509/' +
    'securetoken@system.gserviceaccount.com');
  if (!res.ok) throw new HttpError(502, 'certs', 'Falha ao buscar certificados.');
  const certs = await res.json();
  const cc = res.headers && res.headers.get
    ? res.headers.get('cache-control') || '' : '';
  const m = /max-age=(\d+)/.exec(cc);
  certCache = { certs, exp: nowMs() + (m ? Number(m[1]) * 1000 : 3600000) };
  return certs;
}
async function verifyFirebaseIdToken(token, cfg, fetchImpl) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) throw new HttpError(401, 'sem_login', 'Faça login de novo.');
  let header, payload;
  try {
    header = JSON.parse(fromB64url(parts[0]).toString('utf8'));
    payload = JSON.parse(fromB64url(parts[1]).toString('utf8'));
  } catch (e) { throw new HttpError(401, 'sem_login', 'Faça login de novo.'); }
  if (header.alg !== 'RS256' || !header.kid) {
    throw new HttpError(401, 'sem_login', 'Faça login de novo.');
  }
  const certs = await googleCerts(fetchImpl);
  const pem = certs[header.kid];
  if (!pem) throw new HttpError(401, 'sem_login', 'Faça login de novo.');
  const verifier = crypto.createVerify('RSA-SHA256');
  verifier.update(parts[0] + '.' + parts[1]);
  if (!verifier.verify(pem, fromB64url(parts[2]))) {
    throw new HttpError(401, 'sem_login', 'Faça login de novo.');
  }
  const now = Math.floor(nowMs() / 1000);
  if (payload.aud !== cfg.projectId ||
      payload.iss !== 'https://securetoken.google.com/' + cfg.projectId ||
      !payload.sub || Number(payload.exp || 0) <= now ||
      Number(payload.iat || 0) > now + 300) {
    throw new HttpError(401, 'sem_login', 'Faça login de novo.');
  }
  return { uid: payload.sub, email: payload.email || '' };
}

/* ---------------- Mercado Pago ---------------- */
class MercadoPago {
  constructor(cfg, fetchImpl) {
    this.cfg = cfg;
    this.fetch = fetchImpl || globalThis.fetch;
  }
  async req(method, path, body, extraHeaders) {
    if (!this.cfg.mpAccessToken && !this.cfg.mpHelper) {
      throw new HttpError(503, 'sem_token_mp',
        'Pagamento automático ainda não configurado pelo dono.');
    }
    if (this.cfg.mpHelper) {
      const out = await new Promise((resolve, reject) => {
        const child = spawn('python3', [this.cfg.mpHelper],
          { stdio: ['pipe', 'pipe', 'pipe'] });
        let stdout = ''; let stderr = '';
        const timer = setTimeout(() => { child.kill(); reject(new Error('mp_helper_timeout')); }, 90000);
        child.stdout.on('data', (c) => { stdout += c; });
        child.stderr.on('data', (c) => { stderr += c; });
        child.on('error', (e) => { clearTimeout(timer); reject(e); });
        child.on('close', () => { clearTimeout(timer); resolve({ stdout, stderr }); });
        child.stdin.end(JSON.stringify({ method, path, body, headers: extraHeaders || {} }));
      });
      let parsed;
      try { parsed = JSON.parse(out.stdout.trim().split('\n').pop()); }
      catch (e) { throw new HttpError(502, 'mercado_pago', 'Mercado Pago não respondeu.'); }
      if (parsed.status < 200 || parsed.status >= 300) {
        throw new HttpError(502, 'mercado_pago',
          'Mercado Pago respondeu ' + parsed.status + '.');
      }
      return parsed.data || {};
    }
    const res = await this.fetch(MP_API + path, {
      method,
      headers: Object.assign({
        Authorization: 'Bearer ' + this.cfg.mpAccessToken,
        'Content-Type': 'application/json',
      }, extraHeaders || {}),
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new HttpError(502, 'mercado_pago',
        'Mercado Pago respondeu ' + res.status + '.');
    }
    return data;
  }
  createPixPayment(order, orderId, payerEmail) {
    const body = {
      transaction_amount: Number(order.amount),
      description: order.kind === 'creditos'
        ? 'Rota Livre — ' + order.credits + ' créditos de corrida'
        : order.kind === 'radio_amigo'
          ? 'Rota Livre — Rádio Amigo ' +
            (order.lifetime || order.plan === 'vitalicio'
              ? 'vitalício' : '30 dias')
          : 'Rota Livre — rádio dos passageiros ' + order.days + ' dias',
      payment_method_id: 'pix',
      external_reference: orderId,
      payer: { email: payerEmail },
      metadata: { order_id: orderId, uid: order.uid, kind: order.kind },
    };
    if (this.cfg.publicBaseUrl) {
      body.notification_url = this.cfg.publicBaseUrl + '/webhook';
    }
    return this.req('POST', '/v1/payments', body, {
      /* mesma chave em repetição = não cria pagamento duplicado */
      'X-Idempotency-Key': 'rota-livre-' + orderId,
    });
  }
  getPayment(id) {
    return this.req('GET', '/v1/payments/' + encodeURIComponent(id));
  }
}
function paymentView(orderId, order, payment) {
  const tx = (((payment || {}).point_of_interaction || {}).transaction_data) || {};
  return {
    orderId,
    status: (payment && payment.status) || order.mpStatus || '',
    orderStatus: order.status,
    mpStatus: (payment && payment.status) || order.mpStatus || '',
    mpPaymentId: String((payment && payment.id) || order.mpPaymentId || ''),
    amount: Number(order.amount),
    qrCode: tx.qr_code || order.mpQrCode || '',
    qrCodeBase64: tx.qr_code_base64 || order.mpQrCodeBase64 || '',
    ticketUrl: tx.ticket_url || order.mpTicketUrl || '',
    expiresAt: (payment && payment.date_of_expiration) || order.mpExpiresAt || '',
  };
}

/* ---------------- regras do pedido / liberação ---------------- */
function validateOrder(order, pixCfg) {
  if (!order) throw new HttpError(404, 'pedido_nao_encontrado', 'Pedido não encontrado.');
  if (order.kind === 'creditos') {
    const ok = (Number(order.amount) === 5 && Number(order.credits) === 15) ||
               (Number(order.amount) === 10 && Number(order.credits) === 20);
    if (!ok) throw new HttpError(422, 'pedido_invalido', 'Pacote de créditos inválido.');
  } else if (order.kind === 'radio_amigo') {
    const ok = (order.plan === '30d' && Number(order.days) === 30 &&
                !order.lifetime && Number(order.amount) === 7.99) ||
               (order.plan === 'vitalicio' && Number(order.days) === 0 &&
                order.lifetime === true && Number(order.amount) === 14.99);
    if (!ok) throw new HttpError(422, 'pedido_invalido', 'Plano do Rádio Amigo inválido.');
  } else if (order.kind === 'radio_passageiro') {
    const price = Number(order.days) === 30
      ? Number((pixCfg || {}).passRadio30Price)
      : Number(order.days) === 90
        ? Number((pixCfg || {}).passRadio90Price) : NaN;
    if (!price || Number(order.amount) !== price) {
      throw new HttpError(422, 'pedido_invalido', 'Plano do rádio inválido.');
    }
  } else {
    throw new HttpError(422, 'pedido_invalido', 'Tipo de compra inválido.');
  }
}

/*
 * Libera créditos/dias UMA vez só. Transação: relê o pedido; se já
 * estiver confirmado/liberado, não credita de novo. Devolve o pedido
 * atualizado (ou o que já estava).
 */
async function grantIfApproved(db, orderId, payment) {
  const tx = await db.beginTransaction();
  try {
    const order = await db.getDoc('purchaseOrders/' + orderId, tx);
    if (!order) throw new HttpError(404, 'pedido_nao_encontrado', 'Pedido não encontrado.');
    if (order.status === 'confirmado' || order.grantedAt) {
      await db.rollback(tx);
      return { order, granted: false, already: true };
    }
    if (order.status === 'recusado') {
      await db.rollback(tx);
      return { order, granted: false, already: false };
    }
    /* confere o pagamento na fonte antes de liberar qualquer coisa */
    if (!payment || payment.status !== 'approved' ||
        String(payment.external_reference || '') !== String(orderId) ||
        Math.abs(Number(payment.transaction_amount) - Number(order.amount)) > 0.001) {
      await db.rollback(tx);
      return { order, granted: false, already: false };
    }
    const pixCfg = order.kind === 'radio_passageiro'
      ? await db.getDoc('appConfig/pix', tx) : null;
    validateOrder(order, pixCfg);
    const t = nowMs();
    const writes = [];
    const orderPatch = {
      status: 'confirmado',
      provider: 'mercado_pago',
      mpPaymentId: String(payment.id),
      mpStatus: 'approved',
      confirmedAt: t,
      confirmedBy: 'mercadopago',
      grantedAt: t,
      updatedAt: t,
    };
    writes.push(db.updateWrite('purchaseOrders/' + orderId, orderPatch));
    if (order.kind === 'creditos') {
      const cur = await db.getDoc('rideCredits/' + order.uid, tx);
      const base = cur ? Number(cur.balance || 0) : 0; /* lançamento limpo: sem crédito grátis */
      writes.push(db.updateWrite('rideCredits/' + order.uid, {
        balance: base + Number(order.credits),
        spent: cur ? Number(cur.spent || 0) : 0,
        refunded: cur ? Number(cur.refunded || 0) : 0,
        freeGranted: cur ? !!cur.freeGranted : false,
        nome: order.nome || (cur && cur.nome) || '',
        code: order.code || (cur && cur.code) || '',
        lastGrantAt: t,
        lastGrantAmount: Number(order.credits),
        updatedAt: t,
      }));
    } else if (order.kind === 'radio_amigo') {
      const cur = await db.getDoc('friendRadioAccess/' + order.uid, tx);
      const patch = {
        nome: order.nome || (cur && cur.nome) || '',
        code: order.code || (cur && cur.code) || '',
        grantedBy: 'mercadopago',
        updatedAt: t,
      };
      if (order.lifetime || order.plan === 'vitalicio') {
        patch.lifetime = true;
        patch.unlockedUntil = cur ? Number(cur.unlockedUntil || 0) : 0;
      } else {
        patch.lifetime = cur ? !!cur.lifetime : false;
        patch.unlockedUntil =
          Math.max(cur ? Number(cur.unlockedUntil || 0) : 0, t) +
          30 * 24 * 3600 * 1000;
      }
      writes.push(db.updateWrite('friendRadioAccess/' + order.uid, patch));
    } else {
      const cur = await db.getDoc('passRadioAccess/' + order.uid, tx);
      const until = Math.max(cur ? Number(cur.unlockedUntil || 0) : 0, t) +
        Number(order.days) * 24 * 3600 * 1000;
      writes.push(db.updateWrite('passRadioAccess/' + order.uid, {
        unlockedUntil: until,
        nome: order.nome || (cur && cur.nome) || '',
        code: order.code || (cur && cur.code) || '',
        grantedBy: 'mercadopago',
        updatedAt: t,
      }));
    }
    await db.commit(tx, writes);
    return { order: Object.assign({}, order, orderPatch), granted: true, already: false };
  } catch (e) {
    await db.rollback(tx);
    throw e;
  }
}

/* Assinatura do webhook do Mercado Pago (x-signature: ts=...,v1=...).
   Só confere se MP_WEBHOOK_SECRET estiver configurado; mesmo sem ela,
   o pagamento é sempre buscado na API antes de liberar. */
function verifyWebhookSignature(req, paymentId, secret) {
  if (!secret) return true;
  const sig = String(req.headers['x-signature'] || '');
  const requestId = String(req.headers['x-request-id'] || '');
  const parts = {};
  sig.split(',').forEach((p) => {
    const i = p.indexOf('=');
    if (i > 0) parts[p.slice(0, i).trim()] = p.slice(i + 1).trim();
  });
  if (!parts.ts || !parts.v1) return false;
  const manifest = 'id:' + String(paymentId).toLowerCase() +
    ';request-id:' + requestId + ';ts:' + parts.ts + ';';
  const expected = crypto.createHmac('sha256', secret)
    .update(manifest).digest('hex');
  return timingSafeEq(expected, parts.v1);
}

/* ---------------- servidor HTTP ---------------- */
function createApp(deps) {
  deps = deps || {};
  const cfg = deps.config || loadConfig();
  const db = deps.db || new Firestore(cfg, deps.fetchImpl);
  const mp = deps.mp || new MercadoPago(cfg, deps.fetchImpl);
  const verifyToken = deps.verifyToken ||
    ((token) => verifyFirebaseIdToken(token, cfg, deps.fetchImpl));

  async function reconcile(orderId, order) {
    /* consulta o Mercado Pago e libera se já aprovou */
    if (!order.mpPaymentId || order.status === 'confirmado') {
      return { order, payment: null };
    }
    const payment = await mp.getPayment(order.mpPaymentId);
    if (payment.status === 'approved') {
      const r = await grantIfApproved(db, orderId, payment);
      return { order: r.order, payment };
    }
    if (payment.status && payment.status !== order.mpStatus) {
      const patch = { mpStatus: payment.status, updatedAt: nowMs() };
      if (payment.status === 'rejected' || payment.status === 'cancelled') {
        patch.status = 'recusado';
      }
      await db.patchDoc('purchaseOrders/' + orderId, patch);
      order = Object.assign({}, order, patch);
    }
    return { order, payment };
  }

  async function handle(req, res) {
    const url = new URL(req.url, 'http://localhost');
    const path = url.pathname.replace(/\/+$/, '') || '/';
    const send = (status, obj) => {
      const body = JSON.stringify(obj);
      res.writeHead(status, {
        'Content-Type': 'application/json; charset=utf-8',
        'Access-Control-Allow-Origin': cfg.allowedOrigin,
        'Access-Control-Allow-Headers': 'Authorization, Content-Type',
        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
        'Cache-Control': 'no-store',
      });
      res.end(body);
    };
    if (req.method === 'OPTIONS') return send(204, {});
    if (req.method === 'GET' && (path === '/health' || path === '/')) {
      return send(200, {
        ok: true, service: 'rota-livre-mp-server',
        mercadoPagoConfigurado: !!(cfg.mpAccessToken || cfg.mpHelper),
      });
    }

    const readBody = () => new Promise((resolve, reject) => {
      let data = '';
      req.on('data', (c) => {
        data += c;
        if (data.length > 65536) reject(new HttpError(413, 'grande', 'Pedido grande demais.'));
      });
      req.on('end', () => {
        if (!data) return resolve({});
        try { resolve(JSON.parse(data)); }
        catch (e) { reject(new HttpError(400, 'json', 'JSON inválido.')); }
      });
      req.on('error', reject);
    });

    try {
      /* ---- webhook do Mercado Pago (sem login; confere na fonte) ---- */
      if (req.method === 'POST' &&
          (path === '/webhook' || path === '/webhooks/mercadopago')) {
        const body = await readBody();
        const paymentId = (body.data && body.data.id) ||
          url.searchParams.get('data.id') || url.searchParams.get('id') || '';
        const type = body.type || url.searchParams.get('type') || '';
        if (!paymentId || (type && type !== 'payment')) {
          return send(200, { ok: true, ignored: true });
        }
        if (!verifyWebhookSignature(req, paymentId, cfg.mpWebhookSecret)) {
          return send(401, { ok: false, error: 'assinatura_invalida' });
        }
        const payment = await mp.getPayment(paymentId);
        const orderId = String(payment.external_reference || '');
        if (!orderId) return send(200, { ok: true, ignored: true });
        if (payment.status === 'approved') {
          await grantIfApproved(db, orderId, payment);
        } else {
          const order = await db.getDoc('purchaseOrders/' + orderId);
          if (order && order.status !== 'confirmado') {
            const patch = {
              provider: 'mercado_pago',
              mpPaymentId: String(payment.id),
              mpStatus: payment.status || '',
              updatedAt: nowMs(),
            };
            if (payment.status === 'rejected' || payment.status === 'cancelled') {
              patch.status = 'recusado';
            }
            await db.patchDoc('purchaseOrders/' + orderId, patch);
          }
        }
        return send(200, { ok: true });
      }

      /* ---- rotas do comprador (login do Firebase obrigatório) ---- */
      const auth = /^Bearer\s+(.+)$/i.exec(req.headers.authorization || '');
      if (!auth) throw new HttpError(401, 'sem_login', 'Faça login de novo.');
      const user = await verifyToken(auth[1]);

      if (req.method === 'POST' && path === '/payments') {
        const body = await readBody();
        const orderId = String(body.orderId || '').trim();
        if (!orderId || orderId.includes('/')) {
          throw new HttpError(400, 'sem_pedido', 'Pedido não informado.');
        }
        let order = await db.getDoc('purchaseOrders/' + orderId);
        if (!order) throw new HttpError(404, 'pedido_nao_encontrado', 'Pedido não encontrado.');
        if (order.uid !== user.uid) {
          throw new HttpError(403, 'outro_usuario', 'Esse pedido é de outra conta.');
        }
        if (order.status === 'confirmado') return send(200, paymentView(orderId, order, null));
        if (order.status === 'recusado') {
          throw new HttpError(422, 'recusado', 'Esse pedido foi recusado; faça um novo.');
        }
        const pixCfg = order.kind === 'radio_passageiro'
          ? await db.getDoc('appConfig/pix') : null;
        validateOrder(order, pixCfg);
        /* já existe pagamento deste pedido: reconcilia em vez de criar outro */
        if (order.mpPaymentId) {
          const r = await reconcile(orderId, order);
          return send(200, paymentView(orderId, r.order, r.payment));
        }
        const email = String(body.payerEmail || body.email || user.email || '').trim();
        if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
          return send(422, {
            ok: false, error: 'email_necessario', code: 'email_necessario',
            message: 'Informe um e-mail pra gerar o Pix.',
            needsEmail: true, orderId,
          });
        }
        const payment = await mp.createPixPayment(order, orderId, email);
        const view = paymentView(orderId, order, payment);
        const patch = {
          provider: 'mercado_pago',
          mpPaymentId: view.mpPaymentId,
          mpStatus: view.mpStatus,
          mpQrCode: view.qrCode,
          mpQrCodeBase64: view.qrCodeBase64,
          mpTicketUrl: view.ticketUrl,
          mpExpiresAt: view.expiresAt,
          updatedAt: nowMs(),
        };
        await db.patchDoc('purchaseOrders/' + orderId, patch);
        order = Object.assign({}, order, patch);
        if (payment.status === 'approved') {
          const r = await grantIfApproved(db, orderId, payment);
          order = r.order;
        }
        return send(201, paymentView(orderId, order, payment));
      }

      const getMatch = /^\/payments\/([^/]+)$/.exec(path);
      if (req.method === 'GET' && getMatch) {
        const orderId = decodeURIComponent(getMatch[1]);
        let order = await db.getDoc('purchaseOrders/' + orderId);
        if (!order) throw new HttpError(404, 'pedido_nao_encontrado', 'Pedido não encontrado.');
        if (order.uid !== user.uid) {
          throw new HttpError(403, 'outro_usuario', 'Esse pedido é de outra conta.');
        }
        const r = await reconcile(orderId, order);
        return send(200, paymentView(orderId, r.order, r.payment));
      }

      return send(404, { ok: false, error: 'rota_nao_encontrada' });
    } catch (e) {
      const status = e instanceof HttpError ? e.status : 500;
      if (status >= 500) console.error('[mp-server]', e && e.message);
      return send(status, {
        ok: false,
        error: (e && e.code) || 'erro',
        code: (e && e.code) || 'erro',
        message: (e && e.message) || 'Erro inesperado.',
      });
    }
  }

  const server = http.createServer((req, res) => { handle(req, res); });
  return { server, config: cfg };
}

if (require.main === module) {
  const { server, config } = createApp();
  server.listen(config.port, () => {
    console.log('[mp-server] ouvindo na porta ' + config.port +
      ' · Mercado Pago ' + ((config.mpAccessToken || config.mpHelper) ? 'configurado' : 'SEM token') +
      ' · projeto ' + config.projectId);
  });
}

module.exports = {
  createApp, loadConfig, Firestore, MercadoPago,
  verifyFirebaseIdToken, verifyWebhookSignature,
  validateOrder, grantIfApproved, paymentView,
  encodeValue, decodeValue,
};
