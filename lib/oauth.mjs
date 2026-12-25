// 简蛋 TokenPlan OAuth（授权码 + PKCE + DPoP）客户端
import http from 'node:http'
import crypto from 'node:crypto'
import {
  OAUTH_CLIENT_ID,
  OAUTH_SCOPES,
  DESKTOP_URLLIB_UA,
  OAUTH_AUTHORIZE_ENDPOINT,
  OAUTH_TOKEN_ENDPOINT,
  ACCOUNT_ENDPOINT,
  CLIENT_APP_HEADER,
  deviceHeaders,
  detectDesktopUA,
  normalizeOrigin,
} from './const.mjs'
import { b64url, sha256, createDpopProof, generateDpopKey, athOf, updateClockOffsetFromHeaders } from './dpop.mjs'

export function randomState() {
  // 桌面端 secrets.token_urlsafe(32)
  return crypto.randomBytes(32).toString('base64url')
}

export async function createPkce() {
  const verifier = crypto.randomBytes(48).toString('base64url')
  const challenge = b64url(await sha256(verifier))
  return { verifier, challenge }
}

export function buildAuthorizeUrl({ origin, redirectUri, state, codeChallenge, installationId }) {
  const base = normalizeOrigin(origin)
  const u = new URL(OAUTH_AUTHORIZE_ENDPOINT, base)
  u.searchParams.set('response_type', 'code')
  u.searchParams.set('client_id', OAUTH_CLIENT_ID)
  u.searchParams.set('redirect_uri', redirectUri)
  u.searchParams.set('state', state)
  u.searchParams.set('code_challenge', codeChallenge)
  u.searchParams.set('code_challenge_method', 'S256')
  u.searchParams.set('scope', OAUTH_SCOPES)
  if (installationId) u.searchParams.set('installation_id', installationId)
  return u.toString()
}

// 桌面端用 urllib 发这些请求：头部键名会被 .title()，并带 Accept-Encoding: identity / Connection: close
function wireTitle(name) {
  return String(name).toLowerCase().replace(/(^|-)([a-z])/g, (_m, p, c) => p + c.toUpperCase())
}

/** 资源请求的身份头（与桌面端 build_resource_headers 经 urllib 发出后一致：不含设备头） */
function attributionHeaders() {
  return {
    [wireTitle('x-client-app')]: CLIENT_APP_HEADER,
    [wireTitle('user-agent')]: detectDesktopUA(),
    'Accept-Encoding': 'identity',
    Connection: 'close',
  }
}

/** 令牌接口的设备头（与桌面端 _device_headers 经 urllib .title() 后一致） */
function desktopDeviceHeaders() {
  const dev = deviceHeaders()
  return {
    'X-Tokenrhythm-Device-Name': dev['x-tokenrhythm-device-name'],
    'X-Tokenrhythm-Device-Os': dev['x-tokenrhythm-device-os'],
    'User-Agent': detectDesktopUA(),
    'X-Client-App': CLIENT_APP_HEADER,
  }
}

// 桌面端 token 交换超时 15s
const TOKEN_TIMEOUT_MS = 15_000
function timeoutSignal(signal, ms) {
  const t = AbortSignal.timeout(ms)
  if (!signal) return t
  if (typeof AbortSignal.any === 'function') return AbortSignal.any([signal, t])
  return t
}

function expiresAtFrom(t, now = Date.now()) {
  const raw = Number(t?.expires_in)
  const seconds = Number.isFinite(raw) ? Math.max(30, raw) : 900
  return now + seconds * 1000
}

function accountIdFrom(t) {
  return (
    t?.account_id ||
    t?.accountId ||
    (t?.account && typeof t.account === 'object' ? t.account.id : '') ||
    ''
  )
}

function errorText(data, text, status) {
  const e = data?.error
  return (
    data?.error_description ||
    (typeof e === 'string' ? e : e?.message || e?.code) ||
    data?.message ||
    data?.code ||
    (text ? String(text).slice(0, 300) : '') ||
    `HTTP ${status}`
  )
}

function errorCode(data) {
  const e = data?.error
  return String((typeof e === 'string' ? e : e?.code || e?.type) || data?.code || '')
}

/**
 * 调用 /api/oauth/token。遇到 DPoP nonce 要求时用返回的 nonce 重试一次。
 * @returns {Promise<{ok:boolean, status:number, data:any, error?:string, errorCode?:string}>}
 */
export async function tokenRequest({
  origin,
  form,
  dpopKey,
  includeDeviceHeaders = false,
  fetchImpl = fetch,
  signal,
}) {
  const base = normalizeOrigin(origin)
  const url = new URL(OAUTH_TOKEN_ENDPOINT, base).toString()
  const body = new URLSearchParams(form).toString()

  const attempt = async (nonce) => {
    const proof = await createDpopProof(dpopKey, { htm: 'POST', htu: url, nonce })
    const headers = {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
      Dpop: proof,
      'Accept-Encoding': 'identity',
      Connection: 'close',
      // 桌面端换 token 带设备头；刷新 token 不带设备头，由 urllib 补默认 UA
      ...(includeDeviceHeaders ? desktopDeviceHeaders() : { 'User-Agent': DESKTOP_URLLIB_UA }),
    }
    const res = await fetchImpl(url, {
      method: 'POST',
      headers,
      body,
      signal: timeoutSignal(signal, TOKEN_TIMEOUT_MS),
    })
    updateClockOffsetFromHeaders(url, res.headers)
    const text = await res.text()
    let data = null
    try {
      data = text ? JSON.parse(text) : null
    } catch {
      data = null
    }
    return { res, data, text }
  }

  let { res, data, text } = await attempt(undefined)
  const nonce = res.headers.get('dpop-nonce')?.trim()
  const errCode = errorCode(data)
  const needNonce =
    Boolean(nonce) &&
    (res.status === 400 || res.status === 401) &&
    (/nonce/i.test(errCode) ||
      /nonce/i.test(res.headers.get('www-authenticate') || '') ||
      !errCode)
  if (needNonce) {
    ;({ res, data, text } = await attempt(nonce))
  }

  if (!res.ok) {
    return {
      ok: false,
      status: res.status,
      data,
      error: errorText(data, text, res.status),
      errorCode: errorCode(data),
    }
  }
  return { ok: true, status: res.status, data }
}

function tokenFromResponse(t, fallbackScope) {
  return {
    access: t.access_token,
    refresh: t.refresh_token || '',
    expires: expiresAtFrom(t),
    scope: t.scope || fallbackScope,
    tokenType: t.token_type || 'DPoP',
    accountId: accountIdFrom(t),
    sessionId: t.session_id || t.sessionId || '',
  }
}

/** 用授权码换取 token，并生成 DPoP 密钥 */
export async function exchangeAuthorizationCode({
  origin,
  code,
  redirectUri,
  codeVerifier,
  fetchImpl = fetch,
  signal,
}) {
  const dpopKey = await generateDpopKey()
  const r = await tokenRequest({
    origin,
    form: {
      grant_type: 'authorization_code',
      client_id: OAUTH_CLIENT_ID,
      code,
      redirect_uri: redirectUri,
      code_verifier: codeVerifier,
    },
    dpopKey,
    includeDeviceHeaders: true,
    fetchImpl,
    signal,
  })
  if (!r.ok) return { ok: false, error: r.error, errorCode: r.errorCode, status: r.status }
  const t = r.data || {}
  if (!t.access_token) return { ok: false, error: '简蛋没有返回 access_token' }
  // 与桌面端一致：client_id 必须匹配，返回的 scope 必须覆盖申请的 scope
  const returnedClient = t.client_id || ''
  if (returnedClient && returnedClient !== OAUTH_CLIENT_ID) {
    return { ok: false, error: '登录环境不匹配（client_id 不一致）', errorCode: 'origin_mismatch' }
  }
  const token = tokenFromResponse(t, OAUTH_SCOPES)
  const granted = new Set(String(token.scope || '').split(/\s+/).filter(Boolean))
  const missing = OAUTH_SCOPES.split(/\s+/).filter((s) => !granted.has(s))
  if (missing.length) {
    return {
      ok: false,
      error: `授权范围不匹配，缺少权限：${missing.join(', ')}`,
      errorCode: 'invalid_scope',
    }
  }
  return {
    ok: true,
    token: {
      ...token,
      ...dpopKey,
    },
  }
}

/** 用 refresh_token 续期（保留原 DPoP 密钥） */
export async function refreshAccessToken({ origin, auth, fetchImpl = fetch, signal }) {
  if (!auth?.refresh) return { ok: false, error: '没有 refresh_token', invalidGrant: true }
  const r = await tokenRequest({
    origin,
    form: {
      grant_type: 'refresh_token',
      client_id: OAUTH_CLIENT_ID,
      refresh_token: auth.refresh,
    },
    dpopKey: auth,
    includeDeviceHeaders: false,
    fetchImpl,
    signal,
  })
  if (!r.ok) {
    const invalid =
      /invalid_grant|invalid_token|token_invalid|account_token_invalid|account_session|expired|revoked|unauthorized/i.test(
        `${r.errorCode} ${r.error || ''}`,
      )
    return { ok: false, error: r.error, invalidGrant: invalid, status: r.status }
  }
  const t = r.data || {}
  if (!t.access_token) return { ok: false, error: '简蛋没有返回 access_token' }
  return {
    ok: true,
    token: {
      access: t.access_token,
      refresh: t.refresh_token || auth.refresh,
      expires: expiresAtFrom(t),
      scope: t.scope || auth.scope,
      accountId: accountIdFrom(t) || auth.accountId || '',
      sessionId: t.session_id || t.sessionId || auth.sessionId || '',
    },
  }
}

/** 读取当前登录账号资料（GET /api/v1/oauth/account?client_id=...） */
export async function fetchAccountProfile({ origin, auth, fetchImpl = fetch, signal }) {
  const base = normalizeOrigin(origin)
  const url = new URL(ACCOUNT_ENDPOINT, base)
  url.searchParams.set('client_id', OAUTH_CLIENT_ID)
  const ath = await athOf(auth.access)

  const attempt = async (nonce) => {
    const proof = await createDpopProof(auth, { htm: 'GET', htu: url.toString(), ath, nonce })
    const res = await fetchImpl(url.toString(), {
      method: 'GET',
      headers: {
        ...attributionHeaders(),
        Accept: 'application/json',
        Authorization: `DPoP ${auth.access}`,
        Dpop: proof,
      },
      signal,
    })
    updateClockOffsetFromHeaders(url.toString(), res.headers)
    const text = await res.text()
    let json = null
    try {
      json = text ? JSON.parse(text) : null
    } catch {
      json = null
    }
    return { res, text, json }
  }

  let { res, text, json } = await attempt(undefined)
  const nonce = res.headers.get('dpop-nonce')?.trim()
  if (
    nonce &&
    (res.status === 400 || res.status === 401) &&
    (/nonce/i.test(res.headers.get('www-authenticate') || '') ||
      /nonce/i.test(String(json?.code || json?.error?.code || json?.error || '')))
  ) {
    ;({ res, text, json } = await attempt(nonce))
  }
  if (!res.ok) {
    return { ok: false, status: res.status, error: errorText(json, text, res.status) }
  }
  const d = json?.data ?? json ?? {}
  return {
    ok: true,
    profile: {
      accountId: d.account_id || '',
      sessionId: d.session_id || '',
      displayName: d.display_name || '',
      maskedPhone: d.masked_phone || '',
      links: d.links && typeof d.links === 'object' ? d.links : {},
    },
  }
}

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch])
}

/**
 * 启动本机回环 HTTP 服务接收授权回调。
 * 返回 { redirectUri, waitForCode(), close() }。
 * port 指定端口被占用时自动改用系统分配的空闲端口。
 */
export function startLoopbackServer({
  port = 0,
  path = '/oauth/callback',
  timeoutMs = 300_000,
  expectedState,
  signal,
} = {}) {
  return new Promise((resolve, reject) => {
    const requestPath = path.startsWith('/') ? path : `/${path}`
    let resolveCode
    let rejectCode
    let finished = false
    let started = false
    let timer = null
    let onAbort = null
    const codePromise = new Promise((res, rej) => {
      resolveCode = res
      rejectCode = rej
    })
    // 防止外部不等待 waitForCode 时出现未处理的 rejection
    codePromise.catch(() => {})

    const server = http.createServer((req, res) => {
      let u
      try {
        u = new URL(req.url || '/', 'http://127.0.0.1')
      } catch {
        res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8' })
        res.end('Bad request')
        return
      }
      if (u.pathname !== requestPath) {
        res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' })
        res.end('Not found')
        return
      }
      const code = u.searchParams.get('code')
      const state = u.searchParams.get('state')
      const error = u.searchParams.get('error')
      const desc = u.searchParams.get('error_description')
      const stateOk = expectedState === undefined || state === expectedState
      const ok = Boolean(code) && stateOk
      res.writeHead(200, {
        'content-type': 'text/html; charset=utf-8',
        'cache-control': 'no-store',
      })
      res.end(
        `<!doctype html><meta charset="utf-8"><title>简蛋登录</title><body style="font-family:system-ui;padding:40px"><h2>${
          ok ? '登录成功' : '登录未完成'
        }</h2><p>${escapeHtml(
          ok
            ? '可以关闭此页面，回到 magpie。'
            : !stateOk
              ? '登录校验失败（state 不匹配），请回到 magpie 重新登录。'
              : desc || error || '未收到授权码',
        )}</p></body>`,
      )
      if (finished) return
      finished = true
      shutdown()
      if (ok) resolveCode({ code, state })
      else if (!stateOk) rejectCode(new Error('登录校验失败（state 不匹配），请重试'))
      else rejectCode(new Error(desc || error || '授权被拒绝'))
    })

    const shutdown = () => {
      if (timer) clearTimeout(timer)
      if (signal && onAbort) signal.removeEventListener('abort', onAbort)
      try {
        server.close()
      } catch {
        // ignore
      }
    }
    const fail = (err) => {
      if (finished) return
      finished = true
      shutdown()
      if (!started) reject(err)
      rejectCode(err)
    }

    server.on('clientError', (_err, socket) => {
      try {
        socket.end('HTTP/1.1 400 Bad Request\r\n\r\n')
      } catch {
        // ignore
      }
    })

    const listen = (tryPort, allowFallback) => {
      server.once('error', (err) => {
        if (allowFallback && err?.code === 'EADDRINUSE' && tryPort !== 0) {
          listen(0, false)
          return
        }
        fail(err)
      })
      server.listen(tryPort, '127.0.0.1', () => {
        const addr = server.address()
        const actualPort = typeof addr === 'object' && addr ? addr.port : tryPort
        const redirectUri = `http://127.0.0.1:${actualPort}${requestPath}`
        timer = setTimeout(
          () => fail(new Error('登录超时，请重试')),
          Math.max(1000, Number(timeoutMs) || 300_000),
        )
        if (timer.unref) timer.unref()
        onAbort = () => fail(new Error('登录已取消'))
        if (signal) {
          if (signal.aborted) {
            fail(new Error('登录已取消'))
            return
          }
          signal.addEventListener('abort', onAbort, { once: true })
        }
        started = true
        resolve({
          redirectUri,
          waitForCode: () => codePromise,
          close: () => fail(new Error('登录已关闭')),
        })
      })
    }
    listen(port || 0, true)
  })
}
