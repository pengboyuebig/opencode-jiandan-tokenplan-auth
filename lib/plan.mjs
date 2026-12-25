// 简蛋 TokenPlan 上游接口客户端（DPoP 授权路径 + 模型/额度转换）
import crypto from 'node:crypto'
import {
  PROVIDER_ID,
  PLAN_MODELS_ENDPOINT,
  PLAN_ENDPOINT,
  LIST_PLANS_ENDPOINT,
  PUBLIC_MODELS_ENDPOINT,
  CLIENT_APP_HEADER,
  detectDesktopUA,
  normalizeOrigin,
} from './const.mjs'
import { createDpopProof, athOf, updateClockOffsetFromHeaders } from './dpop.mjs'
import { errorCodeOf } from './errors.mjs'

/** 由任意种子派生稳定的 UUID 形态会话 id */
export function conversationIdFromSeed(seed) {
  if (!seed) return crypto.randomUUID()
  const h = crypto.createHash('sha256').update(String(seed)).digest('hex')
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-5${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20, 32)}`
}

/** 由首条用户消息派生稳定的会话 id（X-Conversation-Id 要求标准 UUID） */
export function conversationIdFromBody(bodyText) {
  let seed = ''
  try {
    const body = typeof bodyText === 'string' ? JSON.parse(bodyText) : bodyText
    if (typeof body?.input === 'string') seed = body.input
    if (!seed) {
      const msgs = Array.isArray(body?.messages)
        ? body.messages
        : Array.isArray(body?.input)
          ? body.input
          : []
      const first =
        msgs.find((m) => m && m.role === 'user') || msgs.find((m) => m && m.type === 'message')
      if (first) {
        const c = first.content
        if (typeof c === 'string') seed = c
        else if (Array.isArray(c)) {
          seed = c
            .map((p) => (typeof p === 'string' ? p : p?.text || p?.input_text || ''))
            .join('')
        }
      }
    }
  } catch {
    // 忽略：无 body 时用随机值
  }
  return seed ? conversationIdFromSeed(seed) : crypto.randomUUID()
}

// 与桌面端 urllib 发出的 build_resource_headers 一致：只带客户端标识，设备头仅 OAuth 令牌接口发送
function commonHeaders() {
  return {
    'X-Client-App': CLIENT_APP_HEADER,
    'User-Agent': detectDesktopUA(),
    'Accept-Encoding': 'identity',
    Connection: 'close',
  }
}

/** 带 DPoP 的授权请求（TokenPlan 接口，authorization: DPoP <access>） */
export async function dpopFetch({
  origin,
  auth,
  path,
  method = 'GET',
  headers = {},
  body,
  nonce,
  fetchImpl = fetch,
  signal,
}) {
  const base = normalizeOrigin(origin)
  const url = new URL(path, base).toString()
  const ath = await athOf(auth.access)
  const proof = await createDpopProof(auth, { htm: method, htu: url, nonce, ath })
  const h = new Headers(headers)
  for (const [k, v] of Object.entries(commonHeaders())) h.set(k, v)
  h.set('Authorization', `DPoP ${auth.access}`)
  // 桌面端 urllib 会把 "DPoP" .title() 成 "Dpop"
  h.set('Dpop', proof)
  if (!h.has('accept')) h.set('Accept', 'application/json')
  if (body != null && !h.has('content-type')) h.set('Content-Type', 'application/json')
  const res = await fetchImpl(url, { method, headers: h, body, signal })
  updateClockOffsetFromHeaders(url, res?.headers)
  return res
}

function responseNonce(res) {
  return res.headers?.get?.('dpop-nonce')?.trim() || ''
}

export function isNonceChallenge(res, json) {
  if (!res || (res.status !== 400 && res.status !== 401)) return false
  const nonce = res.headers?.get?.('dpop-nonce')?.trim()
  if (!nonce) return false
  const code = errorCodeOf(json)
  return (
    /nonce/i.test(code) ||
    /nonce/i.test(res.headers?.get?.('www-authenticate') || '') ||
    !code
  )
}

const AUTH_ERROR_CODES = new Set([
  '401',
  'ACCOUNT_TOKEN_EXPIRED',
  'ACCOUNT_TOKEN_INVALID',
  'AUTHENTICATION_ERROR',
  'UNAUTHORIZED',
  'INVALID_TOKEN',
  'TOKEN_EXPIRED',
])

function isAuthError(status, code) {
  return status === 401 || AUTH_ERROR_CODES.has(String(code || '').toUpperCase())
}

export function errorInfo(res, json, text) {
  const status = res.status
  const e = json?.error
  const code = errorCodeOf(json)
  const message =
    json?.message ||
    (typeof e === 'object' ? e?.message : typeof e === 'string' ? e : '') ||
    json?.error_description ||
    (text ? String(text).slice(0, 300) : '') ||
    `HTTP ${status}`
  const nonceChallenge = isNonceChallenge(res, json)
  return {
    code,
    message: String(message),
    nonceChallenge,
    authError: !nonceChallenge && isAuthError(status, code),
  }
}

function isEnvelopeOk(res, json) {
  if (!res.ok) return false
  if (json && typeof json === 'object' && 'code' in json) {
    return json.code === 0 || json.code === '0'
  }
  return true
}

async function readJsonSafe(res) {
  const text = await res.text()
  let json = null
  try {
    json = text ? JSON.parse(text) : null
  } catch {
    json = null
  }
  return { json, text }
}

/** 读取套餐信息：GET /api/payments/os/v1/getMyPlan */
export async function fetchMyPlan({ origin, auth, nonce, fetchImpl = fetch, signal }) {
  try {
    const res = await dpopFetch({
      origin,
      auth,
      path: PLAN_ENDPOINT,
      nonce,
      fetchImpl,
      signal,
    })
    const { json, text } = await readJsonSafe(res)
    const nonceOut = responseNonce(res)
    if (!isEnvelopeOk(res, json)) {
      const err = errorInfo(res, json, text)
      return { ok: false, status: res.status, error: err.message, errorCode: err.code, authError: err.authError, nonceChallenge: err.nonceChallenge, nonce: nonceOut }
    }
    return { ok: true, status: res.status, data: json?.data ?? json ?? {}, nonce: nonceOut }
  } catch (e) {
    return { ok: false, status: 0, error: e?.message || '网络请求失败', networkError: true }
  }
}

/** 读取套餐目录（用于把剩余积分换算成总额度）：GET /api/os/v1/listPlans */
export async function fetchListPlans({ origin, auth, nonce, fetchImpl = fetch, signal }) {
  try {
    const res = await dpopFetch({
      origin,
      auth,
      path: LIST_PLANS_ENDPOINT,
      nonce,
      fetchImpl,
      signal,
    })
    const { json, text } = await readJsonSafe(res)
    const nonceOut = responseNonce(res)
    if (!isEnvelopeOk(res, json)) {
      const err = errorInfo(res, json, text)
      return { ok: false, status: res.status, error: err.message, errorCode: err.code, authError: err.authError, nonceChallenge: err.nonceChallenge, nonce: nonceOut }
    }
    const items = Array.isArray(json?.data?.items) ? json.data.items : []
    return { ok: true, status: res.status, items, giftModelIds: json?.data?.giftModelIds || [], nonce: nonceOut }
  } catch (e) {
    return { ok: false, status: 0, error: e?.message || '网络请求失败', networkError: true }
  }
}

export function isChatModel(m) {
  if (!m || typeof m !== 'object') return false
  if (m.type && m.type !== 'chat') return false
  if (m.status === 'offline' || m.status === 'deprecated') return false
  const caps = m.capabilities || {}
  const pc = m.protocolCapabilities || {}
  if (Object.keys(pc).length) {
    return Boolean(pc.openai?.available || pc.anthropic?.available)
  }
  if (caps.openai === false && caps.anthropic === false) return false
  return true
}

/** 读取 TokenPlan 可用模型：GET /api/easy_egg/v1/models（失败回退公开目录） */
export async function fetchPlanModels({ origin, auth, nonce, fetchImpl = fetch, signal }) {
  let planAuthError = null
  if (auth?.access) {
    try {
      const res = await dpopFetch({
        origin,
        auth,
        path: PLAN_MODELS_ENDPOINT,
        nonce,
        fetchImpl,
        signal,
      })
      const { json, text } = await readJsonSafe(res)
      const nonceOut = responseNonce(res)
      if (isEnvelopeOk(res, json)) {
        const list = Array.isArray(json?.data) ? json.data : Array.isArray(json?.models) ? json.models : null
        if (list) return { ok: true, models: list.filter(isChatModel), source: 'plan', nonce: nonceOut }
      } else {
        const err = errorInfo(res, json, text)
        if (err.authError || err.nonceChallenge) {
          return { ok: false, status: res.status, authError: err.authError, nonceChallenge: err.nonceChallenge, error: err.message, errorCode: err.code, nonce: nonceOut }
        }
        planAuthError = { status: res.status, error: err.message }
      }
    } catch (e) {
      planAuthError = { status: 0, error: e?.message || '网络请求失败' }
    }
  }
  try {
    const res = await fetchImpl(new URL(PUBLIC_MODELS_ENDPOINT, normalizeOrigin(origin)).toString(), {
      headers: commonHeaders(),
      signal,
    })
    const { json, text } = await readJsonSafe(res)
    if (!res.ok) {
      const err = errorInfo(res, json, text)
      return { ok: false, status: res.status, error: err.message, authError: false }
    }
    const list = Array.isArray(json?.data) ? json.data : Array.isArray(json) ? json : []
    return { ok: true, models: list.filter(isChatModel), source: 'public' }
  } catch (e) {
    return {
      ok: false,
      status: planAuthError?.status || 0,
      error: planAuthError?.error || e?.message || '网络请求失败',
      networkError: !planAuthError,
    }
  }
}

function toNumber(value) {
  if (value === null || value === undefined || value === '') return null
  const n = Number(value)
  return Number.isFinite(n) ? n : null
}

function toIso(value) {
  if (value === null || value === undefined || value === '') return undefined
  if (typeof value === 'number' && Number.isFinite(value)) {
    const ms = value < 1e12 ? value * 1000 : value
    return new Date(ms).toISOString()
  }
  if (typeof value === 'string' && /^\d+(\.\d+)?$/.test(value)) {
    const n = Number(value)
    return new Date(n < 1e12 ? n * 1000 : n).toISOString()
  }
  return String(value)
}

/** 格式化积分数值：46006.20143096 → "46,006.2" */
export function formatCredits(value) {
  const n = toNumber(value)
  if (n === null) return ''
  return n.toLocaleString('en-US', { maximumFractionDigits: 2 })
}

function round2(n) {
  return Math.round(n * 100) / 100
}

function pickSubscription(plan) {
  return (
    plan?.subscription ||
    plan?.currentSubscription ||
    plan?.current_subscription ||
    plan?.data?.subscription ||
    null
  )
}

function matchPlanItem(items, sub) {
  if (!Array.isArray(items) || !items.length || !sub) return null
  const code = sub.planCode || sub.plan_code || sub.planName
  if (!code) return null
  const matches = items.filter((it) => it && (it.planCode === code || it.plan_code === code))
  if (!matches.length) return null
  const version = toNumber(sub.planVersion ?? sub.plan_version)
  if (version !== null) {
    const exact = matches.find((it) => toNumber(it.planVersion ?? it.plan_version) === version)
    if (exact) return exact
  }
  return matches.sort((a, b) => (toNumber(b.planVersion ?? b.plan_version) || 0) - (toNumber(a.planVersion ?? a.plan_version) || 0))[0]
}

/** 把 getMyPlan + listPlans 归一化成 magpie auth.usage 的返回值 */
export function buildUsage({ plan = {}, plans = [], profile = {} } = {}) {
  const sub = pickSubscription(plan) || plan
  const planCode = sub?.planCode ?? sub?.plan_code ?? ''
  const planName = sub?.planName ?? sub?.plan_name ?? ''
  const available = toNumber(
    plan?.availableCredits ?? plan?.available_credits ?? plan?.available ?? sub?.availableCredits,
  )
  const match = matchPlanItem(plans, { ...sub, planCode })
  const total = toNumber(match?.credits ?? plan?.totalCredits ?? plan?.total_credits)
  const startedAt = toIso(sub?.startedAt ?? sub?.started_at)
  const expiresAt = toIso(sub?.expiresAt ?? sub?.expires_at ?? plan?.until)
  const renewal = String(sub?.renewalStatus ?? sub?.renewal_status ?? '').toUpperCase()
  const renew = renewal ? (/AUTO|RENEW/.test(renewal) ? 'auto' : 'off') : undefined

  const out = { windows: [] }
  if (planName || planCode) out.plan = planName || planCode
  const user = profile?.displayName || profile?.maskedPhone || plan?.displayName || plan?.maskedPhone
  if (user) out.user = user
  if (expiresAt) out.until = expiresAt
  if (renew) out.renew = renew

  if (available !== null) {
    let span
    if (startedAt && expiresAt) {
      const sec = Math.round((Date.parse(expiresAt) - Date.parse(startedAt)) / 1000)
      if (Number.isFinite(sec) && sec > 0) span = sec
    }
    const timeFields = {
      ...(expiresAt ? { resetsAt: expiresAt } : {}),
      ...(startedAt ? { startsAt: startedAt } : {}),
      ...(span ? { span } : {}),
    }
    if (total !== null && total > 0) {
      const usedAmount = Math.max(0, total - available)
      const usedPct = (usedAmount / total) * 100
      out.windows.push({
        name: '本期额度',
        used: round2(usedPct),
        amount: round2(usedAmount),
        limit: round2(total),
        unit: '积分',
        display: `剩余 ${formatCredits(available)} / ${formatCredits(total)} 积分`,
        ...timeFields,
      })
    } else {
      out.windows.push({
        name: 'TokenPlan 积分',
        balance: round2(available),
        unit: '积分',
        balanceText: formatCredits(available),
        display: `剩余 ${formatCredits(available)} 积分`,
        ...timeFields,
      })
    }
  }
  return out
}

/** 把上游模型条目转成 magpie / OpenCode 模型对象 */
export function toMagpieModel(m, base = {}, { baseURL, npm } = {}) {
  const id = m.id || m.model || m.name
  const caps = m.capabilities || {}
  const pc = m.protocolCapabilities || {}
  const openaiOk = pc.openai ? pc.openai.available !== false : caps.openai !== false
  const anthropicOk = pc.anthropic ? pc.anthropic.available !== false : Boolean(caps.anthropic)
  const useAnthropic = !openaiOk && anthropicOk

  const ctx =
    toNumber(m.contextWindow ?? m.context_window ?? m.context_length) ||
    toNumber(base?.limit?.context) ||
    128000
  const out =
    toNumber(m.maxOutputTokens ?? m.max_output_tokens) ||
    toNumber(base?.limit?.output) ||
    32000
  const vision = Boolean(
    m.supportsVision ?? caps.vision ?? (Array.isArray(m.modalities) && m.modalities.includes('image')),
  )
  const reasoning = Boolean(m.supportsReasoning ?? caps.reasoning)
  const tools = m.supportsTools ?? caps.tools ?? true
  const multiplier = toNumber(m.multiplier)
  const efforts = Array.isArray(m.reasoningSupportedEfforts) ? m.reasoningSupportedEfforts : []
  const variants = efforts.length
    ? Object.fromEntries(efforts.map((e) => [String(e), {}]))
    : undefined

  const model = {
    ...base,
    id,
    name: m.name || m.displayName || id,
    limit: { ...(base.limit || {}), context: ctx, output: out },
    reasoning,
    tool_call: Boolean(tools),
    modalities: { input: vision ? ['text', 'image'] : ['text'], output: ['text'] },
    capabilities: {
      ...(base.capabilities || {}),
      reasoning,
      toolcall: Boolean(tools),
      attachment: vision,
      temperature: true,
      input: { text: true, ...(vision ? { image: true } : {}) },
      output: { text: true },
    },
    ...(variants ? { variants } : {}),
    ...(multiplier === 0 ? { free: true } : {}),
    ...(multiplier !== null && multiplier > 0 ? { rate: `x${m.multiplier}` } : {}),
    providerID: base.providerID || PROVIDER_ID,
    status: m.status === 'offline' || m.status === 'deprecated' ? 'deprecated' : base.status || 'active',
    options: base.options || {},
    headers: base.headers || {},
    release_date: base.release_date || '',
  }
  if (baseURL) {
    model.api = {
      id,
      url: baseURL,
      npm: useAnthropic ? '@ai-sdk/anthropic' : npm || '@ai-sdk/openai-compatible',
    }
  } else if (base.api) {
    model.api = { ...base.api, id, ...(useAnthropic ? { npm: '@ai-sdk/anthropic' } : {}) }
  }
  if (!model.cost) model.cost = { input: 0, output: 0, cache: { read: 0, write: 0 } }
  return model
}
