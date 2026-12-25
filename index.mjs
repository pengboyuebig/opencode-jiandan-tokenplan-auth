// 简蛋 TokenPlan 供应商插件（magpie / OpenCode v1）
import crypto from 'node:crypto'
import fs from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import {
  PROVIDER_ID,
  PROVIDER_NAME,
  PLUGIN_VERSION,
  DEFAULT_ORIGIN,
  DEFAULT_CALLBACK_PORT,
  DEFAULT_CALLBACK_PATH,
  DEFAULT_LOGIN_TIMEOUT_MS,
  CLIENT_APP_HEADER,
  PLAN_API_PREFIX,
  MODELS_TTL_MS,
  PLANS_TTL_MS,
  normalizeOrigin,
  detectDesktopUA,
  findDesktopInstallationId,
} from './lib/const.mjs'
import { athOf, createDpopProof, updateClockOffsetFromHeaders } from './lib/dpop.mjs'
import { errorCodeFromText } from './lib/errors.mjs'
import {
  buildAuthorizeUrl,
  createPkce,
  exchangeAuthorizationCode,
  fetchAccountProfile,
  randomState,
  refreshAccessToken,
  startLoopbackServer,
} from './lib/oauth.mjs'
import {
  buildUsage,
  conversationIdFromBody,
  conversationIdFromSeed,
  fetchListPlans,
  fetchMyPlan,
  fetchPlanModels,
  isChatModel,
  toMagpieModel,
} from './lib/plan.mjs'

const MAGPIE_FELL_BACK = Symbol.for('magpie.fellBack')
const MAGPIE_FELL_BACK_WHY = Symbol.for('magpie.fellBackWhy')

// 未登录时显示的默认模型；登录后由 provider.models 按账号返回简蛋的实时列表
const FALLBACK_MODELS = [
  { id: 'deepseek-v4.1-flash-1214', name: 'DeepSeek V4.1 Flash 1214', multiplier: '0.08', contextWindow: 1000000, maxOutputTokens: 384000, supportsVision: true, supportsReasoning: true, supportsTools: true },
  { id: 'glm-5.4', name: 'GLM-5.4', multiplier: '0.79', contextWindow: 1048576, maxOutputTokens: 131072, supportsVision: true, supportsReasoning: true, supportsTools: true },
  { id: 'glm-5.3-flash', name: 'GLM-5.3 Flash', multiplier: '0.06', contextWindow: 1048576, supportsVision: true, supportsReasoning: true, supportsTools: true },
  { id: 'glm-5.3', name: 'GLM-5.3', multiplier: '0.53', contextWindow: 1048576, maxOutputTokens: 131072, supportsVision: false, supportsReasoning: true, supportsTools: true },
  { id: 'kimi-k3.1-pro', name: 'Kimi K3.1 Pro', multiplier: '0.86', contextWindow: 1048576, maxOutputTokens: 1048576, supportsVision: true, supportsReasoning: true, supportsTools: true },
  { id: 'qwen4-max', name: 'Qwen4 Max', multiplier: '0.66', contextWindow: 1000000, maxOutputTokens: 262144, supportsVision: true, supportsReasoning: true, supportsTools: true },
  { id: 'qwen3.8-flash', name: 'Qwen3.8 Flash', multiplier: '0.07', contextWindow: 1000000, maxOutputTokens: 131072, supportsVision: true, supportsReasoning: true, supportsTools: true },
  { id: 'deepseek-v4-pro-0813', name: 'DeepSeek V4 Pro 0813', multiplier: '0.33', contextWindow: 1000000, maxOutputTokens: 384000, supportsVision: false, supportsReasoning: true, supportsTools: true },
]

function resolveOptions(raw, input) {
  const fromInput =
    input?.magpie?.options && typeof input.magpie.options === 'object' ? input.magpie.options : {}
  const merged = { ...fromInput, ...(raw && typeof raw === 'object' ? raw : {}) }
  let origin = DEFAULT_ORIGIN
  try {
    origin = normalizeOrigin(merged.origin)
  } catch {
    origin = DEFAULT_ORIGIN
  }
  return {
    origin,
    callbackPort:
      Number.isInteger(merged.callbackPort) && merged.callbackPort >= 0
        ? merged.callbackPort
        : DEFAULT_CALLBACK_PORT,
    callbackPath:
      typeof merged.callbackPath === 'string' && merged.callbackPath
        ? merged.callbackPath
        : DEFAULT_CALLBACK_PATH,
    loginTimeoutMs:
      Number(merged.loginTimeoutMs) > 0 ? Number(merged.loginTimeoutMs) : DEFAULT_LOGIN_TIMEOUT_MS,
    // 默认复用本机简蛋桌面端的 installation_id（设备标识与桌面端一致）
    reuseDesktopInstallation: merged.reuseDesktopInstallation !== false,
  }
}

function bodyToText(body) {
  if (typeof body === 'string') return body
  if (body instanceof Uint8Array) return new TextDecoder().decode(body)
  if (typeof ArrayBuffer !== 'undefined' && body instanceof ArrayBuffer) {
    return new TextDecoder().decode(new Uint8Array(body))
  }
  if (ArrayBuffer.isView(body)) return new TextDecoder().decode(body)
  return ''
}

function canReplayBody(body) {
  return (
    body == null ||
    typeof body === 'string' ||
    body instanceof Uint8Array ||
    (typeof ArrayBuffer !== 'undefined' && body instanceof ArrayBuffer) ||
    ArrayBuffer.isView(body)
  )
}

// 桌面端模型请求会刷新/丢弃的认证与标识头；其余（如 anthropic-beta）按 SDK/agent 原样转发
const MODEL_HEADERS_SKIP = [
  'authorization',
  'x-api-key',
  'api-key',
  'user-agent',
  'x-client-app',
  'accept-encoding',
  'connection',
  'dpop',
  'x-conversation-id',
  'anthropic-version',
  'content-type',
  'accept',
  'host',
  'content-length',
]

const REFRESHABLE_401_CODES = new Set(['ACCOUNT_TOKEN_EXPIRED', 'ACCOUNT_TOKEN_INVALID', 'AUTHENTICATION_ERROR'])

function responseWithBody(res, text) {
  const headers = new Headers(res.headers)
  headers.delete('content-length')
  headers.delete('content-encoding')
  headers.delete('transfer-encoding')
  return new Response(text, { status: res.status, statusText: res.statusText, headers })
}

async function discardBody(res) {
  try {
    await res?.body?.cancel?.()
  } catch {
    // ignore
  }
}

// magpie 的 input.directory 是配置目录；OpenCode 里是项目目录，不能把状态写进用户仓库
function installationFilePath(input) {
  const isMagpie = Boolean(input?.magpie) || input?.project?.id === 'magpie'
  if (isMagpie) {
    return input?.directory ? path.join(input.directory, 'jiandan-tokenplan', 'installation.json') : ''
  }
  const base = process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config')
  return path.join(base, 'opencode', 'jiandan-tokenplan', 'installation.json')
}

function fallbackModelsFor(api) {
  const models = {}
  for (const m of FALLBACK_MODELS) {
    models[m.id] = toMagpieModel(m, {}, { baseURL: api })
  }
  return models
}

const JiandanTokenPlanPlugin = async (input = {}, rawOptions) => {
  const options = resolveOptions(rawOptions, input)
  const client = input?.client

  const nonceCache = new Map()
  const plansCache = new Map()
  const modelsCache = new Map()
  const refreshInFlight = new Map()
  const authOverrides = new Map()

  const originOf = (auth) => {
    try {
      return normalizeOrigin(auth?.origin || options.origin)
    } catch {
      return options.origin
    }
  }
  const nonceKey = (origin, auth) =>
    `${origin}|${auth?.dpop_jkt || auth?.dpop_x || auth?.accountId || auth?.uid || 'default'}`

  async function currentAuth(getAuth) {
    const auth = await getAuth()
    if (!auth) return auth
    const override = authOverrides.get(auth.dpop_jkt || auth.refresh || 'default')
    if (override && (Number(override.expires) || 0) >= (Number(auth.expires) || 0)) {
      return { ...auth, ...override }
    }
    return auth
  }

  function rememberAuth(next) {
    if (next) authOverrides.set(next.dpop_jkt || next.refresh || 'default', next)
  }

  async function saveAuth(next) {
    rememberAuth(next)
    try {
      if (client?.auth?.set) {
        await client.auth.set({ path: { id: PROVIDER_ID }, body: next })
      }
    } catch {
      // 保存失败时仍有进程内缓存，至少本次运行可用
    }
  }

  async function performRefresh(auth, stored) {
    const base = stored && stored.refresh === auth.refresh ? { ...auth, ...stored } : auth
    const origin = originOf(base)
    const r = await refreshAccessToken({ origin, auth: base })
    if (!r.ok) {
      const message = r.invalidGrant
        ? '简蛋登录已过期，请重新登录'
        : `刷新简蛋登录失败：${r.error || '未知错误'}`
      const err = new Error(message)
      if (r.invalidGrant) err.signIn = 'expired'
      throw err
    }
    const next = {
      ...base,
      access: r.token.access,
      refresh: r.token.refresh || base.refresh,
      expires: r.token.expires || base.expires,
      scope: r.token.scope || base.scope,
    }
    await saveAuth(next)
    return next
  }

  async function refreshAuth(auth) {
    const key = auth.dpop_jkt || auth.refresh || 'default'
    if (refreshInFlight.has(key)) return refreshInFlight.get(key)
    const task = (async () => {
      if (client?.auth?.lock) {
        let ran = false
        const out = await client.auth.lock({ path: { id: PROVIDER_ID } }, async (stored) => {
          ran = true
          if (
            stored?.access &&
            stored.access !== auth.access &&
            Number(stored.expires) > Date.now() + 60_000
          ) {
            rememberAuth(stored)
            return stored
          }
          if (stored?.refresh && stored.refresh !== auth.refresh) {
            rememberAuth(stored)
            return stored
          }
          return performRefresh(auth, stored)
        })
        if (ran && out) return out
      }
      return performRefresh(auth)
    })().finally(() => refreshInFlight.delete(key))
    refreshInFlight.set(key, task)
    return task
  }

  async function withAuthRetry(auth, fn) {
    const origin = originOf(auth)
    let current = await currentAuth(() => auth)
    let key = nonceKey(origin, current)
    let r = await fn(current, nonceCache.get(key))
    if (r?.nonce) nonceCache.set(key, r.nonce)
    // DPoP nonce 挑战：换 nonce 重试一次，不刷新 token
    if (r?.nonceChallenge && r.nonce && !r.authError) {
      r = await fn(current, r.nonce)
      if (r?.nonce) nonceCache.set(key, r.nonce)
    }
    if (r?.authError) {
      current = await refreshAuth(current)
      key = nonceKey(origin, current)
      r = await fn(current, nonceCache.get(key))
      if (r?.nonce) nonceCache.set(key, r.nonce)
      if (r?.nonceChallenge && r.nonce && !r.authError) {
        r = await fn(current, r.nonce)
        if (r?.nonce) nonceCache.set(key, r.nonce)
      }
      if (r?.authError) {
        const err = new Error('简蛋登录已失效，请重新登录')
        err.signIn = 'expired'
        throw err
      }
    }
    return r
  }

  async function getAccountModels(auth) {
    const origin = originOf(auth)
    const key = nonceKey(origin, auth)
    const hit = modelsCache.get(key)
    if (hit && Date.now() - hit.at < MODELS_TTL_MS) return hit.models
    const r = await withAuthRetry(auth, (a, nonce) => fetchPlanModels({ origin, auth: a, nonce }))
    if (!r.ok) {
      if (r.authError) {
        const err = new Error('简蛋登录已失效，请重新登录')
        err.signIn = 'expired'
        throw err
      }
      throw new Error(r.error || '获取简蛋模型列表失败')
    }
    const models = Array.isArray(r.models) ? r.models : []
    if (models.length) modelsCache.set(key, { at: Date.now(), models })
    return models
  }

  async function loadInstallationId() {
    const file = installationFilePath(input)
    let saved = null
    if (file) {
      try {
        saved = JSON.parse(await fs.readFile(file, 'utf8'))
      } catch {
        saved = null
      }
    }
    const savedId =
      saved?.installationId && /^[0-9a-f-]{36}$/i.test(saved.installationId)
        ? saved.installationId
        : ''
    const savedSource = saved?.source || (savedId ? 'plugin' : '')

    let chosen = ''
    let source = ''
    if (options.reuseDesktopInstallation) {
      const desktopId = findDesktopInstallationId()
      if (desktopId) {
        chosen = desktopId
        source = 'desktop'
      } else if (savedId) {
        chosen = savedId
        source = savedSource
      }
    } else if (savedId && savedSource !== 'desktop') {
      chosen = savedId
      source = 'plugin'
    }
    if (!chosen) {
      chosen = crypto.randomUUID()
      source = 'plugin'
    }
    if (file && (savedId !== chosen || saved?.source !== source)) {
      try {
        await fs.mkdir(path.dirname(file), { recursive: true })
        await fs.writeFile(
          file,
          JSON.stringify({ installationId: chosen, source, createdAt: saved?.createdAt || Date.now() }),
          'utf8',
        )
      } catch {
        // 写不了就本次使用
      }
    }
    return chosen
  }

  async function authorize(_inputs, { signal } = {}) {
    const origin = options.origin
    const installationId = await loadInstallationId()
    const { verifier, challenge } = await createPkce()
    const state = randomState()
    const server = await startLoopbackServer({
      port: options.callbackPort,
      path: options.callbackPath,
      timeoutMs: options.loginTimeoutMs,
      expectedState: state,
      signal,
    })
    let url
    try {
      url = buildAuthorizeUrl({
        origin,
        redirectUri: server.redirectUri,
        state,
        codeChallenge: challenge,
        installationId,
      })
    } catch (e) {
      try {
        server.close()
      } catch {
        // ignore
      }
      throw e
    }
    return {
      url,
      instructions: '在浏览器里登录简蛋账号，授权完成后会自动回到 magpie，届时可关闭该页面。',
      method: 'auto',
      async callback() {
        try {
          const { code, state: got } = await server.waitForCode()
          if (got !== state) return { type: 'failed', error: '登录校验失败（state 不匹配），请重试' }
          const ex = await exchangeAuthorizationCode({
            origin,
            code,
            redirectUri: server.redirectUri,
            codeVerifier: verifier,
            signal,
          })
          if (!ex.ok) return { type: 'failed', error: ex.error || '简蛋授权码交换失败' }
          const token = ex.token
          let profile = {}
          try {
            const prof = await fetchAccountProfile({ origin, auth: token, signal })
            if (prof.ok) profile = prof.profile
          } catch {
            // 资料读取失败不影响登录
          }
          const stableId = token.accountId || profile.accountId || ''
          const label = profile.maskedPhone || profile.displayName || stableId || '简蛋账号'
          return {
            type: 'success',
            access: token.access,
            refresh: token.refresh,
            expires: token.expires,
            scope: token.scope,
            tokenType: token.tokenType,
            dpop_d: token.dpop_d,
            dpop_x: token.dpop_x,
            dpop_y: token.dpop_y,
            dpop_jkt: token.dpop_jkt,
            origin,
            installationId,
            accountId: label,
            ...(stableId ? { uid: stableId } : {}),
            serverAccountId: stableId,
            sessionId: token.sessionId || profile.sessionId || '',
            displayName: profile.displayName || '',
            maskedPhone: profile.maskedPhone || '',
            ...(profile.links && Object.keys(profile.links).length ? { links: profile.links } : {}),
          }
        } catch (e) {
          return { type: 'failed', error: e?.message || '简蛋登录失败' }
        } finally {
          try {
            server.close()
          } catch {
            // ignore
          }
        }
      },
    }
  }

  async function usage(getAuth) {
    let auth
    try {
      auth = await currentAuth(getAuth)
    } catch (e) {
      return { windows: [], error: e?.message || '读取登录状态失败' }
    }
    if (!auth?.access) return { windows: [], error: '尚未登录简蛋 TokenPlan' }
    const origin = originOf(auth)
    try {
      const plan = await withAuthRetry(auth, (a, nonce) =>
        fetchMyPlan({ origin, auth: a, nonce }),
      )
      if (!plan.ok) {
        const expired = Boolean(plan.authError || plan.status === 401)
        return {
          windows: [],
          error: expired ? '简蛋登录已过期，请重新登录' : plan.error || '读取简蛋套餐额度失败',
          ...(expired ? { signIn: 'expired' } : {}),
        }
      }
      let planItems
      const cached = plansCache.get(origin)
      if (cached && Date.now() - cached.at < PLANS_TTL_MS) {
        planItems = cached.items
      } else {
        try {
          const plans = await withAuthRetry(auth, (a, nonce) =>
            fetchListPlans({ origin, auth: a, nonce }),
          )
          if (plans.ok) {
            planItems = plans.items
            plansCache.set(origin, { at: Date.now(), items: planItems })
          }
        } catch {
          // 目录读取失败时退回“剩余积分”余额窗口
        }
      }
      return buildUsage({
        plan: plan.data,
        plans: planItems || [],
        profile: { displayName: auth.displayName, maskedPhone: auth.maskedPhone },
      })
    } catch (e) {
      return {
        windows: [],
        error: e?.message || '读取简蛋套餐额度失败',
        ...(e?.signIn ? { signIn: e.signIn } : {}),
      }
    }
  }

  const apiBase = `${options.origin}${PLAN_API_PREFIX}`

  return {
    config: async (cfg) => {
      cfg.provider ??= {}
      cfg.provider[PROVIDER_ID] ??= {
        name: PROVIDER_NAME,
        npm: '@ai-sdk/openai-compatible',
        api: apiBase,
        models: fallbackModelsFor(apiBase),
      }
    },

    auth: {
      provider: PROVIDER_ID,
      methods: [{ type: 'oauth', label: '登录简蛋', authorize }],
      // 与桌面端 _REFRESH_EARLY_SECONDS（60s）一致：到期前 60 秒才续期
      refreshLead: 60 * 1000,

      async refresh(auth) {
        const origin = originOf(auth)
        const r = await refreshAccessToken({ origin, auth })
        if (!r.ok) {
          const err = new Error(
            r.invalidGrant ? '简蛋拒绝了续期，请重新登录' : `刷新简蛋登录失败：${r.error || '未知错误'}`,
          )
          if (r.invalidGrant) err.signIn = 'expired'
          throw err
        }
        return {
          access: r.token.access,
          refresh: r.token.refresh || auth.refresh,
          expires: r.token.expires,
          scope: r.token.scope || auth.scope,
        }
      },

      async loader(getAuth) {
        const initial = await getAuth().catch(() => null)
        const baseURL = `${originOf(initial)}${PLAN_API_PREFIX}`
        return {
          baseURL,
          apiKey: 'jiandan-tokenplan',
          async fetch(urlOrRequest, init) {
            const target =
              typeof urlOrRequest === 'string'
                ? urlOrRequest
                : urlOrRequest instanceof URL
                  ? urlOrRequest.toString()
                  : urlOrRequest?.url || String(urlOrRequest)
            let targetUrl
            try {
              targetUrl = new URL(target)
            } catch {
              return fetch(urlOrRequest, init)
            }
            const auth = await currentAuth(getAuth)
            const origin = originOf(auth)
            if (targetUrl.origin !== origin) return fetch(urlOrRequest, init)
            if (!auth?.access) throw new Error('尚未登录简蛋 TokenPlan，请先登录')

            const method = String(init?.method || urlOrRequest?.method || 'GET').toUpperCase()
            const replayable = canReplayBody(init?.body)
            const bodyText = typeof init?.body === 'string' ? init.body : replayable ? bodyToText(init?.body) : ''

            const incoming = new Headers(init?.headers)
            const existingConv = incoming.get('x-conversation-id')
            const incomingAccept = incoming.get('accept')
            const incomingContentType = incoming.get('content-type')
            for (const k of MODEL_HEADERS_SKIP) incoming.delete(k)
            const isAnthropicMessages =
              targetUrl.pathname.endsWith('/messages') || targetUrl.pathname.endsWith('/messages/count_tokens')
            let wantsStream = false
            if (bodyText) {
              try {
                wantsStream = JSON.parse(bodyText)?.stream === true
              } catch {
                wantsStream = false
              }
            }

            const send = async (a, nonceOverride) => {
              // 与桌面端模型请求（http.client keep-alive）一致的头
              const headers = new Headers()
              incoming.forEach((v, k) => headers.set(k, v))
              headers.set('User-Agent', detectDesktopUA())
              headers.set('X-Client-App', CLIENT_APP_HEADER)
              headers.set('Accept-Encoding', 'identity')
              headers.set('Connection', 'keep-alive')
              if (incomingContentType || init?.body != null) {
                headers.set('Content-Type', incomingContentType || 'application/json')
              }
              if (wantsStream) headers.set('Accept', 'text/event-stream')
              else if (incomingAccept) headers.set('Accept', incomingAccept)
              if (isAnthropicMessages) headers.set('anthropic-version', '2023-06-01')
              const cid = existingConv || (bodyText ? conversationIdFromBody(bodyText) : '')
              if (cid) headers.set('X-Conversation-Id', cid)
              const key = nonceKey(origin, a)
              const nonce = nonceOverride ?? nonceCache.get(key)
              headers.set('Authorization', `DPoP ${a.access}`)
              headers.set(
                'DPoP',
                await createDpopProof(a, { htm: method, htu: target, nonce, ath: await athOf(a.access) }),
              )
              const res = await fetch(target, {
                method,
                headers,
                body: init?.body,
                signal: init?.signal,
                redirect: init?.redirect,
              })
              updateClockOffsetFromHeaders(target, res.headers)
              const nn = res.headers.get('dpop-nonce')?.trim()
              if (nn) nonceCache.set(key, nn)
              return res
            }

            let res = await send(auth)
            const nn = res.headers.get('dpop-nonce')?.trim()
            if (replayable && nn && (res.status === 400 || res.status === 401)) {
              await discardBody(res)
              res = await send(auth, nn)
            }
            if (res.status === 401 && replayable) {
              const failureText = await res.text().catch(() => '')
              // 桌面端只对登录/令牌类错误码刷新重试
              const errCode = errorCodeFromText(failureText)
              if (errCode && !REFRESHABLE_401_CODES.has(errCode.toUpperCase())) {
                return responseWithBody(res, failureText || '')
              }
              let next = null
              let refreshError = null
              try {
                next = await refreshAuth(auth)
              } catch (e) {
                refreshError = e
              }
              if (!next) {
                // 网络错误等临时失败交给 magpie 做故障切换与重试，不标记账号失效
                if (refreshError && !refreshError.signIn) throw refreshError
                const headers = new Headers({
                  'content-type': 'application/json; charset=utf-8',
                  'x-magpie-sign-in': 'expired',
                })
                return new Response(
                  failureText ||
                    JSON.stringify({
                      error: {
                        code: 'ACCOUNT_TOKEN_INVALID',
                        message: refreshError?.message || '简蛋登录已失效，请重新登录',
                        type: 'authentication_error',
                      },
                    }),
                  { status: 401, headers },
                )
              }
              res = await send(next)
              const nn2 = res.headers.get('dpop-nonce')?.trim()
              if (nn2 && (res.status === 400 || res.status === 401)) {
                await discardBody(res)
                res = await send(next, nn2)
              }
            }
            return res
          },
        }
      },

      usage,
    },

    provider: {
      id: PROVIDER_ID,
      async models(provider, { auth } = {}) {
        const providerModels = provider?.models || {}
        if (!auth?.access) return providerModels
        try {
          const list = await getAccountModels(auth)
          if (!list.length) return providerModels
          const origin = originOf(auth)
          const baseURL = `${origin}${PLAN_API_PREFIX}`
          const out = {}
          for (const m of list) {
            const id = m.id
            if (!id) continue
            out[id] = toMagpieModel(m, providerModels[id] || {}, { baseURL })
          }
          return Object.keys(out).length ? out : providerModels
        } catch (e) {
          if (e?.signIn) throw e
          const list = { ...providerModels }
          list[MAGPIE_FELL_BACK] = true
          list[MAGPIE_FELL_BACK_WHY] = '暂时无法从简蛋获取模型列表，先显示默认列表'
          return list
        }
      },
    },

    'chat.headers': async (inputCtx, output) => {
      const pid = inputCtx?.model?.providerID
      if (pid !== PROVIDER_ID && pid !== `${PROVIDER_ID}-plugin`) return
      if (inputCtx?.sessionID) {
        output.headers['x-conversation-id'] = conversationIdFromSeed(String(inputCtx.sessionID))
      }
    },
  }
}

export const _internal = {
  FALLBACK_MODELS,
  resolveOptions,
  fallbackModelsFor,
  toMagpieModel,
  buildUsage,
  conversationIdFromBody,
  conversationIdFromSeed,
  errorCodeFromText,
  installationFilePath,
  plugin: JiandanTokenPlanPlugin,
  isChatModel,
  version: PLUGIN_VERSION,
}

export default { id: 'opencode-jiandan-tokenplan-auth', server: JiandanTokenPlanPlugin }
