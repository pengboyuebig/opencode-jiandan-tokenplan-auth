// 简蛋 TokenPlan 上游共享常量（与简蛋桌面端 OpenSquilla TokenPlan 客户端一致）
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

export const PROVIDER_ID = 'jiandan'
export const PROVIDER_NAME = '简蛋 TokenPlan'
export const PLUGIN_VERSION = '0.1.1'

export const DEFAULT_ORIGIN = 'https://tokenrhythm.studio'

// OAuth client_id（桌面端 token_plan_auth.CLIENT_ID）
export const OAUTH_CLIENT_ID = 'simple-egg-desktop'
// TokenPlan 登录 scope（桌面端 DEFAULT_OAUTH_SCOPES）
export const OAUTH_SCOPES = 'profile.read models.access session.revoke offline_access plan.read plan.manage'

// X-Client-App 请求头（桌面端 _device_headers / build_resource_headers）
export const CLIENT_APP_HEADER = 'simpleegg'

// 桌面端令牌/资源请求里的客户端标识（token_plan_auth 中为常量）
export const DESKTOP_CLIENT_NAME = 'SimpleEgg'
export const DESKTOP_CLIENT_VERSION = '0.6.1'
export const DEFAULT_OPENQUILLA_VERSION = '2.16.1'
// 桌面端网关用 urllib 发请求：未显式给 UA 时（如刷新 token）用 Python 默认 UA
export const DESKTOP_URLLIB_UA = 'Python-urllib/3.12'

// OAuth 接口
export const OAUTH_AUTHORIZE_ENDPOINT = '/api/oauth/authorize'
export const OAUTH_TOKEN_ENDPOINT = '/api/oauth/token'
// 当前账号资料（登录后读取昵称/手机号，用于账号命名）
export const ACCOUNT_ENDPOINT = '/api/v1/oauth/account'

// TokenPlan 模型接口（DPoP 授权路径）
export const PLAN_API_PREFIX = '/api/easy_egg/v1'
export const PLAN_MODELS_ENDPOINT = `${PLAN_API_PREFIX}/models`
// 套餐 / 额度接口
export const PLAN_ENDPOINT = '/api/payments/os/v1/getMyPlan'
export const LIST_PLANS_ENDPOINT = '/api/os/v1/listPlans'
// 公开模型目录（无需登录）
export const PUBLIC_MODELS_ENDPOINT = '/api/models'

// 默认本地回调（端口 0 表示由系统分配空闲端口，避免与其他程序冲突）
export const DEFAULT_CALLBACK_PORT = 0
export const DEFAULT_CALLBACK_PATH = '/oauth/callback'
export const DEFAULT_LOGIN_TIMEOUT_MS = 300_000

// 账号级缓存 TTL
export const MODELS_TTL_MS = 5 * 60 * 1000
export const PLANS_TTL_MS = 10 * 60 * 1000

/** 桌面端 _device_headers 等价实现（设备名/系统；仅 OAuth 令牌接口发送） */
export function deviceHeaders(env = process.env) {
  const platform = typeof process !== 'undefined' ? process.platform : 'win32'
  const sysOs = platform === 'win32' ? 'Windows' : platform === 'darwin' ? 'macOS' : 'Linux'
  // 桌面端：os.environ.get("COMPUTERNAME") or platform.node() or "Jiandan Desktop"
  let node = ''
  try {
    node = env.COMPUTERNAME || os.hostname() || ''
  } catch {
    node = ''
  }
  const devName = `Jiandan Desktop (${node || 'Jiandan Desktop'})`.slice(0, 80)
  return {
    'x-tokenrhythm-device-name': devName,
    'x-tokenrhythm-device-os': sysOs,
  }
}

let cachedUA = ''

export function parseDesktopVersionText(text) {
  // 例：SimpleEgg-Beta 0.7.1 (base 0.7.1.0 / OpenSquilla v2.16.1 @f12f6ec / ...)
  // 只取 OpenSquilla 版本；只有应用版本号的文件无法判断 OpenSquilla 版本，返回空串走兜底
  const osq = String(text || '').match(/OpenSquilla\s+v?(\d+(?:\.\d+)+)/i)
  return {
    opensquilla: osq ? osq[1] : '',
  }
}

function desktopVersionCandidates(env = process.env) {
  const candidates = []
  const push = (file) => {
    if (file && !candidates.includes(file)) candidates.push(file)
  }
  if (env.SIMPLEEGG_VERSION_FILE) push(env.SIMPLEEGG_VERSION_FILE)
  if (process.platform === 'win32') {
    const local = env.LOCALAPPDATA || ''
    if (local) {
      push(path.join(local, '@openegg', 'desktop-beta', 'VERSION.txt'))
      push(path.join(local, '@openegg', 'desktop', 'VERSION.txt'))
    }
    const bases = []
    for (const pf of [env['ProgramFiles(x86)'], env.ProgramFiles]) {
      if (pf) bases.push(pf)
    }
    if (local) {
      bases.push(local)
      bases.push(path.join(local, 'Programs'))
    }
    // 本机可能装在非系统盘（如 D:\Program Files (x86)\...）：逐个盘符探测
    for (let c = 67; c <= 90; c++) {
      const drive = `${String.fromCharCode(c)}:\\`
      try {
        if (!fs.existsSync(drive)) continue
      } catch {
        continue
      }
      bases.push(path.join(drive, 'Program Files (x86)'))
      bases.push(path.join(drive, 'Program Files'))
      bases.push(drive)
    }
    const products = ['SimpleEgg Beta', 'SimpleEgg', 'SimpleEgg Preview']
    for (const base of bases) {
      for (const product of products) {
        push(path.join(base, product, product, 'VERSION.txt'))
        push(path.join(base, product, 'VERSION.txt'))
      }
    }
  } else if (process.platform === 'darwin') {
    push('/Applications/SimpleEgg Beta.app/Contents/Resources/VERSION.txt')
    push('/Applications/SimpleEgg.app/Contents/Resources/VERSION.txt')
    push('/Applications/SimpleEgg Preview.app/Contents/Resources/VERSION.txt')
  }
  return candidates
}

/**
 * 桌面端 User-Agent 等价实现：`SimpleEgg/0.6.1 OpenSquilla/<opensquilla 版本>`。
 * SimpleEgg 段在桌面端 token_plan_auth 里是常量 0.6.1；OpenSquilla 段取本机安装版本。
 * 可用 SIMPLEEGG_UA 整体覆盖。
 */
export function detectDesktopUA(env = process.env) {
  if (cachedUA) return cachedUA
  const fallback = `${DESKTOP_CLIENT_NAME}/${DESKTOP_CLIENT_VERSION} OpenSquilla/${DEFAULT_OPENQUILLA_VERSION}`
  if (typeof env.SIMPLEEGG_UA === 'string' && env.SIMPLEEGG_UA.trim()) {
    cachedUA = env.SIMPLEEGG_UA.trim()
    return cachedUA
  }
  try {
    for (const file of desktopVersionCandidates(env)) {
      if (!file) continue
      let exists = false
      try {
        exists = fs.existsSync(file)
      } catch {
        exists = false
      }
      if (!exists) continue
      const text = String(fs.readFileSync(file, 'utf8')).trim()
      if (!text) continue
      const parsed = parseDesktopVersionText(text)
      const osq = parsed.opensquilla || DEFAULT_OPENQUILLA_VERSION
      cachedUA = `${DESKTOP_CLIENT_NAME}/${DESKTOP_CLIENT_VERSION} OpenSquilla/${osq}`
      return cachedUA
    }
  } catch {
    // 忽略：回退兜底 UA
  }
  cachedUA = fallback
  return cachedUA
}

/** 桌面端 token_plan_device.json 的候选路径（按新到旧） */
export function desktopDeviceFileCandidates(env = process.env) {
  const out = []
  if (env.SIMPLEEGG_DEVICE_FILE) out.push(env.SIMPLEEGG_DEVICE_FILE)
  const products = ['desktop-beta', 'desktop']
  const stores = ['opensquilla-v2', 'opensquilla']
  const bases = []
  if (process.platform === 'win32') {
    if (env.APPDATA) bases.push(path.join(env.APPDATA, '@openegg'))
    if (env.LOCALAPPDATA) bases.push(path.join(env.LOCALAPPDATA, '@openegg'))
  } else if (process.platform === 'darwin') {
    const home = env.HOME || os.homedir()
    if (home) bases.push(path.join(home, 'Library', 'Application Support', '@openegg'))
  } else {
    const home = env.HOME || os.homedir()
    const cfg = env.XDG_CONFIG_HOME || (home ? path.join(home, '.config') : '')
    if (cfg) bases.push(path.join(cfg, '@openegg'))
  }
  for (const base of bases) {
    for (const product of products) {
      for (const store of stores) {
        out.push(path.join(base, product, store, 'token_plan_device.json'))
      }
    }
  }
  return out
}

/** 读取桌面端简蛋的 installation_id（同一台机器复用，使设备标识与桌面端一致）；没有则返回空串 */
export function findDesktopInstallationId(env = process.env) {
  try {
    for (const file of desktopDeviceFileCandidates(env)) {
      let text
      try {
        if (!fs.existsSync(file)) continue
        text = fs.readFileSync(file, 'utf8')
      } catch {
        continue
      }
      const obj = JSON.parse(text)
      const id = typeof obj?.installation_id === 'string' ? obj.installation_id.trim() : ''
      if (id && /^[0-9a-fA-F-]{36}$/.test(id)) return id
    }
  } catch {
    // 忽略：读取失败则使用插件自己的 installation_id
  }
  return ''
}

/** 规范化站点 origin：只接受 http(s)，去掉路径与查询串。 */
export function normalizeOrigin(value) {
  const raw = typeof value === 'string' && value.trim() ? value.trim() : DEFAULT_ORIGIN
  let u
  try {
    u = new URL(raw)
  } catch {
    throw new Error(`简蛋站点地址无效：${raw}`)
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') {
    throw new Error('简蛋站点地址必须是 http(s)')
  }
  if (u.username || u.password) throw new Error('简蛋站点地址不能带用户名密码')
  return u.origin
}
