// 上游错误响应里提取错误码：兼容 {code}、{error:{code|type}}、{error:"CODE"}、{error_code}
export function errorCodeOf(json) {
  if (!json || typeof json !== 'object') return ''
  const e = json.error
  const fromError =
    typeof e === 'string' ? e : e && typeof e === 'object' ? e.code || e.type || '' : ''
  const code = json.code || fromError || json.error_code || ''
  return code ? String(code) : ''
}

export function errorCodeFromText(text) {
  try {
    return errorCodeOf(JSON.parse(text))
  } catch {
    return ''
  }
}
