// @ts-check
/** @typedef {import('../../types').KettuToolContext} Context
 * @typedef {{sessionId?:string|null,sessionTitle?:string,sessionAgent?:string,sessionProject?:string}} SessionMeta
 * @typedef {{id:string,kind:'login'|'api',title:string,username:string,primaryHost:string,allowedHosts:string[],authScheme:'bearer'|'header'|'basic'|'query',headerName:string,headerPrefix:string,queryParam:string,policy:'ask_first'|'auto',createdAt:number,updatedAt:number,lastUsedAt:number|null}} Credential
 * @typedef {SessionMeta & {id:string,credentialId:string,title:string,action:string,targetHost:string,status:'pending'|'approved',expiresAt:number}} Approval
 * @typedef {SessionMeta & {credentialId:string,title:string,action:string,targetHost:string,time:number,result:string,source?:'manual'}} Audit
 * @typedef {{v:number,salt:string,nonce:string,ct:string,mac:string}} Envelope
 * @typedef {{credential_id:string,approval_id?:string,username_ref?:string,password_ref?:string,submit?:boolean}} Login
 * @typedef {{credential_id:string,approval_id?:string,url:string,method?:string,body?:string,headers_json?:string,timeout_ms?:number}} RequestArgs
 * @typedef {{query?:string,host?:string,kind?:string}} Filter
 * @typedef {{request_id?:string,kind?:'login'|'api',title?:string,allowed_hosts?:string,username?:string,auth_scheme?:Credential['authScheme'],header_name?:string,header_prefix?:string,query_param?:string,reason?:string}} IntakeArgs
 * @typedef {SessionMeta & Pick<Credential,'id'|'kind'|'title'|'allowedHosts'|'username'|'authScheme'|'headerName'|'headerPrefix'|'queryParam'|'createdAt'> & {reason:string,status:'pending'|'fulfilled'|'declined',credentialId:string|null,expiresAt:number}} IntakeRequest
 * @typedef {{type:string,id:string,intakeId?:string,decision:string,confirmed:boolean,credential:Credential,secret?:string}} Message
 */
const call = kettu.call.bind(kettu)
/** @param {number} size */
const random = size => call('random.bytes', size)
/** @param {string} key @param {string} data @param {'utf8'|'hex'} [keyEncoding] */
async function hmac(key, data, keyEncoding = 'utf8') {
  return (await call('crypto.hmacSha256', { key, data, keyEncoding })).hex
}
/** @param {string} a @param {string} b */
function equalMac(a, b) {
  let diff = a.length ^ b.length
  for (let i = 0; i < 64; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i)
  return diff === 0
}
/** @param {string} hex */
function bytes(hex) {
  return Uint8Array.from(hex.match(/../g) || [], pair => parseInt(pair, 16))
}
/** @param {number} x @param {number} n */
const rot = (x, n) => (x << n) | (x >>> (32 - n))

// RFC 8439：每块 64 字节，按小端序读取密钥和计数器。
/** @param {string} key @param {string} nonce @param {Uint8Array} data */
function chacha(key, nonce, data) {
  const state = new Uint32Array(16)
  state.set([0x61707865, 0x3320646e, 0x79622d32, 0x6b206574])
  const words = new DataView(bytes(key + '00000000' + nonce).buffer)
  for (let i = 0; i < 12; i++) state[4 + i] = words.getUint32(i * 4, true)
  const x = new Uint32Array(16)
  /** @param {number} a @param {number} b @param {number} c @param {number} d */
  function quarter(a, b, c, d) {
    x[a] += x[b]; x[d] = rot(x[d] ^ x[a], 16)
    x[c] += x[d]; x[b] = rot(x[b] ^ x[c], 12)
    x[a] += x[b]; x[d] = rot(x[d] ^ x[a], 8)
    x[c] += x[d]; x[b] = rot(x[b] ^ x[c], 7)
  }
  for (let offset = 0; offset < data.length; offset += 64) {
    state[12]++
    x.set(state)
    for (let r = 0; r < 10; r++) {
      quarter(0,4,8,12); quarter(1,5,9,13); quarter(2,6,10,14); quarter(3,7,11,15)
      quarter(0,5,10,15); quarter(1,6,11,12); quarter(2,7,8,13); quarter(3,4,9,14)
    }
    for (let i = 0; i < 64 && offset + i < data.length; i++) {
      const j = i >>> 2
      data[offset + i] ^= (x[j] + state[j]) >>> ((i % 4) * 8)
    }
  }
  return data
}
/** @param {string} master @param {Envelope} e @param {string} purpose */
const derive = (master, e, purpose) => hmac(master, purpose + ':' + e.salt + ':' + e.nonce)
/** @param {string} master @param {string} id @param {Envelope} e */
async function tag(master, id, e) {
  return hmac(await derive(master, e, 'mac'), JSON.stringify([e.v,id,e.salt,e.nonce,e.ct]), 'hex')
}
/** @param {string} master @param {string} id @param {string} secret */
async function encrypt(master, id, secret) {
  const e = { v: 1, salt: await random(16), nonce: await random(12), ct: '', mac: '' }
  const data = bytes(encodeURIComponent(secret).replace(/%([0-9A-F]{2})|./g,
    (s, hex) => hex || s.charCodeAt(0).toString(16).padStart(2, '0')))
  const ct = chacha(await derive(master, e, 'enc'), e.nonce, data)
  e.ct = Array.from(ct, b => b.toString(16).padStart(2, '0')).join('')
  e.mac = await tag(master, id, e)
  return e
}
/** @param {string} master @param {string} id */
async function decrypt(master, id) {
  const e = /** @type {Envelope} */ (await call('storage.get', 'vault_sec:' + id))
  if (!equalMac(await tag(master, id, e), e.mac)) throw Error('凭证校验失败')
  const data = chacha(await derive(master, e, 'enc'), e.nonce, bytes(e.ct))
  return decodeURIComponent(Array.from(data, b => '%' + b.toString(16).padStart(2, '0')).join(''))
}

/** @param {string} master */
async function keyState(master) {
  if (!master) return 'needs_setup'
  const meta = /** @type {{keyCheckSalt:string,keyCheckMac:string}|null} */ (await call('storage.get', 'vault_meta'))
  const keyCheckSalt = meta ? meta.keyCheckSalt : await random(16)
  const keyCheckMac = await hmac(master, 'vault:' + keyCheckSalt)
  if (meta && !equalMac(keyCheckMac, meta.keyCheckMac)) return 'key_mismatch'
  if (!meta) await call('storage.set', 'vault_meta', { version: 1, keyCheckSalt, keyCheckMac })
  return 'ready'
}
const hour = 3600000
async function readVault() {
  const master = await call('settings.secret', 'master_key') || ''
  const status = await keyState(master)
  const index = /** @type {Credential[]} */ (await call('storage.get', 'vault_index') ?? [])
  const audit = /** @type {Audit[]} */ (await call('storage.get', 'vault_audit') ?? [])
  const all = /** @type {Approval[]} */ (await call('storage.get', 'vault_approvals') ?? [])
  const approvals = all.filter(a => a.expiresAt > Date.now())
  if (all.length !== approvals.length && status === 'ready') await call('storage.set', 'vault_approvals', approvals)
  const stored = /** @type {IntakeRequest[]} */ (await call('storage.get', 'vault_intake') ?? [])
  const intake = stored.filter(r => r.expiresAt + (r.status === 'pending' ? hour : 0) > Date.now())
  if (stored.length !== intake.length && status === 'ready') await call('storage.set', 'vault_intake', intake)
  return { master, status, index, audit, approvals, intake }
}
/** @typedef {Awaited<ReturnType<typeof readVault>>} Vault */
let tail = Promise.resolve()
/** @template T @param {(v:Vault)=>Promise<T>} task */
async function serial(task) {
  const prior = tail
  /** @type {()=>void} */
  let release = () => {}
  tail = new Promise(resolve => { release = resolve })
  await prior
  try { return await task(await readVault()) }
  finally { release() }
}
/** @param {Vault} v */
function pendingRequests(v) {
  const ready = v.status === 'ready'
  const pending = ready ? v.approvals.filter(a => a.status === 'pending' && a.expiresAt > Date.now()) : []
  const intakeRequests = ready ? v.intake.filter(activeIntake) : []
  return { ready, pending, intakeRequests }
}

/** @param {string|null|undefined} session @returns {Promise<SessionMeta>} */
async function resolveSession(session) {
  if (!session) return {}
  /** @type {SessionMeta} */
  const meta = { sessionId: session }
  const info = await call('sessions.get', session).catch(() => null)
  if (info) {
    const title = typeof info.title === 'string' ? info.title.trim().slice(0, 120) : ''
    meta.sessionTitle = title || session.slice(0, 8)
    if (typeof info.agent === 'string' && info.agent.trim()) meta.sessionAgent = info.agent.trim().slice(0, 60)
    if (typeof info.projectName === 'string' && info.projectName.trim()) meta.sessionProject = info.projectName.trim().slice(0, 80)
  }
  return meta
}

/** @param {SessionMeta & { source?: 'manual' }} meta @param {boolean} zh */
function formatSessionLabel(meta, zh) {
  if (meta.source === 'manual') return zh ? '手动操作' : 'Manual'
  if (!meta.sessionId && !meta.sessionTitle) return ''
  const title = meta.sessionTitle || (zh ? `会话 ${String(meta.sessionId).slice(0, 8)}` : `Session ${String(meta.sessionId).slice(0, 8)}`)
  const extra = [meta.sessionProject, meta.sessionAgent].filter(Boolean).join(' · ')
  return extra ? `${title} (${extra})` : title
}

/** @param {ReturnType<typeof pendingRequests>} requests @param {string} locale
 * @returns {import('../../types').SlotItem | null} */
function statusItem({ pending, intakeRequests }, locale) {
  const zh = locale === 'zh-CN'
  const total = pending.length + intakeRequests.length
  const intake = intakeRequests[0]
  if (intake) {
    const src = formatSessionLabel(intake, zh)
    const detail = src && intake.sessionTitle ? `${src} · ${intake.allowedHosts.join(', ')}` : intake.allowedHosts.join(', ')
    return {
      text: ((zh ? '需要录入密钥：' : 'Secret needed: ') + intake.title).slice(0, 80),
      detail: detail.slice(0, 200),
      value: total > 1 ? (zh ? total + ' 项待办 →' : total + ' pending →') : (zh ? '点此填写 →' : 'Enter →'),
      tone: 'warning', icon: 'bell', open: { view: 'vault-pane', params: { intake: intake.id } }
    }
  }
  const approval = pending[0]
  if (!approval) return null
  const operation = approval.action === 'login' ? (zh ? '填充登录信息' : 'Fill login') : (zh ? '发送 HTTP 请求' : 'Send HTTP request')
  const src = formatSessionLabel(approval, zh)
  const detail = src && approval.sessionTitle ? `${operation} · ${approval.targetHost} · ${src}` : `${operation} · ${approval.targetHost}`
  return {
    text: ((zh ? '需要审批使用：' : 'Approval needed: ') + approval.title).slice(0, 80),
    detail: detail.slice(0, 200),
    value: total > 1 ? (zh ? total + ' 项待办 →' : total + ' pending →') : (zh ? '点此批准 →' : 'Approve →'),
    tone: 'warning', icon: 'alert', open: { view: 'vault-pane', params: { approval: approval.id } }
  }
}

let expiryTimer = 0
/** @type {Map<string, { expiresAt: number, timer: number }>} */
const revealedSecrets = new Map()
const REVEAL_TTL_MS = 30000

/** @param {string} [id] */
function clearRevealed(id) {
  if (id !== undefined) {
    const entry = revealedSecrets.get(id)
    if (entry) {
      clearTimeout(entry.timer)
      revealedSecrets.delete(id)
    }
    return
  }
  for (const entry of revealedSecrets.values()) clearTimeout(entry.timer)
  revealedSecrets.clear()
}

/** @param {string} id */
function revealSecret(id) {
  clearRevealed(id)
  const expiresAt = Date.now() + REVEAL_TTL_MS
  const timer = setTimeout(() => {
    revealedSecrets.delete(id)
    call('views.refresh').catch(() => {})
  }, REVEAL_TTL_MS)
  revealedSecrets.set(id, { expiresAt, timer })
}

/** @param {string} id */
function isRevealed(id) {
  const entry = revealedSecrets.get(id)
  if (!entry) return false
  if (entry.expiresAt <= Date.now()) {
    clearRevealed(id)
    return false
  }
  return true
}

/** @param {Vault} v */
async function refresh(v) {
  if (v.status !== 'ready') clearRevealed()
  const requests = pendingRequests(v)
  const { ready, pending, intakeRequests } = requests
  clearTimeout(expiryTimer)
  if (ready && (v.approvals.length || intakeRequests.length)) {
    const next = Math.min(...[...v.approvals, ...intakeRequests].map(a => a.expiresAt))
    expiryTimer = setTimeout(() => serial(refresh), Math.max(0, next - Date.now()))
  }
  await call('ui.setBadge', 'vault', pending.length + intakeRequests.length)
  await call('ui.setItem', 'vault-status', statusItem(requests, await call('app.locale')))
  const publicPending = pending.map(({ sessionId: _s, ...rest }) => rest)
  const publicIntake = intakeRequests.map(({ sessionId: _s, ...rest }) => rest)
  await call('ui.postMessage', { type: 'state', status: v.status, pending: publicPending, intakeRequests: publicIntake,
    credentials: ready ? v.index : [], audit: ready ? v.audit : [],
    defaultPolicy: await call('settings.get', 'default_policy') })
  await call('ui.postMessage', { type: 'ping_refresh' }, { view: 'vault-inline' })
  await call('views.refresh')
}
/** @param {Vault} v */
async function saveApprovals(v) {
  await call('storage.set', 'vault_approvals', v.approvals)
  await refresh(v)
}
/** @param {Vault} v @param {string} id */
function credential(v, id) {
  const c = v.index.find(item => item.id === id)
  if (!c) throw Error('找不到凭证')
  return c
}
/** @param {string} value */
function hostOf(value) {
  if (/[\s\\\x00-\x1f\x7f]/.test(value)) return ''
  const match = /^https?:\/\/([a-z0-9.-]+)(?::(\d{1,5}))?(?:[/?#]|$)/i.exec(value)
  if (!match || Number(match[2]) > 65535) return ''
  const host = match[1].toLowerCase()
  return host.split('.').every(s => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s)) ? host : ''
}
class CredentialInputError extends Error {}

/** @param {string} input */
function normalize(input) {
  const value = input.trim().replace(/^https?:\/\//i, '')
  const wildcard = value.startsWith('*.')
  const host = hostOf('https://' + (wildcard ? value.slice(2) : value))
  if (!host) throw new CredentialInputError('请输入有效域名')
  return wildcard ? '*.' + host : host
}
/** @param {IntakeRequest} r */
const activeIntake = r => r.status === 'pending' && r.expiresAt > Date.now()

/** @param {string|null|undefined} sessionId @param {string} text */
async function notifySession(sessionId, text) {
  if (!sessionId) return false
  if (await call('settings.get', 'auto_continue') === false) return false
  return call('sessions.send', { id: sessionId, text }).then(() => true, () => false)
}

/** @param {Vault} v @param {IntakeRequest} request @param {string|null} credentialId */
async function notifyIntake(v, request, credentialId) {
  if (!request.sessionId) return false
  const zh = await call('app.locale') === 'zh-CN'
  if (credentialId !== null) {
    const saved = v.index.find(c => c.id === credentialId)
    const title = saved?.title || request.title
    const text = zh
      ? `凭证「${title}」已在安全凭证存储库加密保存（request_id: ${request.id}，credential_id: ${credentialId}）。请直接使用该 credential_id 继续刚才的任务。`
      : `Credential "${title}" was encrypted and saved in Credential Vault (request_id: ${request.id}, credential_id: ${credentialId}). Continue the task with this credential_id.`
    return notifySession(request.sessionId, text)
  }
  const text = zh
    ? `用户已拒绝在安全凭证存储库录入凭证「${request.title}」（request_id: ${request.id}），请停止需要该凭证的操作。`
    : `The user declined to enter credential "${request.title}" in Credential Vault (request_id: ${request.id}). Stop actions that require it.`
  return notifySession(request.sessionId, text)
}

/** @param {Approval} a @param {string} decision */
async function notifyApproval(a, decision) {
  if (!a.sessionId) return false
  const zh = await call('app.locale') === 'zh-CN'
  const op = a.action === 'login' ? (zh ? '填充登录信息' : 'Fill login') : (zh ? '发送 HTTP 请求' : 'Send HTTP request')
  const text = decision === 'deny'
    ? (zh
      ? `用户已拒绝使用凭证「${a.title}」（${op} · ${a.targetHost}，request_id: ${a.id}），请停止该操作。`
      : `The user denied using credential "${a.title}" (${op} · ${a.targetHost}, request_id: ${a.id}). Stop this action.`)
    : (zh
      ? `已在安全凭证存储库批准使用「${a.title}」（${op} · ${a.targetHost}，approval_id: ${a.id}）。请携带该 approval_id 重试刚才的调用。`
      : `Approved "${a.title}" in Credential Vault (${op} · ${a.targetHost}, approval_id: ${a.id}). Retry the call with this approval_id.`)
  return notifySession(a.sessionId, text)
}

/** @param {Vault} v @param {string} id @param {string|null} credentialId */
async function finishIntake(v, id, credentialId) {
  const request = v.intake.find(r => r.id === id && activeIntake(r))
  if (!request) return null
  request.status = credentialId === null ? 'declined' : 'fulfilled'
  request.credentialId = credentialId
  // 完结后改用回查截止时间，按完结顺序保留最近 50 条。
  request.expiresAt = Date.now() + hour
  const others = v.intake.filter(r => r !== request)
  v.intake = [...others.filter(r => r.status === 'pending'),
    ...others.filter(r => r.status !== 'pending').slice(-49), request]
  await call('storage.set', 'vault_intake', v.intake)
  return request
}

/** @param {Vault} v @param {string} id */
async function declineIntake(v, id) {
  const finished = await finishIntake(v, id, null)
  await refresh(v)
  return finished ? notifyIntake(v, finished, null) : false
}

/** @param {IntakeArgs} args @param {Context} context */
exports.request_credential = (args, { session }) => serial(async v => {
  if (v.status !== 'ready') return { status: v.status }
  const { request_id, kind } = args
  if (request_id !== undefined) {
    const r = v.intake.find(item => item.id === request_id)
    if (!r) return { status: 'not_found', request_id }
    if (r.status === 'fulfilled') return { status: 'fulfilled', request_id, credential_id: r.credentialId }
    if (r.status === 'declined') return { status: 'declined', request_id }
    if (!activeIntake(r)) return { status: 'expired', request_id }
    return { status: 'pending', request_id, expiresAt: r.expiresAt }
  }
  const title = args.title?.trim()
  const authScheme = args.auth_scheme ?? 'bearer'
  if (kind !== 'login' && kind !== 'api') return { status: 'invalid_request', error: '请选择登录信息或 API 密钥' }
  if (!title || title.length > 120) return { status: 'invalid_request', error: '名称须为 1 至 120 个字符' }
  if (!['bearer','header','basic','query'].includes(authScheme)) return { status: 'invalid_request', error: '鉴权方式无效' }
  const allowedHosts = [...new Set((args.allowed_hosts ?? '').split(/[,\s]+/).filter(Boolean).map(normalize))]
  if (!allowedHosts.length) return { status: 'invalid_request', error: '请至少填写一个允许的域名' }
  const id = await random(16)
  const minutes = Math.max(10, Number(await call('settings.get', 'approval_ttl_minutes')))
  const createdAt = Date.now()
  const expiresAt = createdAt + minutes * 60000
  const sessionMeta = await resolveSession(session)
  v.intake.push({ id, kind, title, allowedHosts, authScheme, username: (args.username ?? '').trim().slice(0,200),
    headerName: args.header_name ?? '', headerPrefix: args.header_prefix ?? '', queryParam: args.query_param ?? '',
    reason: (args.reason ?? '').trim().slice(0,300), status: 'pending', credentialId: null, createdAt, expiresAt,
    ...sessionMeta })
  await call('storage.set', 'vault_intake', v.intake)
  await refresh(v)
  await call('ui.openView', 'vault-pane', { intake: id })
  let notified = false
  if (session) {
    const zh = await call('app.locale') === 'zh-CN'
    const src = formatSessionLabel(sessionMeta, zh)
    notified = await call('tools.call', 'post_inbox', {
      kind: 'hand_off', renderKind: 'approval', context: title,
      title: zh ? '请在安全凭证存储库录入凭证（手机端点右上角 •••）' : 'Enter a credential in Credential Vault',
      facts: [
        { label: zh ? '类型' : 'Type', value: kind === 'login' ? (zh ? '登录信息' : 'Login') : (zh ? 'API 密钥' : 'API key') },
        { label: zh ? '允许的域名' : 'Allowed hosts', value: allowedHosts.join(', ') },
        ...(src && sessionMeta.sessionTitle ? [{ label: zh ? '来源会话' : 'Session', value: src }] : [])
      ]
    }, { session }).then(result => !result.failed, () => false)
  }
  return { status: 'input_required', request_id: id, expiresAt, notified }
})

/** @param {Credential} c @param {string} host */
const matches = (c, host) => c.allowedHosts.some(h => h === host || (h.startsWith('*.') && host.endsWith(h.slice(1))))
/** @param {Credential[]} index @param {Filter} f */
function search(index, f) {
  const query = (f.query || '').trim().toLowerCase()
  const host = f.host && normalize(f.host)
  return index.filter(c => (!f.kind || f.kind === c.kind) && (!host || matches(c, host)) &&
    [c.title,c.username,...c.allowedHosts].some(s => s.toLowerCase().includes(query)))
}
/** @param {Filter} args */
exports.list_credentials = args => serial(async v => ({
  status: v.status, credentials: v.status === 'ready' ? search(v.index, args).map(c => ({
    id: c.id, kind: c.kind, title: c.title, allowedHosts: c.allowedHosts, policy: c.policy,
    username: c.username ? c.username.slice(0, 1) + '***' : ''
  })) : []
}))

/** @param {Vault} v @param {Credential} c @param {string} action @param {string} targetHost
 * @param {string|undefined} approvalId @param {string|null} session */
async function authorize(v, c, action, targetHost, approvalId, session) {
  if (!matches(c, targetHost)) return { status: 'host_denied' }
  if (approvalId !== undefined) {
    const ticket = v.approvals.find(a => a.id === approvalId && a.status === 'approved' &&
      a.credentialId === c.id && a.targetHost === targetHost && a.action === action && a.expiresAt > Date.now())
    if (!ticket) return { status: 'approval_invalid' }
    v.approvals.splice(v.approvals.indexOf(ticket), 1)
    await saveApprovals(v)
    return
  }
  if (c.policy === 'auto') return
  const id = await random(16)
  const expiresAt = Date.now() + Number(await call('settings.get', 'approval_ttl_minutes')) * 60000
  const sessionMeta = await resolveSession(session)
  v.approvals.push({ id, credentialId: c.id, title: c.title, action, targetHost, expiresAt, status: 'pending',
    ...sessionMeta })
  await saveApprovals(v)
  await call('ui.openView', 'vault-pane', { approval: id })
  let notified = false
  if (session) {
    const zh = await call('app.locale') === 'zh-CN'
    const src = formatSessionLabel(sessionMeta, zh)
    notified = await call('tools.call', 'post_inbox', {
      kind: 'hand_off', renderKind: 'approval', title: zh ? '请在安全凭证存储库审批（手机端点右上角 •••）' : 'Review in Credential Vault',
      context: c.title, facts: [
        { label: zh ? '域名' : 'Host', value: targetHost },
        { label: zh ? '操作' : 'Action', value: action === 'login' ? (zh ? '登录' : 'Login') : 'HTTP' },
        ...(src && sessionMeta.sessionTitle ? [{ label: zh ? '来源会话' : 'Session', value: src }] : [])
      ]
    }, { session }).then(result => !result.failed, () => false)
  }
  return { status: 'approval_required', request_id: id, expiresAt, notified }
}
/** @param {Vault} v @param {string} id @param {string} decision */
async function decide(v, id, decision) {
  const a = v.approvals.find(a => a.id === id && a.status === 'pending' && a.expiresAt > Date.now())
  if (!a) throw Error('审批已失效')
  if (decision === 'deny') v.approvals.splice(v.approvals.indexOf(a), 1)
  else {
    if (decision !== 'allow' && decision !== 'auto') throw Error('审批操作无效')
    a.status = 'approved'
    if (decision === 'auto') {
      credential(v, a.credentialId).policy = 'auto'
      await call('storage.set', 'vault_index', v.index)
    }
  }
  await saveApprovals(v)
  return notifyApproval(a, decision)
}
/** @param {Vault} v @param {Credential} c @param {string} action @param {string} targetHost @param {string} result @param {string|null} [session] */
async function record(v, c, action, targetHost, result, session = null) {
  const time = Date.now()
  c.lastUsedAt = time
  const meta = session ? await resolveSession(session) : { source: /** @type {const} */ ('manual') }
  v.audit.unshift({ credentialId: c.id, title: c.title, action, targetHost, time, result, ...meta })
  v.audit = v.audit.slice(0, 100)
  await call('storage.set', 'vault_audit', v.audit)
  await call('storage.set', 'vault_index', v.index)
  await refresh(v)
}

/** @param {string} source @param {string|null} session @param {string} [ref] */
async function evaluate(source, session, ref) {
  const result = await call('tools.call', 'browser_evaluate', { function: source, ref }, { session })
  if (result.failed) throw Error('无法操作当前页面')
  return JSON.parse(/** @type {{value:string}} */ (result.data).value)
}
/** @param {string|null} session */
async function currentHost(session) {
  const page = await evaluate('() => ({url:location.href, host:location.hostname, title:document.title})', session)
  return hostOf(page.url) === page.host ? page.host : ''
}
/** @param {Vault} v @param {Credential} c @param {string} host @param {Login} args @param {string|null} session */
async function fill(v, c, host, args, session) {
  if (c.kind !== 'login' || !matches(c, host)) return { status: 'host_denied' }
  const password = await decrypt(v.master, c.id)
  const same = 'location.hostname===' + JSON.stringify(host) + ' && /^https?:$/.test(location.protocol)'
  /** @param {string} ref @param {string} text @param {boolean} submit */
  async function type(ref, text, submit) {
    const answer = await call('tools.call', 'browser_type', { ref, text, submit }, { session })
    if (answer.failed) throw Error('填写失败')
  }
  try {
    if (args.username_ref) {
      if (!await evaluate('() => ' + same, session)) throw Error('页面已变化')
      await type(args.username_ref, c.username, false)
    }
    if (args.password_ref) {
      const valid = await evaluate('function(){return ' + same +
        ' && this instanceof HTMLInputElement && this.type==="password" && this.getClientRects().length>0}', session, args.password_ref)
      if (valid !== true) throw Error('请选择密码框')
      await type(args.password_ref, password, !!args.submit)
    } else {
      const ok = await evaluate('() => {' +
        'if(!(' + same + ')) return false;' +
        'const user=' + JSON.stringify(args.username_ref ? '' : c.username) + ';' +
        'const password=' + JSON.stringify(password) + ';' +
        'const submit=' + !!args.submit + ';' + fillScript, session)
      if (ok !== true) throw Error('未找到密码框')
    }
  } catch {
    // 浏览器错误可能带有填写内容，只返回操作结果。
    await record(v, c, 'login', host, 'failed', session)
    return { status: 'fill_failed' }
  }
  await record(v, c, 'login', host, 'ok', session)
  return { status: 'ok', host }
}
const fillScript = `
  const inputs = [...document.querySelectorAll('input')].filter(el =>
    !el.disabled && !el.readOnly && el.getClientRects().length && getComputedStyle(el).visibility === 'visible')
  const pass = inputs.find(el => el.type === 'password')
  if (!pass) return false
  const account = inputs.slice(0, inputs.indexOf(pass)).reverse().find(el =>
    el.form === pass.form && ['text','email','tel'].includes(el.type))
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set
  function write(el, value) {
    setter.call(el, value)
    for (const name of ['input','change']) el.dispatchEvent(new Event(name, {bubbles:true}))
  }
  if (account && user) write(account, user)
  if (!pass.isConnected || pass.type !== 'password') return false
  write(pass, password)
  if (submit && pass.form) pass.form.requestSubmit()
  return true
}`
/** @param {Login} args @param {Context} context */
exports.browser_fill_login = (args, { session }) => serial(async v => {
  if (v.status !== 'ready') return { status: v.status }
  const c = credential(v, args.credential_id)
  if (c.kind !== 'login') return { status: 'wrong_kind' }
  const host = await currentHost(session)
  const stop = await authorize(v, c, 'login', host, args.approval_id, session)
  return stop || fill(v, c, host, args, session)
})

/** @param {string} data */
const base64 = async data => (await call('encoding.base64Encode', { data })).base64
/** @param {RequestArgs} args @param {Context} context */
exports.http_request = (args, { session }) => serial(async v => {
  if (v.status !== 'ready') return { status: v.status }
  const c = credential(v, args.credential_id)
  if (c.kind !== 'api') return { status: 'wrong_kind' }
  let url = args.url.split('#')[0]
  const host = hostOf(url)
  if (!host) return { status: 'invalid_url' }
  const headers = /** @type {Record<string,string>} */ (JSON.parse(args.headers_json ?? '{}'))
  if (!headers || Array.isArray(headers) || typeof headers !== 'object' ||
      Object.values(headers).some(s => typeof s !== 'string')) return { status: 'invalid_headers' }
  const stop = await authorize(v, c, 'http', host, args.approval_id, session)
  if (stop) return stop
  const secret = await decrypt(v.master, c.id)
  const encoded = encodeURIComponent(secret)
  const forms = [secret, encoded, encoded.replace(/%20/g, '+'), await base64(secret)]
  if (c.authScheme === 'query') {
    url += (url.includes('?') ? '&' : '?') + encodeURIComponent(c.queryParam) + '=' + encoded
  } else {
    const name = c.authScheme === 'header' ? c.headerName : 'Authorization'
    for (const key of Object.keys(headers)) if (key.toLowerCase() === name.toLowerCase()) delete headers[key]
    if (c.authScheme === 'basic') {
      const token = await base64(c.username + ':' + secret)
      forms.push(token)
      headers[name] = 'Basic ' + token
    } else headers[name] = (c.authScheme === 'header' ? c.headerPrefix : 'Bearer ') + secret
  }
  const response = await call('network.fetch', url, { method: args.method ?? 'GET', headers,
    body: args.body, timeoutMs: args.timeout_ms, redirect: 'manual' }).catch(() => null)
  if (!response) {
    // 网络错误可能包含带密钥的地址。
    await record(v, c, 'http', host, 'failed', session)
    return { status: 'request_failed' }
  }
  forms.sort((a,b) => b.length - a.length)
  /** @param {string} text */
  const redact = text => forms.reduce((s, token) => s.split(token).join('[REDACTED]'), text)
  await record(v, c, 'http', host, String(response.status), session)
  return { status: 'ok', statusCode: response.status, body: redact(response.body),
    headers: Object.fromEntries(Object.entries(response.headers).map(([k,val]) => [redact(k), redact(val)])) }
})

/** @param {Vault} v @param {string} id @param {string} [intakeId] */
async function changed(v, id, intakeId) {
  clearRevealed(id)
  v.approvals = v.approvals.filter(a => a.credentialId !== id)
  await call('storage.set', 'vault_index', v.index)
  const finished = intakeId ? await finishIntake(v, intakeId, id) : null
  await saveApprovals(v)
  return finished ? notifyIntake(v, finished, id) : false
}
/** @param {Vault} v @param {string} id */
async function remove(v, id) {
  const c = credential(v, id)
  v.index.splice(v.index.indexOf(c), 1)
  await call('storage.delete', 'vault_sec:' + id)
  await changed(v, id)
}
/** @param {Vault} v @param {Omit<Credential,'id'|'primaryHost'|'createdAt'|'updatedAt'|'lastUsedAt'> & {id?:string}} input @param {string} [secret] @param {string} [intakeId] */
async function save(v, input, secret, intakeId) {
  const old = input.id ? credential(v, input.id) : null
  const id = old ? old.id : await random(16)
  const allowedHosts = [...new Set(input.allowedHosts.map(normalize))]
  if (!allowedHosts.length || !input.title.trim() || (!old && !secret)) throw new CredentialInputError('请填完整凭证')
  if (!['ask_first', 'auto'].includes(input.policy)) throw new CredentialInputError('请选择审批策略')
  if (input.kind === 'api') {
    if (!['bearer','basic','header','query'].includes(input.authScheme)) throw new CredentialInputError('请选择鉴权方式')
    if (input.authScheme === 'header' && !/^[a-z0-9-]+$/i.test(input.headerName || '')) throw new CredentialInputError('请检查请求头名称')
    if (input.authScheme === 'query' && !input.queryParam) throw new CredentialInputError('请输入参数名')
  }
  const now = Date.now()
  /** @type {Credential} */
  const c = { id, kind: old ? old.kind : input.kind, title: input.title.trim(),
    primaryHost: allowedHosts[0], allowedHosts, username: input.username || '',
    policy: input.policy, authScheme: input.authScheme, headerName: input.headerName,
    headerPrefix: input.headerPrefix ?? '', queryParam: input.queryParam,
    createdAt: old?.createdAt ?? now, updatedAt: now, lastUsedAt: old?.lastUsedAt ?? null }
  if (secret) await call('storage.set', 'vault_sec:' + id, await encrypt(v.master, id, secret))
  if (old) v.index[v.index.indexOf(old)] = c
  else v.index.push(c)
  const resumed = await changed(v, id, intakeId)
  return { credential: c, resumed }
}
async function resetVault() {
  clearRevealed()
  for (const key of await call('storage.keys')) if (key.startsWith('vault_')) await call('storage.delete', key)
  await refresh(await readVault())
}
/** @param {string|undefined} text @returns {{ type: 'intake'|'approval'|null, requestId: string }} */
function parseFencePayload(text) {
  const raw = (text ?? '').trim()
  if (!raw) return { type: null, requestId: '' }
  try {
    const parsed = JSON.parse(raw)
    if (parsed && typeof parsed === 'object') {
      const requestId = typeof parsed.request_id === 'string' ? parsed.request_id.trim() : ''
      const type = parsed.type === 'intake' || parsed.type === 'approval' ? parsed.type : null
      return { type, requestId }
    }
  } catch { /* fall back to key: value format */ }
  const idMatch = /^\s*request_id\s*:\s*([a-z0-9_-]+)/im.exec(raw)
  const typeMatch = /^\s*type\s*:\s*(intake|approval)\b/im.exec(raw)
  return {
    type: typeMatch ? /** @type {'intake'|'approval'} */ (typeMatch[1].toLowerCase()) : null,
    requestId: idMatch ? idMatch[1] : ''
  }
}

/** @param {Vault} v @param {string|undefined} text */
async function buildInlineCardState(v, text) {
  const autoContinue = await call('settings.get', 'auto_continue') !== false
  if (v.status === 'needs_setup') return { state: 'needs_setup', autoContinue }
  if (v.status === 'key_mismatch') return { state: 'key_mismatch', autoContinue }
  const { type, requestId } = parseFencePayload(text)
  if (!requestId) return { state: 'invalid', autoContinue }
  if (type !== 'approval') {
    const r = v.intake.find(item => item.id === requestId)
    if (r) {
      if (r.status === 'fulfilled') return { state: 'fulfilled', autoContinue: autoContinue && !!r.sessionId }
      if (r.status === 'declined') return { state: 'declined', autoContinue: autoContinue && !!r.sessionId }
      if (!activeIntake(r)) return { state: 'expired', autoContinue }
      return {
        state: 'intake_pending',
        autoContinue: autoContinue && !!r.sessionId,
        request: {
          id: r.id, kind: r.kind, title: r.title, allowedHosts: r.allowedHosts,
          username: r.username, authScheme: r.authScheme, headerName: r.headerName,
          headerPrefix: r.headerPrefix, queryParam: r.queryParam, reason: r.reason,
          expiresAt: r.expiresAt,
          ...(r.sessionTitle ? { sessionTitle: r.sessionTitle, sessionAgent: r.sessionAgent, sessionProject: r.sessionProject } : {})
        },
        defaultPolicy: String(await call('settings.get', 'default_policy'))
      }
    }
  }
  if (type !== 'intake') {
    const a = v.approvals.find(item => item.id === requestId && item.expiresAt > Date.now())
    if (a) {
      if (a.status === 'approved') return { state: 'approved', autoContinue: autoContinue && !!a.sessionId }
      return {
        state: 'approval_pending',
        autoContinue: autoContinue && !!a.sessionId,
        approval: {
          id: a.id, title: a.title, action: a.action, targetHost: a.targetHost, expiresAt: a.expiresAt,
          ...(a.sessionTitle ? { sessionTitle: a.sessionTitle, sessionAgent: a.sessionAgent, sessionProject: a.sessionProject } : {})
        }
      }
    }
  }
  return { state: 'expired', autoContinue }
}

/** @param {Vault} v @param {string|undefined} text @param {boolean} zh @returns {Promise<import('../../types').ActionsViewData>} */
async function inlineFallbackView(v, text, zh) {
  const card = await buildInlineCardState(v, text)
  const openVault = /** @type {import('../../types').ViewAction} */ ({
    id: 'open_vault', label: zh ? '打开安全凭证存储库' : 'Open Credential Vault', icon: 'lock',
    open: { view: 'vault-fallback' }
  })
  if (card.state === 'needs_setup') return {
    text: zh ? '请先在插件设置中配置主密钥，完成后即可录入凭证。' : 'Set your master key in plugin settings first.',
    actions: [openVault]
  }
  if (card.state === 'key_mismatch') return {
    text: zh ? '主密钥不匹配，请恢复原主密钥或打开凭证库重置。' : 'Master key mismatch. Restore it in settings or open Vault to reset.',
    actions: [openVault]
  }
  if (card.state === 'intake_pending' && card.request) {
    const r = card.request
    const heading = r.kind === 'login' ? (zh ? '待录入登录信息' : 'Login credential needed') : (zh ? '待录入 API 密钥' : 'API key needed')
    const src = formatSessionLabel(r, zh)
    const lines = [
      `${heading}：${r.title}`,
      `${zh ? '允许的域名' : 'Allowed hosts'}：${r.allowedHosts.join(', ')}`,
      ...(src ? [`${zh ? '来源会话' : 'Session'}：${src}`] : []),
      ...(r.reason ? [`${zh ? '申请用途' : 'Purpose'}：${r.reason}`] : [])
    ]
    return {
      text: lines.join('\n').slice(0, 500),
      actions: [
        { id: 'open_intake', label: zh ? '填写并加密保存' : 'Enter & Save', icon: 'lock', primary: true,
          open: { view: 'vault-intake', params: { id: r.id } } },
        { id: 'decline_intake', label: zh ? '拒绝录入' : 'Decline', destructive: true }
      ]
    }
  }
  if (card.state === 'approval_pending' && card.approval) {
    const a = card.approval
    const op = a.action === 'login' ? (zh ? '填充登录信息' : 'Fill login') : (zh ? '发送 HTTP 请求' : 'Send HTTP request')
    const src = formatSessionLabel(a, zh)
    return {
      text: [
        `${zh ? '待审批使用' : 'Approval required'}：${a.title}`,
        `${op} · ${a.targetHost}`,
        ...(src ? [`${zh ? '来源会话' : 'Session'}：${src}`] : [])
      ].join('\n').slice(0, 500),
      actions: [
        { id: 'allow', label: zh ? '允许本次' : 'Allow once', primary: true },
        { id: 'auto', label: zh ? '允许并自动' : 'Always allow' },
        { id: 'deny', label: zh ? '拒绝' : 'Deny', destructive: true }
      ]
    }
  }
  const labels = {
    fulfilled: card.autoContinue
      ? (zh ? '凭证已加密保存，已自动通知原会话继续执行。' : 'Credential saved. Resuming the session automatically.')
      : (zh ? '凭证已加密保存，可以回复「继续」。' : 'Credential encrypted and saved. Tell the agent to continue.'),
    approved: card.autoContinue
      ? (zh ? '已批准本次使用，已自动通知原会话继续执行。' : 'Approved. Resuming the session automatically.')
      : (zh ? '已批准本次使用，可以回复「继续」。' : 'Approved. Tell the agent to continue.'),
    declined: zh ? '已拒绝本次凭证录入请求。' : 'Credential request declined.',
    expired: zh ? '该请求已处理或已过期。' : 'Request handled or expired.',
    invalid: zh ? '无法识别该凭证请求。' : 'Credential request not recognized.'
  }
  const msg = labels[/** @type {keyof typeof labels} */ (card.state)] ?? labels.invalid
  return { text: msg, actions: [openVault] }
}

kettu.on('ui.message', ({ view, frame, message, subject }) => serial(async v => {
  if (view === 'vault-inline') {
    const m = /** @type {Message} */ (message)
    const codeText = subject?.code?.text
    const { type, requestId } = parseFencePayload(codeText)
    const sendCard = async () => {
      await call('ui.postMessage', { type: 'card_state', card: await buildInlineCardState(v, codeText) }, { frame })
    }
    if (m.type === 'init') return sendCard()
    if (m.type === 'open_vault') {
      /** @type {Record<string,string>|undefined} */
      const openParams = requestId
        ? (type === 'approval' ? { approval: requestId } : { intake: requestId })
        : undefined
      await call('ui.openView', 'vault-pane', openParams)
      return
    }
    if (v.status !== 'ready') return sendCard()
    try {
      if (m.type === 'save_intake') {
        const r = v.intake.find(item => item.id === requestId && activeIntake(item))
        if (!r) return sendCard()
        await save(v, { ...m.credential, kind: r.kind }, m.secret, r.id)
        return sendCard()
      }
      if (m.type === 'decline_intake') {
        await declineIntake(v, requestId)
        return sendCard()
      }
      if (m.type === 'approve') {
        const a = v.approvals.find(item => item.id === requestId && item.status === 'pending' && item.expiresAt > Date.now())
        if (a) await decide(v, a.id, m.decision)
        return sendCard()
      }
    } catch (error) {
      await call('ui.postMessage', { type: 'error', message: error instanceof Error ? error.message : String(error) }, { frame })
      if (!(error instanceof CredentialInputError)) throw error
    }
    return
  }
  if (view !== 'vault' && view !== 'vault-pane') return
  const m = /** @type {Message} */ (message)
  if (m.type === 'reset' && m.confirmed === true && v.status === 'key_mismatch') return resetVault()
  if (m.type === 'init' || v.status !== 'ready') return refresh(v)
  try {
    switch (m.type) {
      case 'approve': return void await decide(v, m.id, m.decision)
      case 'decline_intake':
        await declineIntake(v, m.id)
        return
      case 'save':
        await save(v, m.credential, m.secret, m.intakeId)
        break
      case 'delete':
        await remove(v, m.id)
        break
      case 'reveal':
        await call('ui.postMessage', { type: 'secret', id: m.id, secret: await decrypt(v.master, credential(v,m.id).id) }, { frame })
        return
      case 'fill': {
        const result = await fill(v, credential(v, m.id), await currentHost(null), { credential_id: m.id }, null)
        await call('ui.postMessage', { type: 'filled', status: result.status }, { frame })
        return
      }
      case 'focus_session': {
        const target = v.intake.find(r => r.id === m.id)?.sessionId
          || v.approvals.find(a => a.id === m.id)?.sessionId
          || (v.audit.some(a => a.sessionId === m.id) ? m.id : '')
        if (!target) return
        await call('ui.focusSession', target).catch(() => {
          return call('ui.postMessage', { type: 'error', message: '原会话已关闭或不可访问' }, { frame })
        })
        return
      }
      default: return
    }
    await call('ui.postMessage', { type: 'saved' }, { frame })
  } catch (error) {
    await call('ui.postMessage', { type: 'error', message: error instanceof Error ? error.message : String(error) }, { frame })
    throw error
  }
}))
kettu.on('settings.changed', () => serial(async v => {
  clearRevealed()
  await refresh(v)
}))
kettu.on('slot.search', ({ query }) => serial(async v => v.status !== 'ready' ? [] :
  search(v.index, { query }).slice(0, 20).map(c => ({ id: c.id, title: c.title,
    subtitle: c.allowedHosts.join(', ').slice(0,300), open: { view: 'vault', params: { id: c.id } } }))))
kettu.on('slot.item', ({ id, locale }) => {
  if (id === 'vault-status') return serial(async v => statusItem(pendingRequests(v), locale))
})
kettu.on('slot.run', ({ id, page, locale }) => serial(async v => {
  if (id !== 'fill-browser' || !page) return
  const host = hostOf(page.url)
  const found = v.index.filter(c => c.kind === 'login' && matches(c, host))
  if (v.status !== 'ready' || found.length !== 1) return { open: { view: 'vault-pane', params: { host } } }
  const zh = locale === 'zh-CN'
  const c = found[0]
  if (await currentHost(null) === host && (await fill(v, c, host, { credential_id: c.id }, null)).status === 'ok')
    return { notice: zh ? '已填写登录信息' : 'Login filled' }
  return { error: zh ? '请检查当前页面和密码框' : 'Check the current page and password field' }
}))
/** @typedef {import('../../types').ViewSubject['tool']} CardTool */
/** @param {CardTool} tool @returns {{status:string,request_id?:string}} */
function cardOutput(tool) {
  if (tool?.status !== 'completed' || !tool.output) return { status: 'unavailable' }
  try {
    const output = JSON.parse(tool.output)
    if (typeof output?.status === 'string') return output
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error
  }
  return { status: 'unavailable' }
}

/** @param {IntakeRequest} r @param {boolean} zh @returns {Promise<import('../../types').PageViewData>} */
async function intakeCard(r, zh) {
  /** @type {import('../../types').PageFormField[]} */
  const fields = [
    { key: 'title', label: zh ? '名称' : 'Name', type: 'text', value: r.title, required: true, maxLength: 120 },
    { key: 'allowed_hosts', label: zh ? '允许的域名' : 'Allowed hosts', type: 'text', value: r.allowedHosts.join(', '), required: true }
  ]
  if (r.kind === 'login' || r.authScheme === 'basic') {
    fields.push({ key: 'username', label: zh ? '账号' : 'Username', type: 'text', value: r.username })
  }
  if (r.kind === 'api') {
    fields.push({ key: 'auth_scheme', label: zh ? '鉴权方式' : 'Authentication', type: 'choice', value: r.authScheme,
      options: [
        { value: 'bearer', label: 'Bearer' }, { value: 'header', label: zh ? '自定义请求头' : 'Custom header' },
        { value: 'basic', label: 'Basic' }, { value: 'query', label: zh ? '查询参数' : 'Query parameter' }
      ] })
    if (r.authScheme === 'header') fields.push(
      { key: 'header_name', label: zh ? '请求头名称' : 'Header name', type: 'text', value: r.headerName },
      { key: 'header_prefix', label: zh ? '前缀' : 'Prefix', type: 'text', value: r.headerPrefix })
    if (r.authScheme === 'query') fields.push(
      { key: 'query_param', label: zh ? '参数名' : 'Parameter name', type: 'text', value: r.queryParam })
  }
  fields.push(
    { key: 'secret', label: r.kind === 'login' ? (zh ? '密码' : 'Password') : (zh ? 'API 密钥' : 'API key'), type: 'secret', required: true },
    { key: 'policy', label: zh ? '审批策略' : 'Approval policy', type: 'choice',
      value: String(await call('settings.get', 'default_policy')),
      options: [{ value: 'ask_first', label: zh ? '每次询问' : 'Ask every time' },
        { value: 'auto', label: zh ? '自动允许' : 'Allow automatically' }] })
  const src = formatSessionLabel(r, zh)
  return { blocks: [
    { type: 'notice', tone: 'info', text: (src ? (zh ? '来源会话：' : 'Session: ') + src + '\n' : '') +
      (r.reason ? (zh ? '申请用途：' : 'Purpose: ') + r.reason + '\n' : '') +
      (zh ? '请核对域名。密码或密钥仅在本地加密保存，明文不会进入对话。' :
        'Check the hosts. Your secret is encrypted locally and stays out of chat.') },
    { type: 'form', id: 'intake-form', fields,
      submit: { id: 'save_intake', label: zh ? '加密保存' : 'Encrypt & Save', icon: 'lock', primary: true },
      actions: [{ id: 'decline_intake', label: zh ? '拒绝录入' : 'Decline', destructive: true }] }
  ] }
}

/** @param {Vault} v @param {CardTool} tool @param {boolean} zh @returns {Promise<import('../../types').PageViewData>} */
async function cardData(v, tool, zh) {
  /** @param {import('../../types').NoticeBlock['tone']} tone @param {string} text @returns {import('../../types').PageViewData} */
  const notice = (tone, text) => ({ blocks: [{ type: 'notice', tone, text }] })
  if (v.status === 'needs_setup') return notice('warning', zh ? '请先设置主密钥' : 'Set your master key first')
  if (v.status === 'key_mismatch') return notice('warning', zh ? '主密钥不匹配，请恢复原密钥' : 'Restore the original master key')
  if (tool?.status === 'running') return { blocks: [{ type: 'text', text: zh ? '处理中…' : 'Working…' }] }
  if (tool?.status === 'failed') return notice('danger', zh ? '操作失败' : 'Operation failed')
  if (tool?.status === 'cancelled') return notice('neutral', zh ? '操作已取消' : 'Operation cancelled')
  const { status, request_id } = cardOutput(tool)
  const autoContinue = await call('settings.get', 'auto_continue') !== false
  if (tool?.name === 'request_credential' && status === 'input_required') {
    const r = v.intake.find(item => item.id === request_id)
    if (r?.status === 'fulfilled') return notice('success', autoContinue && r.sessionId
      ? (zh ? '已加密保存，已自动通知会话继续执行' : 'Encrypted and saved. Resuming session automatically.')
      : (zh ? '已加密保存，可回复智能体继续' : 'Encrypted and saved. Tell the agent to continue.'))
    if (r?.status === 'declined') return notice('neutral', zh ? '已拒绝录入' : 'Credential request declined')
    if (!r || !activeIntake(r)) return notice('warning', zh ? '录入请求已过期' : 'Credential request expired')
    return intakeCard(r, zh)
  }
  if ((tool?.name === 'http_request' || tool?.name === 'browser_fill_login') && status === 'approval_required') {
    const a = v.approvals.find(item => item.id === request_id && item.expiresAt > Date.now())
    if (!a) return notice('neutral', zh ? '审批已处理或已过期' : 'Approval handled or expired')
    if (a.status === 'approved') return notice('success', autoContinue && a.sessionId
      ? (zh ? '已批准本次使用，已自动通知会话继续执行' : 'Approved. Resuming session automatically.')
      : (zh ? '已批准本次使用，可回复智能体继续' : 'Approved. Tell the agent to continue.'))
    const operation = a.action === 'login' ? (zh ? '填充登录信息' : 'Fill login') : (zh ? '发送 HTTP 请求' : 'Send HTTP request')
    const src = formatSessionLabel(a, zh)
    return { blocks: [
      { type: 'notice', tone: 'warning', text: [a.title, operation, a.targetHost, ...(src ? [(zh ? '来源：' : 'From: ') + src] : [])].join(' · ') },
      { type: 'buttons', actions: [
        { id: 'allow', label: zh ? '允许本次' : 'Allow once', primary: true },
        { id: 'auto', label: zh ? '允许并自动' : 'Always allow' },
        { id: 'deny', label: zh ? '拒绝' : 'Deny', destructive: true }
      ] }
    ] }
  }
  switch (status) {
    case 'ok': return notice('success', zh ? '操作已完成' : 'Operation completed')
    case 'fulfilled': return notice('success', zh ? '凭证已加密保存' : 'Credential encrypted and saved')
    case 'pending': return notice('info', zh ? '等待录入凭证' : 'Waiting for credential entry')
    case 'declined': return notice('neutral', zh ? '已拒绝录入' : 'Credential request declined')
    case 'expired': case 'not_found': return notice('warning', zh ? '请求已失效' : 'Request no longer available')
    case 'host_denied': return notice('warning', zh ? '目标域名未获允许' : 'Host not allowed')
    case 'approval_invalid': return notice('warning', zh ? '审批无效或已过期' : 'Invalid or expired approval')
    case 'fill_failed': return notice('danger', zh ? '登录信息填写失败' : 'Login fill failed')
    case 'request_failed': return notice('danger', zh ? '请求发送失败' : 'Request failed')
    case 'unavailable': return notice('warning', zh ? '无法读取操作结果' : 'Result unavailable')
    default: return notice('warning', zh ? '操作未完成' : 'Operation not completed')
  }
}

/** @param {Vault} v @param {'login'|'api'} kind @param {string|undefined} id @param {string|undefined} intakeId @param {Credential['authScheme']} fallbackAuthScheme @param {import('../../types').ViewActionRequest['values']} values @param {boolean} zh */
async function saveFromForm(v, kind, id, intakeId, fallbackAuthScheme, values, zh) {
  const invalid = zh ? '请检查名称、域名、鉴权方式和必填项' : 'Check the name, hosts, authentication and required fields'
  if (!values || Object.values(values).some(value => typeof value !== 'string')) return { error: invalid }
  const fields = /** @type {Record<string,string>} */ (values)
  const { title, allowed_hosts, policy } = fields
  const secret = fields.secret ?? ''
  if (!title || title.trim().length > 120 || !allowed_hosts || (!id && !secret)) return { error: invalid }
  if (policy !== 'auto' && policy !== 'ask_first') return { error: invalid }
  const authScheme = kind === 'login' ? fallbackAuthScheme : (fields.auth_scheme ?? fallbackAuthScheme)
  if (authScheme !== 'header' && authScheme !== 'query' && authScheme !== 'basic' && authScheme !== 'bearer') return { error: invalid }
  try {
    const saved = await save(v, {
      id, kind, title, allowedHosts: allowed_hosts.split(/[,\s]+/).filter(Boolean),
      username: fields.username ?? '', policy, authScheme, headerName: fields.header_name ?? '',
      headerPrefix: fields.header_prefix ?? '', queryParam: fields.query_param ?? ''
    }, secret || undefined, intakeId)
    return saved
  } catch (error) {
    if (error instanceof CredentialInputError) return { error: zh ? error.message : invalid }
    throw error
  }
}

/** @param {Vault} v @param {string} requestId @param {string} action @param {import('../../types').ViewActionRequest['values']} values @param {boolean} zh @param {boolean} navigateBack */
async function handleIntakeAction(v, requestId, action, values, zh, navigateBack) {
  const stale = { error: zh ? '请求已处理或已过期' : 'Request handled or expired' }
  const r = v.intake.find(item => item.id === requestId && activeIntake(item))
  if (!r) return stale
  if (action === 'decline_intake') {
    const resumed = await declineIntake(v, r.id)
    return {
      notice: resumed
        ? (zh ? '已拒绝录入，已通知原会话' : 'Declined and notified the session')
        : (zh ? '已拒绝录入' : 'Credential request declined'),
      ...(navigateBack ? { open: { view: 'vault-fallback' } } : {})
    }
  }
  if (action === 'save_intake') {
    const result = await saveFromForm(v, r.kind, undefined, r.id, r.authScheme, values, zh)
    if ('error' in result) return { error: result.error }
    return {
      notice: result.resumed
        ? (zh ? '凭证已加密保存，已自动通知原会话继续' : 'Saved and resumed the session automatically')
        : (zh ? '凭证已加密保存' : 'Credential encrypted and saved'),
      ...(navigateBack ? { open: { view: 'vault-fallback' } } : {})
    }
  }
  return stale
}

/** @param {Vault} v @param {CardTool} tool @param {string} action @param {import('../../types').ViewActionRequest['values']} values @param {boolean} zh */
async function cardAction(v, tool, action, values, zh) {
  const { status, request_id } = cardOutput(tool)
  const stale = { error: zh ? '请求已处理或已过期' : 'Request handled or expired' }
  if (tool?.name === 'request_credential' && status === 'input_required' && request_id) {
    return handleIntakeAction(v, request_id, action, values, zh, false)
  }
  if ((tool?.name === 'http_request' || tool?.name === 'browser_fill_login') && status === 'approval_required' &&
      (action === 'allow' || action === 'auto' || action === 'deny')) {
    const approval = v.approvals.find(a => a.id === request_id && a.status === 'pending' && a.expiresAt > Date.now())
    if (!approval) return stale
    const resumed = await decide(v, approval.id, action)
    return {
      notice: action === 'deny'
        ? (resumed ? (zh ? '已拒绝，已通知原会话' : 'Denied and notified the session') : (zh ? '已拒绝' : 'Denied'))
        : (resumed ? (zh ? '已批准，已自动通知原会话继续' : 'Approved and resumed the session') : (zh ? '已批准' : 'Approved'))
    }
  }
  return stale
}

/** @param {number} ms */
function formatTime(ms) {
  const d = new Date(ms)
  /** @param {number} n */
  const pad = n => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`
}

/** @param {string} text */
function fencedText(text) {
  const ticks = Math.max(3, ...((text.match(/`+/g) ?? []).map(s => s.length + 1)))
  const fence = '`'.repeat(ticks)
  return `${fence}text\n${text}\n${fence}`
}

/** @param {string} status @param {boolean} zh */
function lockedText(status, zh) {
  if (status === 'needs_setup') return {
    title: zh ? '请先设置主密钥' : 'Set your master key',
    description: zh
      ? '请前往 市场 › 已安装 › 插件 › 安全凭证存储库，在「设置」中填写主密钥并保存，返回后会自动解锁。'
      : 'Go to Marketplace › Installed › Plugins › Credential Vault, set a master key under Settings, then return here.'
  }
  return {
    title: zh ? '主密钥不匹配' : 'Master key mismatch',
    description: zh
      ? '当前主密钥无法解密已有凭证。请前往 市场 › 已安装 › 插件 › 安全凭证存储库 恢复原密钥，或点下方重置存储库。'
      : 'The configured master key cannot unlock this vault. Restore the original key in plugin settings, or reset the vault below.'
  }
}

/** @param {Credential} c @param {boolean} zh */
function formatAuthScheme(c, zh) {
  if (c.authScheme === 'header') {
    const prefix = c.headerPrefix ? ` (${c.headerPrefix}…)` : ''
    return `${zh ? '自定义请求头' : 'Custom header'}: ${c.headerName}${prefix}`
  }
  if (c.authScheme === 'basic') return 'HTTP Basic'
  if (c.authScheme === 'query') return `${zh ? '查询参数' : 'Query parameter'}: ?${c.queryParam}=…`
  return 'Bearer Token'
}

/** @param {Credential} c @param {boolean} zh */
function formatCredentialSubtitle(c, zh) {
  const extra = Math.max(0, c.allowedHosts.length - 1)
  const sep = zh ? '，' : ', '
  const more = zh ? `另外${extra}个服务器` : `${extra} more server${extra === 1 ? '' : 's'}`
  if (c.kind === 'api') {
    const base = zh ? 'API 密钥' : 'API key'
    return `${base}${sep}${extra > 0 ? more : c.primaryHost}`
  }
  const base = c.username || (zh ? '网站登录' : 'Website login')
  return extra > 0 ? `${base}${sep}${more}` : base
}

/** @param {Vault} v @param {Audit[]} audit @param {boolean} zh @returns {import('../../types').ViewRow[]} */
function auditRows(v, audit, zh) {
  const ids = new Set(v.index.map(c => c.id))
  return audit.slice(0, 50).map((a, idx) => {
    const src = formatSessionLabel(a, zh)
    const baseSub = `${a.action === 'login' ? (zh ? '登录填表' : 'Browser login') : (zh ? 'HTTP 请求' : 'HTTP request')} · ${a.targetHost}`
    /** @type {import('../../types').ViewAction[]} */
    const actions = []
    if (ids.has(a.credentialId)) {
      actions.push({ id: 'detail', label: zh ? '查看凭证' : 'View credential', open: { view: 'vault-detail', params: { id: a.credentialId } } })
    }
    if (a.sessionId) {
      actions.push({ id: 'focus_session', label: zh ? '跳到原会话' : 'Open session', icon: 'comment' })
    }
    return {
      id: `${a.time}-${idx}`,
      title: a.title,
      subtitle: (src ? `${baseSub}\n${zh ? '来源：' : 'From: '}${src}` : baseSub).slice(0, 300),
      icon: a.action === 'login' ? 'user' : 'globe',
      badges: [{
        text: a.result === 'ok' ? (zh ? '成功' : 'OK') : a.result === 'failed' ? (zh ? '失败' : 'Failed') : a.result.slice(0, 40),
        tone: a.result === 'failed' ? 'danger' : 'success'
      }],
      since: a.time,
      ...(actions.length ? { actions } : {})
    }
  })
}

/** @param {Vault} v @param {string} id @param {boolean} zh @returns {Promise<import('../../types').DetailViewData>} */
async function detailView(v, id, zh) {
  if (v.status !== 'ready') {
    const msg = lockedText(v.status, zh)
    return { title: msg.title, subtitle: msg.description, icon: 'lock' }
  }
  const c = v.index.find(item => item.id === id)
  if (!c) return {
    title: zh ? '凭证已删除或不存在' : 'Credential not found',
    icon: 'lock',
    actions: [{ id: 'back', label: zh ? '返回列表' : 'Back to list', icon: 'list', open: { view: 'vault-fallback' } }]
  }
  const showing = isRevealed(c.id)
  const plain = showing ? await decrypt(v.master, c.id) : ''
  /** @type {NonNullable<import('../../types').DetailViewData['fields']>} */
  const fields = [
    { label: zh ? '凭证类型' : 'Type', value: c.kind === 'login' ? (zh ? '网站登录' : 'Website login') : (zh ? 'API 密钥' : 'API key') }
  ]
  if (c.kind === 'login' || c.authScheme === 'basic') {
    fields.push({ label: zh ? '账号 / 用户名' : 'Username', value: c.username || (zh ? '未填写' : 'None') })
  }
  if (c.kind === 'api') {
    fields.push({ label: zh ? '鉴权方式' : 'Authentication', value: formatAuthScheme(c, zh) })
  }
  fields.push(
    { label: zh ? '允许的域名' : 'Allowed hosts', value: c.allowedHosts.join(', ').slice(0, 500), mono: true },
    { label: zh ? '审批策略' : 'Approval policy',
      value: c.policy === 'auto' ? (zh ? '自动允许' : 'Allow automatically') : (zh ? '每次询问' : 'Ask every time') },
    showing
      ? { label: c.kind === 'login' ? (zh ? '密码（30 秒后自动隐藏）' : 'Password (auto-hides in 30s)') : (zh ? 'API 密钥（30 秒后自动隐藏）' : 'API key (auto-hides in 30s)'),
        value: plain.slice(0, 500), mono: true }
      : { label: c.kind === 'login' ? (zh ? '密码' : 'Password') : (zh ? 'API 密钥' : 'API key'),
        value: zh ? '••••••••（点下方「查看明文」显示，30 秒后自动隐藏）' : '•••••••• (tap Show secret below; auto-hides in 30s)' },
    { label: zh ? '创建时间' : 'Created', value: formatTime(c.createdAt) },
    { label: zh ? '最近使用' : 'Last used', value: c.lastUsedAt ? formatTime(c.lastUsedAt) : (zh ? '尚未使用' : 'Never') }
  )
  /** @type {string[]} */
  const bodyParts = []
  if (showing) {
    bodyParts.push(
      (zh ? '**明文内容（30 秒后自动隐藏）**' : '**Plaintext secret (auto-hides in 30s)**') + '\n\n' + fencedText(plain)
    )
  }
  const history = v.audit.filter(a => a.credentialId === c.id).slice(0, 10)
  if (history.length) {
    const lines = history.map(a => {
      const op = a.action === 'login' ? (zh ? '登录填表' : 'Login') : 'HTTP'
      const res = a.result === 'ok' ? (zh ? '成功' : 'OK') : a.result === 'failed' ? (zh ? '失败' : 'Failed') : a.result
      const src = formatSessionLabel(a, zh)
      return `- ${formatTime(a.time)} · ${op} · \`${a.targetHost}\` · ${res}${src ? ` · ${src}` : ''}`
    })
    bodyParts.push((zh ? '### 最近使用记录\n\n' : '### Recent activity\n\n') + lines.join('\n'))
  }
  /** @type {import('../../types').ViewAction[]} */
  const actions = [
    { id: showing ? 'hide' : 'reveal', icon: 'lock', primary: true,
      label: showing ? (zh ? '隐藏明文' : 'Hide secret') : (zh ? '查看明文' : 'Show secret') },
    { id: 'edit', label: zh ? '编辑' : 'Edit', icon: 'settings',
      open: { view: 'vault-edit', params: { id: c.id } } },
    { id: 'policy', icon: 'check',
      label: c.policy === 'auto' ? (zh ? '改为每次询问' : 'Ask every time') : (zh ? '改为自动允许' : 'Allow automatically') }
  ]
  if (c.kind === 'login') actions.push({ id: 'fill', label: zh ? '填充到浏览器' : 'Fill browser', icon: 'globe' })
  actions.push({
    id: 'delete', label: zh ? '删除' : 'Delete', icon: 'trash', destructive: true,
    confirm: zh ? `将永久删除「${c.title}」及其加密密钥，且无法恢复。` : `Permanently delete "${c.title}" and its encrypted secret?`
  })
  return {
    title: c.title,
    subtitle: formatCredentialSubtitle(c, zh),
    icon: c.kind === 'login' ? 'user' : 'lock',
    badges: [
      { text: c.kind === 'login' ? (zh ? '网站登录' : 'Login') : (zh ? 'API 密钥' : 'API key'), tone: 'info' },
      { text: c.policy === 'auto' ? (zh ? '自动允许' : 'Auto') : (zh ? '每次询问' : 'Ask first'),
        tone: c.policy === 'auto' ? 'success' : 'neutral' }
    ],
    fields,
    ...(bodyParts.length ? { body: bodyParts.join('\n\n') } : {}),
    actions
  }
}

/** @param {Vault} v @param {Record<string,string>} params @param {boolean} zh @returns {Promise<import('../../types').FormViewData>} */
async function editFormView(v, params, zh) {
  if (v.status !== 'ready') throw Error(lockedText(v.status, zh).title)
  const existing = params.id ? v.index.find(item => item.id === params.id) : null
  if (params.id && !existing) throw Error(zh ? '凭证已删除或不存在' : 'Credential not found')
  const kind = existing ? existing.kind : (params.kind === 'api' ? 'api' : 'login')
  const defaultPolicy = String(await call('settings.get', 'default_policy'))
  const presetHost = params.host || ''
  /** @type {import('../../types').FormField[]} */
  const fields = [
    { key: 'title', label: zh ? '名称' : 'Name', type: 'text', required: true, maxLength: 120,
      value: existing?.title ?? presetHost,
      placeholder: zh ? '例如 bots.qq.com 或内部 API' : 'e.g. bots.qq.com or Internal API' },
    { key: 'allowed_hosts', label: zh ? '允许的域名' : 'Allowed hosts', type: 'text', required: true,
      value: existing ? existing.allowedHosts.join(', ') : presetHost,
      placeholder: 'bots.qq.com, *.example.com',
      description: zh ? '支持精确域名与 *.example.com，多个域名用逗号或空格分隔' : 'Exact hosts or *.example.com, separated by commas or spaces' }
  ]
  if (kind === 'login') {
    fields.push(
      { key: 'username', label: zh ? '账号 / 用户名' : 'Username / Email', type: 'text',
        value: existing?.username ?? '', placeholder: zh ? '邮箱、手机号或用户名' : 'Account or email' },
      { key: 'secret', label: zh ? '密码' : 'Password', type: 'text', value: '', required: !existing, maxLength: 2000,
        placeholder: existing ? (zh ? '留空则保留当前密码' : 'Leave blank to keep existing password') : (zh ? '输入密码' : 'Enter password'),
        description: existing
          ? (zh ? '留空则保留当前已加密密码；仅本地加密存储，AI 不可见' : 'Leave blank to keep existing password; encrypted locally and hidden from AI')
          : (zh ? '仅本地加密存储，AI 不可见' : 'Encrypted locally and hidden from AI') }
    )
  } else {
    fields.push(
      { key: 'auth_scheme', label: zh ? '鉴权方式' : 'Authentication', type: 'choice',
        value: existing?.authScheme ?? 'bearer',
        options: [
          { value: 'bearer', label: 'Bearer Token' },
          { value: 'header', label: zh ? '自定义请求头' : 'Custom header' },
          { value: 'basic', label: 'HTTP Basic' },
          { value: 'query', label: zh ? '查询参数' : 'Query parameter' }
        ] },
      { key: 'secret', label: zh ? 'API 密钥 / Token' : 'API key / Token', type: 'text', value: '', required: !existing, maxLength: 2000,
        placeholder: existing ? (zh ? '留空则保留当前密钥' : 'Leave blank to keep existing secret') : (zh ? '输入 API 密钥' : 'Enter API secret'),
        description: existing
          ? (zh ? '留空则保留当前已加密密钥；仅本地加密存储，AI 不可见' : 'Leave blank to keep existing secret; encrypted locally and hidden from AI')
          : (zh ? '仅本地加密存储，AI 不可见' : 'Encrypted locally and hidden from AI') },
      { key: 'username', label: zh ? '账号（Basic 鉴权时填写）' : 'Username (Basic auth only)', type: 'text',
        value: existing?.username ?? '' },
      { key: 'header_name', label: zh ? '请求头名称（自定义请求头时填写）' : 'Header name (Custom header only)', type: 'text',
        value: existing?.headerName ?? '', placeholder: 'X-API-Key' },
      { key: 'header_prefix', label: zh ? '请求头前缀（可选，自定义请求头）' : 'Header prefix (optional, Custom header)', type: 'text',
        value: existing?.headerPrefix ?? '', placeholder: 'Bearer ' },
      { key: 'query_param', label: zh ? '查询参数名（查询参数鉴权时填写）' : 'Query parameter (Query auth only)', type: 'text',
        value: existing?.queryParam ?? '', placeholder: 'api_key' }
    )
  }
  fields.push({
    key: 'policy', label: zh ? '审批策略' : 'Approval policy', type: 'choice',
    value: existing?.policy ?? defaultPolicy,
    options: [
      { value: 'ask_first', label: zh ? '每次询问' : 'Ask every time' },
      { value: 'auto', label: zh ? '自动允许' : 'Allow automatically' }
    ]
  })
  return {
    scope: [existing
      ? (zh ? '编辑凭证' : 'Edit credential')
      : (kind === 'login' ? (zh ? '新增登录信息' : 'New login') : (zh ? '新增 API 密钥' : 'New API key'))],
    fields,
    submit: { id: 'save_credential', label: zh ? '加密保存' : 'Encrypt & Save', icon: 'lock', primary: true }
  }
}

/** @param {Vault} v @param {string} requestId @param {boolean} zh @returns {Promise<import('../../types').FormViewData>} */
async function intakeFormView(v, requestId, zh) {
  if (v.status !== 'ready') throw Error(lockedText(v.status, zh).title)
  const r = v.intake.find(item => item.id === requestId)
  if (!r || !activeIntake(r)) {
    throw Error(r?.status === 'fulfilled'
      ? (zh ? '该录入请求已加密保存' : 'This credential request was saved')
      : r?.status === 'declined'
        ? (zh ? '已拒绝该录入请求' : 'This credential request was declined')
        : (zh ? '录入请求已过期或不存在' : 'Credential request expired or not found'))
  }
  /** @type {import('../../types').FormField[]} */
  const fields = [
    { key: 'title', label: zh ? '名称' : 'Name', type: 'text', value: r.title, required: true, maxLength: 120 },
    { key: 'allowed_hosts', label: zh ? '允许的域名' : 'Allowed hosts', type: 'text',
      value: r.allowedHosts.join(', '), required: true,
      description: zh ? '请核对域名，可自由修改；多个域名用逗号或空格分隔' : 'Verify or edit allowed hosts; separate multiple hosts with commas or spaces' }
  ]
  if (r.kind === 'login' || r.authScheme === 'basic') {
    fields.push({ key: 'username', label: zh ? '账号' : 'Username', type: 'text', value: r.username })
  }
  if (r.kind === 'api') {
    fields.push({
      key: 'auth_scheme', label: zh ? '鉴权方式' : 'Authentication', type: 'choice', value: r.authScheme,
      options: [
        { value: 'bearer', label: 'Bearer Token' },
        { value: 'header', label: zh ? '自定义请求头' : 'Custom header' },
        { value: 'basic', label: 'HTTP Basic' },
        { value: 'query', label: zh ? '查询参数' : 'Query parameter' }
      ]
    })
    if (r.authScheme === 'header') fields.push(
      { key: 'header_name', label: zh ? '请求头名称' : 'Header name', type: 'text', value: r.headerName },
      { key: 'header_prefix', label: zh ? '前缀' : 'Prefix', type: 'text', value: r.headerPrefix }
    )
    if (r.authScheme === 'query') fields.push(
      { key: 'query_param', label: zh ? '参数名' : 'Parameter name', type: 'text', value: r.queryParam }
    )
  }
  fields.push(
    { key: 'secret', label: r.kind === 'login' ? (zh ? '密码' : 'Password') : (zh ? 'API 密钥' : 'API key'),
      type: 'text', value: '', required: true, maxLength: 2000,
      description: zh ? '仅本地加密保存，明文不会进入对话' : 'Encrypted locally and kept out of chat' },
    { key: 'policy', label: zh ? '审批策略' : 'Approval policy', type: 'choice',
      value: String(await call('settings.get', 'default_policy')),
      options: [
        { value: 'ask_first', label: zh ? '每次询问' : 'Ask every time' },
        { value: 'auto', label: zh ? '自动允许' : 'Allow automatically' }
      ] }
  )
  const autoContinue = await call('settings.get', 'auto_continue') !== false
  const src = formatSessionLabel(r, zh)
  return {
    scope: [
      autoContinue && r.sessionId
        ? (zh ? '核对域名并输入密钥，保存后自动继续会话' : 'Check hosts & enter secret; session resumes automatically')
        : (zh ? '录入申请的凭证' : 'Enter requested credential'),
      ...(src ? [(zh ? '来源：' : 'From: ') + src.slice(0, 74)] : []),
      ...(r.reason ? [r.reason.slice(0, 80)] : [])
    ].slice(0, 4),
    fields,
    submit: { id: 'save_intake', label: zh ? '加密保存' : 'Encrypt & Save', icon: 'lock', primary: true },
    actions: [{
      id: 'decline_intake', label: zh ? '拒绝录入' : 'Decline', destructive: true,
      confirm: zh ? `确认拒绝「${r.title}」的凭证录入请求？` : `Decline credential request for "${r.title}"?`
    }]
  }
}

/** @param {Vault} v @param {boolean} zh @returns {import('../../types').ListViewData} */
function auditListView(v, zh) {
  if (v.status !== 'ready') return { rows: [], empty: lockedText(v.status, zh) }
  return {
    refreshSeconds: 30,
    rows: auditRows(v, v.audit, zh),
    empty: {
      title: zh ? '还没有使用记录' : 'No activity recorded yet',
      description: zh ? '使用凭证登录填表或代发 HTTP 请求后，这里会记录操作与结果。' : 'Logins and HTTP requests using saved credentials will appear here.'
    }
  }
}

/** @param {Vault} v @param {Record<string,string>} params @param {boolean} zh @returns {import('../../types').ListViewData} */
function fallbackListView(v, params, zh) {
  if (v.status !== 'ready') {
    const empty = lockedText(v.status, zh)
    return {
      rows: [],
      empty,
      ...(v.status === 'key_mismatch' ? {
        actions: [{
          id: 'reset', label: zh ? '重置存储库' : 'Reset vault', icon: 'trash', destructive: true,
          confirm: zh
            ? '将永久清空所有已保存的凭证、待审批请求和使用记录，并使用当前主密钥重新初始化。确定要重置吗？'
            : 'All saved credentials, pending approvals, and activity logs will be permanently erased. Reset the vault?'
        }]
      } : {})
    }
  }
  const requests = v.intake.filter(activeIntake)
  const pending = v.approvals.filter(a => a.status === 'pending' && a.expiresAt > Date.now())
  const filtered = params.host
    ? v.index.filter(c => matches(c, params.host))
    : params.id
      ? v.index.filter(c => c.id === params.id)
      : v.index
  const logins = filtered.filter(c => c.kind === 'login')
  const apis = filtered.filter(c => c.kind === 'api')
  /** @type {import('../../types').ListGroup[]} */
  const groups = []
  /** @type {import('../../types').ViewRow[]} */
  const rows = []
  if (!params.id && !params.host && (filtered.length > 0 || requests.length > 0 || pending.length > 0 || v.audit.length > 0)) {
    groups.push({ id: 'audit', title: zh ? '使用记录' : 'Activity' })
    rows.push({
      id: 'open-audit', group: 'audit', title: zh ? '使用记录' : 'Activity log', icon: 'clock',
      end: v.audit.length ? (zh ? `${v.audit.length} 条` : String(v.audit.length)) : (zh ? '暂无' : '0'),
      actions: [{ id: 'audit', label: zh ? '查看' : 'View', open: { view: 'vault-audit' } }]
    })
  }
  if (requests.length) {
    groups.push({ id: 'intake', title: zh ? '待录入凭证' : 'Credential requests', end: String(requests.length) })
    for (const r of requests) {
      const src = formatSessionLabel(r, zh)
      const baseSub = (zh ? '点此填写密钥 · ' : 'Tap to enter secret · ') + r.allowedHosts.join(', ')
      rows.push({
        id: r.id, group: 'intake', title: r.title, icon: 'bell',
        subtitle: (src ? `${baseSub}\n${zh ? '来源：' : 'From: '}${src}` : baseSub).slice(0, 300),
        badges: [
          { text: zh ? '待录入' : 'Needs input', tone: 'warning' },
          { text: r.kind === 'login' ? (zh ? '登录' : 'Login') : 'API', tone: 'info' }
        ],
        actions: [
          { id: 'fill_intake', label: zh ? '填写并保存' : 'Enter & Save', icon: 'lock', primary: true,
            open: { view: 'vault-intake', params: { id: r.id } } },
          { id: 'decline_intake', label: zh ? '拒绝' : 'Decline', destructive: true,
            confirm: zh ? `确认拒绝「${r.title}」的凭证录入请求？` : `Decline credential request for "${r.title}"?` }
        ]
      })
    }
  }
  if (pending.length) {
    groups.push({ id: 'approval', title: zh ? '待审批' : 'Pending approvals', end: String(pending.length) })
    for (const a of pending) {
      const src = formatSessionLabel(a, zh)
      const baseSub = (zh ? '点此允许本次 · ' : 'Tap to allow once · ') + (a.action === 'login' ? (zh ? '登录' : 'Login') : 'HTTP') + ' · ' + a.targetHost
      rows.push({
        id: a.id, group: 'approval', title: a.title, icon: 'alert',
        subtitle: (src ? `${baseSub}\n${zh ? '来源：' : 'From: '}${src}` : baseSub).slice(0, 300),
        badges: [{ text: zh ? '待审批' : 'Pending', tone: 'warning' }],
        actions: [
          { id: 'allow', label: zh ? '允许本次' : 'Allow once', primary: true },
          { id: 'auto', label: zh ? '允许并自动' : 'Always allow' },
          { id: 'deny', label: zh ? '拒绝' : 'Deny', destructive: true }
        ]
      })
    }
  }
  if (logins.length) groups.push({ id: 'login', title: zh ? '登录信息' : 'Logins', end: String(logins.length) })
  if (apis.length) groups.push({ id: 'api', title: zh ? 'API 密钥与连接器' : 'API Keys & Connectors', end: String(apis.length) })
  for (const c of [...logins, ...apis]) {
    rows.push({
      id: c.id, group: c.kind, title: c.title, subtitle: formatCredentialSubtitle(c, zh).slice(0, 300),
      icon: c.kind === 'login' ? 'user' : 'lock',
      badges: [{ text: c.policy === 'auto' ? (zh ? '自动允许' : 'Auto') : (zh ? '每次询问' : 'Ask first'),
        tone: c.policy === 'auto' ? 'success' : 'neutral' }],
      actions: [
        { id: 'detail', label: zh ? '详情' : 'Details', open: { view: 'vault-detail', params: { id: c.id } } },
        { id: 'edit', label: zh ? '编辑' : 'Edit', open: { view: 'vault-edit', params: { id: c.id } } }
      ]
    })
  }
  /** @type {import('../../types').ViewAction[]} */
  const actions = []
  const focusedIntake = params.intake ? requests.find(r => r.id === params.intake) : null
  const focusedApproval = params.approval ? pending.find(a => a.id === params.approval) : null
  if (focusedIntake) {
    actions.push({ id: 'open_intake', label: zh ? '填写待录入凭证' : 'Enter requested credential', icon: 'lock', primary: true,
      open: { view: 'vault-intake', params: { id: focusedIntake.id } } })
  } else if (focusedApproval) {
    actions.push(
      { id: 'allow', label: zh ? '允许本次' : 'Allow once', primary: true },
      { id: 'deny', label: zh ? '拒绝' : 'Deny', destructive: true }
    )
  } else if (params.id && filtered.length === 1) {
    actions.push(
      { id: 'open_detail', label: zh ? '打开详情' : 'Open details', icon: 'lock', primary: true,
        open: { view: 'vault-detail', params: { id: filtered[0].id } } },
      { id: 'show_all', label: zh ? '显示全部' : 'Show all', open: { view: 'vault-fallback' } }
    )
  } else {
    actions.push(
      { id: 'new_login', label: zh ? '新增登录' : 'New login', icon: 'plus', primary: true,
        open: { view: 'vault-edit', params: { kind: 'login', ...(params.host ? { host: params.host } : {}) } } },
      { id: 'new_api', label: zh ? '新增密钥' : 'New API key', icon: 'plus',
        open: { view: 'vault-edit', params: { kind: 'api', ...(params.host ? { host: params.host } : {}) } } }
    )
  }
  /** @type {string[]} */
  const scope = []
  if (params.host) scope.push(params.host)
  if (focusedIntake) scope.push(focusedIntake.title.slice(0, 80))
  if (focusedApproval) scope.push(focusedApproval.title.slice(0, 80))
  return {
    refreshSeconds: 30,
    ...(scope.length ? { scope } : {}),
    groups,
    rows,
    empty: {
      title: params.host
        ? (zh ? '当前站点暂无匹配凭证' : 'No credentials for this host')
        : (zh ? '还没有保存任何凭证' : 'No credentials saved yet'),
      description: zh
        ? '点下方「新增登录」或「新增密钥」开始添加。密码仅在本机加密，AI 始终看不到明文。'
        : 'Tap New login or New API key below to add one. Secrets stay encrypted locally and hidden from AI.'
    },
    ...(actions.length ? { actions } : {})
  }
}

/** @param {Vault} v @param {string} id @param {string} action @param {boolean} zh */
async function handleDetailAction(v, id, action, zh) {
  const c = credential(v, id)
  if (action === 'reveal') {
    revealSecret(c.id)
    return { notice: zh ? '已显示明文，30 秒后自动隐藏' : 'Secret revealed; auto-hides in 30s' }
  }
  if (action === 'hide') {
    clearRevealed(c.id)
    return { notice: zh ? '已隐藏明文' : 'Secret hidden' }
  }
  if (action === 'policy') {
    c.policy = c.policy === 'auto' ? 'ask_first' : 'auto'
    await changed(v, c.id)
    return { notice: c.policy === 'auto' ? (zh ? '已改为自动允许' : 'Switched to allow automatically') : (zh ? '已改为每次询问' : 'Switched to ask every time') }
  }
  if (action === 'fill') {
    if (c.kind !== 'login') return { error: zh ? '仅登录凭证支持浏览器填表' : 'Only login credentials support browser fill' }
    const host = await currentHost(null).catch(() => '')
    if (!host) return { error: zh ? '未检测到可用的浏览器页面' : 'No active browser page found' }
    const result = await fill(v, c, host, { credential_id: c.id }, null)
    if (result.status === 'ok') return { notice: zh ? '已向当前页面填充登录信息' : 'Login filled on current page' }
    if (result.status === 'host_denied') return { error: zh ? '当前浏览器页面域名不在白名单中' : 'Current browser host is not allowed' }
    return { error: zh ? '未在当前页面找到可填写的密码框' : 'No fillable password field found' }
  }
  if (action === 'delete') {
    await remove(v, c.id)
    return { notice: zh ? '已删除凭证' : 'Credential deleted', open: { view: 'vault-fallback' } }
  }
}

kettu.on('view.data', ({ view, params, locale, subject }) => serial(async v => {
  const zh = locale === 'zh-CN'
  if (view === 'vault-card') return cardData(v, subject?.tool, zh)
  if (view === 'vault-inline-fallback') return inlineFallbackView(v, subject?.code?.text, zh)
  if (view === 'vault-detail') return detailView(v, params.id, zh)
  if (view === 'vault-edit') return editFormView(v, params, zh)
  if (view === 'vault-intake') return intakeFormView(v, params.id, zh)
  if (view === 'vault-audit') return auditListView(v, zh)
  return fallbackListView(v, params, zh)
}))
kettu.on('view.action', ({ view, params, row, action, locale, subject, values }) => serial(async v => {
  const zh = locale === 'zh-CN'
  if (view === 'vault-fallback' && action === 'reset' && v.status === 'key_mismatch') {
    await resetVault()
    return { notice: zh ? '已重置存储库' : 'Vault reset' }
  }
  if (v.status !== 'ready') return { error: zh ? '请检查主密钥' : 'Check your master key' }
  if (view === 'vault-card') return cardAction(v, subject?.tool, action, values, zh)
  if (view === 'vault-inline-fallback') {
    const { requestId } = parseFencePayload(subject?.code?.text)
    const stale = { error: zh ? '请求已处理或已过期' : 'Request handled or expired' }
    if (!requestId) return stale
    if (action === 'decline_intake') {
      const r = v.intake.find(item => item.id === requestId && activeIntake(item))
      if (!r) return stale
      const resumed = await declineIntake(v, r.id)
      return { notice: resumed ? (zh ? '已拒绝录入，已通知原会话' : 'Declined and notified the session') : (zh ? '已拒绝录入' : 'Credential request declined') }
    }
    if (action === 'allow' || action === 'auto' || action === 'deny') {
      const a = v.approvals.find(item => item.id === requestId && item.status === 'pending' && item.expiresAt > Date.now())
      if (!a) return stale
      const resumed = await decide(v, a.id, action)
      return {
        notice: action === 'deny'
          ? (resumed ? (zh ? '已拒绝，已通知原会话' : 'Denied and notified the session') : (zh ? '已拒绝' : 'Denied'))
          : (resumed ? (zh ? '已批准，已自动通知原会话继续' : 'Approved and resumed the session') : (zh ? '已批准' : 'Approved'))
      }
    }
    return stale
  }
  if (view === 'vault-intake') return handleIntakeAction(v, params.id, action, values, zh, true)
  if (view === 'vault-edit' && action === 'save_credential') {
    const existing = params.id ? credential(v, params.id) : null
    const kind = existing ? existing.kind : (params.kind === 'api' ? 'api' : 'login')
    const result = await saveFromForm(v, kind, existing?.id, undefined, existing?.authScheme ?? 'bearer', values, zh)
    if ('error' in result) return { error: result.error }
    return { notice: zh ? '凭证已加密保存' : 'Credential encrypted and saved',
      open: { view: 'vault-detail', params: { id: result.credential.id } } }
  }
  if (view === 'vault-detail') return handleDetailAction(v, params.id, action, zh)
  if (view === 'vault-audit' && action === 'focus_session' && row) {
    const entry = v.audit.slice(0, 50).find((a, idx) => `${a.time}-${idx}` === row)
    if (!entry?.sessionId) return { error: zh ? '该记录没有关联会话' : 'No session linked to this record' }
    const ok = await call('ui.focusSession', entry.sessionId).then(() => true, () => false)
    if (!ok) return { error: zh ? '原会话已关闭或不可访问' : 'Session is no longer available' }
    return
  }
  if (view === 'vault-fallback') {
    if (action === 'decline_intake' && row) {
      const resumed = await declineIntake(v, row)
      return { notice: resumed ? (zh ? '已拒绝录入，已通知原会话' : 'Declined and notified the session') : (zh ? '已拒绝录入' : 'Credential request declined') }
    }
    if (action === 'allow' || action === 'auto' || action === 'deny') {
      const targetId = row || params.approval
      if (!targetId) return { error: zh ? '审批已失效' : 'Approval expired' }
      const resumed = await decide(v, targetId, action)
      return {
        notice: action === 'deny'
          ? (resumed ? (zh ? '已拒绝，已通知原会话' : 'Denied and notified the session') : (zh ? '已拒绝' : 'Denied'))
          : (resumed ? (zh ? '已批准，已自动通知原会话继续' : 'Approved and resumed the session') : (zh ? '已批准' : 'Approved')),
        ...(params.approval && !row ? { open: { view: 'vault-fallback' } } : {})
      }
    }
  }
}))
