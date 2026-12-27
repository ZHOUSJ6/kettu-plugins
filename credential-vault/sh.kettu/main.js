// @ts-check
/** @typedef {import('../../types').KettuToolContext} Context
 * @typedef {{id:string,kind:'login'|'api',title:string,username:string,primaryHost:string,allowedHosts:string[],authScheme:'bearer'|'header'|'basic'|'query',headerName:string,headerPrefix:string,queryParam:string,policy:'ask_first'|'auto',createdAt:number,updatedAt:number,lastUsedAt:number|null}} Credential
 * @typedef {{id:string,credentialId:string,title:string,action:string,targetHost:string,status:'pending'|'approved',expiresAt:number}} Approval
 * @typedef {{credentialId:string,title:string,action:string,targetHost:string,time:number,result:string}} Audit
 * @typedef {{v:number,salt:string,nonce:string,ct:string,mac:string}} Envelope
 * @typedef {{credential_id:string,approval_id?:string,username_ref?:string,password_ref?:string,submit?:boolean}} Login
 * @typedef {{credential_id:string,approval_id?:string,url:string,method?:string,body?:string,headers_json?:string,timeout_ms?:number}} RequestArgs
 * @typedef {{query?:string,host?:string,kind?:string}} Filter
 * @typedef {{request_id?:string,kind?:'login'|'api',title?:string,allowed_hosts?:string,username?:string,auth_scheme?:Credential['authScheme'],header_name?:string,header_prefix?:string,query_param?:string,reason?:string}} IntakeArgs
 * @typedef {Pick<Credential,'id'|'kind'|'title'|'allowedHosts'|'username'|'authScheme'|'headerName'|'headerPrefix'|'queryParam'|'createdAt'> & {reason:string,status:'pending'|'fulfilled'|'declined',credentialId:string|null,expiresAt:number}} IntakeRequest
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

/** @param {ReturnType<typeof pendingRequests>} requests @param {string} locale
 * @returns {import('../../types').SlotItem | null} */
function statusItem({ pending, intakeRequests }, locale) {
  const zh = locale === 'zh-CN'
  const total = pending.length + intakeRequests.length
  const intake = intakeRequests[0]
  if (intake) return {
    text: ((zh ? '需要录入密钥：' : 'Secret needed: ') + intake.title).slice(0, 80),
    detail: intake.allowedHosts.join(', ').slice(0, 200),
    value: total > 1 ? (zh ? total + ' 项待办 →' : total + ' pending →') : (zh ? '点此填写 →' : 'Enter →'),
    tone: 'warning', icon: 'bell', open: { view: 'vault-pane', params: { intake: intake.id } }
  }
  const approval = pending[0]
  if (!approval) return null
  const operation = approval.action === 'login' ? (zh ? '填充登录信息' : 'Fill login') : (zh ? '发送 HTTP 请求' : 'Send HTTP request')
  return {
    text: ((zh ? '需要审批使用：' : 'Approval needed: ') + approval.title).slice(0, 80),
    detail: (operation + ' · ' + approval.targetHost).slice(0, 200),
    value: total > 1 ? (zh ? total + ' 项待办 →' : total + ' pending →') : (zh ? '点此批准 →' : 'Approve →'),
    tone: 'warning', icon: 'alert', open: { view: 'vault-pane', params: { approval: approval.id } }
  }
}

let expiryTimer = 0
/** @param {Vault} v */
async function refresh(v) {
  const requests = pendingRequests(v)
  const { ready, pending, intakeRequests } = requests
  clearTimeout(expiryTimer)
  if (ready && (v.approvals.length || intakeRequests.length)) {
    const next = Math.min(...[...v.approvals, ...intakeRequests].map(a => a.expiresAt))
    expiryTimer = setTimeout(() => serial(refresh), Math.max(0, next - Date.now()))
  }
  await call('ui.setBadge', 'vault', pending.length + intakeRequests.length)
  await call('ui.setItem', 'vault-status', statusItem(requests, await call('app.locale')))
  await call('ui.postMessage', { type: 'state', status: v.status, pending, intakeRequests,
    credentials: ready ? v.index : [], audit: ready ? v.audit : [],
    defaultPolicy: await call('settings.get', 'default_policy') })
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

/** @param {Vault} v @param {string} id @param {string|null} credentialId */
async function finishIntake(v, id, credentialId) {
  const request = v.intake.find(r => r.id === id && activeIntake(r))
  if (!request) return
  request.status = credentialId === null ? 'declined' : 'fulfilled'
  request.credentialId = credentialId
  // 完结后改用回查截止时间，按完结顺序保留最近 50 条。
  request.expiresAt = Date.now() + hour
  const others = v.intake.filter(r => r !== request)
  v.intake = [...others.filter(r => r.status === 'pending'),
    ...others.filter(r => r.status !== 'pending').slice(-49), request]
  await call('storage.set', 'vault_intake', v.intake)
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
  v.intake.push({ id, kind, title, allowedHosts, authScheme, username: (args.username ?? '').trim().slice(0,200),
    headerName: args.header_name ?? '', headerPrefix: args.header_prefix ?? '', queryParam: args.query_param ?? '',
    reason: (args.reason ?? '').trim().slice(0,300), status: 'pending', credentialId: null, createdAt, expiresAt })
  await call('storage.set', 'vault_intake', v.intake)
  await refresh(v)
  await call('ui.openView', 'vault-pane', { intake: id })
  let notified = false
  if (session) {
    const zh = await call('app.locale') === 'zh-CN'
    notified = await call('tools.call', 'post_inbox', {
      kind: 'hand_off', renderKind: 'approval', context: title,
      title: zh ? '请在安全凭证存储库录入凭证' : 'Enter a credential in Credential Vault',
      facts: [{ label: zh ? '类型' : 'Type', value: kind === 'login' ? (zh ? '登录信息' : 'Login') : (zh ? 'API 密钥' : 'API key') },
        { label: zh ? '允许的域名' : 'Allowed hosts', value: allowedHosts.join(', ') }]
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
  v.approvals.push({ id, credentialId: c.id, title: c.title, action, targetHost, expiresAt, status: 'pending' })
  await saveApprovals(v)
  await call('ui.openView', 'vault-pane', { approval: id })
  let notified = false
  if (session) {
    const zh = await call('app.locale') === 'zh-CN'
    notified = await call('tools.call', 'post_inbox', {
      kind: 'hand_off', renderKind: 'approval', title: zh ? '请在凭证库中审批' : 'Review in Credential Vault',
      context: c.title, facts: [{ label: zh ? '域名' : 'Host', value: targetHost },
        { label: zh ? '操作' : 'Action', value: action === 'login' ? (zh ? '登录' : 'Login') : 'HTTP' }]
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
}
/** @param {Vault} v @param {Credential} c @param {string} action @param {string} targetHost @param {string} result */
async function record(v, c, action, targetHost, result) {
  const time = Date.now()
  c.lastUsedAt = time
  v.audit.unshift({ credentialId: c.id, title: c.title, action, targetHost, time, result })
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
    await record(v, c, 'login', host, 'failed')
    return { status: 'fill_failed' }
  }
  await record(v, c, 'login', host, 'ok')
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
    await record(v, c, 'http', host, 'failed')
    return { status: 'request_failed' }
  }
  forms.sort((a,b) => b.length - a.length)
  /** @param {string} text */
  const redact = text => forms.reduce((s, token) => s.split(token).join('[REDACTED]'), text)
  await record(v, c, 'http', host, String(response.status))
  return { status: 'ok', statusCode: response.status, body: redact(response.body),
    headers: Object.fromEntries(Object.entries(response.headers).map(([k,val]) => [redact(k), redact(val)])) }
})

/** @param {Vault} v @param {string} id @param {string} [intakeId] */
async function changed(v, id, intakeId) {
  v.approvals = v.approvals.filter(a => a.credentialId !== id)
  await call('storage.set', 'vault_index', v.index)
  if (intakeId) await finishIntake(v, intakeId, id)
  await saveApprovals(v)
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
  await changed(v, id, intakeId)
}
kettu.on('ui.message', ({ view, frame, message }) => serial(async v => {
  if (view !== 'vault' && view !== 'vault-pane') return
  const m = /** @type {Message} */ (message)
  if (m.type === 'reset' && m.confirmed === true && v.status === 'key_mismatch') {
    for (const key of await call('storage.keys')) if (key.startsWith('vault_')) await call('storage.delete', key)
    return refresh(await readVault())
  }
  if (m.type === 'init' || v.status !== 'ready') return refresh(v)
  try {
    switch (m.type) {
      case 'approve': return await decide(v, m.id, m.decision)
      case 'decline_intake':
        await finishIntake(v, m.id, null)
        return await refresh(v)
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
      default: return
    }
    await call('ui.postMessage', { type: 'saved' }, { frame })
  } catch (error) {
    await call('ui.postMessage', { type: 'error', message: error instanceof Error ? error.message : String(error) }, { frame })
    throw error
  }
}))
kettu.on('settings.changed', () => serial(refresh))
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
  return { blocks: [
    { type: 'notice', tone: 'info', text: (r.reason ? (zh ? '申请用途：' : 'Purpose: ') + r.reason + '\n' : '') +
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
  if (tool?.name === 'request_credential' && status === 'input_required') {
    const r = v.intake.find(item => item.id === request_id)
    if (r?.status === 'fulfilled') return notice('success', zh ? '已加密保存，可回复智能体继续' : 'Encrypted and saved. Tell the agent to continue.')
    if (r?.status === 'declined') return notice('neutral', zh ? '已拒绝录入' : 'Credential request declined')
    if (!r || !activeIntake(r)) return notice('warning', zh ? '录入请求已过期' : 'Credential request expired')
    return intakeCard(r, zh)
  }
  if ((tool?.name === 'http_request' || tool?.name === 'browser_fill_login') && status === 'approval_required') {
    const a = v.approvals.find(item => item.id === request_id && item.expiresAt > Date.now())
    if (!a) return notice('neutral', zh ? '审批已处理或已过期' : 'Approval handled or expired')
    if (a.status === 'approved') return notice('success', zh ? '已批准本次使用，可回复智能体继续' : 'Approved. Tell the agent to continue.')
    const operation = a.action === 'login' ? (zh ? '填充登录信息' : 'Fill login') : (zh ? '发送 HTTP 请求' : 'Send HTTP request')
    return { blocks: [
      { type: 'notice', tone: 'warning', text: [a.title, operation, a.targetHost].join(' · ') },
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

/** @param {Vault} v @param {CardTool} tool @param {string} action @param {import('../../types').ViewActionRequest['values']} values @param {boolean} zh */
async function cardAction(v, tool, action, values, zh) {
  const { status, request_id } = cardOutput(tool)
  const stale = { error: zh ? '请求已处理或已过期' : 'Request handled or expired' }
  if (tool?.name === 'request_credential' && status === 'input_required') {
    const r = v.intake.find(item => item.id === request_id && activeIntake(item))
    if (!r) return stale
    if (action === 'decline_intake') {
      await finishIntake(v, r.id, null)
      await refresh(v)
      return { notice: zh ? '已拒绝录入' : 'Credential request declined' }
    }
    if (action === 'save_intake') {
      const invalid = { error: zh ? '请检查名称、域名、鉴权方式和必填项' : 'Check the name, hosts, authentication and required fields' }
      if (!values || Object.values(values).some(value => typeof value !== 'string')) return invalid
      const fields = /** @type {Record<string,string>} */ (values)
      const { title, allowed_hosts, secret, policy } = fields
      if (!title || title.trim().length > 120 || !allowed_hosts || !secret) return invalid
      if (policy !== 'auto' && policy !== 'ask_first') return invalid
      const authScheme = r.kind === 'login' ? r.authScheme : fields.auth_scheme
      if (authScheme !== 'header' && authScheme !== 'query' && authScheme !== 'basic' && authScheme !== 'bearer') return invalid
      try {
        await save(v, {
          kind: r.kind, title, allowedHosts: allowed_hosts.split(/[,\s]+/).filter(Boolean),
          username: fields.username ?? '', policy, authScheme, headerName: fields.header_name ?? '',
          headerPrefix: fields.header_prefix ?? '', queryParam: fields.query_param ?? ''
        }, secret, r.id)
      } catch (error) {
        if (error instanceof CredentialInputError) return { error: zh ? error.message : invalid.error }
        throw error
      }
      return { notice: zh ? '凭证已加密保存' : 'Credential encrypted and saved' }
    }
  }
  if ((tool?.name === 'http_request' || tool?.name === 'browser_fill_login') && status === 'approval_required' &&
      (action === 'allow' || action === 'auto' || action === 'deny')) {
    const approval = v.approvals.find(a => a.id === request_id && a.status === 'pending' && a.expiresAt > Date.now())
    if (!approval) return stale
    await decide(v, approval.id, action)
    return { notice: action === 'deny' ? (zh ? '已拒绝' : 'Denied') : (zh ? '已批准' : 'Approved') }
  }
  return stale
}

kettu.on('view.data', ({ view, params, locale, subject }) => serial(async v => {
  const zh = locale === 'zh-CN'
  if (view === 'vault-card') return cardData(v, subject?.tool, zh)
  const locked = v.status === 'needs_setup' ? (zh ? '请先设置主密钥' : 'Set your master key') :
    (zh ? '主密钥不匹配' : 'Master key mismatch')
  const ready = v.status === 'ready'
  if (view === 'vault-detail') {
    if (!ready) return { title: locked }
    const c = v.index.find(item => item.id === params.id)
    if (!c) return { title: zh ? '凭证已删除' : 'Credential deleted' }
    return { title: c.title, subtitle: c.username, fields: [
      { label: zh ? '允许的域名' : 'Allowed hosts', value: c.allowedHosts.join(', ').slice(0,500) }
    ], actions: [
      { id: 'policy', label: c.policy === 'auto' ? (zh ? '改为每次询问' : 'Ask every time') : (zh ? '改为自动允许' : 'Allow automatically') },
      { id: 'delete', label: zh ? '删除' : 'Delete', destructive: true }
    ] }
  }
  if (!ready) return { blocks: [{ type: 'heading', text: locked }] }
  const requests = v.intake.filter(activeIntake)
  return { refreshSeconds: 30, blocks: [
    ...(requests.length ? [{ type: /** @type {const} */ ('list'), title: zh ? '待录入凭证' : 'Credential requests',
      rows: requests.map(r => ({
        id: r.id, title: r.title, subtitle: r.allowedHosts.join(', ').slice(0,300),
        actions: [{ id: 'decline_intake', label: zh ? '拒绝' : 'Decline' }]
      })) }] : []),
    { type: 'list', title: zh ? '待审批' : 'Pending approvals',
      rows: v.approvals.filter(a => a.status === 'pending').map(a => ({
        id: a.id, title: a.title, subtitle: (a.action === 'login' ? (zh ? '登录' : 'Login') : 'HTTP') + ' · ' + a.targetHost,
        actions: [{ id: 'allow', label: zh ? '允许本次' : 'Allow once' },
          { id: 'auto', label: zh ? '允许并自动' : 'Always allow' },
          { id: 'deny', label: zh ? '拒绝' : 'Deny' }]
      })) },
    { type: 'list', title: zh ? '凭证' : 'Credentials', rows: v.index.map(c => ({
      id: c.id, title: c.title, subtitle: c.primaryHost,
      actions: [{ id: 'detail', label: zh ? '详情' : 'Details', open: { view: 'vault-detail', params: { id: c.id } } }]
    })) }
  ] }
}))
kettu.on('view.action', ({ view, params, row, action, locale, subject, values }) => serial(async v => {
  if (v.status !== 'ready') return { error: locale === 'zh-CN' ? '请检查主密钥' : 'Check your master key' }
  if (view === 'vault-card') return cardAction(v, subject?.tool, action, values, locale === 'zh-CN')
  if (view === 'vault-fallback' && row) {
    if (action === 'decline_intake') {
      await finishIntake(v, row, null)
      await refresh(v)
    } else await decide(v, row, action)
  }
  if (view === 'vault-detail') {
    const c = credential(v, params.id)
    if (action === 'delete') await remove(v, c.id)
    if (action === 'policy') {
      c.policy = c.policy === 'auto' ? 'ask_first' : 'auto'
      await changed(v, c.id)
    }
  }
}))
