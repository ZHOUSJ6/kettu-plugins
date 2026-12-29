import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createHmac, createDecipheriv } from 'node:crypto'
import { runInNewContext } from 'node:vm'
import { load } from '../test-support/load.mjs'

const master = 'test-master-only'
const secret = '测试🦊 a+&?/"'
const host = 'bots.qq.com'
const url = 'https://' + host + '/path'
const login = { kind: 'login', title: 'Bot', username: 'user@example.org', policy: 'auto',
  allowedHosts: ['https://BOTS.QQ.COM:443/path', '*.example.com'] }
const api = { ...login, kind: 'api', authScheme: 'bearer', headerName: 'X-Token',
  headerPrefix: 'Key ', queryParam: 'access' }
const page = { view: 'vault', frame: 'page1', params: {}, locale: 'zh-CN' }
const ui = (p, message) => p.emit('ui.message', { ...page, message })
const state = p => p.posted.findLast(m => m.message.type === 'state').message
const vault = options => load('credential-vault', { secrets: { master_key: master },
  fetch: () => ({ body: 'done' }), ...options })
async function add(p, credential = login) {
  await ui(p, { type: 'save', credential, secret })
  return state(p).credentials.at(-1).id
}
const request = (p, id, fields = {}, context) => p.tool('http_request', { credential_id: id, url, ...fields }, context)
const approve = (p, id, decision = 'allow') => ui(p, { type: 'approve', id, decision })
const b64 = value => Buffer.from(value).toString('base64')

test('加密落盘、独立随机数、Node ChaCha20 互通，列表无密文，明文仅发往请求页', async () => {
  const p = vault()
  await Promise.all([add(p), add(p, api)])
  const [a,b] = state(p).credentials
  assert.equal(state(p).credentials.length, 2)
  const e = p.storage.get('vault_sec:' + a.id)
  const other = p.storage.get('vault_sec:' + b.id)
  assert.equal(e.salt.length, 32)
  assert.equal(e.nonce.length, 24)
  for (const key of ['salt','nonce','ct','mac']) assert.notEqual(e[key], other[key])
  const key = createHmac('sha256', master).update('enc:' + e.salt + ':' + e.nonce).digest()
  const decipher = createDecipheriv('chacha20', key, Buffer.from('01000000' + e.nonce, 'hex'))
  assert.equal(decipher.update(Buffer.from(e.ct, 'hex')).toString(), secret)
  const list = await p.tool('list_credentials', { kind: 'login', host, query: 'bot' })
  assert.equal(list.credentials.length, 1)
  assert.equal(list.credentials[0].username, 'u***')
  const visible = JSON.stringify([p.posted, list])
  for (const s of [e.ct, e.mac, e.salt, other.ct, other.mac, 'vault_sec:']) assert.ok(!visible.includes(s))
  for (const s of [master, secret]) assert.ok(!JSON.stringify([[...p.storage], p.logs, p.posted, list]).includes(JSON.stringify(s)))
  await ui(p, { type: 'reveal', id: a.id })
  assert.equal(p.posted.at(-1).frame, page.frame)
  assert.deepEqual(p.posted.at(-1).message, { type: 'secret', id: a.id, secret })
  await ui(p, { type: 'save', credential: { ...a, title: 'Renamed' } })
  assert.deepEqual(p.storage.get('vault_sec:' + a.id), e)
})

test('拒绝篡改密文或互换凭证信封', async () => {
  const p = vault()
  const a = await add(p, api)
  const b = await add(p, api)
  const key = 'vault_sec:' + a
  const e = p.storage.get(key)
  for (const altered of [{ ...e, ct: e.ct + 'ff' }, p.storage.get('vault_sec:' + b)]) {
    p.storage.set(key, altered)
    await assert.rejects(request(p, a), /凭证校验失败/)
  }
  assert.equal(p.requests.length, 0)
})

test('主密钥未设置、错误保护、显式重置及设置刷新', async () => {
  const p = vault({ secrets: {} })
  await ui(p, { type: 'init' })
  assert.equal(state(p).status, 'needs_setup')
  p.setSecret('master_key', master)
  const id = await add(p)
  const saved = structuredClone([...p.storage])
  p.setSecret('master_key', 'wrong')
  await p.emit('settings.changed', { key: 'master_key', secret: true, value: null })
  assert.equal(state(p).status, 'key_mismatch')
  assert.equal((await p.tool('list_credentials', {})).status, 'key_mismatch')
  await ui(p, { type: 'delete', id })
  await ui(p, { type: 'reset' })
  assert.deepEqual([...p.storage], saved)
  await ui(p, { type: 'reset', confirmed: true })
  assert.equal(state(p).status, 'ready')
  assert.deepEqual(state(p).credentials, [])
  assert.deepEqual([...p.storage.keys()], ['vault_meta'])
})

test('白名单精确匹配与通配子域，拒绝伪造地址和跳转', async () => {
  const p = vault({ fetch: () => ({ status: 302, headers: { location: 'https://evil.org' } }) })
  const id = await add(p, api)
  for (const url of ['https://bots.qq.com.evil.org', 'https://badexample.com', 'https://example.com',
    'https://a.bots.qq.com', 'https://a@bots.qq.com', 'https://a:b@bots.qq.com',
    'https://evil.org\\@bots.qq.com', 'https://bots.qq.com@evil.org', 'file://bots.qq.com', 'ftp://bots.qq.com']) {
    assert.ok(['host_denied','invalid_url'].includes((await request(p, id, { url })).status))
  }
  assert.equal(p.requests.length, 0)
  for (const target of [url, 'http://a.example.com', 'https://a.b.example.com']) {
    assert.equal((await request(p, id, { url: target })).statusCode, 302)
  }
  assert.equal(p.requests.length, 3)
  assert.ok(p.requests.every(r => !r.url.includes('evil.org')))
})

test('审批只能由界面通过，绑定域名和凭证，并发重试只能成功一次', async () => {
  const p = vault()
  const ask = { ...api, policy: 'ask_first' }
  const id = await add(p, ask)
  const other = await add(p, ask)
  const first = await request(p, id, {}, { session: 'session1' })
  assert.equal(first.status, 'approval_required')
  assert.equal(first.expiresAt - p.clock.now, 300000)
  assert.equal(p.badges.get('vault'), 1)
  assert.equal(p.opened.at(-1).view, 'vault-pane')
  assert.deepEqual(p.opened.at(-1).params, { approval: first.request_id })
  assert.deepEqual(p.items.get('vault-status').open, { view: 'vault-pane', params: { approval: first.request_id } })
  assert.ok(p.refreshes.length)
  assert.equal(p.toolCalls[0].name, 'post_inbox')
  assert.equal(p.toolCalls[0].input.renderKind, 'approval')
  assert.equal(p.toolCalls[0].options.session, 'session1')
  const args = { approval_id: first.request_id }
  assert.equal((await request(p, id, { approval_id: 'fake' })).status, 'approval_invalid')
  assert.equal((await request(p, id, args)).status, 'approval_invalid')
  await approve(p, first.request_id)
  assert.ok(!p.badges.has('vault'))
  assert.equal((await request(p, other, args)).status, 'approval_invalid')
  assert.equal((await request(p, id, { ...args, url: 'https://a.example.com' })).status, 'approval_invalid')
  assert.equal(p.requests.length, 0)
  const results = await Promise.all([request(p,id,args), request(p,id,args)])
  assert.deepEqual(results.map(r => r.status).sort(), ['approval_invalid','ok'])
  assert.equal(p.requests.length, 1)
  assert.equal((await request(p,id,args)).status, 'approval_invalid')
})

test('提醒失败仍可审批，拒绝、过期与自动允许', async () => {
  const p = vault({ settings: { approval_ttl_minutes: 1 }, toolsCall: () => { throw Error('offline') } })
  const id = await add(p, { ...api, policy: 'ask_first' })
  const first = await request(p,id,{}, { session: 's' })
  assert.equal(first.notified, false)
  await approve(p,first.request_id,'deny')
  assert.equal((await request(p,id,{ approval_id:first.request_id })).status, 'approval_invalid')
  const second = await request(p,id)
  await p.advance(60001)
  assert.equal(state(p).pending.length, 0)
  assert.equal((await request(p,id,{ approval_id:second.request_id })).status, 'approval_invalid')
  const third = await request(p,id)
  await approve(p,third.request_id,'auto')
  assert.equal(state(p).credentials[0].policy,'auto')
  assert.equal((await request(p,id,{ approval_id:third.request_id })).status,'ok')
  assert.equal((await request(p,id,{ approval_id:third.request_id })).status,'approval_invalid')
  assert.equal((await request(p,id)).status,'ok')
  assert.equal(p.toolCalls.length, 1)
})

for (const authScheme of ['bearer','basic','header','query']) {
  test('鉴权、响应及审计脱敏 ' + authScheme, async () => {
    const basic = b64(api.username + ':' + secret)
    const echoes = [secret, encodeURIComponent(secret), b64(secret)]
    if (authScheme === 'basic') echoes.push(basic)
    const echo = echoes.join('|')
    const p = vault({ fetch: () => ({ body: echo, headers: { echo } }) })
    const id = await add(p, { ...api, authScheme })
    const result = await request(p,id,{ method: 'POST', headers_json: '{"X-Other":"yes"}',
      body: 'test', timeout_ms: 5000, url: url + '?a=1#fragment' })
    const sent = p.requests[0]
    assert.equal(sent.headers['x-other'], 'yes')
    assert.equal(sent.raw, 'test')
    assert.equal(sent.timeoutMs, 5000)
    if (authScheme === 'bearer') assert.equal(sent.headers.authorization, 'Bearer ' + secret)
    if (authScheme === 'basic') assert.equal(sent.headers.authorization, 'Basic ' + basic)
    if (authScheme === 'header') assert.equal(sent.headers['x-token'], 'Key ' + secret)
    if (authScheme === 'query') assert.equal(sent.url, url + '?a=1&access=' + encodeURIComponent(secret))
    assert.equal(result.body, echoes.map(() => '[REDACTED]').join('|'))
    assert.equal(result.headers.echo, result.body)
    assert.equal(state(p).audit[0].targetHost, host)
    for (const value of echoes) assert.ok(!JSON.stringify([p.logs,p.posted,result,[...p.storage]]).includes(JSON.stringify(value).slice(1,-1)))
  })
}

function browser() {
  class Input {
    events = []
    isConnected = true
    constructor(type, form) { this.type = type; this.form = form }
    getClientRects() { return [{}] }
    set value(text) { this.text = text }
    dispatchEvent(event) { this.events.push(event.type) }
  }
  const form = { submitted: false, requestSubmit() { this.submitted = true } }
  const user = new Input('email',form)
  const pass = new Input('password',form)
  const location = { hostname: host, href: url, protocol: 'https:' }
  const sandbox = { HTMLInputElement: Input, Event, location,
    document: { title: 'Login', querySelectorAll: () => [user,pass] },
    getComputedStyle: () => ({ visibility: 'visible' }) }
  const p = vault({ toolsCall({ name, input }) {
    if (name !== 'browser_evaluate') return {}
    const fn = runInNewContext('(' + input.function + ')', sandbox)
    return { data: { value: JSON.stringify(fn.call(input.ref === 'pass' ? pass : user)) } }
  } })
  return { p, user, pass, form, location }
}

test('浏览器拒绝越权及非密码框，引用填写需审批并按要求提交', async () => {
  const { p, location } = browser()
  const id = await add(p, { ...login, policy: 'ask_first' })
  const args = { credential_id:id, username_ref:'user', password_ref:'pass', submit:true }
  location.hostname = 'badexample.com'
  location.href = 'https://badexample.com'
  assert.equal((await p.tool('browser_fill_login',args)).status, 'host_denied')
  location.hostname = 'a.example.com'
  location.href = 'https://a.example.com'
  const first = await p.tool('browser_fill_login',args)
  assert.equal(first.status,'approval_required')
  assert.ok(!p.toolCalls.some(c => c.name === 'browser_type'))
  await approve(p,first.request_id,'auto')
  const result = await p.tool('browser_fill_login',{ ...args, approval_id:first.request_id })
  assert.equal(result.status,'ok')
  assert.deepEqual(p.toolCalls.filter(c => c.name === 'browser_type').map(c => c.input), [
    { ref:'user', text:login.username, submit:false }, { ref:'pass', text:secret, submit:true }
  ])
  const wrong = await p.tool('browser_fill_login',{ credential_id:id, password_ref:'user' })
  assert.equal(wrong.status,'fill_failed')
  assert.equal(p.toolCalls.filter(c => c.name === 'browser_type').length, 2)
})

test('无引用时执行注入脚本，触发表单事件和提交', async () => {
  const { p, user, pass, form } = browser()
  const id = await add(p)
  const result = await p.tool('browser_fill_login',{ credential_id:id, submit:true })
  assert.deepEqual(result,{ status:'ok', host })
  assert.equal(user.text,login.username)
  assert.equal(pass.text,secret)
  assert.deepEqual(pass.events,['input','change'])
  assert.deepEqual(user.events,['input','change'])
  assert.equal(form.submitted,true)
  assert.equal(p.toolCalls.length,2)
  assert.ok(p.toolCalls.every(c => c.name === 'browser_evaluate'))
  assert.deepEqual(p.logs,[])
})

test('浏览器按钮零个、唯一与多个匹配，全局搜索和详情填表', async () => {
  const { p,pass } = browser()
  const click = () => p.hook('slot.run',{ id:'fill-browser',slot:'browser.action',page:{url,title:'Login'},locale:'zh-CN' })
  assert.deepEqual((await click()).open, { view:'vault-pane',params:{host} })
  const id = await add(p,{ ...login,policy:'ask_first' })
  assert.equal((await click()).notice,'已填写登录信息')
  assert.equal(pass.text,secret)
  const rows = await p.hook('slot.search',{ id:'search-vault',query:'user@',locale:'en' })
  assert.deepEqual(rows[0].open,{view:'vault',params:{id}})
  assert.equal(rows[0].username,undefined)
  await ui(p,{ type:'fill',id })
  assert.deepEqual(p.posted.at(-1).message,{type:'filled',status:'ok'})
  await add(p)
  assert.deepEqual((await click()).open, { view:'vault-pane',params:{host} })
})

test('降级视图审批、详情策略和删除', async () => {
  const p = vault()
  const id = await add(p,{ ...api,policy:'ask_first' })
  const first = await request(p,id)
  const fallback = { view:'vault-fallback',params:{},locale:'zh-CN' }
  const data = await p.hook('view.data',fallback)
  const pending = data.rows.find(r => r.group === 'approval')
  assert.equal(pending.id,first.request_id)
  assert.deepEqual(pending.actions.map(a => a.id),['allow','auto','deny'])
  await p.hook('view.action',{ ...fallback,row:pending.id,action:'allow' })
  assert.equal((await request(p,id,{approval_id:pending.id})).status,'ok')
  const credRow = data.rows.find(r => r.group === 'api')
  const detail = { ...credRow.actions[0].open,locale:'zh-CN' }
  const detailData = await p.hook('view.data',detail)
  assert.equal(detailData.title,api.title)
  await p.hook('view.action',{ ...detail,action:'policy' })
  assert.equal(state(p).credentials[0].policy,'auto')
  const delResult = await p.hook('view.action',{ ...detail,action:'delete' })
  assert.deepEqual(delResult.open,{ view:'vault-fallback' })
  assert.equal(state(p).credentials.length,0)
  assert.ok(!p.storage.has('vault_sec:' + id))
})

const suggestion = { kind: 'api', title: ' Bot ', allowed_hosts: 'BOTS.QQ.COM, *.example.com\nbots.qq.com',
  username: ' test ', auth_scheme: 'header', header_name: 'X-Token', header_prefix: 'Key ', reason: ' sync ' }
const intake = (p, args = suggestion, context) => p.tool('request_credential', args, context)
const lookup = (p, request_id) => intake(p, { request_id })

test('录入申请与审批合并计数，保存采用用户选择，回查仅提供编号', async () => {
  const p = vault()
  const id = await add(p, { ...api, policy: 'ask_first' })
  await request(p, id)
  const result = await intake(p, suggestion, { session: 'bot' })
  const { request_id, expiresAt } = result
  assert.deepEqual(result, { status: 'input_required', request_id, expiresAt, notified: true })
  assert.equal(expiresAt, p.clock.now + 600000)
  assert.equal(p.badges.get('vault'), 2)
  assert.equal(p.opened.length, 2)
  assert.equal(p.opened.at(-1).view, 'vault-pane')
  assert.deepEqual(p.opened.at(-1).params, { intake: request_id })
  assert.deepEqual(p.items.get('vault-status').open, { view: 'vault-pane', params: { intake: request_id } })
  const inbox = p.toolCalls.at(-1)
  assert.equal(inbox.name, 'post_inbox')
  assert.equal(inbox.options.session, 'bot')
  assert.equal(inbox.input.kind, 'hand_off')
  assert.equal(inbox.input.renderKind, 'approval')
  assert.equal(inbox.input.facts[1].value, 'bots.qq.com, *.example.com')
  assert.deepEqual(state(p).intakeRequests, [{
    id: request_id, kind: 'api', title: 'Bot', allowedHosts: [host, '*.example.com'], username: 'test',
    authScheme: 'header', headerName: 'X-Token', headerPrefix: 'Key ', queryParam: '', reason: 'sync',
    status: 'pending', credentialId: null, createdAt: p.clock.now, expiresAt
  }])
  assert.deepEqual(await lookup(p, request_id), { status: 'pending', request_id, expiresAt })
  const credential = { ...api, title: 'User choice', allowedHosts: ['chosen.org'], policy: 'auto' }
  await ui(p, { type: 'save', intakeId: request_id, credential, secret })
  const saved = state(p).credentials.at(-1)
  assert.deepEqual(saved.allowedHosts, credential.allowedHosts)
  assert.equal(saved.policy, credential.policy)
  assert.equal(saved.authScheme, 'bearer')
  assert.equal(saved.title, credential.title)
  assert.equal(p.badges.get('vault'), 1)
  assert.deepEqual(state(p).intakeRequests, [])
  assert.deepEqual(await lookup(p, request_id), { status: 'fulfilled', request_id, credential_id: saved.id })
  const messages = JSON.stringify([p.posted, p.storage.get('vault_intake'), p.logs])
  assert.ok(!messages.includes(p.storage.get('vault_sec:' + saved.id).ct))
  assert.ok(!messages.includes(JSON.stringify(secret)))
  await ui(p, { type: 'decline_intake', id: request_id })
  assert.equal((await lookup(p, request_id)).status, 'fulfilled')
})

test('通知失败不阻断录入，界面拒绝后保留一小时', async () => {
  const p = vault({ toolsCall: () => { throw Error('offline') } })
  const { request_id, notified } = await intake(p, suggestion, { session: 'bot' })
  assert.equal(notified, false)
  await p.advance(1000)
  await ui(p, { type: 'decline_intake', id: request_id })
  assert.ok(!p.badges.has('vault'))
  await p.advance(3599999)
  assert.deepEqual(await lookup(p, request_id), { status: 'declined', request_id })
  await p.advance(1)
  assert.deepEqual(await lookup(p, request_id), { status: 'not_found', request_id })
})

test('审批先到期，录入到期清除角标，过期一小时后移除', async () => {
  const p = vault()
  await request(p, await add(p, { ...api, policy: 'ask_first' }))
  const { request_id, notified } = await intake(p)
  assert.equal(notified, false)
  assert.equal(p.toolCalls.length, 0)
  await p.advance(300000)
  assert.equal(p.badges.get('vault'), 1)
  await p.advance(300000)
  assert.ok(!p.badges.has('vault'))
  assert.deepEqual(state(p).intakeRequests, [])
  assert.deepEqual(await lookup(p, request_id), { status: 'expired', request_id })
  await p.advance(3600000)
  assert.equal((await lookup(p, request_id)).status, 'not_found')
  assert.deepEqual(p.storage.get('vault_intake'), [])
})

test('锁定状态与非法录入参数，登录建议长度和默认值，重置清除请求', async () => {
  const p = vault({ secrets: {}, settings: { approval_ttl_minutes: 20 } })
  assert.deepEqual(await intake(p), { status: 'needs_setup' })
  p.setSecret('master_key', master)
  for (const args of [{ kind: 'other' }, { title: ' ' }, { title: 'x'.repeat(121) },
    { allowed_hosts: ' , ' }, { auth_scheme: 'invalid' }]) {
    assert.equal((await intake(p, { ...suggestion, ...args })).status, 'invalid_request')
  }
  await assert.rejects(intake(p, { ...suggestion, allowed_hosts: 'user@evil.org' }), /有效域名/)
  assert.ok(!p.storage.has('vault_intake'))
  const { request_id, expiresAt } = await intake(p, { kind: 'login', title: 'Login', allowed_hosts: host,
    username: 'a'.repeat(201), reason: 'b'.repeat(301) })
  const [item] = state(p).intakeRequests
  assert.equal(item.username.length, 200)
  assert.equal(item.reason.length, 300)
  assert.equal(item.authScheme, 'bearer')
  assert.equal(expiresAt - p.clock.now, 1200000)
  p.setSecret('master_key', 'wrong')
  assert.deepEqual(await lookup(p, request_id), { status: 'key_mismatch' })
  await ui(p, { type: 'reset', confirmed: true })
  assert.ok(!p.storage.has('vault_intake'))
})

test('降级视图展示录入并拒绝', async () => {
  const p = vault()
  const { request_id } = await intake(p)
  const fallback = { view: 'vault-fallback', params: {}, locale: 'zh-CN' }
  const row = (await p.hook('view.data', fallback)).rows.find(r => r.group === 'intake')
  assert.equal(row.id, request_id)
  assert.deepEqual(row.actions.map(a => a.id), ['fill_intake', 'decline_intake'])
  assert.deepEqual(row.actions[0].open, { view: 'vault-intake', params: { id: request_id } })
  await p.hook('view.action', { ...fallback, row: row.id, action: 'decline_intake' })
  assert.deepEqual(await lookup(p, request_id), { status: 'declined', request_id })
  assert.ok(!(await p.hook('view.data', fallback)).rows.some(r => r.group === 'intake'))
})

test('仅保留最近完结的 50 条，不挤掉待录入请求', async () => {
  const p = vault()
  const pending = await intake(p)
  const ids = []
  for (let i = 0; i < 51; i++) {
    const { request_id } = await intake(p)
    ids.push(request_id)
    await ui(p, { type: 'decline_intake', id: request_id })
  }
  assert.equal((await lookup(p, pending.request_id)).status, 'pending')
  assert.equal((await lookup(p, ids[0])).status, 'not_found')
  assert.equal((await lookup(p, ids[1])).status, 'declined')
  assert.equal(p.storage.get('vault_intake').length, 51)
})

function card(p, name, output, status = 'completed') {
  const tool = { name, input: {}, status, output: JSON.stringify(output) }
  const data = { view: 'vault-card', params: {}, locale: 'zh-CN',
    subject: { slot: 'thread.tool-card', id: 'vault-tool-card', tool } }
  return {
    tool,
    blocks: async () => (await p.hook('view.data', data)).blocks,
    click: (action, values) => p.hook('view.action', { ...data, action, values })
  }
}

test('会话卡片原生密钥框、表单校验、加密保存和侧栏同步', async () => {
  const p = vault()
  const output = await intake(p)
  const c = card(p, 'request_credential', output)
  const [notice, form] = await c.blocks()
  assert.equal(notice.tone, 'info')
  assert.match(notice.text, /sync/)
  assert.equal(form.id, 'intake-form')
  assert.equal(form.submit.id, 'save_intake')
  assert.equal(form.actions[0].destructive, true)
  const fields = Object.fromEntries(form.fields.map(f => [f.key, f]))
  assert.equal(fields.secret.type, 'secret')
  assert.equal(fields.secret.required, true)
  assert.ok(!('value' in fields.secret))
  assert.equal(fields.auth_scheme.options.length, 4)
  assert.equal(fields.header_name.value, 'X-Token')
  assert.equal(fields.header_prefix.value, 'Key ')
  assert.equal(fields.policy.value, 'ask_first')
  assert.equal(fields.title.maxLength, 120)
  const values = { title: 'Webhook', allowed_hosts: 'chosen.org, api.chosen.org\nchosen.org',
    policy: 'auto', auth_scheme: 'header', header_name: 'X-Access', header_prefix: 'Token ', secret }
  for (const patch of [{ secret: '' }, { allowed_hosts: 'bad@host' }, { policy: 'other' }]) {
    assert.ok((await c.click('save_intake', { ...values, ...patch })).error)
  }
  assert.equal(state(p).credentials.length, 0)
  const before = p.refreshes.length
  const result = await c.click('save_intake', values)
  assert.ok(result.notice)
  assert.ok(p.refreshes.length > before)
  assert.deepEqual(state(p).intakeRequests, [])
  assert.ok(!p.badges.has('vault'))
  const [saved] = state(p).credentials
  assert.deepEqual(saved.allowedHosts, ['chosen.org','api.chosen.org'])
  assert.equal(saved.headerName, 'X-Access')
  assert.equal(saved.policy, 'auto')
  assert.equal(saved.title, 'Webhook')
  const query = await lookup(p, output.request_id)
  assert.deepEqual(query, { status: 'fulfilled', request_id: output.request_id, credential_id: saved.id })
  const after = await c.blocks()
  assert.equal(after.length, 1)
  assert.equal(after[0].tone, 'success')
  const envelope = p.storage.get('vault_sec:' + saved.id)
  assert.ok(envelope.ct)
  assert.ok(!JSON.stringify([result,after,p.posted,p.logs,query,[...p.storage]]).includes(JSON.stringify(secret)))
  assert.ok(!JSON.stringify([result,after,p.posted,query]).includes(envelope.ct))
  assert.ok((await c.click('save_intake', values)).error)
  assert.equal(state(p).credentials.length, 1)
})

test('卡片按凭证类型显示字段，卡片和侧栏均能拒绝', async () => {
  const p = vault()
  for (const [kind,auth_scheme,key] of [['login','bearer','username'],['api','basic','username'],['api','query','query_param']]) {
    const result = await intake(p, { ...suggestion, kind, auth_scheme, query_param: 'token' })
    const c = card(p, 'request_credential', result)
    const [,form] = await c.blocks()
    assert.ok(form.fields.some(f => f.key === key))
    assert.equal(form.fields.some(f => f.key === 'auth_scheme'), kind === 'api')
    if (kind === 'login') await ui(p, { type: 'decline_intake', id: result.request_id })
    else assert.ok((await c.click('decline_intake')).notice)
    assert.equal((await lookup(p,result.request_id)).status,'declined')
    assert.match((await c.blocks())[0].text,/已拒绝/)
    assert.ok((await c.click('decline_intake')).error)
  }
})

for (const name of ['http_request','browser_fill_login']) {
  test(name + ' 会话卡片审批、重试与核销', async () => {
    const { p } = browser()
    const http = name === 'http_request'
    const id = await add(p, { ...(http ? api : login), policy: 'ask_first' })
    const run = approval_id => p.tool(name, { credential_id: id, ...(http ? { url } : {}), approval_id })
    const result = await run()
    assert.equal(result.status, 'approval_required')
    const c = card(p, name, result)
    const [notice, buttons] = await c.blocks()
    assert.equal(notice.tone, 'warning')
    assert.ok(notice.text.includes(host))
    assert.deepEqual(buttons.actions.map(a => a.id), ['allow','auto','deny'])
    assert.ok(buttons.actions[0].primary && buttons.actions[2].destructive)
    assert.ok((await c.click('allow')).notice)
    assert.deepEqual(state(p).pending, [])
    assert.equal((await c.blocks())[0].tone, 'success')
    assert.equal((await run(result.request_id)).status, 'ok')
    assert.equal((await c.blocks())[0].tone, 'neutral')
    assert.ok((await c.click('allow')).error)
    const denied = card(p, name, await run())
    await denied.click('deny')
    assert.equal((await denied.blocks())[0].tone, 'neutral')
    const auto = card(p, name, await run())
    await auto.click('auto')
    assert.equal(state(p).credentials[0].policy, 'auto')
  })
}

test('卡片到期、锁定和普通结果不泄漏工具输出', async () => {
  const p = vault()
  const c = card(p, 'request_credential', await intake(p))
  const a = card(p, 'http_request', await request(p, await add(p, { ...api,policy:'ask_first' })))
  await p.advance(600001)
  assert.match((await c.blocks())[0].text,/过期/)
  assert.match((await a.blocks())[0].text,/过期/)
  assert.ok((await c.click('save_intake', {})).error)
  assert.ok((await a.click('allow')).error)
  for (const [status,tone] of [['ok','success'],['host_denied','warning'],['request_failed','danger']]) {
    const blocks = await card(p,'http_request',{ status,body:secret }).blocks()
    assert.equal(blocks[0].tone,tone)
    assert.ok(!JSON.stringify(blocks).includes(JSON.stringify(secret)))
  }
  for (const status of ['running','failed','cancelled']) {
    const blocks = await card(p,'http_request',secret,status).blocks()
    assert.equal(blocks[0].type, status === 'running' ? 'text' : 'notice')
  }
  const malformed = card(p,'http_request',{})
  malformed.tool.output = '{broken'
  assert.equal((await malformed.blocks())[0].tone,'warning')
  p.setSecret('master_key','wrong')
  assert.match((await c.blocks())[0].text,/不匹配/)
  p.setSecret('master_key',null)
  assert.match((await c.blocks())[0].text,/设置主密钥/)
})

test('右侧面板同步侧栏，状态条优先录入，审批后清空', async () => {
  const p = vault({ locale: 'zh-CN' })
  const pane = message => p.emit('ui.message', { ...page, view: 'vault-pane', frame: 'right', message })
  const item = async (locale = 'zh-CN') => (await p.emit('slot.item', {
    slot: 'statusbar.item', id: 'vault-status', locale
  }))[0]
  await pane({ type: 'init' })
  assert.equal(state(p).status, 'ready')
  assert.equal(await item(), null)
  await pane({ type: 'save', credential: { ...api, policy: 'ask_first' }, secret })
  assert.equal(p.posted.at(-1).frame, 'right')
  assert.equal(p.posted.at(-1).message.type, 'saved')
  const id = state(p).credentials[0].id
  const approval = (await request(p, id)).request_id
  const review = { text: '需要审批使用：Bot', detail: '发送 HTTP 请求 · ' + host, value: '点此批准 →',
    tone: 'warning', icon: 'alert', open: { view: 'vault-pane', params: { approval } } }
  assert.deepEqual(p.items.get('vault-status'), review)
  assert.deepEqual(await item(), review)
  assert.equal((await item('en')).value, 'Approve →')
  const intakeId = (await intake(p)).request_id
  const entry = { text: '需要录入密钥：Bot', detail: 'bots.qq.com, *.example.com', value: '2 项待办 →',
    tone: 'warning', icon: 'bell', open: { view: 'vault-pane', params: { intake: intakeId } } }
  assert.deepEqual(p.items.get('vault-status'), entry)
  assert.deepEqual(await item(), entry)
  assert.equal((await item('en')).text, 'Secret needed: Bot')
  await pane({ type: 'save', intakeId, credential: login, secret })
  assert.deepEqual(await item(), review)
  assert.deepEqual(p.items.get('vault-status'), review)
  await pane({ type: 'approve', id: approval, decision: 'allow' })
  assert.equal(await item(), null)
  assert.ok(!p.items.has('vault-status'))
  assert.deepEqual(state(p).pending, [])
  assert.equal((await request(p, id, { approval_id: approval })).status, 'ok')
  await pane({ type: 'reveal', id })
  assert.equal(p.posted.at(-1).frame, 'right')
  assert.equal(p.posted.at(-1).message.type, 'secret')
  for (const post of p.posted.filter(post => post.message.type === 'state')) {
    assert.equal(post.view, undefined)
    assert.equal(post.frame, undefined)
  }
})

test('状态条截断长文本，锁定或到期后不显示', async () => {
  const p = vault()
  await intake(p, { ...suggestion, title: 'x'.repeat(120),
    allowed_hosts: Array.from({ length: 20 }, (_, i) => i + '.example.com').join(',') })
  const item = p.items.get('vault-status')
  assert.equal(item.text.length, 80)
  assert.equal(item.detail.length, 200)
  assert.equal(item.value, 'Enter →')
  const changed = () => p.emit('settings.changed', { key: 'master_key', secret: true, value: null })
  p.setSecret('master_key', 'wrong')
  await changed()
  assert.ok(!p.items.has('vault-status'))
  assert.deepEqual(await p.emit('slot.item', { slot: 'statusbar.item', id: 'vault-status', locale: 'en' }), [null])
  p.setSecret('master_key', master)
  await changed()
  assert.equal(p.items.get('vault-status').value, 'Enter →')
  await p.advance(600001)
  assert.ok(!p.items.has('vault-status'))
})

test('手机端新增、编辑与密钥轮换，留空保留原密文', async () => {
  const p = vault()
  const createLogin = { view: 'vault-edit', params: { kind: 'login', host }, locale: 'zh-CN' }
  const loginForm = await p.hook('view.data', createLogin)
  const loginFields = Object.fromEntries(loginForm.fields.map(f => [f.key, f]))
  assert.equal(loginFields.allowed_hosts.value, host)
  assert.equal(loginFields.secret.required, true)
  const missing = await p.hook('view.action', { ...createLogin, action: 'save_credential',
    values: { title: 'My Login', allowed_hosts: host, username: 'alice', secret: '', policy: 'ask_first' } })
  assert.ok(missing.error)
  const created = await p.hook('view.action', { ...createLogin, action: 'save_credential',
    values: { title: 'My Login', allowed_hosts: host, username: 'alice', secret, policy: 'ask_first' } })
  assert.equal(created.open.view, 'vault-detail')
  const id = created.open.params.id
  const envelopeBefore = p.storage.get('vault_sec:' + id)
  const editView = { view: 'vault-edit', params: { id }, locale: 'zh-CN' }
  const editForm = await p.hook('view.data', editView)
  assert.equal(editForm.fields.find(f => f.key === 'secret').required, false)
  const updated = await p.hook('view.action', { ...editView, action: 'save_credential',
    values: { title: 'My Login 2', allowed_hosts: host + ', *.example.com', username: 'bob', secret: '', policy: 'auto' } })
  assert.deepEqual(updated.open, { view: 'vault-detail', params: { id } })
  assert.deepEqual(p.storage.get('vault_sec:' + id), envelopeBefore)
  assert.equal(state(p).credentials[0].title, 'My Login 2')
  assert.equal(state(p).credentials[0].policy, 'auto')
  await p.hook('view.action', { ...editView, action: 'save_credential',
    values: { title: 'My Login 2', allowed_hosts: host, username: 'bob', secret: 'new-pass-123', policy: 'auto' } })
  assert.notDeepEqual(p.storage.get('vault_sec:' + id), envelopeBefore)

  const createApi = { view: 'vault-edit', params: { kind: 'api' }, locale: 'en' }
  const apiRes = await p.hook('view.action', { ...createApi, action: 'save_credential',
    values: { title: 'API Key', allowed_hosts: host, auth_scheme: 'header', header_name: 'X-Key',
      header_prefix: 'Token ', username: '', query_param: '', secret, policy: 'auto' } })
  assert.equal(apiRes.open.view, 'vault-detail')
  assert.equal((await request(p, apiRes.open.params.id)).status, 'ok')
  assert.equal(p.requests[0].headers['x-key'], 'Token ' + secret)
})

test('手机端明文查看支持手动隐藏、30 秒自动隐藏与变更清除', async () => {
  const p = vault()
  const id = await add(p)
  const detail = { view: 'vault-detail', params: { id }, locale: 'zh-CN' }
  const before = await p.hook('view.data', detail)
  assert.ok(!JSON.stringify(before).includes(JSON.stringify(secret)))
  assert.ok(before.actions.some(a => a.id === 'reveal'))

  const revealedNotice = await p.hook('view.action', { ...detail, action: 'reveal' })
  assert.ok(revealedNotice.notice)
  const shown = await p.hook('view.data', detail)
  assert.ok(shown.fields.some(f => f.mono && f.value === secret))
  assert.ok(shown.body.includes(secret))
  assert.ok(shown.actions.some(a => a.id === 'hide'))

  await p.hook('view.action', { ...detail, action: 'hide' })
  assert.ok(!JSON.stringify(await p.hook('view.data', detail)).includes(JSON.stringify(secret)))

  await p.hook('view.action', { ...detail, action: 'reveal' })
  assert.ok((await p.hook('view.data', detail)).body.includes(secret))
  const refreshesBefore = p.refreshes.length
  await p.advance(30000)
  assert.ok(p.refreshes.length > refreshesBefore)
  assert.ok(!JSON.stringify(await p.hook('view.data', detail)).includes(JSON.stringify(secret)))

  await p.hook('view.action', { ...detail, action: 'reveal' })
  await p.hook('view.action', { ...detail, action: 'policy' })
  assert.ok(!JSON.stringify(await p.hook('view.data', detail)).includes(JSON.stringify(secret)))
})

test('手机端录入表单、审批、详情填表、站点筛选、使用记录与重置', async () => {
  const { p, pass } = browser()
  const id = await add(p, { ...login, policy: 'ask_first' })
  const { request_id: intakeId } = await intake(p)

  // 从列表点击录入行打开 vault-intake 表单并保存
  const intakeList = await p.hook('view.data', { view: 'vault-fallback', params: { intake: intakeId }, locale: 'zh-CN' })
  assert.deepEqual(intakeList.actions[0].open, { view: 'vault-intake', params: { id: intakeId } })
  const intakeView = { view: 'vault-intake', params: { id: intakeId }, locale: 'zh-CN' }
  const intakeForm = await p.hook('view.data', intakeView)
  assert.equal(intakeForm.submit.id, 'save_intake')
  const saveIntake = await p.hook('view.action', { ...intakeView, action: 'save_intake',
    values: { title: 'Mobile API', allowed_hosts: host, auth_scheme: 'header',
      header_name: 'X-Token', header_prefix: 'Key ', secret, policy: 'auto' } })
  assert.deepEqual(saveIntake.open, { view: 'vault-fallback' })
  assert.equal((await lookup(p, intakeId)).status, 'fulfilled')

  // 通过 vault-fallback?approval=... 快捷审批
  const approval = (await p.tool('browser_fill_login', { credential_id: id })).request_id
  const approvalDirect = { view: 'vault-fallback', params: { approval }, locale: 'zh-CN' }
  const approvalView = await p.hook('view.data', approvalDirect)
  assert.deepEqual(approvalView.actions.map(a => a.id), ['allow', 'deny'])
  const approved = await p.hook('view.action', { ...approvalDirect, action: 'allow' })
  assert.deepEqual(approved.open, { view: 'vault-fallback' })
  assert.equal((await p.tool('browser_fill_login', { credential_id: id, approval_id: approval })).status, 'ok')

  // 详情页触发电脑浏览器填表
  const detailViewReq = { view: 'vault-detail', params: { id }, locale: 'zh-CN' }
  assert.ok((await p.hook('view.action', { ...detailViewReq, action: 'fill' })).notice)
  assert.equal(pass.text, secret)

  // 站点筛选与独立使用记录列表，且常规列表排布顺序为：使用记录 → 待保存/待审批 → 已保存 + 底部原新增按钮
  const normalList = await p.hook('view.data', { view: 'vault-fallback', params: {}, locale: 'zh-CN' })
  assert.equal(normalList.groups[0].id, 'audit')
  assert.equal(normalList.rows[0].id, 'open-audit')
  assert.deepEqual(normalList.actions.map(a => a.id), ['new_login', 'new_api'])
  const hostView = await p.hook('view.data', { view: 'vault-fallback', params: { host: 'none.invalid' }, locale: 'zh-CN' })
  assert.equal(hostView.rows.length, 0)
  assert.equal(hostView.empty.title, '当前站点暂无匹配凭证')
  const auditView = await p.hook('view.data', { view: 'vault-audit', params: {}, locale: 'zh-CN' })
  assert.equal(auditView.rows.length, 2)
  assert.deepEqual(auditView.rows[0].actions[0].open, { view: 'vault-detail', params: { id } })

  // 主密钥不匹配时的重置按钮
  p.setSecret('master_key', 'wrong')
  const mismatch = await p.hook('view.data', { view: 'vault-fallback', params: {}, locale: 'zh-CN' })
  assert.equal(mismatch.empty.title, '主密钥不匹配')
  assert.equal(mismatch.actions[0].id, 'reset')
  assert.equal(mismatch.actions[0].destructive, true)
  const resetRes = await p.hook('view.action', { view: 'vault-fallback', params: {}, locale: 'zh-CN', action: 'reset' })
  assert.ok(resetRes.notice)
  assert.equal(state(p).status, 'ready')
  assert.equal(state(p).credentials.length, 0)
})

test('code.fence 回复内联卡片支持录入、审批、降级按钮且不泄漏明文', async () => {
  const p = vault()
  const { request_id: intakeId } = await intake(p)
  const fenceSubject = (text) => ({
    slot: 'code.fence', id: 'vault-fence', code: { language: 'credential-vault', text }
  })
  const sendInline = (text, message, frame = 'inline1') => p.emit('ui.message', {
    view: 'vault-inline', frame, params: {}, locale: 'zh-CN', subject: fenceSubject(text), message
  })

  // 1. 自定义内联卡片拉取录入请求并直接加密保存
  const intakeCode = JSON.stringify({ type: 'intake', request_id: intakeId })
  await sendInline(intakeCode, { type: 'init' })
  const firstCard = p.posted.findLast(m => m.frame === 'inline1' && m.message.type === 'card_state').message.card
  assert.equal(firstCard.state, 'intake_pending')
  assert.equal(firstCard.request.id, intakeId)
  assert.equal(firstCard.request.title, 'Bot')

  // 降级视图 (actions) 提供直接打开原生录入表单或拒绝按钮
  const fbIntake = await p.hook('view.data', {
    view: 'vault-inline-fallback', params: {}, locale: 'zh-CN', subject: fenceSubject(intakeCode)
  })
  assert.deepEqual(fbIntake.actions[0].open, { view: 'vault-intake', params: { id: intakeId } })
  assert.equal(fbIntake.actions[1].id, 'decline_intake')

  // 在内联卡片提交保存
  await sendInline(intakeCode, {
    type: 'save_intake',
    credential: { ...api, title: 'Inline Saved', policy: 'ask_first' },
    secret
  })
  const afterSave = p.posted.findLast(m => m.frame === 'inline1' && m.message.type === 'card_state').message.card
  assert.equal(afterSave.state, 'fulfilled')
  assert.equal((await lookup(p, intakeId)).status, 'fulfilled')
  assert.ok(p.posted.some(m => m.view === 'vault-inline' && m.message.type === 'ping_refresh'))
  assert.ok(!JSON.stringify([p.posted, p.logs]).includes(JSON.stringify(secret)))

  // 2. 审批内联卡片（含 YAML-like 文本解析与降级视图直接批准）
  const credId = state(p).credentials[0].id
  const { request_id: approvalId } = await request(p, credId)
  const approvalCode = `type: approval\nrequest_id: ${approvalId}`
  await sendInline(approvalCode, { type: 'init' }, 'inline2')
  const approvalCard = p.posted.findLast(m => m.frame === 'inline2' && m.message.type === 'card_state').message.card
  assert.equal(approvalCard.state, 'approval_pending')
  assert.equal(approvalCard.approval.targetHost, host)

  const fbApproval = await p.hook('view.data', {
    view: 'vault-inline-fallback', params: {}, locale: 'zh-CN', subject: fenceSubject(approvalCode)
  })
  assert.deepEqual(fbApproval.actions.map(a => a.id), ['allow', 'auto', 'deny'])

  await sendInline(approvalCode, { type: 'approve', decision: 'allow' }, 'inline2')
  const afterApprove = p.posted.findLast(m => m.frame === 'inline2' && m.message.type === 'card_state').message.card
  assert.equal(afterApprove.state, 'approved')
  assert.equal((await request(p, credId, { approval_id: approvalId })).status, 'ok')

  // 3. 降级视图拒绝录入
  const { request_id: declineId } = await intake(p)
  const declineCode = JSON.stringify({ request_id: declineId })
  const declined = await p.hook('view.action', {
    view: 'vault-inline-fallback', params: {}, locale: 'zh-CN',
    subject: fenceSubject(declineCode), action: 'decline_intake'
  })
  assert.ok(declined.notice)
  assert.equal((await lookup(p, declineId)).status, 'declined')

  // 4. 非法内容优雅提示
  await sendInline('not-valid', { type: 'init' }, 'inline3')
  const invalidCard = p.posted.findLast(m => m.frame === 'inline3' && m.message.type === 'card_state').message.card
  assert.equal(invalidCard.state, 'invalid')
})

test('保存或审批后自动通知原会话继续，不含明文且可由开关关闭', async () => {
  const sent = []
  const p = vault({
    locale: 'zh-CN',
    sessions: [{ id: 'sess-a', state: 'ready' }],
    sessionsSend: (opts) => { sent.push(opts); return { id: opts.id, delivered: 'sent' } }
  })
  const { request_id: intakeId } = await intake(p, suggestion, { session: 'sess-a' })
  // 手机端表单保存后自动发消息给 sess-a，且不含密码明文
  const savedRes = await p.hook('view.action', {
    view: 'vault-intake', params: { id: intakeId }, locale: 'zh-CN', action: 'save_intake',
    values: { title: 'Auto API', allowed_hosts: host, auth_scheme: 'header',
      header_name: 'X-Token', header_prefix: 'Key ', secret, policy: 'ask_first' }
  })
  assert.match(savedRes.notice, /自动通知原会话继续/)
  assert.equal(sent.length, 1)
  assert.equal(sent[0].id, 'sess-a')
  const savedId = state(p).credentials[0].id
  assert.ok(sent[0].text.includes(savedId))
  assert.ok(!sent[0].text.includes(secret))

  // 审批通过后自动发消息给 sess-a（带 approval_id）
  const { request_id: approvalId } = await request(p, savedId, {}, { session: 'sess-a' })
  const allowRes = await p.hook('view.action', {
    view: 'vault-fallback', params: {}, locale: 'zh-CN', row: approvalId, action: 'allow'
  })
  assert.match(allowRes.notice, /自动通知原会话继续/)
  assert.equal(sent.length, 2)
  assert.equal(sent[1].id, 'sess-a')
  assert.ok(sent[1].text.includes(approvalId))
  assert.ok(!sent[1].text.includes(secret))

  // 拒绝录入后也通知原会话停止
  const { request_id: declineId } = await intake(p, suggestion, { session: 'sess-a' })
  const declineRes = await p.hook('view.action', {
    view: 'vault-fallback', params: {}, locale: 'zh-CN', row: declineId, action: 'decline_intake'
  })
  assert.match(declineRes.notice, /已通知原会话/)
  assert.equal(sent.length, 3)
  assert.ok(sent[2].text.includes(declineId))

  // 关闭 auto_continue 后不再自动发送会话消息
  const pOff = vault({
    locale: 'zh-CN',
    settings: { auto_continue: false },
    sessions: [{ id: 'sess-b', state: 'ready' }],
    sessionsSend: (opts) => { sent.push(opts); return { id: opts.id, delivered: 'sent' } }
  })
  const { request_id: offIntake } = await intake(pOff, suggestion, { session: 'sess-b' })
  await pOff.hook('view.action', {
    view: 'vault-intake', params: { id: offIntake }, locale: 'zh-CN', action: 'save_intake',
    values: { title: 'Manual API', allowed_hosts: host, auth_scheme: 'header',
      header_name: 'X-Token', header_prefix: 'Key ', secret, policy: 'auto' }
  })
  assert.equal(sent.length, 3)
})

test('使用记录与审批/录入卡片显示来源会话并支持点击跳回会话', async () => {
  const { p } = browser()
  // 使用带会话信息的 vault 测试审批、录入、审计和跳转
  const s = { id: 'sess-src', title: '排查线上接口', projectName: 'billing', agent: 'claude', state: 'ready' }
  const vp = vault({ locale: 'zh-CN', sessions: [s] })
  const id = await add(vp, { ...api, policy: 'ask_first' })

  // 1. 审批请求携带来源会话，显示在状态条、收件箱、降级列表、内联卡片和会话卡片中
  const approval = await request(vp, id, {}, { session: s.id })
  assert.equal(state(vp).pending[0].sessionTitle, '排查线上接口')
  assert.equal(state(vp).pending[0].sessionProject, 'billing')
  assert.equal(state(vp).pending[0].sessionAgent, 'claude')
  assert.match(vp.items.get('vault-status').detail, /排查线上接口/)
  assert.ok(vp.toolCalls.at(-1).input.facts.some(f => f.label === '来源会话' && f.value.includes('排查线上接口')))

  const fb = await vp.hook('view.data', { view: 'vault-fallback', params: {}, locale: 'zh-CN' })
  const pendingRow = fb.rows.find(r => r.group === 'approval')
  assert.match(pendingRow.subtitle, /来源：排查线上接口 \(billing · claude\)/)

  const fenceSubject = (text) => ({ slot: 'code.fence', id: 'vault-fence', code: { language: 'credential-vault', text } })
  await vp.emit('ui.message', {
    view: 'vault-inline', frame: 'f-src', params: {}, locale: 'zh-CN',
    subject: fenceSubject(JSON.stringify({ type: 'approval', request_id: approval.request_id })),
    message: { type: 'init' }
  })
  const inlineApproval = vp.posted.findLast(m => m.frame === 'f-src' && m.message.type === 'card_state').message.card.approval
  assert.equal(inlineApproval.sessionTitle, '排查线上接口')
  assert.equal(inlineApproval.sessionProject, 'billing')

  // 点击侧栏审批卡片中的来源会话跳转到原会话
  await ui(vp, { type: 'focus_session', id: approval.request_id })
  assert.deepEqual(vp.opened.at(-1), { kind: 'session', id: s.id })

  // 2. 批准并执行请求后，审计记录保存来源会话并在详情与使用记录列表展示
  await approve(vp, approval.request_id, 'allow')
  assert.equal((await request(vp, id, { approval_id: approval.request_id }, { session: s.id })).status, 'ok')
  const entry = state(vp).audit[0]
  assert.equal(entry.sessionId, s.id)
  assert.equal(entry.sessionTitle, '排查线上接口')
  assert.equal(entry.sessionProject, 'billing')
  assert.equal(entry.sessionAgent, 'claude')

  const auditList = await vp.hook('view.data', { view: 'vault-audit', params: {}, locale: 'zh-CN' })
  assert.match(auditList.rows[0].subtitle, /来源：排查线上接口 \(billing · claude\)/)
  assert.ok(auditList.rows[0].actions.some(a => a.id === 'focus_session'))
  await vp.hook('view.action', { view: 'vault-audit', params: {}, locale: 'zh-CN', row: auditList.rows[0].id, action: 'focus_session' })
  assert.deepEqual(vp.opened.at(-1), { kind: 'session', id: s.id })

  const detail = await vp.hook('view.data', { view: 'vault-detail', params: { id }, locale: 'zh-CN' })
  assert.match(detail.body, /排查线上接口 \(billing · claude\)/)

  // 点击审计记录跳转到原会话（桌面端）
  await ui(vp, { type: 'focus_session', id: s.id })
  assert.deepEqual(vp.opened.at(-1), { kind: 'session', id: s.id })

  // 3. 录入请求同样记录并显示来源会话
  const req = await intake(vp, suggestion, { session: s.id })
  assert.equal(state(vp).intakeRequests[0].sessionTitle, '排查线上接口')
  const intakeForm = await vp.hook('view.data', { view: 'vault-intake', params: { id: req.request_id }, locale: 'zh-CN' })
  assert.ok(intakeForm.scope.some(line => line.includes('排查线上接口')))

  // 4. 手动界面填表标记为 manual
  const loginId = await add(p)
  await ui(p, { type: 'fill', id: loginId })
  assert.equal(state(p).audit[0].source, 'manual')
  const manualAudit = await p.hook('view.data', { view: 'vault-audit', params: {}, locale: 'zh-CN' })
  assert.match(manualAudit.rows[0].subtitle, /来源：手动操作/)
})
