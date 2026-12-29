const app = document.getElementById('app')
const dialog = document.getElementById('confirm-dialog')
const dialogTitle = document.getElementById('dialog-title')
const dialogDesc = document.getElementById('dialog-desc')
const dialogCancel = document.getElementById('dialog-cancel')
const dialogConfirm = document.getElementById('dialog-confirm')
const toastEl = document.getElementById('toast')

const COPY = {
  'zh-CN': {
    title: '安全凭证存储库',
    addTitle: '添加凭证',
    editTitle: '编辑凭证',
    back: '返回',
    add: '添加凭证',
    edit: '编辑',
    save: '保存',
    saving: '保存中…',
    cancel: '取消',
    delete: '删除凭证',
    confirmDeleteTitle: '删除这条凭证？',
    confirmDeleteDesc: (name) => `将永久删除「${name}」及其加密密钥，且无法恢复。`,
    confirmDeleteBtn: '确认删除',
    searchPlaceholder: '搜索站点、连接器或域名…',
    filterAll: '全部',
    filterLogin: '登录信息',
    filterApi: 'API 密钥',
    sectionLogin: '登录信息',
    sectionApi: 'API 密钥与连接器',
    sectionPending: '待审批请求',
    pendingTag: '等待你批准',
    sectionIntake: '待录入凭证',
    intakeTag: '智能体申请录入凭证',
    intakeFillBtn: '填写并保存',
    intakeFormTitle: '录入申请的凭证',
    intakeNoticeTitle: '响应智能体的凭证录入请求',
    intakeNoticeDesc: '请仔细核对以下允许的域名与审批策略（可自由修改），再输入你的密码或密钥。保存后将加密托管，智能体看不到明文。',
    intakeReasonLabel: '申请原因：',
    toastIntakeDeclined: '已拒绝录入请求',
    actionLogin: '登录填表',
    actionHttp: 'HTTP 请求',
    allowOnce: '允许本次',
    allowAuto: '允许并自动',
    deny: '拒绝',
    policyAsk: '每次询问',
    policyAuto: '自动允许',
    policyAskDesc: '智能体每次调用前都需要你在此页面确认',
    policyAutoDesc: '在允许的域名白名单内自动注入，无需逐次审批',
    moreServers: (n) => `另外${n}个服务器`,
    connectorLabel: '自定义连接器',
    loginLabel: '网站登录',
    authBearer: 'Bearer Token',
    authHeader: '自定义请求头',
    authBasic: 'HTTP Basic',
    authQuery: '查询参数',
    fieldKind: '凭证类型',
    fieldTitle: '名称',
    fieldTitlePlaceholder: '例如 bots.qq.com 或内部 API',
    fieldHosts: '允许的服务器 / 域名',
    fieldHostsPlaceholder: '输入域名，例如 bots.qq.com 或 *.example.com',
    fieldHostsHint: '支持精确域名与 *.example.com 通配子域，按回车添加。',
    addHostBtn: '添加',
    fieldUsername: '账号 / 用户名',
    fieldUsernamePlaceholder: '邮箱、手机号或用户名',
    fieldPassword: '密码',
    fieldSecret: '密钥 / Token',
    fieldSecretPlaceholderNew: '输入密码或 API 密钥',
    fieldSecretPlaceholderEdit: '留空则保留当前已加密的密钥',
    fieldAuthScheme: '鉴权方式',
    fieldHeaderName: '请求头名称',
    fieldHeaderPrefix: '请求头前缀（可选）',
    fieldQueryParam: '查询参数名',
    fieldPolicy: '审批策略',
    fieldCreated: '创建时间',
    fieldLastUsed: '最近使用',
    neverUsed: '尚未使用',
    reveal: '显示',
    hide: '隐藏',
    revealing: '读取中…',
    fillCurrentPage: '填充到当前浏览器页面',
    filling: '填充中…',
    auditTitle: '最近使用记录',
    auditEmpty: '还没有使用记录',
    auditOk: '成功',
    auditFailed: '失败',
    fromSession: '来源会话：',
    manualSource: '手动操作',
    jumpSession: '跳到会话',
    setupTitle: '请先设置主密钥',
    setupDesc: '请在 Kettu 插件设置页填写「主密钥」。主密钥由系统钥匙串托管，用于本地加密你的所有密码和 API 密钥，填写后此处会自动解锁。',
    mismatchTitle: '主密钥不匹配',
    mismatchDesc: '当前设置的主密钥无法解密已有凭证。请回到插件设置页换回原来的主密钥；如果已忘记旧密钥，可重置整个存储库。',
    resetBtn: '重置存储库',
    confirmResetTitle: '确认重置整个存储库？',
    confirmResetDesc: '这会永久清空所有已保存的凭证、待审批请求和使用记录，并使用当前主密钥重新初始化。',
    confirmResetBtn: '确认重置',
    emptyTitle: '还没有保存任何凭证',
    emptyDesc: '把网站登录信息或 API 密钥安全存放在这里。智能体只能按白名单申请注入，始终看不到明文。',
    emptyBtn: '添加第一个凭证',
    filteredEmptyTitle: '没有找到匹配的凭证',
    filteredEmptyDesc: '换个关键词试试，或直接为当前站点添加一条新凭证。',
    browserContext: '当前浏览器站点：',
    clearHostFilter: '显示全部',
    addForHost: '为此站点添加',
    toastSaved: '已保存凭证',
    toastDeleted: '已删除凭证',
    toastFilledOk: '已向当前页面填充登录信息',
    toastFilledDenied: '当前浏览器页面域名不在该凭证白名单中',
    toastFilledFailed: '未在当前页面找到可填写的密码框',
    toastApproved: '已处理审批请求',
    toastReset: '已重置存储库',
    errMissingTitle: '请输入凭证名称',
    errMissingHost: '请至少添加一个有效域名',
    errMissingSecret: '新增凭证时必须填写密码或密钥',
    errMissingHeader: '请填写有效的请求头名称',
    errMissingQuery: '请填写查询参数名',
    errGeneric: '操作未完成，请检查输入后重试',
    expiresIn: (text) => `剩余 ${text}`,
    expired: '即将过期',
  },
  en: {
    title: 'Credential Vault',
    addTitle: 'New Credential',
    editTitle: 'Edit Credential',
    back: 'Back',
    add: 'Add Credential',
    edit: 'Edit',
    save: 'Save',
    saving: 'Saving…',
    cancel: 'Cancel',
    delete: 'Delete Credential',
    confirmDeleteTitle: 'Delete this credential?',
    confirmDeleteDesc: (name) => `"${name}" and its encrypted secret will be permanently removed.`,
    confirmDeleteBtn: 'Delete',
    searchPlaceholder: 'Search site, connector, or host…',
    filterAll: 'All',
    filterLogin: 'Logins',
    filterApi: 'API Keys',
    sectionLogin: 'Logins',
    sectionApi: 'API Keys & Connectors',
    sectionPending: 'Pending Approvals',
    pendingTag: 'Awaiting your approval',
    sectionIntake: 'Credential Requests',
    intakeTag: 'Requested by agent',
    intakeFillBtn: 'Enter & Save',
    intakeFormTitle: 'Save Requested Credential',
    intakeNoticeTitle: 'Responding to a credential request',
    intakeNoticeDesc: 'Review and edit the allowed hosts and policy below before entering your secret. Saved secrets stay encrypted and hidden from AI.',
    intakeReasonLabel: 'Reason: ',
    toastIntakeDeclined: 'Request declined',
    actionLogin: 'Browser Login',
    actionHttp: 'HTTP Request',
    allowOnce: 'Allow Once',
    allowAuto: 'Always Allow',
    deny: 'Deny',
    policyAsk: 'Ask First',
    policyAuto: 'Auto',
    policyAskDesc: 'Require your confirmation here before an agent uses it',
    policyAutoDesc: 'Allow automatically on listed hosts without prompting',
    moreServers: (n) => `${n} more server${n === 1 ? '' : 's'}`,
    connectorLabel: 'Custom connector',
    loginLabel: 'Website login',
    authBearer: 'Bearer Token',
    authHeader: 'Custom Header',
    authBasic: 'HTTP Basic',
    authQuery: 'Query Parameter',
    fieldKind: 'Type',
    fieldTitle: 'Name',
    fieldTitlePlaceholder: 'e.g. bots.qq.com or Internal API',
    fieldHosts: 'Allowed Servers / Hosts',
    fieldHostsPlaceholder: 'Add host, e.g. bots.qq.com or *.example.com',
    fieldHostsHint: 'Exact hosts or *.example.com wildcards. Press Enter to add.',
    addHostBtn: 'Add',
    fieldUsername: 'Username / Email',
    fieldUsernamePlaceholder: 'Account or email',
    fieldPassword: 'Password',
    fieldSecret: 'API Key / Token',
    fieldSecretPlaceholderNew: 'Enter password or API secret',
    fieldSecretPlaceholderEdit: 'Leave blank to keep existing secret',
    fieldAuthScheme: 'Auth Scheme',
    fieldHeaderName: 'Header Name',
    fieldHeaderPrefix: 'Header Prefix (optional)',
    fieldQueryParam: 'Query Param Name',
    fieldPolicy: 'Approval Policy',
    fieldCreated: 'Created',
    fieldLastUsed: 'Last Used',
    neverUsed: 'Never',
    reveal: 'Show',
    hide: 'Hide',
    revealing: 'Loading…',
    fillCurrentPage: 'Fill Current Browser Page',
    filling: 'Filling…',
    auditTitle: 'Recent Activity',
    auditEmpty: 'No activity recorded yet',
    auditOk: 'Success',
    auditFailed: 'Failed',
    fromSession: 'Session: ',
    manualSource: 'Manual',
    jumpSession: 'Open session',
    setupTitle: 'Set Your Master Key',
    setupDesc: 'Enter a master key in this plugin’s settings. Kettu stores it in your OS keychain to encrypt saved passwords and API keys locally.',
    mismatchTitle: 'Master Key Mismatch',
    mismatchDesc: 'The configured master key cannot unlock the existing vault. Restore the previous master key in settings, or reset the vault if it is lost.',
    resetBtn: 'Reset Vault',
    confirmResetTitle: 'Reset entire vault?',
    confirmResetDesc: 'All saved credentials, pending approvals, and activity logs will be permanently erased.',
    confirmResetBtn: 'Reset Vault',
    emptyTitle: 'No credentials saved yet',
    emptyDesc: 'Store logins and API keys safely here. Agents can request allowlisted injection without ever seeing raw secrets.',
    emptyBtn: 'Add First Credential',
    filteredEmptyTitle: 'No matching credentials',
    filteredEmptyDesc: 'Try a different query or add a credential for this host.',
    browserContext: 'Current browser host:',
    clearHostFilter: 'Show All',
    addForHost: 'Add for Host',
    toastSaved: 'Credential saved',
    toastDeleted: 'Credential deleted',
    toastFilledOk: 'Login filled on current page',
    toastFilledDenied: 'Current browser page host is not in this credential’s allowlist',
    toastFilledFailed: 'No fillable password field found on current page',
    toastApproved: 'Approval updated',
    toastReset: 'Vault reset',
    errMissingTitle: 'Please enter a name',
    errMissingHost: 'Add at least one valid host',
    errMissingSecret: 'A password or secret is required',
    errMissingHeader: 'Enter a valid header name',
    errMissingQuery: 'Enter a query parameter name',
    errGeneric: 'Action failed. Check your input and try again.',
    expiresIn: (text) => `${text} left`,
    expired: 'Expiring',
  },
}

const state = {
  locale: (typeof kettu !== 'undefined' && kettu.locale) || 'zh-CN',
  loaded: false,
  status: 'needs_setup',
  credentials: [],
  pending: [],
  intakeRequests: [],
  audit: [],
  defaultPolicy: 'ask_first',
  route: 'list', // 'list' | 'detail' | 'form'
  selectedId: null,
  search: '',
  filterKind: 'all', // 'all' | 'login' | 'api'
  hostContext: (typeof kettu !== 'undefined' && kettu.params && kettu.params.host) || '',
  initialParamHandled: false,
  revealedId: null,
  revealedSecret: null,
  revealing: false,
  saving: false,
  filling: false,
  pendingAction: null, // 'save' | 'delete' | 'reset'
  formError: '',
  draft: null,
}

let toastTimer = 0
let revealTimer = 0
let countdownTimer = 0
let confirmCallback = null

const t = () => (state.locale === 'zh-CN' ? COPY['zh-CN'] : COPY.en)

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag)
  for (const [key, val] of Object.entries(attrs)) {
    if (val === undefined || val === null || val === false) continue
    if (key === 'className') node.className = val
    else if (key === 'textContent') node.textContent = val
    else if (key.startsWith('on') && typeof val === 'function') node.addEventListener(key.slice(2).toLowerCase(), val)
    else if (key === 'value') node.value = val
    else if (key === 'checked') node.checked = val
    else if (key === 'disabled') node.disabled = val
    else node.setAttribute(key, String(val))
  }
  for (const child of children.flat()) {
    if (child === undefined || child === null || child === false) continue
    node.append(typeof child === 'string' ? document.createTextNode(child) : child)
  }
  return node
}

function svgIcon(kind, size = 18) {
  const NS = 'http://www.w3.org/2000/svg'
  const svg = document.createElementNS(NS, 'svg')
  svg.setAttribute('width', String(size))
  svg.setAttribute('height', String(size))
  svg.setAttribute('viewBox', '0 0 24 24')
  svg.setAttribute('fill', 'none')
  svg.setAttribute('stroke', 'currentColor')
  svg.setAttribute('stroke-width', '2')
  svg.setAttribute('stroke-linecap', 'round')
  svg.setAttribute('stroke-linejoin', 'round')
  svg.setAttribute('aria-hidden', 'true')
  const paths = {
    plus: ['M12 5v14', 'M5 12h14'],
    back: ['M15 18l-6-6 6-6'],
    chevron: ['M9 18l6-6-6-6'],
    search: ['M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16z', 'M21 21l-4.35-4.35'],
    lock: ['M7 11V7a5 5 0 0 1 10 0v4', 'M5 11h14a2 2 0 0 1 2 2v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-7a2 2 0 0 1 2-2z'],
    alert: ['M12 9v4', 'M12 17h.01', 'M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z'],
    eye: ['M1 12s4-7 11-7 11 7 11 7-4 7-11 7-11-7-11-7z', 'M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z'],
    eyeOff: ['M17.94 17.94A10.94 10.94 0 0 1 12 19c-7 0-11-7-11-7a21.77 21.77 0 0 1 5.06-5.94', 'M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 7 11 7a21.8 21.8 0 0 1-2.16 3.19', 'M1 1l22 22'],
    check: ['M20 6L9 17l-5-5'],
  }
  for (const d of paths[kind] || []) {
    const p = document.createElementNS(NS, 'path')
    p.setAttribute('d', d)
    svg.appendChild(p)
  }
  return svg
}

function showToast(message) {
  clearTimeout(toastTimer)
  toastEl.textContent = message
  toastEl.hidden = false
  toastTimer = setTimeout(() => {
    toastEl.hidden = true
  }, 2600)
}

function clearRevealed() {
  clearTimeout(revealTimer)
  state.revealedId = null
  state.revealedSecret = null
  state.revealing = false
}

function openConfirm({ title, desc, confirmLabel, onConfirm }) {
  dialogTitle.textContent = title
  dialogDesc.textContent = desc
  dialogCancel.textContent = t().cancel
  dialogConfirm.textContent = confirmLabel
  confirmCallback = onConfirm
  dialog.showModal()
}

dialogCancel.addEventListener('click', () => {
  confirmCallback = null
  dialog.close()
})

dialogConfirm.addEventListener('click', () => {
  const cb = confirmCallback
  confirmCallback = null
  dialog.close()
  if (cb) cb()
})

function formatSubtitle(cred) {
  const copy = t()
  const extra = Math.max(0, (cred.allowedHosts?.length || 1) - 1)
  const sep = state.locale === 'zh-CN' ? '，' : ', '
  if (cred.kind === 'api') {
    const base = copy.connectorLabel
    return extra > 0 ? `${base}${sep}${copy.moreServers(extra)}` : `${base}${sep}${cred.primaryHost}`
  }
  const base = cred.username ? cred.username : copy.loginLabel
  return extra > 0 ? `${base}${sep}${copy.moreServers(extra)}` : base
}

function formatAuthScheme(cred) {
  const copy = t()
  if (cred.authScheme === 'header') {
    const prefix = cred.headerPrefix ? ` (${cred.headerPrefix}…)` : ''
    return `${copy.authHeader}: ${cred.headerName}${prefix}`
  }
  if (cred.authScheme === 'basic') return copy.authBasic
  if (cred.authScheme === 'query') return `${copy.authQuery}: ?${cred.queryParam}=…`
  return copy.authBearer
}

function formatTime(ms) {
  if (!ms) return t().neverUsed
  const d = new Date(ms)
  const pad = (n) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`
}

function formatSessionSource(item) {
  const copy = t()
  if (item?.source === 'manual') return copy.manualSource
  if (!item?.sessionTitle && !item?.sessionId) return ''
  const title = item.sessionTitle || String(item.sessionId).slice(0, 8)
  const extra = [item.sessionProject, item.sessionAgent].filter(Boolean).join(' · ')
  return extra ? `${title} (${extra})` : title
}

function renderSessionTag(item, focusId) {
  const label = formatSessionSource(item)
  if (!label) return null
  const copy = t()
  const text = `${copy.fromSession}${label}`
  if (!focusId) {
    return el('div', { className: 'session-meta', textContent: text })
  }
  return el(
    'button',
    {
      type: 'button',
      className: 'session-link',
      title: copy.jumpSession,
      onClick: () => kettu.postMessage({ type: 'focus_session', id: focusId }),
    },
    el('span', { className: 'session-link-text', textContent: text }),
    el('span', { className: 'session-link-arrow', textContent: '↗' }),
  )
}

function formatRemaining(expiresAt) {
  const sec = Math.max(0, Math.ceil((expiresAt - Date.now()) / 1000))
  if (sec <= 0) return t().expired
  const m = Math.floor(sec / 60)
  const s = sec % 60
  return t().expiresIn(`${m}:${String(s).padStart(2, '0')}`)
}

function hostMatches(cred, host) {
  if (!host) return true
  const h = host.toLowerCase()
  return (cred.allowedHosts || []).some((pattern) =>
    pattern === h || (pattern.startsWith('*.') && h.endsWith(pattern.slice(1))),
  )
}

function cleanHostInput(raw) {
  return raw.trim().replace(/^https?:\/\//i, '').replace(/[/?#].*$/, '').replace(/:\d+$/, '').toLowerCase()
}

function startCreate(presetHost = '') {
  clearRevealed()
  const host = cleanHostInput(presetHost)
  state.formError = ''
  state.draft = {
    id: undefined,
    intakeId: undefined,
    intakeReason: '',
    kind: 'login',
    title: host || '',
    allowedHosts: host ? [host] : [],
    hostInput: '',
    username: '',
    secret: '',
    showSecret: false,
    policy: state.defaultPolicy || 'ask_first',
    authScheme: 'bearer',
    headerName: 'X-API-Key',
    headerPrefix: '',
    queryParam: 'api_key',
  }
  state.route = 'form'
  render()
}

function startFromIntake(req) {
  clearRevealed()
  state.formError = ''
  state.draft = {
    id: undefined,
    intakeId: req.id,
    intakeReason: req.reason || '',
    kind: req.kind === 'api' ? 'api' : 'login',
    title: req.title || '',
    allowedHosts: Array.isArray(req.allowedHosts) ? [...req.allowedHosts] : [],
    hostInput: '',
    username: req.username || '',
    secret: '',
    showSecret: false,
    policy: state.defaultPolicy || 'ask_first',
    authScheme: req.authScheme || 'bearer',
    headerName: req.headerName || 'X-API-Key',
    headerPrefix: req.headerPrefix || '',
    queryParam: req.queryParam || 'api_key',
  }
  state.route = 'form'
  render()
}

function startEdit(cred) {
  clearRevealed()
  state.formError = ''
  state.draft = {
    id: cred.id,
    kind: cred.kind,
    title: cred.title,
    allowedHosts: [...cred.allowedHosts],
    hostInput: '',
    username: cred.username || '',
    secret: '',
    showSecret: false,
    policy: cred.policy || 'ask_first',
    authScheme: cred.authScheme || 'bearer',
    headerName: cred.headerName || 'X-API-Key',
    headerPrefix: cred.headerPrefix || '',
    queryParam: cred.queryParam || 'api_key',
  }
  state.route = 'form'
  render()
}

function openDetail(id) {
  clearRevealed()
  state.selectedId = id
  state.route = 'detail'
  render()
}

function goList() {
  clearRevealed()
  state.route = 'list'
  state.formError = ''
  render()
}

function submitDraft() {
  const copy = t()
  const d = state.draft
  if (!d || state.saving) return

  const hosts = [...d.allowedHosts]
  const pendingHost = cleanHostInput(d.hostInput)
  if (pendingHost && !hosts.includes(pendingHost)) hosts.push(pendingHost)

  if (!d.title.trim()) {
    state.formError = copy.errMissingTitle
    render()
    return
  }
  if (hosts.length === 0) {
    state.formError = copy.errMissingHost
    render()
    return
  }
  if (!d.id && !d.secret) {
    state.formError = copy.errMissingSecret
    render()
    return
  }
  if (d.kind === 'api' && d.authScheme === 'header' && !/^[a-z0-9-]+$/i.test((d.headerName || '').trim())) {
    state.formError = copy.errMissingHeader
    render()
    return
  }
  if (d.kind === 'api' && d.authScheme === 'query' && !(d.queryParam || '').trim()) {
    state.formError = copy.errMissingQuery
    render()
    return
  }

  d.allowedHosts = hosts
  d.hostInput = ''
  state.formError = ''
  state.saving = true
  state.pendingAction = 'save'
  render()

  const payload = {
    type: 'save',
    ...(d.intakeId ? { intakeId: d.intakeId } : {}),
    credential: {
      ...(d.id ? { id: d.id } : {}),
      kind: d.kind,
      title: d.title.trim(),
      username: (d.username || '').trim(),
      allowedHosts: hosts,
      policy: d.policy,
      authScheme: d.kind === 'api' ? d.authScheme : 'bearer',
      headerName: d.kind === 'api' ? (d.headerName || '').trim() : '',
      headerPrefix: d.kind === 'api' ? (d.headerPrefix || '') : '',
      queryParam: d.kind === 'api' ? (d.queryParam || '').trim() : '',
    },
    ...(d.secret ? { secret: d.secret } : {}),
  }
  kettu.postMessage(payload)
}

function renderTopbar({ left, title, right }) {
  return el(
    'header',
    { className: 'topbar' },
    left || el('div', { className: 'topbar-spacer' }),
    el('h1', { className: 'topbar-title', textContent: title }),
    el('div', { className: 'topbar-right' }, right),
  )
}

function renderIntakeSection() {
  if (!state.intakeRequests.length) return null
  const copy = t()
  return el(
    'section',
    { className: 'pending-section', 'aria-label': copy.sectionIntake },
    el(
      'div',
      { className: 'section-label' },
      el('span', { textContent: copy.sectionIntake }),
      el('span', { textContent: String(state.intakeRequests.length) }),
    ),
    ...state.intakeRequests.map((req) =>
      el(
        'div',
        { className: 'intake-card' },
        el(
          'div',
          { className: 'pending-head' },
          el('span', { className: 'intake-badge' }, el('span', { className: 'intake-dot' }), copy.intakeTag),
          el('span', { className: 'pending-timer', 'data-expires': req.expiresAt, textContent: formatRemaining(req.expiresAt) }),
        ),
        el('div', { className: 'pending-title', textContent: req.title }),
        renderSessionTag(req, req.sessionTitle ? req.id : null),
        req.reason ? el('p', { className: 'intake-reason', textContent: req.reason }) : null,
        el(
          'div',
          { className: 'intake-hosts' },
          el('span', { className: 'pill', textContent: req.kind === 'login' ? copy.sectionLogin : copy.sectionApi }),
          ...(req.allowedHosts || []).map((h) => el('span', { className: 'chip', textContent: h })),
        ),
        el(
          'div',
          { className: 'pending-actions' },
          el('button', {
            type: 'button',
            className: 'btn btn-primary btn-sm',
            textContent: copy.intakeFillBtn,
            onClick: () => startFromIntake(req),
          }),
          el('button', {
            type: 'button',
            className: 'btn btn-danger-ghost btn-sm',
            textContent: copy.deny,
            onClick: () => {
              kettu.postMessage({ type: 'decline_intake', id: req.id })
              showToast(copy.toastIntakeDeclined)
            },
          }),
        ),
      ),
    ),
  )
}

function renderPendingSection() {
  if (!state.pending.length) return null
  const copy = t()
  return el(
    'section',
    { className: 'pending-section', 'aria-label': copy.sectionPending },
    el(
      'div',
      { className: 'section-label' },
      el('span', { textContent: copy.sectionPending }),
      el('span', { textContent: String(state.pending.length) }),
    ),
    ...state.pending.map((item) =>
      el(
        'div',
        { className: 'pending-card' },
        el(
          'div',
          { className: 'pending-head' },
          el('span', { className: 'pending-badge' }, el('span', { className: 'pulse-dot' }), copy.pendingTag),
          el('span', { className: 'pending-timer', 'data-expires': item.expiresAt, textContent: formatRemaining(item.expiresAt) }),
        ),
        el('div', { className: 'pending-title', textContent: item.title }),
        renderSessionTag(item, item.sessionTitle ? item.id : null),
        el(
          'div',
          { className: 'pending-meta' },
          el('span', { className: 'pill', textContent: item.action === 'login' ? copy.actionLogin : copy.actionHttp }),
          el('span', { className: 'mono', textContent: item.targetHost }),
        ),
        el(
          'div',
          { className: 'pending-actions' },
          el('button', {
            type: 'button',
            className: 'btn btn-primary btn-sm',
            textContent: copy.allowOnce,
            onClick: () => {
              kettu.postMessage({ type: 'approve', id: item.id, decision: 'allow' })
              showToast(copy.toastApproved)
            },
          }),
          el('button', {
            type: 'button',
            className: 'btn btn-secondary btn-sm',
            textContent: copy.allowAuto,
            onClick: () => {
              kettu.postMessage({ type: 'approve', id: item.id, decision: 'auto' })
              showToast(copy.toastApproved)
            },
          }),
          el('button', {
            type: 'button',
            className: 'btn btn-danger-ghost btn-sm',
            textContent: copy.deny,
            onClick: () => {
              kettu.postMessage({ type: 'approve', id: item.id, decision: 'deny' })
              showToast(copy.toastApproved)
            },
          }),
        ),
      ),
    ),
  )
}

function renderCredCard(cred) {
  const copy = t()
  const isAuto = cred.policy === 'auto'
  return el(
    'button',
    {
      type: 'button',
      className: 'cred-card',
      onClick: () => openDetail(cred.id),
    },
    el(
      'div',
      { className: 'cred-card-main' },
      el('div', { className: 'cred-title', textContent: cred.title }),
      el('div', { className: 'cred-sub', textContent: formatSubtitle(cred) }),
    ),
    el(
      'div',
      { className: 'cred-card-right' },
      el('span', {
        className: `pill ${isAuto ? 'pill-auto' : 'pill-ask'}`,
        textContent: isAuto ? copy.policyAuto : copy.policyAsk,
      }),
      el('span', { className: 'chevron' }, svgIcon('chevron', 16)),
    ),
  )
}

function renderList() {
  const copy = t()
  const addBtn =
    state.status === 'ready'
      ? el(
          'button',
          {
            type: 'button',
            className: 'icon-circle-btn',
            'aria-label': copy.add,
            title: copy.add,
            onClick: () => startCreate(state.hostContext),
          },
          svgIcon('plus', 19),
        )
      : null

  const nodes = [renderTopbar({ title: copy.title, right: addBtn })]

  if (!state.loaded) {
    nodes.push(el('div', { className: 'skeleton-card' }), el('div', { className: 'skeleton-card' }))
    return nodes
  }

  if (state.status === 'needs_setup') {
    nodes.push(
      el(
        'section',
        { className: 'state-card' },
        el('div', { className: 'state-icon' }, svgIcon('lock', 24)),
        el('h2', { className: 'state-title', textContent: copy.setupTitle }),
        el('p', { className: 'state-desc', textContent: copy.setupDesc }),
      ),
    )
    return nodes
  }

  if (state.status === 'key_mismatch') {
    nodes.push(
      el(
        'section',
        { className: 'state-card state-card-warn' },
        el('div', { className: 'state-icon state-icon-warn' }, svgIcon('alert', 24)),
        el('h2', { className: 'state-title', textContent: copy.mismatchTitle }),
        el('p', { className: 'state-desc', textContent: copy.mismatchDesc }),
        el(
          'div',
          { className: 'state-actions' },
          el('button', {
            type: 'button',
            className: 'btn btn-danger-ghost',
            textContent: copy.resetBtn,
            onClick: () =>
              openConfirm({
                title: copy.confirmResetTitle,
                desc: copy.confirmResetDesc,
                confirmLabel: copy.confirmResetBtn,
                onConfirm: () => {
                  state.pendingAction = 'reset'
                  kettu.postMessage({ type: 'reset', confirmed: true })
                  showToast(copy.toastReset)
                },
              }),
          }),
        ),
      ),
    )
    return nodes
  }

  const intakeBlock = renderIntakeSection()
  if (intakeBlock) nodes.push(intakeBlock)

  const pendingBlock = renderPendingSection()
  if (pendingBlock) nodes.push(pendingBlock)

  if (state.hostContext) {
    nodes.push(
      el(
        'div',
        { className: 'context-banner' },
        el(
          'div',
          { className: 'context-banner-info' },
          copy.browserContext,
          el('span', { className: 'context-host', textContent: state.hostContext }),
        ),
        el(
          'div',
          { className: 'context-banner-actions' },
          el('button', {
            type: 'button',
            className: 'btn btn-primary btn-sm',
            textContent: copy.addForHost,
            onClick: () => startCreate(state.hostContext),
          }),
          el('button', {
            type: 'button',
            className: 'btn btn-subtle btn-sm',
            textContent: copy.clearHostFilter,
            onClick: () => {
              state.hostContext = ''
              render()
            },
          }),
        ),
      ),
    )
  }

  if (state.credentials.length === 0) {
    nodes.push(
      el(
        'section',
        { className: 'state-card' },
        el('div', { className: 'state-icon' }, svgIcon('lock', 24)),
        el('h2', { className: 'state-title', textContent: copy.emptyTitle }),
        el('p', { className: 'state-desc', textContent: copy.emptyDesc }),
        el(
          'div',
          { className: 'state-actions' },
          el('button', {
            type: 'button',
            className: 'btn btn-primary',
            textContent: copy.emptyBtn,
            onClick: () => startCreate(state.hostContext),
          }),
        ),
      ),
    )
    return nodes
  }

  // Search & filter toolbar
  const searchInput = el('input', {
    type: 'search',
    className: 'search-input',
    value: state.search,
    placeholder: copy.searchPlaceholder,
    'aria-label': copy.searchPlaceholder,
    onInput: (e) => {
      state.search = e.target.value
      renderListResultsOnly()
    },
  })

  nodes.push(
    el(
      'div',
      { className: 'toolbar' },
      el('div', { className: 'search-wrap' }, el('span', { className: 'search-icon' }, svgIcon('search', 15)), searchInput),
      el(
        'div',
        { className: 'segmented', role: 'group' },
        ...[
          ['all', copy.filterAll],
          ['login', copy.filterLogin],
          ['api', copy.filterApi],
        ].map(([value, label]) =>
          el('button', {
            type: 'button',
            className: 'seg-btn',
            'aria-pressed': String(state.filterKind === value),
            textContent: label,
            onClick: () => {
              state.filterKind = value
              render()
            },
          }),
        ),
      ),
    ),
  )

  const resultsHost = el('div', { id: 'vault-results' })
  populateListResults(resultsHost)
  nodes.push(resultsHost)
  return nodes
}

function populateListResults(container) {
  const copy = t()
  const q = state.search.trim().toLowerCase()
  const filtered = state.credentials.filter((cred) => {
    if (state.filterKind !== 'all' && cred.kind !== state.filterKind) return false
    if (state.hostContext && !hostMatches(cred, state.hostContext)) return false
    if (!q) return true
    return [cred.title, cred.username || '', ...(cred.allowedHosts || [])].some((s) => s.toLowerCase().includes(q))
  })

  if (filtered.length === 0) {
    container.replaceChildren(
      el(
        'section',
        { className: 'state-card' },
        el('h2', { className: 'state-title', textContent: copy.filteredEmptyTitle }),
        el('p', { className: 'state-desc', textContent: copy.filteredEmptyDesc }),
      ),
    )
    return
  }

  const logins = filtered.filter((c) => c.kind === 'login')
  const apis = filtered.filter((c) => c.kind === 'api')
  const sections = []

  if (logins.length) {
    sections.push(
      el(
        'section',
        { className: 'group-section' },
        el('div', { className: 'section-label' }, el('span', { textContent: copy.sectionLogin }), el('span', { textContent: String(logins.length) })),
        el('div', { className: 'card-stack' }, ...logins.map(renderCredCard)),
      ),
    )
  }

  if (apis.length) {
    sections.push(
      el(
        'section',
        { className: 'group-section' },
        el('div', { className: 'section-label' }, el('span', { textContent: copy.sectionApi }), el('span', { textContent: String(apis.length) })),
        el('div', { className: 'card-stack' }, ...apis.map(renderCredCard)),
      ),
    )
  }

  container.replaceChildren(...sections)
}

function renderListResultsOnly() {
  const container = document.getElementById('vault-results')
  if (container) populateListResults(container)
  else render()
}

function renderDetail() {
  const copy = t()
  const cred = state.credentials.find((c) => c.id === state.selectedId)
  if (!cred) {
    goList()
    return []
  }

  const isRevealed = state.revealedId === cred.id && state.revealedSecret !== null
  const isAuto = cred.policy === 'auto'
  const logs = state.audit.filter((a) => a.credentialId === cred.id).slice(0, 12)

  const backBtn = el(
    'button',
    { type: 'button', className: 'icon-circle-btn', 'aria-label': copy.back, title: copy.back, onClick: goList },
    svgIcon('back', 18),
  )
  const editBtn = el('button', {
    type: 'button',
    className: 'btn btn-secondary btn-sm',
    textContent: copy.edit,
    onClick: () => startEdit(cred),
  })

  const infoRows = [
    el(
      'div',
      { className: 'detail-row' },
      el('span', { className: 'detail-label', textContent: copy.fieldKind }),
      el('span', { className: 'detail-value', textContent: cred.kind === 'login' ? copy.sectionLogin : copy.sectionApi }),
    ),
    el(
      'div',
      { className: 'detail-row' },
      el('span', { className: 'detail-label', textContent: copy.fieldHosts }),
      el('div', { className: 'chips' }, ...cred.allowedHosts.map((h) => el('span', { className: 'chip', textContent: h }))),
    ),
  ]

  if (cred.kind === 'login' || cred.authScheme === 'basic') {
    infoRows.push(
      el(
        'div',
        { className: 'detail-row' },
        el('span', { className: 'detail-label', textContent: copy.fieldUsername }),
        el('span', { className: 'detail-value mono', textContent: cred.username || '—' }),
      ),
    )
  }

  if (cred.kind === 'api') {
    infoRows.push(
      el(
        'div',
        { className: 'detail-row' },
        el('span', { className: 'detail-label', textContent: copy.fieldAuthScheme }),
        el('span', { className: 'detail-value mono', textContent: formatAuthScheme(cred) }),
      ),
    )
  }

  infoRows.push(
    el(
      'div',
      { className: 'detail-row' },
      el('span', { className: 'detail-label', textContent: cred.kind === 'login' ? copy.fieldPassword : copy.fieldSecret }),
      el(
        'div',
        { className: 'secret-row-right' },
        el('span', { className: 'secret-value', textContent: isRevealed ? state.revealedSecret : '••••••••••••' }),
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn-subtle btn-sm',
            disabled: state.revealing,
            onClick: () => {
              if (isRevealed) {
                clearRevealed()
                render()
              } else {
                state.revealing = true
                render()
                kettu.postMessage({ type: 'reveal', id: cred.id })
              }
            },
          },
          svgIcon(isRevealed ? 'eyeOff' : 'eye', 14),
          state.revealing ? copy.revealing : isRevealed ? copy.hide : copy.reveal,
        ),
      ),
    ),
    el(
      'div',
      { className: 'detail-row' },
      el('span', { className: 'detail-label', textContent: copy.fieldPolicy }),
      el('span', {
        className: `pill ${isAuto ? 'pill-auto' : 'pill-ask'}`,
        textContent: isAuto ? copy.policyAuto : copy.policyAsk,
      }),
    ),
    el(
      'div',
      { className: 'detail-row' },
      el('span', { className: 'detail-label', textContent: copy.fieldLastUsed }),
      el('span', { className: 'detail-value', textContent: formatTime(cred.lastUsedAt) }),
    ),
  )

  const actionButtons = []
  if (cred.kind === 'login') {
    actionButtons.push(
      el('button', {
        type: 'button',
        className: 'btn btn-primary',
        disabled: state.filling,
        textContent: state.filling ? copy.filling : copy.fillCurrentPage,
        onClick: () => {
          state.filling = true
          render()
          kettu.postMessage({ type: 'fill', id: cred.id })
        },
      }),
    )
  }
  actionButtons.push(
    el('button', {
      type: 'button',
      className: 'btn btn-danger-ghost',
      textContent: copy.delete,
      onClick: () =>
        openConfirm({
          title: copy.confirmDeleteTitle,
          desc: copy.confirmDeleteDesc(cred.title),
          confirmLabel: copy.confirmDeleteBtn,
          onConfirm: () => {
            state.pendingAction = 'delete'
            kettu.postMessage({ type: 'delete', id: cred.id })
          },
        }),
    }),
  )

  const auditSection = el(
    'section',
    { className: 'group-section' },
    el('div', { className: 'section-label' }, el('span', { textContent: copy.auditTitle }), el('span', { textContent: String(logs.length) })),
    el(
      'div',
      { className: 'inset-card' },
      logs.length === 0
        ? el('div', { className: 'detail-row' }, el('span', { className: 'detail-label', textContent: copy.auditEmpty }))
        : logs.map((entry) => {
            const failed = entry.result === 'failed'
            const label = entry.result === 'ok' ? copy.auditOk : failed ? copy.auditFailed : `HTTP ${entry.result}`
            return el(
              'div',
              { className: 'audit-item' },
              el(
                'div',
                { className: 'audit-main' },
                el('span', { className: 'audit-host', textContent: `${entry.action === 'login' ? copy.actionLogin : copy.actionHttp} · ${entry.targetHost}` }),
                renderSessionTag(entry, entry.sessionId || null),
                el('span', { className: 'audit-time', textContent: formatTime(entry.time) }),
              ),
              el('span', { className: `pill ${failed ? 'pill-danger' : 'pill-auto'}`, textContent: label }),
            )
          }),
    ),
  )

  return [
    renderTopbar({ left: backBtn, title: cred.title, right: editBtn }),
    el('div', { className: 'inset-card' }, ...infoRows),
    el('div', { className: 'action-bar' }, ...actionButtons),
    auditSection,
  ]
}

function renderForm() {
  const copy = t()
  const d = state.draft
  if (!d) {
    goList()
    return []
  }

  const isEdit = Boolean(d.id)
  const backBtn = el(
    'button',
    {
      type: 'button',
      className: 'icon-circle-btn',
      'aria-label': copy.back,
      title: copy.back,
      onClick: () => (isEdit ? openDetail(d.id) : goList()),
    },
    svgIcon('back', 18),
  )
  const saveBtn = el('button', {
    type: 'button',
    className: 'btn btn-primary btn-sm',
    disabled: state.saving,
    textContent: state.saving ? copy.saving : copy.save,
    onClick: submitDraft,
  })

  const addHost = () => {
    const cleaned = cleanHostInput(d.hostInput)
    if (!cleaned) return
    if (!d.allowedHosts.includes(cleaned)) d.allowedHosts.push(cleaned)
    d.hostInput = ''
    render()
  }

  const form = el(
    'form',
    {
      className: 'form-stack',
      onSubmit: (e) => {
        e.preventDefault()
        submitDraft()
      },
    },
    d.intakeId
      ? el(
          'div',
          { className: 'intake-notice' },
          el('strong', { textContent: copy.intakeNoticeTitle }),
          d.intakeReason ? el('span', { textContent: `${copy.intakeReasonLabel}${d.intakeReason}` }) : null,
          el('span', { textContent: copy.intakeNoticeDesc }),
        )
      : null,
    state.formError ? el('div', { className: 'form-error', role: 'alert', textContent: state.formError }) : null,
    el(
      'div',
      { className: 'form-card' },
      el(
        'div',
        { className: 'field' },
        el('label', { className: 'field-label', textContent: copy.fieldKind }),
        el(
          'div',
          { className: 'segmented', role: 'group' },
          ...[
            ['login', copy.sectionLogin],
            ['api', copy.sectionApi],
          ].map(([kind, label]) =>
            el('button', {
              type: 'button',
              className: 'seg-btn',
              disabled: isEdit,
              'aria-pressed': String(d.kind === kind),
              textContent: label,
              onClick: () => {
                if (isEdit) return
                d.kind = kind
                render()
              },
            }),
          ),
        ),
      ),
      el(
        'div',
        { className: 'field' },
        el('label', { className: 'field-label', for: 'f-title', textContent: copy.fieldTitle }),
        el('input', {
          id: 'f-title',
          type: 'text',
          className: 'input',
          maxlength: '120',
          value: d.title,
          placeholder: copy.fieldTitlePlaceholder,
          onInput: (e) => { d.title = e.target.value },
        }),
      ),
      el(
        'div',
        { className: 'field' },
        el('label', { className: 'field-label', for: 'f-host', textContent: copy.fieldHosts }),
        el(
          'div',
          { className: 'inline-add' },
          el('input', {
            id: 'f-host',
            type: 'text',
            className: 'input mono',
            value: d.hostInput,
            placeholder: copy.fieldHostsPlaceholder,
            onInput: (e) => { d.hostInput = e.target.value },
            onKeydown: (e) => {
              if (e.key === 'Enter') {
                e.preventDefault()
                addHost()
              }
            },
          }),
          el('button', { type: 'button', className: 'btn btn-secondary', textContent: copy.addHostBtn, onClick: addHost }),
        ),
        el('span', { className: 'field-hint', textContent: copy.fieldHostsHint }),
        d.allowedHosts.length
          ? el(
              'div',
              { className: 'chips chips-left' },
              ...d.allowedHosts.map((host) =>
                el(
                  'span',
                  { className: 'chip' },
                  host,
                  el('button', {
                    type: 'button',
                    className: 'chip-remove',
                    'aria-label': `Remove ${host}`,
                    textContent: '×',
                    onClick: () => {
                      d.allowedHosts = d.allowedHosts.filter((h) => h !== host)
                      render()
                    },
                  }),
                ),
              ),
            )
          : null,
      ),
    ),
    el(
      'div',
      { className: 'form-card' },
      d.kind === 'api'
        ? el(
            'div',
            { className: 'field' },
            el('label', { className: 'field-label', for: 'f-scheme', textContent: copy.fieldAuthScheme }),
            el(
              'select',
              {
                id: 'f-scheme',
                className: 'select',
                value: d.authScheme,
                onChange: (e) => {
                  d.authScheme = e.target.value
                  render()
                },
              },
              ...[
                ['bearer', copy.authBearer],
                ['header', copy.authHeader],
                ['basic', copy.authBasic],
                ['query', copy.authQuery],
              ].map(([value, label]) => el('option', { value, textContent: label, selected: d.authScheme === value ? 'selected' : null })),
            ),
          )
        : null,
      d.kind === 'api' && d.authScheme === 'header'
        ? [
            el(
              'div',
              { className: 'field' },
              el('label', { className: 'field-label', for: 'f-header-name', textContent: copy.fieldHeaderName }),
              el('input', {
                id: 'f-header-name',
                type: 'text',
                className: 'input mono',
                value: d.headerName,
                placeholder: 'X-API-Key',
                onInput: (e) => { d.headerName = e.target.value },
              }),
            ),
            el(
              'div',
              { className: 'field' },
              el('label', { className: 'field-label', for: 'f-header-prefix', textContent: copy.fieldHeaderPrefix }),
              el('input', {
                id: 'f-header-prefix',
                type: 'text',
                className: 'input mono',
                value: d.headerPrefix,
                placeholder: 'Token ',
                onInput: (e) => { d.headerPrefix = e.target.value },
              }),
            ),
          ]
        : null,
      d.kind === 'api' && d.authScheme === 'query'
        ? el(
            'div',
            { className: 'field' },
            el('label', { className: 'field-label', for: 'f-query-param', textContent: copy.fieldQueryParam }),
            el('input', {
              id: 'f-query-param',
              type: 'text',
              className: 'input mono',
              value: d.queryParam,
              placeholder: 'api_key',
              onInput: (e) => { d.queryParam = e.target.value },
            }),
          )
        : null,
      d.kind === 'login' || d.authScheme === 'basic'
        ? el(
            'div',
            { className: 'field' },
            el('label', { className: 'field-label', for: 'f-user', textContent: copy.fieldUsername }),
            el('input', {
              id: 'f-user',
              type: 'text',
              className: 'input',
              value: d.username,
              placeholder: copy.fieldUsernamePlaceholder,
              onInput: (e) => { d.username = e.target.value },
            }),
          )
        : null,
      el(
        'div',
        { className: 'field' },
        el('label', { className: 'field-label', for: 'f-secret', textContent: d.kind === 'login' ? copy.fieldPassword : copy.fieldSecret }),
        el(
          'div',
          { className: 'secret-input-wrap' },
          el('input', {
            id: 'f-secret',
            type: d.showSecret ? 'text' : 'password',
            className: 'input mono',
            autocomplete: 'off',
            value: d.secret,
            placeholder: isEdit ? copy.fieldSecretPlaceholderEdit : copy.fieldSecretPlaceholderNew,
            onInput: (e) => { d.secret = e.target.value },
          }),
          el(
            'button',
            {
              type: 'button',
              className: 'btn btn-subtle',
              'aria-label': d.showSecret ? copy.hide : copy.reveal,
              onClick: () => {
                d.showSecret = !d.showSecret
                render()
              },
            },
            svgIcon(d.showSecret ? 'eyeOff' : 'eye', 16),
          ),
        ),
      ),
    ),
    el(
      'div',
      { className: 'form-card' },
      el('span', { className: 'field-label', textContent: copy.fieldPolicy }),
      el(
        'div',
        { className: 'policy-grid' },
        ...[
          ['ask_first', copy.policyAsk, copy.policyAskDesc],
          ['auto', copy.policyAuto, copy.policyAutoDesc],
        ].map(([value, title, desc]) => {
          const selected = d.policy === value
          return el(
            'button',
            {
              type: 'button',
              className: 'policy-option',
              'aria-pressed': String(selected),
              onClick: () => {
                d.policy = value
                render()
              },
            },
            el(
              'div',
              { className: 'policy-option-head' },
              el('span', { className: 'policy-option-title', textContent: title }),
              el('span', { className: 'policy-radio', 'aria-hidden': 'true' }, selected ? svgIcon('check', 12) : null),
            ),
            el('span', { className: 'policy-option-desc', textContent: desc }),
          )
        }),
      ),
    ),
  )

  return [
    renderTopbar({ left: backBtn, title: isEdit ? copy.editTitle : d.intakeId ? copy.intakeFormTitle : copy.addTitle, right: saveBtn }),
    form,
  ]
}

function updateCountdowns() {
  for (const node of document.querySelectorAll('.pending-timer[data-expires]')) {
    const exp = Number(node.getAttribute('data-expires'))
    node.textContent = formatRemaining(exp)
  }
}

function render() {
  document.documentElement.lang = state.locale
  const nodes =
    state.route === 'detail'
      ? renderDetail()
      : state.route === 'form'
        ? renderForm()
        : renderList()
  app.replaceChildren(...nodes)

  clearInterval(countdownTimer)
  if (state.route === 'list' && (state.pending.length > 0 || state.intakeRequests.length > 0)) {
    countdownTimer = setInterval(updateCountdowns, 1000)
  }
}

kettu.onMessage((msg) => {
  if (!msg || typeof msg !== 'object') return
  const copy = t()

  if (msg.type === 'state') {
    state.loaded = true
    state.status = msg.status
    state.credentials = Array.isArray(msg.credentials) ? msg.credentials : []
    state.pending = Array.isArray(msg.pending) ? msg.pending : []
    state.intakeRequests = Array.isArray(msg.intakeRequests) ? msg.intakeRequests : []
    state.audit = Array.isArray(msg.audit) ? msg.audit : []
    state.defaultPolicy = msg.defaultPolicy || 'ask_first'

    if (state.status !== 'ready') {
      state.route = 'list'
      clearRevealed()
    } else if (!state.initialParamHandled) {
      state.initialParamHandled = true
      const intakeId = kettu.params && kettu.params.intake
      const intakeReq = intakeId && state.intakeRequests.find((r) => r.id === intakeId)
      const targetId = kettu.params && kettu.params.id
      if (intakeReq) {
        startFromIntake(intakeReq)
        return
      }
      if (targetId && state.credentials.some((c) => c.id === targetId)) {
        state.selectedId = targetId
        state.route = 'detail'
      }
    }
    render()
    return
  }

  if (msg.type === 'secret') {
    state.revealing = false
    if (state.route === 'detail' && state.selectedId === msg.id) {
      state.revealedId = msg.id
      state.revealedSecret = msg.secret
      clearTimeout(revealTimer)
      revealTimer = setTimeout(() => {
        clearRevealed()
        render()
      }, 30000)
      render()
    }
    return
  }

  if (msg.type === 'saved') {
    state.saving = false
    const action = state.pendingAction
    state.pendingAction = null
    if (action === 'delete') {
      showToast(copy.toastDeleted)
      goList()
    } else if (action === 'save') {
      showToast(copy.toastSaved)
      goList()
    }
    return
  }

  if (msg.type === 'filled') {
    state.filling = false
    render()
    if (msg.status === 'ok') showToast(copy.toastFilledOk)
    else if (msg.status === 'host_denied') showToast(copy.toastFilledDenied)
    else showToast(copy.toastFilledFailed)
    return
  }

  if (msg.type === 'error') {
    state.saving = false
    state.revealing = false
    state.filling = false
    state.pendingAction = null
    if (state.route === 'form') {
      state.formError = msg.message || copy.errGeneric
    } else {
      showToast(msg.message || copy.errGeneric)
    }
    render()
  }
})

kettu.onLocale((locale) => {
  state.locale = locale || 'zh-CN'
  render()
})

kettu.onTheme((theme) => {
  if (theme && theme.mode) {
    document.documentElement.dataset.theme = theme.mode
  }
})

if (kettu.theme && kettu.theme.mode) {
  document.documentElement.dataset.theme = kettu.theme.mode
}

render()
kettu.postMessage({ type: 'init' })
