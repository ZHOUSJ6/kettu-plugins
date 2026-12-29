const root = document.getElementById('root')

const COPY = {
  'zh-CN': {
    loading: '正在加载安全凭证卡片…',
    safeBadge: '本地加密 · AI 不可见',
    intakeLoginTitle: '录入登录信息',
    intakeApiTitle: '录入 API 密钥',
    approvalTitle: '请求使用凭证',
    opLogin: '填充登录信息',
    opHttp: '发送 HTTP 请求',
    fromSession: '来自：',
    name: '名称',
    hosts: '允许的域名',
    username: '账号 / 用户名',
    password: '密码',
    apiKey: 'API 密钥 / Token',
    authScheme: '鉴权方式',
    headerName: '请求头名称',
    headerPrefix: '前缀（可选）',
    queryParam: '查询参数名',
    askFirst: '每次询问',
    autoAllow: '自动允许',
    save: '加密保存',
    saving: '保存中…',
    decline: '拒绝',
    allowOnce: '允许本次',
    allowAuto: '允许并自动',
    deny: '拒绝',
    openVault: '打开凭证库',
    showSecret: '显示输入',
    hideSecret: '隐藏输入',
    authBearer: 'Bearer Token',
    authHeader: '自定义请求头',
    authBasic: 'HTTP Basic',
    authQuery: '查询参数',
    fulfilledTitle: '凭证已加密保存',
    fulfilledHint: '明文未进入对话记录，可以直接回复「继续」。',
    fulfilledAutoHint: '明文未进入对话记录，已自动通知会话继续执行。',
    approvedTitle: '已批准本次使用',
    approvedHint: '可以直接回复「继续」执行操作。',
    approvedAutoHint: '已自动通知会话继续执行操作。',
    declinedTitle: '已拒绝录入请求',
    declinedAutoHint: '已通知会话停止需要该凭证的操作。',
    expiredTitle: '该请求已处理或已过期',
    needsSetupTitle: '请先设置主密钥',
    needsSetupHint: '在安全凭证存储库插件设置中配置主密钥后即可录入。',
    mismatchTitle: '主密钥不匹配',
    mismatchHint: '请在插件设置中恢复原主密钥，或打开凭证库重置。',
    invalidTitle: '无法识别该凭证请求',
    errRequired: '请填写名称、允许的域名和密码/密钥',
  },
  en: {
    loading: 'Loading credential card…',
    safeBadge: 'Encrypted locally · Hidden from AI',
    intakeLoginTitle: 'Save Login Credential',
    intakeApiTitle: 'Save API Key',
    approvalTitle: 'Approval Required',
    opLogin: 'Fill browser login',
    opHttp: 'Send HTTP request',
    fromSession: 'From: ',
    name: 'Name',
    hosts: 'Allowed hosts',
    username: 'Username',
    password: 'Password',
    apiKey: 'API key / Token',
    authScheme: 'Auth scheme',
    headerName: 'Header name',
    headerPrefix: 'Prefix (optional)',
    queryParam: 'Query param',
    askFirst: 'Ask first',
    autoAllow: 'Auto allow',
    save: 'Encrypt & Save',
    saving: 'Saving…',
    decline: 'Decline',
    allowOnce: 'Allow once',
    allowAuto: 'Always allow',
    deny: 'Deny',
    openVault: 'Open Vault',
    showSecret: 'Show secret',
    hideSecret: 'Hide secret',
    authBearer: 'Bearer Token',
    authHeader: 'Custom header',
    authBasic: 'HTTP Basic',
    authQuery: 'Query param',
    fulfilledTitle: 'Credential encrypted and saved',
    fulfilledHint: 'Secret stayed out of chat. Tell the agent to continue.',
    fulfilledAutoHint: 'Secret stayed out of chat. Resuming the session automatically.',
    approvedTitle: 'Approved for this request',
    approvedHint: 'Tell the agent to continue.',
    approvedAutoHint: 'Resuming the session automatically.',
    declinedTitle: 'Credential request declined',
    declinedAutoHint: 'Notified the session that this request was declined.',
    expiredTitle: 'Request handled or expired',
    needsSetupTitle: 'Set your master key first',
    needsSetupHint: 'Configure a master key in Credential Vault plugin settings.',
    mismatchTitle: 'Master key mismatch',
    mismatchHint: 'Restore the original master key in settings or open Vault to reset.',
    invalidTitle: 'Credential request not recognized',
    errRequired: 'Enter a name, allowed hosts, and password or API key',
  },
}

const ui = {
  locale: (typeof kettu !== 'undefined' && kettu.locale) || 'zh-CN',
  card: null,
  busy: false,
  error: '',
  showSecret: false,
  draftKey: '',
  draft: null,
}

const t = () => (ui.locale === 'zh-CN' ? COPY['zh-CN'] : COPY.en)

function formatSessionSource(item) {
  if (!item?.sessionTitle) return ''
  const extra = [item.sessionProject, item.sessionAgent].filter(Boolean).join(' · ')
  return extra ? `${item.sessionTitle} (${extra})` : item.sessionTitle
}

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag)
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue
    if (k === 'className') node.className = v
    else if (k === 'textContent') node.textContent = v
    else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2).toLowerCase(), v)
    else if (k === 'value') node.value = v
    else if (k === 'disabled') node.disabled = v
    else node.setAttribute(k, String(v))
  }
  for (const child of children.flat()) {
    if (child === undefined || child === null || child === false) continue
    node.append(typeof child === 'string' ? document.createTextNode(child) : child)
  }
  return node
}

function icon(kind, size = 14) {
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
  const map = {
    lock: ['M7 11V7a5 5 0 0 1 10 0v4', 'M5 11h14a2 2 0 0 1 2 2v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-7a2 2 0 0 1 2-2z'],
    check: ['M20 6L9 17l-5-5'],
    alert: ['M12 9v4', 'M12 17h.01', 'M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z'],
    eye: ['M1 12s4-7 11-7 11 7 11 7-4 7-11 7-11-7-11-7z', 'M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z'],
    eyeOff: ['M17.94 17.94A10.94 10.94 0 0 1 12 19c-7 0-11-7-11-7a21.77 21.77 0 0 1 5.06-5.94', 'M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 7 11 7a21.8 21.8 0 0 1-2.16 3.19', 'M1 1l22 22'],
  }
  for (const d of map[kind] || []) {
    const p = document.createElementNS(NS, 'path')
    p.setAttribute('d', d)
    svg.appendChild(p)
  }
  return svg
}

function renderStatus(tone, iconKind, title, hint, showVaultBtn = false) {
  const c = t()
  return el(
    'section',
    { className: `card card--status card--${tone}` },
    el(
      'div',
      { className: 'status-copy' },
      el('span', { className: `badge-icon badge-icon--${tone}` }, icon(iconKind, 14)),
      el(
        'div',
        { className: 'head-titles' },
        el('p', { className: 'status-text', textContent: title }),
        hint ? el('p', { className: 'status-hint', textContent: hint }) : null,
      ),
    ),
    showVaultBtn
      ? el('button', {
          type: 'button',
          className: 'btn',
          textContent: c.openVault,
          onClick: () => kettu.postMessage({ type: 'open_vault' }),
        })
      : null,
  )
}

function renderIntake(card) {
  const c = t()
  const r = card.request
  if (ui.draftKey !== r.id || !ui.draft) {
    ui.draftKey = r.id
    ui.showSecret = false
    ui.draft = {
      title: r.title || '',
      allowedHosts: (r.allowedHosts || []).join(', '),
      username: r.username || '',
      secret: '',
      authScheme: r.authScheme || 'bearer',
      headerName: r.headerName || '',
      headerPrefix: r.headerPrefix || '',
      queryParam: r.queryParam || '',
      policy: card.defaultPolicy || 'ask_first',
    }
  }
  const d = ui.draft

  const submit = (event) => {
    event.preventDefault()
    if (ui.busy) return
    const hosts = d.allowedHosts.split(/[,\s]+/).map((s) => s.trim()).filter(Boolean)
    if (!d.title.trim() || !hosts.length || !d.secret) {
      ui.error = c.errRequired
      render()
      return
    }
    ui.busy = true
    ui.error = ''
    render()
    kettu.postMessage({
      type: 'save_intake',
      credential: {
        kind: r.kind,
        title: d.title.trim(),
        allowedHosts: hosts,
        username: d.username.trim(),
        policy: d.policy,
        authScheme: r.kind === 'api' ? d.authScheme : 'bearer',
        headerName: d.headerName.trim(),
        headerPrefix: d.headerPrefix,
        queryParam: d.queryParam.trim(),
      },
      secret: d.secret,
    })
  }

  const secretInput = el('input', {
    id: 'cv-secret',
    type: ui.showSecret ? 'text' : 'password',
    value: d.secret,
    autocomplete: 'off',
    placeholder: r.kind === 'login' ? c.password : c.apiKey,
    onInput: (e) => { d.secret = e.target.value },
  })

  const secretField = el(
    'div',
    { className: 'field' },
    el('label', { for: 'cv-secret', textContent: r.kind === 'login' ? c.password : c.apiKey }),
    el(
      'div',
      { className: 'input-wrap' },
      secretInput,
      el(
        'button',
        {
          type: 'button',
          className: 'eye-btn',
          'aria-label': ui.showSecret ? c.hideSecret : c.showSecret,
          onClick: () => {
            ui.showSecret = !ui.showSecret
            render()
          },
        },
        icon(ui.showSecret ? 'eyeOff' : 'eye', 14),
      ),
    ),
  )

  const extraRow =
    r.kind === 'api' && d.authScheme === 'header'
      ? el(
          'div',
          { className: 'grid-2' },
          el(
            'div',
            { className: 'field' },
            el('label', { for: 'cv-hname', textContent: c.headerName }),
            el('input', {
              id: 'cv-hname',
              className: 'mono',
              value: d.headerName,
              placeholder: 'X-API-Key',
              onInput: (e) => { d.headerName = e.target.value },
            }),
          ),
          el(
            'div',
            { className: 'field' },
            el('label', { for: 'cv-hprefix', textContent: c.headerPrefix }),
            el('input', {
              id: 'cv-hprefix',
              className: 'mono',
              value: d.headerPrefix,
              placeholder: 'Bearer ',
              onInput: (e) => { d.headerPrefix = e.target.value },
            }),
          ),
        )
      : r.kind === 'api' && d.authScheme === 'query'
        ? el(
            'div',
            { className: 'field' },
            el('label', { for: 'cv-qparam', textContent: c.queryParam }),
            el('input', {
              id: 'cv-qparam',
              className: 'mono',
              value: d.queryParam,
              placeholder: 'api_key',
              onInput: (e) => { d.queryParam = e.target.value },
            }),
          )
        : r.kind === 'api' && d.authScheme === 'basic'
          ? el(
              'div',
              { className: 'field' },
              el('label', { for: 'cv-user', textContent: c.username }),
              el('input', {
                id: 'cv-user',
                value: d.username,
                onInput: (e) => { d.username = e.target.value },
              }),
            )
          : null

  const secondRow =
    r.kind === 'login'
      ? el(
          'div',
          { className: 'grid-2' },
          el(
            'div',
            { className: 'field' },
            el('label', { for: 'cv-user', textContent: c.username }),
            el('input', {
              id: 'cv-user',
              value: d.username,
              placeholder: c.username,
              onInput: (e) => { d.username = e.target.value },
            }),
          ),
          secretField,
        )
      : el(
          'div',
          { className: 'grid-2' },
          secretField,
          el(
            'div',
            { className: 'field' },
            el('label', { for: 'cv-scheme', textContent: c.authScheme }),
            el(
              'select',
              {
                id: 'cv-scheme',
                value: d.authScheme,
                onChange: (e) => {
                  d.authScheme = e.target.value
                  render()
                },
              },
              el('option', { value: 'bearer', textContent: c.authBearer }),
              el('option', { value: 'header', textContent: c.authHeader }),
              el('option', { value: 'basic', textContent: c.authBasic }),
              el('option', { value: 'query', textContent: c.authQuery }),
            ),
          ),
        )

  const sessionSrc = formatSessionSource(r)
  const subText = [sessionSrc ? `${c.fromSession}${sessionSrc}` : '', r.reason || ''].filter(Boolean).join(' · ')
  return el(
    'form',
    { className: 'card card--intake', onSubmit: submit },
    el(
      'div',
      { className: 'card-head' },
      el(
        'div',
        { className: 'card-head-left' },
        el('span', { className: 'badge-icon' }, icon('lock', 14)),
        el(
          'div',
          { className: 'head-titles' },
          el('p', {
            className: 'head-title',
            textContent: `${r.kind === 'login' ? c.intakeLoginTitle : c.intakeApiTitle} · ${r.title}`,
          }),
          subText ? el('p', { className: 'head-sub', textContent: subText }) : null,
        ),
      ),
      el('div', { className: 'head-pills' }, el('span', { className: 'pill pill--safe', textContent: c.safeBadge })),
    ),
    el(
      'div',
      { className: 'card-body' },
      el(
        'div',
        { className: 'grid-2' },
        el(
          'div',
          { className: 'field' },
          el('label', { for: 'cv-title', textContent: c.name }),
          el('input', {
            id: 'cv-title',
            maxlength: '120',
            value: d.title,
            onInput: (e) => { d.title = e.target.value },
          }),
        ),
        el(
          'div',
          { className: 'field' },
          el('label', { for: 'cv-hosts', textContent: c.hosts }),
          el('input', {
            id: 'cv-hosts',
            className: 'mono',
            value: d.allowedHosts,
            placeholder: 'bots.qq.com, *.example.com',
            onInput: (e) => { d.allowedHosts = e.target.value },
          }),
        ),
      ),
      secondRow,
      extraRow,
      ui.error ? el('div', { className: 'error-bar', textContent: ui.error }) : null,
      el(
        'div',
        { className: 'card-foot' },
        el(
          'div',
          { className: 'seg', role: 'group' },
          el('button', {
            type: 'button',
            className: `seg-btn${d.policy === 'ask_first' ? ' is-active' : ''}`,
            textContent: c.askFirst,
            onClick: () => { d.policy = 'ask_first'; render() },
          }),
          el('button', {
            type: 'button',
            className: `seg-btn${d.policy === 'auto' ? ' is-active' : ''}`,
            textContent: c.autoAllow,
            onClick: () => { d.policy = 'auto'; render() },
          }),
        ),
        el(
          'div',
          { className: 'actions' },
          el('button', {
            type: 'button',
            className: 'btn btn--ghost',
            disabled: ui.busy,
            textContent: c.decline,
            onClick: () => {
              ui.busy = true
              ui.error = ''
              render()
              kettu.postMessage({ type: 'decline_intake' })
            },
          }),
          el(
            'button',
            { type: 'submit', className: 'btn btn--primary', disabled: ui.busy },
            icon('lock', 13),
            ui.busy ? c.saving : c.save,
          ),
        ),
      ),
    ),
  )
}

function renderApproval(card) {
  const c = t()
  const a = card.approval
  const op = a.action === 'login' ? c.opLogin : c.opHttp
  const send = (decision) => {
    if (ui.busy) return
    ui.busy = true
    ui.error = ''
    render()
    kettu.postMessage({ type: 'approve', decision })
  }
  const sessionSrc = formatSessionSource(a)
  const subText = sessionSrc ? `${op} · ${c.fromSession}${sessionSrc}` : op
  return el(
    'section',
    { className: 'card card--approval' },
    el(
      'div',
      { className: 'card-head' },
      el(
        'div',
        { className: 'card-head-left' },
        el('span', { className: 'badge-icon badge-icon--warning' }, icon('alert', 14)),
        el(
          'div',
          { className: 'head-titles' },
          el('p', { className: 'head-title', textContent: `${c.approvalTitle} · ${a.title}` }),
          el('p', { className: 'head-sub', textContent: subText }),
        ),
      ),
      el('div', { className: 'head-pills' }, el('span', { className: 'pill pill--host', textContent: a.targetHost })),
    ),
    el(
      'div',
      { className: 'card-body' },
      ui.error ? el('div', { className: 'error-bar', textContent: ui.error }) : null,
      el(
        'div',
        { className: 'card-foot' },
        el('span', { className: 'pill pill--safe', textContent: c.safeBadge }),
        el(
          'div',
          { className: 'actions' },
          el('button', { type: 'button', className: 'btn btn--danger', disabled: ui.busy, textContent: c.deny, onClick: () => send('deny') }),
          el('button', { type: 'button', className: 'btn', disabled: ui.busy, textContent: c.allowAuto, onClick: () => send('auto') }),
          el('button', { type: 'button', className: 'btn btn--primary', disabled: ui.busy, textContent: c.allowOnce, onClick: () => send('allow') }),
        ),
      ),
    ),
  )
}

function render() {
  const c = t()
  const card = ui.card
  let node
  if (!card) {
    node = renderStatus('neutral', 'lock', c.loading, '')
  } else if (card.state === 'needs_setup') {
    node = renderStatus('warning', 'alert', c.needsSetupTitle, c.needsSetupHint)
  } else if (card.state === 'key_mismatch') {
    node = renderStatus('danger', 'alert', c.mismatchTitle, c.mismatchHint, true)
  } else if (card.state === 'intake_pending') {
    node = renderIntake(card)
  } else if (card.state === 'approval_pending') {
    node = renderApproval(card)
  } else if (card.state === 'fulfilled') {
    node = renderStatus('success', 'check', c.fulfilledTitle, card.autoContinue ? c.fulfilledAutoHint : c.fulfilledHint)
  } else if (card.state === 'approved') {
    node = renderStatus('success', 'check', c.approvedTitle, card.autoContinue ? c.approvedAutoHint : c.approvedHint)
  } else if (card.state === 'declined') {
    node = renderStatus('neutral', 'lock', c.declinedTitle, card.autoContinue ? c.declinedAutoHint : '')
  } else if (card.state === 'expired') {
    node = renderStatus('warning', 'alert', c.expiredTitle, '', true)
  } else {
    node = renderStatus('warning', 'alert', c.invalidTitle, '', true)
  }
  root.replaceChildren(node)
}

if (typeof kettu !== 'undefined') {
  if (kettu.theme?.mode) document.documentElement.dataset.theme = kettu.theme.mode
  kettu.onTheme?.((theme) => {
    if (theme?.mode) document.documentElement.dataset.theme = theme.mode
  })
  kettu.onLocale?.((locale) => {
    ui.locale = locale || 'zh-CN'
    render()
  })
  kettu.onMessage((msg) => {
    if (!msg || typeof msg !== 'object') return
    if (msg.type === 'ping_refresh') {
      const s = ui.card?.state
      if (!s || s === 'intake_pending' || s === 'approval_pending' || s === 'needs_setup' || s === 'key_mismatch') {
        kettu.postMessage({ type: 'init' })
      }
      return
    }
    if (msg.type === 'error') {
      ui.busy = false
      ui.error = msg.message || t().errRequired
      render()
      return
    }
    if (msg.type === 'card_state') {
      const prevState = ui.card?.state
      const prevId = ui.card?.request?.id || ui.card?.approval?.id
      const nextId = msg.card?.request?.id || msg.card?.approval?.id
      ui.busy = false
      // Avoid resetting the form DOM while the user is actively typing in the same intake request
      if (prevState === 'intake_pending' && msg.card?.state === 'intake_pending' && prevId === nextId) {
        ui.card = msg.card
        return
      }
      if (msg.card?.state !== 'intake_pending') {
        ui.draft = null
        ui.draftKey = ''
      }
      ui.error = ''
      ui.card = msg.card
      render()
    }
  })
  render()
  kettu.postMessage({ type: 'init' })
}
