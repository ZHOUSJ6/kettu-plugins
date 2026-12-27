import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import path from 'node:path'
import { test } from 'node:test'
import { loadPlugin } from '../test-support/harness.mjs'

const ROOT = path.resolve(import.meta.dirname, '..')
const PLUGINS = readdirSync(ROOT, { withFileTypes: true })
  .filter((entry) => entry.isDirectory() && !entry.name.startsWith('.') && existsSync(path.join(ROOT, entry.name, 'plugin.json')))
  .map((entry) => entry.name)
  .sort()

/** 中文字符按双倍宽度计，匹配 Marketplace 单行列表展示宽度限制。 */
const widthOf = (text) => [...text].reduce((width, sign) => width + (sign.codePointAt(0) > 0x2e80 ? 2 : 1), 0)

const LISTENERS = {
  mentions: 'mention.search',
  links: 'link.card',
  channels: 'channel.notice',
  botChannels: 'botChannel.start',
  views: 'view.data',
  actions: 'action.run',
}

/** 从官方 types/index.d.ts 读取 Kettu 内置图标白名单。 */
const ICONS = new Set(
  readFileSync(path.join(ROOT, 'types', 'index.d.ts'), 'utf8')
    .match(/export type ViewIcon =([^/]+)/)[1]
    .match(/(?<=')[a-z-]+(?=')/g),
)

const read = (name) => JSON.parse(readFileSync(path.join(ROOT, name, 'plugin.json'), 'utf8'))
const entryOf = (name) => read(name).extensions['sh.kettu']

const permissions = new Set(
  JSON.parse(readFileSync(path.join(ROOT, 'test-support/plugin-api/capabilities.json'), 'utf8'))
    .permissions.map(({ permission }) => permission),
)
function validPermission(value) {
  if (!value.startsWith('network:') || value === 'network:*') return permissions.has(value)
  const match = /^network:(\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.exec(value)
  return match && permissions.has(match[1] ? 'network:*.<domain>' : 'network:<domain>')
}
const SETTING_TYPES = new Set(['boolean', 'string', 'text', 'number', 'select', 'secret', 'url'])
const REQUIRED_SETTING_TYPES = new Set(['string', 'secret', 'url'])
const ALLOWED_CATEGORIES = new Set(['bots', 'development', 'notifications', 'desktop-ui', 'productivity', 'automation'])

test('repository infrastructure is ready and README lists every plugin', () => {
  for (const required of [
    'types/index.d.ts',
    'types/files.d.ts',
    'test-support/harness.mjs',
    'test-support/load.mjs',
    'test-support/links.mjs',
    'test-support/plugin-api/testing.mjs',
  ]) {
    assert.ok(existsSync(path.join(ROOT, required)), `missing ${required}`)
  }
  assert.ok(ICONS.size > 0, 'ViewIcon definitions loaded')

  const readme = readFileSync(path.join(ROOT, 'README.md'), 'utf8')
  for (const name of PLUGINS) {
    assert.ok(readme.includes(`(${name}/README.md)`), `README.md should link (${name}/README.md)`)
  }
})

for (const name of PLUGINS) {
  test(`${name}: the manifest is the format Kettu reads`, () => {
    const manifest = read(name)
    const entry = manifest.extensions['sh.kettu']
    assert.equal(manifest.$schema, 'https://agent-plugins.org/schemas/1.0.0/plugin.schema.json')
    assert.equal(manifest.name, name)
    assert.match(manifest.version, /^\d+\.\d+\.\d+$/)
    assert.ok(manifest.description.length > 0)
    assert.ok(
      Array.isArray(manifest.keywords) &&
        manifest.keywords.length > 0 &&
        manifest.keywords.every((word) => typeof word === 'string' && word.trim().length > 0),
      `${name} keywords`,
    )
    assert.deepEqual([entry.format, entry.api], [1, 1])
    assert.ok(typeof entry.script === 'string' && entry.script.startsWith('./sh.kettu/'), `${name} script path`)
    if (entry.kettu !== undefined) {
      assert.match(entry.kettu, /^>=\d+\.\d+\.\d+\s*\|\|\s*0\.0\.0$/, `${name} kettu version range`)
    }
    assert.ok(ALLOWED_CATEGORIES.has(entry.category), `${name} category ${entry.category}`)
    assert.ok(entry.permissions.every(validPermission), entry.permissions.join())
    assert.equal(new Set(entry.permissions).size, entry.permissions.length, `${name} duplicate permissions`)

    const wildcards = entry.permissions
      .filter((p) => p.startsWith('network:*.'))
      .map((p) => p.slice('network:*.'.length))
    for (const p of entry.permissions) {
      if (!p.startsWith('network:') || p.startsWith('network:*.') || p === 'network:*') continue
      const host = p.slice('network:'.length)
      assert.ok(
        !wildcards.some((base) => host.endsWith(`.${base}`)),
        `${name}: redundant network permission ${p} already covered by wildcard`,
      )
    }

    for (const text of [entry.title, entry.description]) assert.deepEqual(Object.keys(text).sort(), ['en', 'zh-CN'])
    for (const text of Object.values(entry.description)) assert.ok(widthOf(text) <= 60, `${name}: ${text}`)

    for (const group of ['views', 'actions', 'slots', 'mentions', 'channels', 'botChannels']) {
      for (const item of entry[group] ?? []) {
        assert.deepEqual(Object.keys(item.title).sort(), ['en', 'zh-CN'], `${group} ${item.id}`)
        if (item.description) assert.deepEqual(Object.keys(item.description).sort(), ['en', 'zh-CN'])
      }
    }

    const settings = (entry.settings ?? []).filter((s) => s.type !== 'section')
    const keys = settings.map((s) => s.key)
    assert.equal(new Set(keys).size, keys.length)
    assert.ok(keys.every((key) => /^[a-z][a-zA-Z0-9_]{0,63}$/.test(key)))
    for (const section of (entry.settings ?? []).filter((s) => s.type === 'section')) {
      assert.equal(section.key, undefined, `${name} section key`)
      assert.deepEqual(Object.keys(section.title).sort(), ['en', 'zh-CN'], `${name} section title`)
    }
    for (const setting of settings) {
      assert.ok(SETTING_TYPES.has(setting.type), `setting ${setting.key} type ${setting.type}`)
      const settingTexts = [
        setting.title,
        ...(setting.description ? [setting.description] : []),
        ...(setting.options ?? []).map((option) => option.title),
      ]
      for (const text of settingTexts) {
        assert.deepEqual(Object.keys(text).sort(), ['en', 'zh-CN'], `${name} setting ${setting.key} locales`)
        for (const value of Object.values(text)) {
          assert.ok(typeof value === 'string' && value.trim().length > 0 && value.length <= 2000)
        }
      }
      if (setting.required !== undefined) {
        assert.equal(typeof setting.required, 'boolean', `setting ${setting.key} required`)
        if (setting.required) {
          assert.ok(REQUIRED_SETTING_TYPES.has(setting.type), `setting ${setting.key} cannot be required`)
        }
      }
    }

    for (const view of entry.views ?? []) {
      if (view.kind === 'custom') {
        assert.ok(statSync(path.join(ROOT, name, view.entry)).isFile(), view.entry)
        assert.ok(entry.views.some((v) => v.id === view.fallback && v.kind !== 'custom'), view.fallback)
      }
      if (view.pane !== undefined) assert.equal(typeof view.pane, 'boolean', `view ${view.id} pane`)
      if (view.page !== undefined) assert.equal(typeof view.page, 'boolean', `view ${view.id} page`)
      assert.ok(!(view.pane && view.page), `view ${view.id} cannot be both pane and page`)
    }
    for (const group of ['views', 'actions', 'mentions', 'links']) {
      for (const item of entry[group] ?? []) {
        if (item.icon !== undefined) assert.ok(ICONS.has(item.icon), `${group} ${item.id}: icon ${item.icon}`)
      }
    }
  })

  test(`${name}: the script is checked, small and listens to what the manifest declares`, () => {
    const entry = entryOf(name)
    const file = path.join(ROOT, name, entry.script)
    const source = readFileSync(file, 'utf8')
    assert.ok(source.startsWith('// @ts-check\n'))
    assert.ok(statSync(file).size <= 256 * 1024)
    assert.ok(!/Settings\s*[›>]\s*Plugins/i.test(source), `${name} script still references Settings > Plugins`)
    const plugin = loadPlugin(name)
    for (const [group, event] of Object.entries(LISTENERS)) {
      if ((entry[group] ?? []).length > 0) {
        assert.match(source, new RegExp(`kettu\\.on\\('${event.replace('.', '\\.')}'`), `${group} need ${event}`)
      }
    }
    for (const tool of entry.tools ?? []) {
      assert.equal(typeof plugin.exports[tool.name], 'function', `tool ${tool.name}`)
      assert.match(tool.name, /^[a-z][a-z0-9_]{0,23}$/)
      assert.ok(tool.description.length <= 1000)
      for (const argument of tool.inputSchema.required ?? []) assert.ok(argument in tool.inputSchema.properties)
    }
    if ((entry.tools ?? []).length > 0) assert.ok(entry.permissions.includes('tools'))
    if ((entry.mentions ?? []).length > 0) assert.ok(entry.permissions.includes('prompt.attach'))
    if ((entry.botChannels ?? []).length > 0) {
      assert.ok(entry.permissions.includes('bots.bridge'))
      for (const ev of ['botChannel.stop', 'botChannel.reply', 'botChannel.test']) {
        assert.match(source, new RegExp(`kettu\\.on\\('${ev.replace('.', '\\.')}'`), `botChannels need ${ev}`)
      }
    }
    assert.deepEqual(Object.keys(plugin.exports).sort(), (entry.tools ?? []).map((tool) => tool.name).sort())
  })

  test(`${name}: icon (when present) is a full-bleed square RGB PNG`, () => {
    const file = path.join(ROOT, name, 'assets', 'icon.png')
    if (!existsSync(file)) return
    const data = readFileSync(file)
    assert.deepEqual([...data.subarray(0, 8)], [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])
    assert.equal(data.toString('latin1', 12, 16), 'IHDR')
    const [width, height] = [data.readUInt32BE(16), data.readUInt32BE(20)]
    const colorType = data[25]
    assert.ok(width === height && width >= 256 && width <= 1024, `${width} x ${height}`)
    assert.equal(colorType, 2, `icon must be opaque RGB PNG (color type 2), got ${colorType}`)
    assert.ok(statSync(file).size <= 512 * 1024)
  })

  test(`${name}: the READMEs are plain text for the listing`, () => {
    const files = readdirSync(path.join(ROOT, name)).filter((file) => /^README(\.[\w-]+)?\.md$/.test(file))
    assert.ok(files.includes('README.md'))
    for (const file of files) {
      const text = readFileSync(path.join(ROOT, name, file), 'utf8')
      assert.ok(text.length > 0 && text.length <= 4000, `${file} has ${text.length} characters`)
      assert.ok(!/^#{1,6} /m.test(text) && !text.includes('```') && !/\*\*|\]\(/.test(text), file)
      assert.ok(!text.includes('Settings > Plugins'), 'README should point to the plugin page in the Marketplace')
    }
  })
}
