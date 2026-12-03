import test from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'

const registrations = []
globalThis.window = { __ModuleLoader__: { load(module) { registrations.push(module) } } }
await import('../client.js?secure-prompt-test')

function createReact() {
  const states = []
  let cursor = 0
  return {
    createElement(type, props, ...children) { return { type, props: props ?? {}, children } },
    useState(initial) {
      const index = cursor++
      if (!(index in states)) states[index] = typeof initial === 'function' ? initial() : initial
      return [states[index], (next) => { states[index] = typeof next === 'function' ? next(states[index]) : next }]
    },
    useEffect() {},
    reset(clear = false) { cursor = 0; if (clear) states.length = 0 },
    seed(values) { states.splice(0, states.length, ...values); cursor = 0 },
  }
}
function walk(node, visit) {
  if (Array.isArray(node)) { for (const child of node) walk(child, visit); return }
  if (node === null || typeof node !== 'object') return
  visit(node)
  walk(node.children, visit)
}
function collect(tree) {
  const nodes = []
  walk(tree, (node) => nodes.push(node))
  return nodes
}

function setupPlugin() {
  assert.equal(registrations.length, 1)
  const { id, factory } = registrations[0]
  assert.equal(id, '@local/dsh-sudo-approval')
  const react = createReact()
  const plugin = factory((name) => { assert.equal(name, 'react'); return react })
  assert.deepEqual(plugin.inject, ['slots', 'locale'])
  const slots = []
  const localeCalls = []
  const ctx = {
    slots: {
      inject(_name, setup) { return setup() },
      register(options, component) { slots.push({ options, component }); return () => {} },
    },
    locale: {
      bind(namespace) { assert.equal(namespace, 'sudo.settings'); return (key) => key },
      register(namespace, dictionaries) { localeCalls.push({ namespace, dictionaries }); return () => {} },
    },
    effect(setup) { return setup() },
  }
  const injected = plugin.apply(ctx)
  return { slots, localeCalls, react, injected }
}

test('Client registers the password confirmation and reject card plus a Plugin Manager row settings page', async () => {
  const { slots, localeCalls, react, injected } = setupPlugin()
  assert.equal(slots.length, 2)
  const toolSlot = slots.find(({ options }) => options.name === 'tool.call.toolview')
  assert.deepEqual(toolSlot.options, { name: 'tool.call.toolview', key: 'sudo_execute' })
  react.reset(true)
  const tree = toolSlot.component({ phase: 'start', callId: 'call-1', block: { argsRaw: '{"command":["id","-un"],"description":"Show the current identity."}' } })
  const nodes = collect(tree)
  assert.ok(nodes.some((node) => node.type === 'pre' && node.children[0] === 'id -un'))
  assert.ok(!nodes.some((node) => node.type === 'input' && node.props.type === 'password'))

  react.reset(true)
  react.seed(['password', '', '', false, {
    enabled: true, status: 'approved', risk: 'medium', decision: 'allow',
    reason: 'The command makes a bounded system change.', provider: 'test-provider', model: 'reviewer',
  }])
  const passwordView = collect(toolSlot.component({ phase: 'start', callId: 'call-1', block: { argsRaw: '{"command":["id","-un"],"description":"Show the current identity."}' } }))
  assert.ok(passwordView.some((node) => node.type === 'p' && node.children[1] === 'Show the current identity.'))
  assert.ok(passwordView.some((node) => node.type === 'p' && node.props.role === 'status' && String(node.children[0]).includes('LLM 风险评审：中风险。')))
  const reject = passwordView.find((node) => node.type === 'button' && node.children[0] === '拒绝执行')
  assert.ok(reject)
  assert.equal(reject.props.type, 'button')
  assert.equal(reject.props.disabled, false)
  const originalFetch = window.fetch
  const requests = []
  window.fetch = async (url, options) => { requests.push({ url, options }); return { ok: true } }
  try {
    await reject.props.onClick()
    assert.equal(requests[0].options.method, 'DELETE')
    assert.equal(requests[0].options.credentials, 'same-origin')
    assert.equal(requests[0].options.body, undefined)
  } finally {
    window.fetch = originalFetch
  }

  const settingsSlot = slots.find(({ options }) => options.name === 'plugins.row.config')
  assert.deepEqual(settingsSlot.options, {
    name: 'plugins.row.config',
    key: '@local/dsh-sudo-approval#dsh-sudo-approval',
    locale: 'sudo.settings',
  })
  assert.equal(settingsSlot.component({ view: 'summary', t: injected.t }), 'summary')
  assert.equal(localeCalls.length, 1)
  assert.deepEqual(Object.keys(localeCalls[0].dictionaries.en), Object.keys(localeCalls[0].dictionaries.zh))
  assert.equal(localeCalls[0].dictionaries.zh.saved, '设置已保存。')
  assert.equal(localeCalls[0].dictionaries.en.saved, 'Settings saved.')
})

test('Plugin settings save output caps and the LLM risk review switch with its revision', async () => {
  const { slots, react, injected } = setupPlugin()
  const settings = slots.find(({ options }) => options.name === 'plugins.row.config').component
  const writes = []
  const form = {
    state: {
      status: 'ready',
      value: { maxInlineOutputBytes: 65536, maxOutputFileBytes: 20971520, llmRiskReviewEnabled: true },
      revision: 12,
      writable: true,
      mode: 'host',
    },
    async mutate(ops, revision) { writes.push({ ops, revision }); return true },
  }

  react.reset(true)
  let nodes = collect(settings({ view: 'page', form, t: injected.t }))
  assert.equal(nodes.find((node) => node.props.id === 'sudo-inline-output-bytes').props.value, '64')
  assert.equal(nodes.find((node) => node.props.id === 'sudo-output-file-bytes').props.value, '20480')
  assert.equal(nodes.find((node) => node.props.id === 'sudo-password-wait-ms').props.value, '180')
  nodes.find((node) => node.type === 'input' && node.props.id === 'sudo-inline-output-bytes')
    .props.onChange({ target: { value: '128' } })
  nodes.find((node) => node.type === 'input' && node.props.id === 'sudo-output-file-bytes')
    .props.onChange({ target: { value: '51200' } })
  const riskSwitch = nodes.find((node) => node.props.id === 'sudo-llm-risk-review')
  assert.equal(riskSwitch.props.role, 'switch')
  assert.equal(riskSwitch.props['aria-checked'], true)
  await riskSwitch.props.onClick()
  nodes.find((node) => node.props.id === 'sudo-password-wait-ms').props.onChange({ target: { value: '0' } })

  react.reset()
  nodes = collect(settings({ view: 'page', form, t: injected.t }))
  const save = nodes.find((node) => node.type === 'button' && node.children[0] === 'save')
  assert.equal(save.props.disabled, false)
  await save.props.onClick()
  assert.deepEqual(writes, [{
    revision: 12,
    ops: [{ op: 'set', path: ['llmRiskReviewEnabled'], value: false }],
  }, {
    revision: 12,
    ops: [
      { op: 'set', path: ['maxInlineOutputBytes'], value: 131072 },
      { op: 'set', path: ['maxOutputFileBytes'], value: 52428800 },
      { op: 'set', path: ['passwordWaitMs'], value: 0 },
    ],
  }])
})

test('fractional display units preserve existing byte and millisecond settings', async () => {
  const { slots, react, injected } = setupPlugin()
  const settings = slots.find(({ options }) => options.name === 'plugins.row.config').component
  const writes = []
  const form = { state: { status: 'ready', value: { maxInlineOutputBytes: 65537, maxOutputFileBytes: 20971521, passwordWaitMs: 1001 }, revision: 3, writable: true }, async mutate(ops) { writes.push(ops); return true } }
  react.reset(true)
  const nodes = collect(settings({ view: 'page', form, t: injected.t }))
  assert.equal(nodes.find((node) => node.props.id === 'sudo-inline-output-bytes').props.value, '64.0009765625')
  assert.equal(nodes.find((node) => node.props.id === 'sudo-password-wait-ms').props.value, '1.001')
  await nodes.find((node) => node.type === 'button' && node.children[0] === 'save').props.onClick()
  assert.deepEqual(writes[0], [
    { op: 'set', path: ['maxInlineOutputBytes'], value: 65537 },
    { op: 'set', path: ['maxOutputFileBytes'], value: 20971521 },
    { op: 'set', path: ['passwordWaitMs'], value: 1001 },
  ])
})

test('fractional seconds are converted to milliseconds and invalid precision is rejected', async () => {
  const { slots, react, injected } = setupPlugin()
  const settings = slots.find(({ options }) => options.name === 'plugins.row.config').component
  const writes = []
  const form = { state: { status: 'ready', value: {}, revision: 1, writable: true }, async mutate(ops) { writes.push(ops); return true } }
  react.reset(true)
  let nodes = collect(settings({ view: 'page', form, t: injected.t }))
  nodes.find((node) => node.props.id === 'sudo-password-wait-ms').props.onChange({ target: { value: '1.5' } })
  react.reset()
  nodes = collect(settings({ view: 'page', form, t: injected.t }))
  await nodes.find((node) => node.type === 'button' && node.children[0] === 'save').props.onClick()
  assert.equal(writes[0].find((op) => op.path[0] === 'passwordWaitMs').value, 1500)
  nodes.find((node) => node.props.id === 'sudo-password-wait-ms').props.onChange({ target: { value: '0.0005' } })
  react.reset()
  nodes = collect(settings({ view: 'page', form, t: injected.t }))
  assert.equal(nodes.find((node) => node.type === 'button' && node.children[0] === 'save').props.disabled, true)
})

test('risk switch rolls back when immediate save fails', async () => {
  const { slots, react, injected } = setupPlugin()
  const settings = slots.find(({ options }) => options.name === 'plugins.row.config').component
  const form = { state: { status: 'ready', value: { llmRiskReviewEnabled: true }, revision: 1, writable: true }, async mutate() { return false } }
  react.reset(true)
  let nodes = collect(settings({ view: 'page', form, t: injected.t }))
  await nodes.find((node) => node.props.id === 'sudo-llm-risk-review').props.onClick()
  react.reset()
  nodes = collect(settings({ view: 'page', form, t: injected.t }))
  assert.equal(nodes.find((node) => node.props.id === 'sudo-llm-risk-review').props['aria-checked'], true)
  assert.ok(nodes.some((node) => node.props.role === 'alert' && node.children[0] === 'saveFailed'))
})

test('Plugin settings reject an attachment cap smaller than the inline cap', async () => {
  const { slots, react, injected } = setupPlugin()
  const settings = slots.find(({ options }) => options.name === 'plugins.row.config').component
  let writes = 0
  const form = {
    state: {
      status: 'ready',
      value: { maxInlineOutputBytes: 65536, maxOutputFileBytes: 20971520, llmRiskReviewEnabled: true },
      revision: 1,
      writable: true,
      mode: 'host',
    },
    async mutate() { writes++; return true },
  }

  react.reset(true)
  let nodes = collect(settings({ view: 'page', form, t: injected.t }))
  nodes.find((node) => node.type === 'input' && node.props.id === 'sudo-output-file-bytes')
    .props.onChange({ target: { value: '32' } })
  react.reset()
  nodes = collect(settings({ view: 'page', form, t: injected.t }))
  const save = nodes.find((node) => node.type === 'button' && node.children[0] === 'save')
  assert.equal(save.props.disabled, true)
  assert.ok(nodes.some((node) => node.props.role === 'alert'))
  await save.props.onClick()
  assert.equal(writes, 0)
})

test('password stays out of configuration, question APIs, and session prompt text', async () => {
  const source = await readFile(new URL('../client.js', import.meta.url), 'utf8')
  assert.doesNotMatch(source, /sudoPasswordCiphertext|FIXED_AES_KEY_HEX|userQuestions|ask_user_question/)
  assert.match(source, /application\/octet-stream/)
  assert.match(source, /credentials: 'same-origin'/)
  assert.match(source, /type: 'password'/)
  assert.doesNotMatch(source, /即使系统存在 sudo 缓存，本插件仍会要求每条命令单独输入/)
})

test('Client manifest includes plugin settings dependencies and the matching row id', async () => {
  const manifest = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'))
  const patch = await readFile(new URL('../cordis.patch.yml', import.meta.url), 'utf8')
  assert.equal(manifest.dsh.client.platform, 'web')
  for (const hook of ['prepare', 'preinstall', 'install', 'postinstall']) {
    assert.equal(manifest.scripts?.[hook], undefined, `${hook} must not block Git installs`)
  }
  for (const dependency of [
    '@deepseek-ai/dsh-client-locale',
    '@deepseek-ai/dsh-client-ui-settings',
    '@deepseek-ai/dsh-client-ui-plugin-manager',
    '@deepseek-ai/dsh-api-remotes',
  ]) assert.ok(manifest.dsh.client.inject.includes(dependency), `${dependency} must load before the settings page`)
  assert.match(patch, /id: dsh-sudo-approval/)
})
