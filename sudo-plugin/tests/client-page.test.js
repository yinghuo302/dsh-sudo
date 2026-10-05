import test from 'node:test'
import assert from 'node:assert/strict'
import { decryptSudoPassword, FIXED_AES_KEY_HEX } from '../lib/sudo-fixed-crypto.js'

const registrations = []
globalThis.window = { __ModuleLoader__: { load(module) { registrations.push(module) } } }
await import('../client.js?test')

const hookValues = []
let hookIndex = 0
function createReact() {
  return {
    createElement(type, props, ...children) { return { type, props: props ?? {}, children } },
    useState(initial) {
      const index = hookIndex++
      if (!(index in hookValues)) hookValues[index] = initial
      return [hookValues[index], (value) => { hookValues[index] = value }]
    },
  }
}
function render(Component, props) {
  hookIndex = 0
  return Component(props)
}
function walk(node, visit) {
  if (Array.isArray(node)) { for (const child of node) walk(child, visit); return }
  if (node === null || typeof node !== 'object') return
  visit(node)
  walk(node.children, visit)
}

 test('row configuration encrypts and writes only the ciphertext field', async () => {
  assert.equal(registrations.length, 1)
  const { id, factory } = registrations[0]
  assert.equal(id, '@local/dsh-sudo-approval')
  const plugin = factory((name) => { assert.equal(name, 'react'); return createReact() })
  assert.deepEqual(plugin.inject, ['slots', 'locale'])
  const slots = []
  const mutations = []
  const form = {
    state: { writable: true, revision: 42, value: {} },
    async mutate(ops, revision) { mutations.push({ ops, revision }); return true },
  }
  const ctx = {
    locale: { bind: () => (key) => key, register: () => () => {} },
    slots: {
      inject(name, setup) { assert.equal(name, 'plugins.row.config'); return setup() },
      register(options, component) { slots.push({ options, component }); return () => {} },
    },
    effect(setup) { return setup() },
  }
  plugin.apply(ctx)
  assert.equal(slots.length, 1)
  assert.equal(slots[0].options.key, '@local/dsh-sudo-approval#dsh-sudo-approval')

  const pageProps = { view: 'page', t: (key) => key, form }
  let tree = render(slots[0].component, pageProps)
  const settingsButtons = []
  walk(tree, (node) => { if (node.type === 'button') settingsButtons.push(node) })
  assert.equal(settingsButtons[0].children[0], 'saveSettings')
  await settingsButtons[0].props.onClick()
  assert.deepEqual(mutations[0].ops.map((op) => op.path[0]), ['sudoPath', 'cwd', 'timeoutMs'])
  assert.equal(mutations[0].ops[0].value, 'sudo')
  assert.equal(mutations[0].ops[1].op, 'unset')
  assert.equal(mutations[0].ops[2].value, 120000)

  tree = render(slots[0].component, pageProps)
  const nodes = []
  walk(tree, (node) => nodes.push(node))
  const passwordInput = nodes.find((node) => node.type === 'input' && node.props.type === 'password')
  passwordInput.props.onChange({ target: { value: 'typed-test-password' } })
  tree = render(slots[0].component, pageProps)
  const buttons = []
  walk(tree, (node) => { if (node.type === 'button') buttons.push(node) })
  await buttons[1].props.onClick()

  assert.equal(mutations.length, 2)
  assert.equal(mutations[1].revision, 42)
  const operation = mutations[1].ops[0]
  assert.equal(operation.op, 'set')
  assert.deepEqual(operation.path, ['sudoPasswordCiphertext'])
  assert.equal(typeof operation.value, 'string')
  assert.notEqual(operation.value, 'typed-test-password')
  assert.equal(decryptSudoPassword(operation.value), 'typed-test-password')
  assert.equal(operation.value.includes(FIXED_AES_KEY_HEX), false)
})
