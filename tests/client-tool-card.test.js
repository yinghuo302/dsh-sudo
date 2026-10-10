import test from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'

const registrations = []
globalThis.window = { __ModuleLoader__: { load(module) { registrations.push(module) } } }
await import('../client.js?secure-prompt-test')

function createReact() {
  return {
    createElement(type, props, ...children) { return { type, props: props ?? {}, children } },
    useState(initial) { return [initial, () => {}] },
    useEffect() {},
  }
}
function walk(node, visit) {
  if (Array.isArray(node)) { for (const child of node) walk(child, visit); return }
  if (node === null || typeof node !== 'object') return
  visit(node)
  walk(node.children, visit)
}

test('Client registers a tool-call view with no config-backed password form', async () => {
  assert.equal(registrations.length, 1)
  const { id, factory } = registrations[0]
  assert.equal(id, '@local/dsh-sudo-approval')
  const plugin = factory((name) => { assert.equal(name, 'react'); return createReact() })
  assert.deepEqual(plugin.inject, ['slots'])
  const slots = []
  const ctx = {
    slots: {
      inject(name, setup) { assert.equal(name, 'tool.call.toolview'); return setup() },
      register(options, component) { slots.push({ options, component }); return () => {} },
    },
    effect(setup) { return setup() },
  }
  plugin.apply(ctx)
  assert.equal(slots.length, 1)
  assert.deepEqual(slots[0].options, { name: 'tool.call.toolview', key: 'sudo_execute' })
  const tree = slots[0].component({ phase: 'start', callId: 'call-1', block: { argsRaw: '{"command":["id","-un"]}' } })
  const nodes = []
  walk(tree, (node) => nodes.push(node))
  assert.ok(nodes.some((node) => node.type === 'pre' && node.children[0] === 'id -un'))
  assert.ok(!nodes.some((node) => node.type === 'input' && node.props.type === 'password'))
})

test('password stays out of configuration, question APIs, and session prompt text', async () => {
  const source = await readFile(new URL('../client.js', import.meta.url), 'utf8')
  assert.doesNotMatch(source, /sudoPasswordCiphertext|FIXED_AES_KEY_HEX|userQuestions|ask_user_question/)
  assert.match(source, /application\/octet-stream/)
  assert.match(source, /credentials: 'same-origin'/)
  assert.match(source, /type: 'password'/)
})
