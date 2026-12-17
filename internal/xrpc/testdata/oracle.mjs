// Records how the reference's xrpc-server answers requests, for
// TestAgainstReference. It serves the reference PDS's own lexicons with
// handlers that echo the checked input, sends each case and writes the answers
// to vectors.json.gz. The cases are derived from the lexicons, so a new method
// is covered by running this again:
//
//   node oracle.mjs <built atproto checkout> > vectors.json.gz
import { createRequire } from 'node:module'
import http from 'node:http'
import fs from 'node:fs'
import path from 'node:path'
import zlib from 'node:zlib'
import { pathToFileURL } from 'node:url'

const ref = path.resolve(process.argv[2])
const load = (p) => import(pathToFileURL(path.join(ref, p)).href)
const { createServer } = await load('packages/xrpc-server/dist/index.js')
const lex = await load('packages/pds/dist/lexicons.js')
const require = createRequire(path.join(ref, 'packages/pds/package.json'))
const express = require('express')

const docs = new Map()
const walk = (dir) => {
  for (const f of fs.readdirSync(dir)) {
    const p = path.join(dir, f)
    if (fs.statSync(p).isDirectory()) walk(p)
    else if (f.endsWith('.json')) {
      const doc = JSON.parse(fs.readFileSync(p, 'utf8'))
      docs.set(doc.id, doc)
    }
  }
}
walk(path.join(ref, 'packages/pds/lexicons'))

// Every query and procedure of these the reference has a schema for.
const wanted = (id) => id.startsWith('com.atproto.') ||
  ['app.bsky.actor.putPreferences', 'app.bsky.actor.getPreferences', 'app.bsky.feed.getFeed',
    'app.bsky.notification.registerPush', 'app.bsky.notification.unregisterPush'].includes(id)
const at = (id) => id.split('.').reduce((o, k) => o?.[k], lex)

const server = createServer([], {
  validateResponse: false,
  payload: { jsonLimit: 150 * 1024, textLimit: 100 * 1024, blobLimit: 1 << 20 },
})
const bytes = (_, v) => v
const methods = []
for (const [id, doc] of docs) {
  const main = doc.defs.main
  if (!wanted(id) || !['query', 'procedure'].includes(main?.type)) continue
  const ns = at(id)
  if (!ns?.main) continue
  methods.push([id, main])
  server.add(ns, {
    handler: ({ params, input }) => ({
      encoding: 'application/json',
      body: main.input?.schema ? { params, input: input.body } : { params },
    }),
  })
}
const app = express()
app.use(server.router)
const listener = app.listen(0, '127.0.0.1')
await new Promise((r) => listener.once('listening', r))

const send = (c) => new Promise((resolve, reject) => {
  const req = http.request({
    host: '127.0.0.1', port: listener.address().port, method: c.method, path: c.path, agent,
    headers: c.headers,
  }, (res) => {
    const chunks = []
    res.on('data', (d) => chunks.push(d))
    res.on('end', () => resolve([res.statusCode, Buffer.concat(chunks).toString()]))
  })
  req.on('error', reject)
  if (c.body64 !== undefined) req.write(Buffer.from(c.body64, 'base64'))
  else if (c.body !== undefined) req.write(c.body)
  req.end()
})
const agent = new http.Agent({ keepAlive: true })

const cid = 'bafyreidfayvfuwqa7qlnopdjiqrxzs6blmoeu4rujcjtnci5beludirz2a'
const did = 'did:plc:z72i7hdynmk6r22z27h6tvur'
const good = {
  'at-identifier': did, 'at-uri': `at://${did}/app.bsky.feed.post/self`, cid, did,
  datetime: '2026-01-01T00:00:00.000Z', handle: 'alice.example.com', language: 'en',
  nsid: 'app.bsky.feed.post', 'record-key': 'self', tid: '3jzfcijpj2z2a', uri: 'https://example.com/a',
  'space-ref': `at://${did}/space/com.example.thing/self`,
}
const bad = {
  'at-identifier': ['nope', 'did:plc:', 'did:plc:abc:', 'ALICE.example.com', 'alice.example.com.', '@alice.example.com'],
  'at-uri': ['nope', 'at://', 'at://nope'], cid: ['nope', cid.slice(0, -1), cid.toUpperCase(), 'Qm', 'QmbWqxBEKC3P8tqsKc98xmWNzrzDtRLMiMPL8wBuTGsMnR', 'bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku'],
  did: ['nope', 'did:PLC:abc', 'DID:plc:abc', 'did:plc:a b', 'did:web:example.com%'],
  datetime: ['nope', '2026-01-01', '2026-01-01T00:00:00', '2026-02-31T00:00:00Z', '2026-01-01T00:00:00-00:00'],
  handle: ['nope', 'did:plc:abc', 'a..b', 'Alice.Example.Com', 'alice.example.com\u00e9', '\u212Aelvin.example.com'],
  language: ['!!', 'english language'], nsid: ['nope', 'a.b', 'app.bsky.feed.post-x', '1pp.bsky.feed', 'app.bsky.feed.1post', 'app.bsky..post'],
  'record-key': ['.', '..', 'a/b', 'a'.repeat(513), 'é', 'a b'], tid: ['nope', '3jzfcijpj2z2aa', 'zzzzzzzzzzzzz', '3JZFCIJPJ2Z2A'],
  uri: ['nope', 'https://', 'a:b c'], 'space-ref': ['nope', `at://${did}`, `at://${did}/space/com.example.thing`],
}
const resolve = (def, id) => {
  if (def.type !== 'ref') return [def, id]
  const [nsid, name = 'main'] = def.ref.split('#')
  const to = nsid || id
  return resolve(docs.get(to).defs[name], to)
}
const example = (def, id) => {
  const inner = resolve(def, id)
  def = inner[0]; id = inner[1]
  if (def.const !== undefined) return def.const
  if (def.enum) return def.enum[0]
  switch (def.type) {
    case 'string': return def.format ? good[def.format] : 'x'.repeat(Math.max(3, def.minLength ?? 0))
    case 'integer': return def.minimum ?? 1
    case 'boolean': return true
    case 'array': return [example(def.items, id)]
    case 'unknown': return { a: 1 }
    case 'bytes': return { $bytes: 'aGVsbG8' }
    case 'cid-link': return { $link: cid }
    case 'blob': return { $type: 'blob', mimeType: 'image/png', size: 1, ref: { $link: cid.replace('bafyrei', 'bafkrei') } }
    case 'object': return Object.fromEntries(Object.entries(def.properties ?? {}).map(([k, v]) => [k, example(v, id)]))
    case 'union': {
      const r = def.refs[0]
      const [nsid, name = 'main'] = r.split('#')
      const to = nsid || id
      return { $type: name === 'main' ? to : `${to}#${name}`, ...example(docs.get(to).defs[name], to) }
    }
  }
  throw new Error(`no example for ${def.type}`)
}

const cases = []
const add = (c) => cases.push(c)
const enc = encodeURIComponent
for (const [id, main] of methods) {
  const method = main.type === 'query' ? 'GET' : 'POST'
  const props = Object.entries(main.parameters?.properties ?? {})
  const base = {}
  for (const [k, def] of props) {
    const v = example(def, id)
    base[k] = Array.isArray(v) ? v : [String(v)]
  }
  const body = main.input?.schema ? example(main.input.schema, id) : undefined
  const reqHeaders = main.input ? { 'content-type': main.input.encoding === '*/*' ? 'image/png' : main.input.encoding } : {}
  const query = (q, extra = '') => {
    const s = Object.entries(q).flatMap(([k, vs]) => vs.map((v) => `${enc(k)}=${enc(v)}`)).join('&') + extra
    add({
      method, path: `/xrpc/${id}${s ? '?' + s.replace(/^&/, '') : ''}`,
      headers: main.input ? { ...reqHeaders, 'content-length': body ? Buffer.byteLength(JSON.stringify(body)) : 0 } : {},
      ...(body && { body: JSON.stringify(body) }),
    })
  }
  query(base)
  if (props.length) query({})
  for (const [k, def] of props) {
    const item = def.type === 'array' ? def.items : def
    const v = base[k][0]
    const { [k]: _, ...without } = base
    query(without)
    query({ ...base, [k]: [''] })
    query({ ...base, [k]: [v, v] })
    query({ ...base, [k]: [v, '', v, v] })
    if (item.type === 'integer') {
      for (const x of ['abc', '1.5', '+2', ' 2', '0x10', '1e2', '-', '-0', '007', '0', '-1', '9007199254740993', '1'.repeat(25), '١',
        ...(item.minimum !== undefined ? [item.minimum - 1, item.minimum] : []),
        ...(item.maximum !== undefined ? [item.maximum + 1, item.maximum] : [])]) query({ ...base, [k]: [String(x)] })
      query({ ...base, [k]: ['1', 'abc'] })
    }
    if (item.type === 'boolean') for (const x of ['1', 'TRUE', 'false', 'yes', ' true']) query({ ...base, [k]: [x] })
    if (item.format) for (const x of bad[item.format]) query({ ...base, [k]: [x] })
    if (def.type === 'array') query({ ...base, [k]: [v, 'nope'] })
  }
  if (props.length) {
    query(base, '&unknown=1&unknown=2')
    query({}, `&${props[0][0].toUpperCase()}=${enc(base[props[0][0]][0])}`)
    query({}, `&${props[0][0]}=%zz%e2%82&${props[0][0]}`)
    query({}, `&&=&${props[0][0]}=a+b%2Bc%00%22%5C&`)
    query({}, `&${props[0][0]}=${'é'.repeat(300)}`.split('').map((c) => c.charCodeAt(0) > 127 ? enc(c) : c).join(''))
    query({}, `&${props[0][0]}=${enc('x'.repeat(254) + '😀😀')}`)
  }
  if (!main.input) {
    // A body where none belongs.
    add({ method, path: cases.at(-1 - (props.length ? 6 : 0)).path, headers: { 'content-length': 2 }, body: '{}' })
    const p = `/xrpc/${id}?` + Object.entries(base).flatMap(([k, vs]) => vs.map((v) => `${enc(k)}=${enc(v)}`)).join('&')
    add({ method, path: p, headers: { 'content-length': 2 }, body: '{}' })
    add({ method, path: p, headers: { 'content-length': 0 } })
    add({ method, path: p, headers: { 'transfer-encoding': 'chunked' } })
    add({ method, path: p, headers: { 'transfer-encoding': 'chunked' }, body: '{}' })
    continue
  }
  const raw = (b, headers = {}) => {
    const h = { 'content-type': main.input.encoding, 'content-length': Buffer.byteLength(b), ...headers }
    for (const k in h) if (h[k] === null) delete h[k]
    add({ method, path: `/xrpc/${id}`, headers: h, ...(Buffer.isBuffer(b) ? { body64: b.toString('base64') } : { body: b }) })
  }
  if (!main.input.schema) continue
  const post = (b) => raw(JSON.stringify(b))
  const odd = [null, true, 1, -1.5, 1e21, '', 'x', [], [1, 2, 3], {}, { a: 1, b: 2, c: 3 }, { $link: cid }, { $link: 'nope' }, { $bytes: 'aGk=' }, { $type: 'nope' }, { $type: 1 }]
  for (const v of odd) post(v)
  const vary = (def, id, value, put, depth) => {
    const inner = resolve(def, id)
    def = inner[0]; id = inner[1]
    for (const v of odd) put(v)
    if (def.type === 'string' && def.format) for (const v of bad[def.format]) put(v)
    if (def.type === 'string') {
      put('\ud800'); put('x'.repeat(254) + '😀😀')
      if (def.maxLength !== undefined) { put('x'.repeat(def.maxLength)); put('x'.repeat(def.maxLength + 1)); put('é'.repeat(def.maxLength / 2 + 1)) }
      if (def.maxGraphemes !== undefined) { put('e\u0301'.repeat(def.maxGraphemes)); put('e\u0301'.repeat(def.maxGraphemes + 1)); put('👩‍👩‍👧'.repeat(def.maxGraphemes + 1)) }
    }
    if (def.type === 'integer') for (const v of [0, 1, 2 ** 53, 2 ** 53 - 1, -(2 ** 53)]) put(v)
    if (depth > 4) return
    if (def.type === 'array') {
      if (def.maxLength !== undefined) { put(Array(def.maxLength).fill(value[0])); put(Array(def.maxLength + 1).fill(value[0])) }
      vary(def.items, id, value[0], (v) => put([value[0], v]), depth + 1)
    }
    if (def.type === 'unknown') for (const v of [{ a: 1.5 }, { a: { 'b c': [1, 0.1] } }, { a: 1e300 }, { a: { $link: cid }, b: null, c: [true, 'x'] }]) put(v)
    if (def.type === 'object') each(def, id, value, put, depth)
    if (def.type === 'union') for (const r of def.refs) {
      const [nsid, name = 'main'] = r.split('#')
      const to = nsid || id
      const $type = name === 'main' ? to : `${to}#${name}`
      const t = docs.get(to).defs[name]
      const v = { $type, ...example(t, to) }
      put(v)
      if (t.type === 'object') each(t, to, v, put, depth + 1)
    }
  }
  const each = (def, id, value, put, depth) => {
    for (const [k, p] of Object.entries(def.properties ?? {})) {
      const { [k]: _, ...without } = value
      put(without)
      put({ ...without, [k.toUpperCase()]: value[k] })
      vary(p, id, value[k], (v) => put({ ...value, [k]: v }), depth + 1)
    }
    put({ ...value, unknown: 1 })
  }
  each(resolve(main.input.schema, id)[0], id, body, post, 0)
  raw('')
  const s = JSON.stringify(body)
  raw(s + 'garbage')
  raw(s, { 'content-type': null })
  raw(s, { 'content-type': 'text/plain' })
  raw(s, { 'content-type': 'application/json; charset=utf-8' })
}

// Content types, charsets, encodings and sizes, on one method.
const id = 'com.atproto.server.createSession'
const creds = JSON.stringify({ identifier: 'alice.test', password: 'p\u00e4ss\ud83d\ude00' })
const to = (b, headers) => {
  const h = { 'content-type': 'application/json', 'content-length': Buffer.byteLength(b), ...headers }
  for (const k in h) if (h[k] === null) delete h[k]
  add({ method: 'POST', path: `/xrpc/${id}`, headers: h, body64: Buffer.from(b).toString('base64') })
}
for (const t of ['APPLICATION/JSON', 'application/json;', 'application/json ; charset=utf-8', 'application/json;charset=UTF-8', 'application/json; charset="utf-8"',
  'application/json; charset=latin1', 'application/json; charset=utf-7', 'application/json; charset=utf-32', 'application/json; charset=us-ascii', 'json', 'html', 'nope', 'text/plain; charset=utf-8', 'application/x-www-form-urlencoded', 'multipart/form-data; boundary=x',
  'application/problem+json', '*/*', ' application/json', '/', 'application/json; charset']) to(creds, { 'content-type': t })
to(Buffer.from('\ufeff' + creds, 'utf8'))
to(Buffer.from('\ufeff\ufeff' + creds, 'utf8'))
to(Buffer.from(creds, 'utf16le'), { 'content-type': 'application/json; charset=utf-16le' })
to(Buffer.from('\ufeff' + creds, 'utf16le'), { 'content-type': 'application/json; charset=utf-16' })
to(Buffer.concat([Buffer.from('{"identifier":"a'), Buffer.from([0xff, 0xe2, 0x82, 0xf0, 0x9f, 0x98]), Buffer.from('","password":1}')]))
for (const [name, z] of [['gzip', zlib.gzipSync], ['deflate', zlib.deflateSync], ['br', zlib.brotliCompressSync], ['GZIP', zlib.gzipSync]]) {
  const b = z(creds)
  to(b, { 'content-encoding': name })
  to(b.subarray(0, b.length - 5), { 'content-encoding': name })
  to(b.subarray(0, 4), { 'content-encoding': name })
  to(creds, { 'content-encoding': name })
  to('', { 'content-encoding': name })
}
const corrupt = zlib.gzipSync(creds); corrupt[corrupt.length - 6] ^= 0xff
to(corrupt, { 'content-encoding': 'gzip' })
to(zlib.gzipSync(zlib.gzipSync(creds)), { 'content-encoding': 'gzip, gzip' })
to(creds, { 'content-encoding': 'identity' })
to(creds, { 'content-encoding': 'x"y' })
const pad = (n) => { const b = JSON.stringify({ identifier: '', password: 'p' }); return b.replace('""', `"${'a'.repeat(n - b.length)}"`) }
// Stay off the wire for the accepted one: only its status is compared.
to(zlib.gzipSync(pad(150 * 1024)), { 'content-encoding': 'gzip' })
to(zlib.gzipSync(pad(150 * 1024 + 1)), { 'content-encoding': 'gzip' })
to('', { 'transfer-encoding': 'chunked', 'content-length': null })
to(creds, { 'transfer-encoding': 'chunked', 'content-length': null })

// JSON.parse errors: cut and damage a document everywhere.
const docText = '{"identifier":"a\\u00e9\\n\\"b","password":"x","n":[1,-2.5e+3,true,false,null,{}],"o":{"k":""}}'
const broken = new Set(['', ' ', '  \n', 'null', 'true', '1', '"x"', 'garbage', ' garbage and more of it than fits', '#', 'nul', 'undefined', 'NaN', '[', ']', '{', '}', '{"a"', '{"a":', '{"a":1', '{"a":1,', '{"a":1,}', '[1', '[1,', '[1,]', '[1 2]', '{"a" 1}', '{a:1}', "{'a':1}", '{"a":01}', '{"a":-}', '{"a":1.}', '{"a":1e}', '{"a":.5}', '{"a":+1}', '{"a":tru}', '{"a":trux}', '{"a":truefalse}', '{"a":"\t"}', '{"a":"\\x"}', '{"a":"\\u12g4"}', '{"a":"\\u12', '{"a":"b', '{"a":"b\\', '{}{}', '{} x', '{}\n\r\n\rx', '{"a":1}\u00a0', '\u00a0{}', '{"😀":1 "b"}', '[😀]', '[0123456789,0123456789😀,0123456789]', '{"a":1}garbage', '{"a":"\u2028"}', '[1,,2]', '{,}', '[\u0000]', '{"a":Infinity}', '{"a":nullx}', '[-0]', '["\\ud83d","\\ud83d\\ude00"]', '[ ', '{"a":1]', '[1}'])
for (let i = 0; i <= docText.length; i++) {
  broken.add(docText.slice(0, i))
  for (const c of ['"', ',', '}', 'x', '\n', '\\', '0']) broken.add(docText.slice(0, i) + c + docText.slice(i))
  broken.add(docText.slice(0, i) + docText.slice(i + 1))
}
for (const b of broken) to(b)

// Wrong verbs.
for (const [id, main] of methods.slice(0, 12)) for (const m of ['GET', 'POST', 'HEAD']) {
  if (m === (main.type === 'query' ? 'GET' : 'POST')) continue
  if (m === 'HEAD' && main.type === 'query') continue
  add({ method: m, path: `/xrpc/${id}`, headers: {} })
}

const seen = new Set()
const out = []
for (const c of cases) {
  const key = JSON.stringify(c)
  if (seen.has(key)) continue
  seen.add(key)
  const [status, text] = await send(c)
  out.push({ ...c, status, want: status === 200 && text.length > 5000 ? '' : text })
}
listener.close()
agent.destroy()
console.error(`${methods.length} methods, ${out.length} cases`)
process.stdout.write(zlib.gzipSync('[\n' + out.map((c) => JSON.stringify(c)).join(',\n') + '\n]\n', { level: 9 }))
