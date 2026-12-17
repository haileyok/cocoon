// Writes record_vectors.json.gz: records of every type the reference PDS
// knows, valid and slightly broken, with what it answers when one is written.
// TestRecordsMatchReference replays them. Run it against a built atproto
// checkout:
//
//   ATPROTO=~/src/atproto node record_vectors.mjs
//
// The records come from the lexicons: one that uses every property, one that
// uses only the required ones, one for each member of a union, and then each
// place in them broken in each way its schema forbids (and in some it
// allows). The answers come from the reference's own jsonToLex and
// prepareCreate, so nothing here decides what is right.
import fs from 'node:fs'
import path from 'node:path'
import zlib from 'node:zlib'

const pkgs = path.join(process.env.ATPROTO, 'packages')
const load = (p) => import(path.join(pkgs, p))
const { jsonToLex } = await load('lex/lex-json/dist/index.js')
const { RecordSchema, walk } = await load('lex/lex-schema/dist/index.js')
const lexicons = await load('pds/dist/lexicons/index.js')
const { prepareCreate } = await load('pds/dist/repo/prepare.js')

const known = [...walk(lexicons)].filter((s) => s instanceof RecordSchema)
const docs = new Map()
for (const f of fs.readdirSync(path.join(pkgs, 'pds/lexicons'), { recursive: true })) {
  if (!f.endsWith('.json')) continue
  const doc = JSON.parse(fs.readFileSync(path.join(pkgs, 'pds/lexicons', f), 'utf8'))
  docs.set(doc.id, doc)
}

let seed = 11
const rand = (n) => {
  seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff
  return (seed >> 8) % n
}
const pick = (a) => a[rand(a.length)]

const RAW = 'bafkreib62fj4jugyx3jvpbv4sxllo5y2lviq66gffmkuqs3bhakpexrlam'
const CBOR = 'bafyreic7mutvd2j44ehb7dcaaldzccei4y5chl7lxdnqr2g77f6w4wl6cu'
const DID = 'did:plc:haydostpatwddwxgk2es6ahc'
const TID = '3k2yihcrlxs2c'
const DATE = '2024-05-06T07:08:09.123Z'

// The first of each list is the valid one that records are built with.
const FORMATS = {
  did: [DID, 'did:web:example.com', 'did:web:localhost%3A8080', 'did:plc:', 'did:', 'DID:plc:abc', 'did:PLC:abc', 'did:plc:abc:', 'did:plc:a%', 'did:plc:a b', 'did:m1:abc', 'did:plc:' + 'a'.repeat(2040), 'did:plc:' + 'a'.repeat(2041), 'alice.test', ''],
  handle: ['alice.test', 'ALICE.Test', 'a.b-c.d1.example', 'alice', 'alice.', '.test', '-a.test', 'a-.test', 'a..test', 'a.1test', 'a.t-', 'a_b.test', `${'a'.repeat(63)}.test`, `${'a'.repeat(64)}.test`, 'a.'.repeat(124) + 'tests', 'a.'.repeat(125) + 'test', 'é.test', DID, ''],
  'at-identifier': [DID, 'alice.test', 'alice', 'did:plc:', ''],
  nsid: ['app.bsky.feed.post', 'com.example.fooBar', 'com.example.foo2', 'com.example', 'com.example.foo-bar', 'com.example.2foo', '1com.example.foo', 'com.-example.foo', 'com.example-.foo', 'com..foo', 'com.example.foo.', `com.example.${'a'.repeat(63)}`, `com.example.${'a'.repeat(64)}`, `com.${'a'.repeat(63)}.foo`, `com.${'a'.repeat(64)}.foo`, 'a.b.c', 'a.b.ç', ''],
  'at-uri': [`at://${DID}/app.bsky.feed.post/${TID}`, 'at://alice.test/com.example.foo/self', `at://${DID}`, `at://${DID}/com.example.foo`, 'at://alice.test', `at://${DID}/`, `at://${DID}/com.example.foo/`, `at://${DID}/com.example.foo/a/`, `at://${DID}/com.example.foo/a/b`, `at://${DID}/example/a`, `at://${DID}/com.example.foo/a b`, `at://${DID}/com.example.foo/a%20`, `at://${DID}/com.example.foo/.`, `at://${DID}/com.example.foo/..`, `at://${DID}/com.example.foo/a#/b`, `at://${DID}/com.example.foo/a#b`, `at://${DID}/com.example.foo/a#`, `at://${DID}#/x`, `at://${DID}/com.example.foo/a?b=c`, 'at://', 'at:///a', 'AT://alice.test', 'https://example.com', `at://${DID}/com.example.foo/${'a'.repeat(512)}`, `at://${DID}/com.example.foo/${'a'.repeat(513)}`, `at:space/${DID}/com.example.group/self`, 'at://alice', ' at://alice.test', ''],
  datetime: [DATE, '1985-04-12T23:20:50.123456Z', '1985-04-12T23:20:50Z', '1985-04-12T23:20:50.1+01:45', '1985-04-12T23:20:50-00:00', '1985-04-12T23:20:50+00:00', '1985-04-12T23:20Z', '1985-04-12', '1985-04-12T23:20:50', '1985-04-12 23:20:50Z', '1985-04-12t23:20:50Z', '1985-04-12T23:20:50z', '85-04-12T23:20:50Z', '1985-13-12T23:20:50Z', '1985-00-12T23:20:50Z', '1985-04-00T23:20:50Z', '1985-04-31T23:20:50Z', '1985-02-30T23:20:50Z', '1985-02-31T23:20:50Z', '1985-04-32T23:20:50Z', '1985-04-12T24:00:00Z', '1985-04-12T24:00:01Z', '1985-04-12T25:00:00Z', '1985-04-12T23:60:50Z', '1985-04-12T23:59:60Z', '1985-04-12T23:20:50+24:00', '1985-04-12T23:20:50+23:59', '1985-04-12T23:20:50+0100', '1985-04-12T23:20:50.Z', '1985-04-12T23:20:50.123', '0000-01-01T00:00:00Z', '0000-01-01T00:00:00+01:00', '0001-01-01T00:00:00Z', '9999-12-31T23:59:59Z', '9999-12-31T23:59:59-01:00', '10000-01-01T00:00:00Z', '-0001-01-01T00:00:00Z', '1985-04-12T23:20:50.' + '1'.repeat(43) + 'Z', '1985-04-12T23:20:50.' + '1'.repeat(44) + 'Z', '1985-4-12T23:20:50Z', '1985-04-12T23:20:50Z ', '1985-04-12T23:20:50+01', 'Thu Dec 17 2026', '2026', ''],
  uri: ['https://example.com/a?b=c#d', 'at://alice.test', 'did:plc:abc', 'mailto:a@b', 'a:b', 'https://', 'https:///a', 'https:/a', 'https://exa mple', 'https://example.com/\u00a0', 'https://example.com/é', 'https://example.com/\ufeff', 'https://example.com/\u2028x', 'http:a', '1http://a', 'h+t.t-p:x', 'example.com', ':', 'a:', 'a:/', 'a:// b', 'https://example.com\n', 'x:' + 'a'.repeat(8190), 'x:' + 'a'.repeat(8191), ''],
  language: ['en', 'pt-BR', 'zh-Hant-TW', 'i-klingon', 'i-default', 'x-private', 'en-x-private', 'EN', 'en-us', 'eng', 'engl', 'e', 'en_US', 'en-', '-en', 'de-CH-1996', 'de-1996-1996', 'en-a-bbb-x-a-ccc', 'en-a-bbb-a-ccc', 'sl-rozaj-biske', 'zh-min-nan', 'zh-cmn-Hans-CN', '123', 'jp', 'aaaaaaaa', 'en-US-', 'art-lojban', 'sgn-BE-FR', ''],
  cid: [CBOR, RAW, 'QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG', RAW.toUpperCase(), RAW + 'a', RAW.slice(0, -1), 'zb2rhe5P4gXftAwvA4eXQ5HJwsER2owDyS9sKaQRRVQPn93bA', 'k2jmtxrpbw4ms0uumsbdjm9qmtnfnuoqrlvnhwy3l0rwipcsdvy4vcjr', 'bafkr4ihkr4ld3m4gqkjf4reryxsy2s5tkbxprqkow6fin2iiyvreuzzab4', 'nope', ''],
  tid: [TID, '3jzfcijpj2z2a', '7777777777777', '3zzzzzzzzzzzz', '2222222222222', '3jzfcijpj2z21', '3jzfcijpj2z2', '3jzfcijpj2z2aa', 'kjzfcijpj2z2a', 'jjzfcijpj2z2a', '3JZFCIJPJ2Z2A', ''],
  'record-key': ['self', 'a', TID, '.', '..', '...', 'a/b', 'a b', 'a:b~c_d-e.f', '#', '@', 'é', 'a'.repeat(512), 'a'.repeat(513), ''],
}
const KEYS = [...new Set([TID, 'self', 'Self', 'com.example.foo', 'abc', ...FORMATS.tid, ...FORMATS['record-key'], ...FORMATS.nsid.slice(0, 6), 'nigger', 'a-n_i.g-g_e.r'])]

const bytes = (s) => Buffer.byteLength(s)
// Grapheme clusters that are easy to miscount.
const CLUSTERS = ['e\u0301', '\u{1f1e9}\u{1f1ea}', '\u{1f468}\u200d\u{1f469}\u200d\u{1f467}', '\u{1f44d}\u{1f3fd}', '\u0915\u094d\u0937', '\u0995\u09cd\u09b7', '\u1100\u1161\u11a8', '\uac00\u11a8', '\r\n', '\u0600a', '\u0e33', '\u2764\ufe0f', '\u{1f3f4}\u{e0067}\u{e0062}\u{e007f}', '\u200d', '\u{10d4a}', '\u0c15\u0c4d\u0c15', '\u1b05\u1b44\u1b05']
const POINTS = [...new Set([...CLUSTERS.join(''), ...'a \n\t\u0000\u00ad\u0300\u0903\u0904\u093c\u094d\u0d4e\u0e31\u200b\u200c\u2060\u2640\u2642\u3030\u3099\ua9c0\ufe0e\uff9e\u{1f1fa}\u{1f468}\u{1f3fb}\u{1f9d1}\u{111c2}\u{11f02}\u{1193f}'])]

const at = (nsid, ref) => {
  const [n, h] = ref.startsWith('#') ? [nsid, ref.slice(1)] : ref.split('#')
  return { nsid: n, name: h || 'main', def: docs.get(n)?.defs[h || 'main'] }
}
// A reference to a record type means a value of that type, $type included.
const isRecord = (t) => t.def.type === 'record'
const typeName = (t) => (t.name === 'main' ? t.nsid : `${t.nsid}#${t.name}`)

// build makes a value for a schema. opts.required leaves out what may be left
// out, and opts.choose(location, n) picks a union's member.
function build(nsid, def, loc, opts, depth = 0) {
  switch (def.type) {
    case 'ref': {
      const t = at(nsid, def.ref)
      if (isRecord(t)) return { $type: t.nsid, ...build(t.nsid, t.def.record, t.nsid, opts, depth) }
      return build(t.nsid, t.def, typeName(t), opts, depth)
    }
    case 'union': {
      if (!def.refs.length) return { $type: 'com.example.unknown' }
      const t = at(nsid, def.refs[opts.choose(loc, def.refs.length)])
      return { $type: typeName(t), ...build(t.nsid, isRecord(t) ? t.def.record : t.def, typeName(t), opts, depth) }
    }
    case 'object': {
      const out = {}
      for (const [k, p] of Object.entries(def.properties ?? {})) {
        const required = def.required?.includes(k)
        if (!required && (opts.required || depth > 6)) continue
        out[k] = build(nsid, p, `${loc}.${k}`, opts, depth + 1)
      }
      return out
    }
    case 'array': {
      const n = Math.max(def.minLength ?? 0, opts.required || depth > 6 ? 0 : 1)
      return Array.from({ length: n }, () => build(nsid, def.items, `${loc}[]`, opts, depth + 1))
    }
    case 'string':
      if (def.const !== undefined) return def.const
      if (def.enum) return def.enum[0]
      if (def.format) return FORMATS[def.format][0]
      if (def.knownValues) return at(nsid, def.knownValues[0]).def ? typeName(at(nsid, def.knownValues[0])) : def.knownValues[0]
      return 'x'.repeat(Math.max(def.minLength ?? 1, def.minGraphemes ?? 1))
    case 'integer': return def.const ?? def.enum?.[0] ?? def.minimum ?? 1
    case 'boolean': return def.const ?? true
    case 'bytes': return { $bytes: 'a'.repeat(Math.ceil(Math.max(def.minLength ?? 3, 3) / 3) * 4) }
    case 'cid-link': return { $link: CBOR }
    case 'blob': return { $type: 'blob', ref: { $link: RAW }, mimeType: mimeFor(def), size: 100 }
    case 'token': return loc
    case 'unknown': return { anything: [1, 'two', { three: null }] }
    default: throw new Error(`no builder for ${def.type} at ${loc}`)
  }
}
const mimeFor = (def) => {
  const a = def.accept?.[0] ?? 'image/png'
  return a === '*/*' ? 'image/png' : a.replace('/*', '/png')
}

// places lists every schema a record built by build touches, with how to
// replace the value there.
function* places(nsid, def, value, loc, route = []) {
  yield { def, value, loc, route, nsid }
  if (def.type === 'ref') {
    const t = at(nsid, def.ref)
    yield* places(t.nsid, isRecord(t) ? t.def.record : t.def, value, typeName(t), route)
  } else if (def.type === 'union') {
    const t = def.refs.map((r) => at(nsid, r)).find((t) => typeName(t) === value?.$type)
    if (t) yield* places(t.nsid, isRecord(t) ? t.def.record : t.def, value, typeName(t), route)
  } else if (def.type === 'object') {
    for (const [k, p] of Object.entries(def.properties ?? {})) {
      if (k in value) yield* places(nsid, p, value[k], `${loc}.${k}`, [...route, k])
    }
  } else if (def.type === 'array' && value.length) {
    yield* places(nsid, def.items, value[0], `${loc}[]`, [...route, 0])
  }
}

const usedFormats = new Set()
let graphemeFuzz = 0
// breaks lists values to try in place of a good one.
function* breaks({ nsid, def, value }) {
  const others = { string: 'str', integer: 5, boolean: false, array: ['a', 'b', 'c'], object: { b: 1, a: 2, c: 3 }, null: null, link: { $link: RAW }, bytes: { $bytes: 'aGk' }, negative: -7 }
  switch (def.type) {
    case 'ref': return
    case 'string': {
      if (def.const !== undefined || def.enum) { yield 'other'; yield ''; break }
      if (def.format) {
        const list = FORMATS[def.format]
        if (!list) throw new Error(`no samples for format ${def.format}`)
        yield* usedFormats.has(def.format) ? [list[1], list[4], 'not valid "\\\n'] : list
        usedFormats.add(def.format)
      }
      if (def.knownValues) yield 'somethingElse'
      yield ''
      yield 'bad \ud800 surrogate'
      const max = def.maxLength, gmax = def.maxGraphemes
      if (def.minLength) { yield 'y'.repeat(def.minLength - 1); yield 'y'.repeat(def.minLength) }
      if (max !== undefined) {
        yield 'y'.repeat(max); yield 'y'.repeat(max + 1); yield 'é'.repeat(Math.floor(max / 2)); yield 'é'.repeat(Math.floor(max / 2) + 1)
      }
      if (def.minGraphemes) { yield 'e\u0301'.repeat(def.minGraphemes - 1); yield 'e\u0301'.repeat(def.minGraphemes) }
      if (gmax !== undefined) {
        yield 'y'.repeat(gmax); yield 'y'.repeat(gmax + 1)
        if (gmax <= 1000 && (max ?? 1e9) >= gmax * 4) {
          for (const c of graphemeFuzz > 4 ? [pick(CLUSTERS)] : CLUSTERS) {
            const n = Math.min(gmax, Math.floor(((max ?? 1e9) - gmax) / bytes(c)))
            yield c.repeat(n) + 'y'.repeat(gmax - n)
            yield c.repeat(n) + 'y'.repeat(gmax + 1 - n)
          }
          // Over the limit, the message says how many clusters were counted.
          for (let i = 0; i < (graphemeFuzz > 4 ? 2 : 40); i++) {
            let s = ''
            while (bytes(s) < (max ?? gmax * 8) - 8 && s.length < gmax * 6) s += pick(POINTS)
            yield s
          }
          graphemeFuzz++
        }
      }
      delete others.string
      break
    }
    case 'integer':
      if (def.minimum !== undefined) { yield def.minimum; yield def.minimum - 1 }
      if (def.maximum !== undefined) { yield def.maximum; yield def.maximum + 1 }
      if (def.enum || def.const !== undefined) yield 12345
      yield 0; yield Number.MAX_SAFE_INTEGER
      delete others.integer
      break
    case 'boolean': yield !value; delete others.boolean; break
    case 'bytes':
      for (const n of [def.minLength - 1, def.minLength, def.maxLength, def.maxLength + 1]) {
        if (n >= 0) yield { $bytes: Buffer.alloc(n, 7).toString('base64') }
      }
      delete others.bytes
      break
    case 'cid-link': yield { $link: RAW }; delete others.link; break
    case 'blob': {
      const b = (o) => ({ ...value, ...o })
      for (const m of ['text/plain', 'image/png', 'image/jpeg', 'IMAGE/PNG', 'image', 'image/', '/png', 'image/png; a=b', 'video/mp4', 'imagex/png']) yield b({ mimeType: m })
      if (def.maxSize) { yield b({ size: def.maxSize }); yield b({ size: def.maxSize + 1 }) }
      yield b({ size: 0 }); yield b({ size: -1 }); yield b({ ref: { $link: CBOR } }); yield b({ extra: 1 })
      yield { cid: RAW, mimeType: 'image/png' }
      break
    }
    case 'array': {
      const item = value[0] ?? build(nsid, def.items, 'x', { required: true, choose: () => 0 })
      yield []
      for (const n of [(def.minLength ?? 0) - 1, def.minLength, def.maxLength, def.maxLength + 1]) {
        if (n > 0 && n <= 2000) yield Array.from({ length: n }, () => item)
      }
      yield [item, null]; yield [item, 5]; yield [item, 'str']
      delete others.array
      break
    }
    case 'object':
      yield {}; yield { ...value, unknownProperty: { a: 1.0 } }; yield { ...value, $type: 'com.example.other' }
      for (const k of Object.keys(value)) {
        const c = { ...value }
        delete c[k]
        yield c
      }
      for (const k of def.required ?? []) yield { ...value, [k]: null }
      delete others.object
      break
    case 'union': {
      const { $type, ...rest } = value
      yield rest; yield { ...value, $type: 'com.example.unknown' }; yield { $type: 'com.example.unknown', x: 1 }
      yield { ...value, $type: `${$type}#main` }; yield { ...value, $type: $type.replace('#', '.') }; yield { $type }
      for (const r of def.refs) yield { $type: typeName(at(nsid, r)) }
      break
    }
    case 'unknown': yield {}; yield { $type: 'anything.at.all', x: [] }; delete others.object; break
    case 'token': yield 'other'; break
  }
  yield* Object.values(others)
}

const replace = (value, route, v) => {
  if (!route.length) return v
  const copy = Array.isArray(value) ? [...value] : { ...value }
  copy[route[0]] = replace(value[route[0]], route.slice(1), v)
  return copy
}

const cases = []
const add = (type, record, more = {}) => cases.push({ type, record: typeof record === 'string' ? record : JSON.stringify(record), ...more })
const goodKey = (key) => (key === 'tid' ? TID : key === 'nsid' ? 'com.example.foo' : key.startsWith('literal:') ? key.slice(8) : 'anykey')

const broken = new Set()
for (const schema of known) {
  const type = schema.$type
  const main = docs.get(type).defs.main
  const rkey = goodKey(main.key)
  const make = (opts) => ({ $type: type, ...build(type, main.record, type, opts) })
  const first = () => 0

  const bases = [make({ choose: first }), make({ required: true, choose: first })]
  // Every union member at least once: turn the choice at every place together.
  for (let i = 1; i < 12; i++) {
    const r = make({ choose: (loc, n) => i % n })
    if (!bases.some((b) => JSON.stringify(b) === JSON.stringify(r))) bases.push(r)
  }
  for (const b of bases) add(type, b, { rkey })

  const all = []
  for (const base of bases) {
    const { $type, ...value } = base
    for (const p of places(type, main.record, value, type)) {
      if (p.route.length === 0 && p.def.type === 'object' && p.loc !== type) continue
      const changes = [...(broken.has(p.loc) ? [] : breaks(p))]
      if (p.def.type !== 'ref') broken.add(p.loc)
      for (const v of changes) {
        const r = p.route.length ? replace(base, p.route, v) : typeof v === 'object' && v && !Array.isArray(v) && !v.$link && !v.$bytes && v.b !== 1 ? { $type, ...v } : undefined
        if (r === undefined) continue
        all.push([p.route, v])
        add(type, r, { rkey })
      }
    }
  }
  // Several faults at once: only the first is reported.
  for (let i = 0; i < 25 && all.length; i++) {
    let r = bases[0]
    for (let n = 0; n < 3; n++) {
      const [route, v] = pick(all)
      let there = r
      for (const k of route.slice(0, -1)) there = there?.[k]
      if (route.length && there && typeof there === 'object' && JSON.stringify(v).length < 2000) r = replace(r, route, v)
    }
    add(type, r, { rkey })
  }
  // The same record with its keys in another order.
  const turned = Object.fromEntries(Object.entries(bases[0]).reverse())
  add(type, turned, { rkey }); add(type, { ...turned, createdAt: 5, cts: 5, title: null }, { rkey })

  const ok = bases[1]
  for (const k of KEYS) add(type, ok, { rkey: k })
  const { $type, ...untyped } = ok
  add(type, untyped, { rkey })
  add(type, { ...ok, $type: 'com.example.foo' }, { rkey })
  for (const validate of [true, false]) {
    add(type, ok, { rkey, validate })
    add(type, {}, { rkey, validate })
    add(type, ok, { rkey: 'bad key', validate })
    add(type, ok, { rkey: 'not-the-right-kind', validate })
  }
}
for (const type of ['com.example.unknown', 'app.bsky.feed.defs', 'app.bsky.feed.getTimeline', 'app.bsky.richtext.facet']) {
  for (const validate of [undefined, true, false]) {
    add(type, { a: 1 }, { rkey: 'anything', validate })
    add(type, { a: 1 }, { rkey: 'bad key', validate })
    add(type, { $type: 'app.bsky.feed.post', text: 5 }, { rkey: 'a', validate })
  }
}

const out = []
const seen = new Set()
const tally = {}
for (const c of cases) {
  const key = JSON.stringify(c)
  if (seen.has(key)) continue
  seen.add(key)
  try {
    const { record } = jsonToLex(JSON.parse(`{"record":${c.record}}`), { strict: true, maxNestedLevels: 257 })
    const got = await prepareCreate({ did: DID, collection: c.type, rkey: c.rkey, record, validate: c.validate })
    c.status = got.validationStatus ?? ''
    c.cid = got.cid.toString()
  } catch (err) {
    if (err.constructor.name !== 'TypeError' && err.constructor.name !== 'InvalidRecordError') throw err
    c.error = err.message
  }
  tally[c.type] ??= { accepted: 0, refused: 0 }
  tally[c.type][c.error ? 'refused' : 'accepted']++
  out.push(JSON.stringify(c))
}
const file = path.join(import.meta.dirname, 'record_vectors.json.gz')
fs.writeFileSync(file, zlib.gzipSync(`[\n${out.join(',\n')}\n]\n`, { level: 9 }))
console.table(tally)
console.log(out.length, 'cases,', fs.statSync(file).size, 'bytes')
