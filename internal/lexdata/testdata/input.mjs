// Writes input.json: what the reference PDS does with record JSON, for
// TestParseInputMatchesReference. Run it against a built atproto checkout:
//
//   ATPROTO=~/src/atproto node input.mjs > input.json
//
// Each case is the record's JSON text with either the reference's error
// message, or the DAG-CBOR it stores and the blobs it finds.
import path from 'node:path'

const root = path.join(process.env.ATPROTO, 'packages/lex')
const { jsonToLex } = await import(path.join(root, 'lex-json/dist/index.js'))
const { encode } = await import(path.join(root, 'lex-cbor/dist/index.js'))
const { enumBlobRefs, isLegacyBlobRef } = await import(
  path.join(root, 'lex-data/dist/index.js')
)

// A small seeded generator, so a rerun gives the same cases.
let seed = 7
const rand = (n) => {
  seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff
  return (seed >> 8) % n
}
const pick = (a) => a[rand(a.length)]

const RAW = 'bafkreib62fj4jugyx3jvpbv4sxllo5y2lviq66gffmkuqs3bhakpexrlam'
const CBOR = 'bafyreic7mutvd2j44ehb7dcaaldzccei4y5chl7lxdnqr2g77f6w4wl6cu'
const CIDS = [
  RAW,
  CBOR,
  RAW.toUpperCase(),
  RAW.slice(0, -1),
  RAW.slice(0, -1) + 'n',
  RAW + 'a',
  'QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG',
  'zb2rhe5P4gXftAwvA4eXQ5HJwsER2owDyS9sKaQRRVQPn93bA',
  'k2jmtxrpbw4ms0uumsbdjm9qmtnfnuoqrlvnhwy3l0rwipcsdvy4vcjr',
  'K2JMTXRPBW4MS0UUMSBDJM9QMTNFNUOQRLVNHWY3L0RWIPCSDVY4VCJR',
  'bafkr4ihkr4ld3m4gqkjf4reryxsy2s5tkbxprqkow6fin2iiyvreuzzab4',
  'mAVUSICwmtGtog',
  'f01551220',
  '',
  'nope',
]
const B64 = [
  '', 'aGk=', 'aGk', 'aGl=', 'aG=', 'aG==', 'aGVs', 'aGVs=', 'aGVsbG8', 'aGVsbG8=',
  'aGVsbG8==', 'a', 'a=', '=', '==', '===', '__8=', '-_-_', 'a-_/+A', 'aG k', 'aGk\n',
  'aG=k', 'aGVsé', 'aGV!', 'aGVsb', '////', 'AAAAAAAA',
]
const NUMBERS = [
  '0', '-0', '1', '-1', '1.0', '1.5', '-0.0', '1e3', '1E+2', '15e-1', '0.1e1', '100e-2',
  '9007199254740991', '9007199254740992', '9007199254740993', '-9007199254740991',
  '-9007199254740992', '123456789012345678', '1e21', '1e20', '1e300', '1e400', '-1e400',
  '1e-7', '0.000001', '1.5e-9', '5e-324', '1e-400', '3.14159', '23', '24', '255', '256', '65535', '65536',
  '4294967295', '4294967296', '-24', '-25', '-256', '-257', '0.30000000000000004',
]
const STRINGS = [
  '"a"', '""', '"\\u00e9"', '"é"', '"🙂"', '"\\ud83d\\ude00"', '"\\ud83d"', '"\\ude00x"',
  '"\\ud83d\\ud83d\\ude00"', '"\\ud83d\\n"', '"\\ud83dx\\ude00"', '"\\u0000"', '"\\"\\\\\\/\\b\\f\\n\\r\\t"', '"\\u2028"', '"image/png"', '"blob"',
]
const KEYS = [
  '"a"', '"b"', '"bb"', '"c"', '"10"', '"2"', '"01"', '"4294967294"', '"4294967295"', '"-1"', '""', '"é"',
  '"$type"', '"$link"', '"$bytes"', '"cid"', '"mimeType"', '"ref"', '"size"', '"__proto__"', '"constructor"', '"toString"', '"\\u0061"',
]

const link = (c = pick(CIDS)) => `{"$link":${JSON.stringify(c)}}`
const value = (d) => {
  switch (rand(d > 4 ? 7 : 13)) {
    case 0: return pick(['null', 'true', 'false'])
    case 1: return rand(8) ? pick(['0', '7', '-3', '300', '70000']) : pick(NUMBERS)
    case 2: case 3: return rand(3) ? pick(STRINGS) : '"text"'
    case 4: return rand(3) ? link(pick([RAW, CBOR])) : link()
    case 5: return rand(3) ? '{"$bytes":"aGVsbG8"}' : `{"$bytes":${JSON.stringify(pick(B64))}}`
    case 6: return blob()
    case 7: return `{"cid":${JSON.stringify(pick(CIDS))},"mimeType":${pick(STRINGS)}}`
    case 8: case 9:
      return `[${Array.from({ length: rand(4) }, () => value(d + 1)).join(',')}]`
    default: return object(d)
  }
}
const blob = () => {
  const f = [
    ['"$type"', '"blob"'],
    ['"ref"', rand(4) ? link(RAW) : value(5)],
    ['"mimeType"', rand(4) ? '"image/png"' : pick(STRINGS)],
    ['"size"', rand(4) ? '5' : pick([...NUMBERS, '"5"', 'null', '-1'])],
  ]
  if (!rand(6)) f.splice(rand(4), 1)
  if (!rand(6)) f.push([pick(KEYS), '1'])
  if (rand(2)) f.reverse()
  return `{${f.map((e) => e.join(':')).join(',')}}`
}
const object = (d) =>
  `{${Array.from({ length: rand(5) }, () => {
    const k = rand(3) ? pick(KEYS.slice(0, 12)) : pick(KEYS)
    const v = k === '"$type"' && rand(4) ? pick(['"x.y.z"', '"com.example.foo"', '""', '1', 'null', 'true', '[]', '{}']) : value(d + 1)
    return `${k}:${v}`
  }).join(',')}}`

const nest = (n, a, b, inner = '') => a.repeat(n) + inner + b.repeat(n)
const cases = [
  ...CIDS.map((c) => `{"a":${link(c)}}`),
  ...B64.map((b) => `{"a":{"$bytes":${JSON.stringify(b)}}}`),
  ...NUMBERS.map((n) => `{"a":${n}}`),
  ...STRINGS.map((s) => `{"a":${s}}`),
  ...STRINGS.map((s) => `{${s}:1}`),
  ...CIDS.map((c) => `{"a":{"cid":${JSON.stringify(c)},"mimeType":"image/png"}}`),
  ...CIDS.map((c) => `{"a":{"$type":"blob","ref":${link(c)},"mimeType":"image/png","size":5}}`),
  `{"a":${nest(256, '[', ']')}}`,
  `{"a":${nest(257, '[', ']')}}`,
  `{"a":${nest(256, '[', ']', link(CBOR))}}`,
  `{"a":${nest(257, '[', ']', link(CBOR))}}`,
  `{"a":${nest(255, '{"a":', '}', '{}')}}`,
  `{"a":${nest(256, '{"a":', '}', '{}')}}`,
  `{"a":${nest(257, '{"a":', '}', '1.5')}}`,
  `{"b":1.5,"a":${nest(300, '[', ']')}}`,
  `{"a":${nest(300, '[', ']')},"b":1.5}`,
  `{"${'k'.repeat(8192)}":1}`,
  `{"${'k'.repeat(8193)}":1}`,
  `{"ab\\n\\"\\ud83d${'é'.repeat(4096)}":1}`,
  `{"123456789🙂${'k'.repeat(8192)}":1}`,
  `{"a":[${'0,'.repeat(131072)}0]}`,
  `{"b":1,"a":2,"b":3}`,
  `{"b":1.5,"a":2.5,"b":3}`,
  `{"b":1.5,"2":2.5,"1":3.5}`,
  `[]`, `null`, `"x"`, `1.5`, `5`, link(RAW), `{"$bytes":"aGk"}`, blob(),
]
for (let i = 0; i < 1500; i++) cases.push(object(0))

// Long runs are written as ["text", count] so the file stays small.
const squeeze = (s) => {
  const parts = s.split(/((?:k{50,})|(?:é{50,})|(?:(?:0,){50,}))/)
  return parts.length === 1
    ? s
    : parts.map((p, i) => (i % 2 ? (p.startsWith('0,') ? ['0,', p.length / 2] : [p[0], p.length]) : p))
}

const out = []
for (const text of new Set(cases)) {
  const c = { in: squeeze(text) }
  try {
    const { record } = jsonToLex(JSON.parse(`{"record":${text}}`), {
      strict: true,
      maxNestedLevels: 257,
    })
    const bytes = Buffer.from(encode(record))
    if (bytes.length < 2000) c.cbor = bytes.toString('hex')
    const blobs = []
    for (const b of enumBlobRefs(record, { strict: false, allowLegacy: true })) {
      if (isLegacyBlobRef(b)) {
        c.legacy = b.cid
        break
      }
      blobs.push(`${b.ref} ${b.mimeType} ${b.size}`)
    }
    if (!c.legacy && blobs.length) c.blobs = blobs
  } catch (err) {
    c.err = err.message
  }
  out.push(JSON.stringify(c))
}
console.log(`[\n${out.join(',\n')}\n]`)
