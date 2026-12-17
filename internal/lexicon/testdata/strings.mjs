// Records what the reference makes of strings, for TestStringsAgainstReference:
// whether each is valid in each string format, and how many graphemes it has.
// The strings are seeds and mutations of them, the same ones every run.
//
//   node strings.mjs <built atproto checkout> > strings.json.gz
import path from 'node:path'
import zlib from 'node:zlib'
import { pathToFileURL } from 'node:url'

const ref = path.resolve(process.argv[2])
const load = (p) => import(pathToFileURL(path.join(ref, p)).href)
const { isStringFormat } = await load('packages/lex/lex-schema/dist/index.js')
const { graphemeLen } = await load('packages/lex/lex-data/dist/index.js')

let state = 1
const rand = (n) => {
  state = (Math.imul(state, 1103515245) + 12345) & 0x7fffffff
  return (state >>> 8) % n
}
const pick = (a) => a[rand(a.length)]

const did = 'did:plc:haydostpatwddwxgk2es6ahc'
const cid = 'bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku'
const seeds = {
  'at-identifier': [did, 'a.test', 'did:web:a.test'],
  'at-uri': [
    `at://${did}`, 'at://a.test', `at://${did}/com.example.foo`, `at://${did}/com.example.foo/a`,
    `at://${did}/com.example.foo/a#/b`, `at://${did}#/x`, `at://${did}#/a%20b`, `at://${did}#/%FF`, `at://${did}#/%C3%A9`,
    `at://${did}#/%ED%A0%80`, `at://${did}#/%C0%80`, `at://${did}#/%F4%90%80%80`, `at://${did}#/%f0%9f%98%80/%`,
    `at://${did}#`, `at://${did}#a`, `at://${did}?q=1`, `at://${did}/`, `at://${did}/com.example.foo/a/`,
    `at://${did}/com.example.foo/a#/b?c#d`, `at://${did}/com.example.foo/a#/b\\c`, `at://${did}/com.example.foo/..`,
    `at:space/${did}/com.example.foo/self`, `at:space/${did}/com.example.foo/self/${did}/com.example.bar/a`,
    `at:space/${did}/com.example.foo/self#/b`, `at:space/${did}/com.example.foo/self/`, `at:space/a.test/com.example.foo/self`,
    `at:space/${did}/com.example.foo/self/a.test/com.example.bar/a`, `at:space/${did}/com.example.foo/self/${did}`,
    `at://${did}/com.example.foo/` + 'a'.repeat(512), `at://${did}/com.example.foo/` + 'a'.repeat(513),
    `at://${did}#/` + 'a'.repeat(8192 - 39), `at://${did}#/` + 'a'.repeat(8192 - 38), `at://${did}#/` + 'a'.repeat(8192 - 37),
  ],
  cid: [cid, 'bafkreib62fj4jugyx3jvpbv4sxllo5y2lviq66gffmkuqs3bhakpexrlam', 'QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWWCHeR',
    'zdpuAyvkgEDQm9TenwGkd5eNaosSxjgEYd8QatfPetgB1CdEZ'],
  datetime: ['2026-01-02T03:04:05Z', '2026-01-02T03:04:05.678Z', '2026-01-02T03:04:05+01:00', '2026-01-02T03:04:05.123456789-23:59',
    '2024-02-29T23:59:60Z', '0001-01-01T00:00:00Z', '0000-01-01T00:00:00Z', '0010-12-31T23:00:00+02:00', '2026-02-31T00:00:00Z'],
  did: [did, 'did:web:a.test%3A80', 'did:key:zQ3sh', 'did:x:a:b', 'did:m:' + 'v'.repeat(2042), 'did:m:' + 'v'.repeat(2043)],
  handle: ['a.test', 'alice.bsky.social', 'XN--a.Com', 'a-b.c-d.e2', '1.2.c3', 'a'.repeat(63) + '.test', 'a'.repeat(64) + '.test',
    ('a'.repeat(49) + '.').repeat(5) + 'com', ('a'.repeat(49) + '.').repeat(5) + 'coms', 'laptop.local', 'a.invalid'],
  language: [
    'en', 'EN', 'En', 'engl', 'aaaaaaaa', 'eng', 'en-US', 'en-us', 'zh-Hant-TW', 'zh-cmn-Hans-CN', 'zh-cmn-yue-nan-Hans', 'sl-rozaj-biske',
    'de-1996', 'de-1996-1996', 'de-1996-1997', 'sl-rozaj-ROZAJ', 'en-a-bbb', 'en-a-bbb-a-ccc', 'en-a-bbb-A-ccc', 'en-a-bbb-b-ccc',
    'en-a-bbb-ccc-dd', 'en-a-b', 'x-a', 'X-whatever-x', 'x-123456789', 'en-x-a-a', 'en-a-bbb-x-a-ccc', 'x', 'i-klingon', 'I-KLINGON',
    'en-GB-oed', 'en-gb-oed', 'sgn-BE-FR', 'zh-min', 'zh-min-nan', 'art-lojban', 'no-bok', 'i-default', 'en-419', 'en-1234', 'en-aaa-bbb-ccc-ddd',
    'de-419-DE', 'a-DE', 'ar-a-aaa-b-bbb-a-ccc', 'en-0-aa-0-bb', 'en-0-aa-1-bb', 'abcde-aaaaa-aaaaa', 'en\n', '',
  ],
  nsid: ['com.example.foo', 'com.example.fooBar2', 'a.b.c', 'com.ex-ample.foo', 'com.1.foo', '1.b.c', 'com.example.2foo', 'com.example.f-o',
    'com.' + 'a'.repeat(63) + '.foo', 'com.' + 'a'.repeat(64) + '.foo', 'a.b.' + 'c'.repeat(63), 'a.b.' + 'c'.repeat(64),
    ('a'.repeat(49) + '.').repeat(6) + 'a'.repeat(17), ('a'.repeat(49) + '.').repeat(6) + 'a'.repeat(18)],
  'record-key': ['self', '3jui7kd54zh2y', 'a:b_c~d.e-f', '.', '..', '...', 'a'.repeat(512), 'a'.repeat(513)],
  'space-ref': [],
  tid: ['3jui7kd54zh2y', 'j222222222222', 'k222222222222', '2222222222222'],
  uri: ['https://a.test/b?c#d', 'did:plc:a', 'at://a.test/b', 'mailto:a@b.test', 'dns:a', 'x:', 'x:/', 'x://', 'x:///a', 'a1+b.c-d:e',
    'A:b', '1:b', 'ipfs://a b', 'https://\u00e9.test', 'go:\u00a0', 'a'.repeat(80) + ':b', 'a'.repeat(81) + ':b', 'a'.repeat(82) + ':b'],
}
const alphabet = [...'aAzZ019.-_~:/?#%@+$&\'()*,;=![]\\ "|\n\t', 'x-', '-a-', '/', '//', '#/', '%41', '%zz', '\u00e9', '\u0130', '\ufeff', '\u0085', '\ud83d\ude00', '\u0000']

const strings = new Set()
for (const list of Object.values(seeds)) {
  for (const seed of list) {
    strings.add(seed)
    for (let i = 0; i < 120; i++) {
      let s = seed
      for (let edits = 1 + rand(3); edits > 0; edits--) {
        const i = rand(s.length + 1)
        const parts = s.split(/([-./:#])/)
        switch (rand(7)) {
          case 0: s = s.slice(0, i) + pick(alphabet) + s.slice(i); break
          case 1: s = s.slice(0, i) + s.slice(i + 1); break
          case 2: s = s.slice(0, i) + pick(alphabet) + s.slice(i + 1); break
          case 3: s = s.slice(0, i) + (s[i] ?? '').toUpperCase() + s.slice(i + 1); break
          case 4: s += pick(['-', '.', '/', ':', '#/']) + pick(parts); break // a segment again
          case 5: parts.splice(rand(parts.length), 1 + rand(2)); s = parts.join(''); break
          case 6: s = s.slice(0, i) + s.slice(i).replace(/\d/, () => rand(10)); break
        }
      }
      if (s.isWellFormed()) strings.add(s)
    }
  }
}
const names = Object.keys(seeds)
const formats = {}
for (const s of strings) formats[s] = names.filter((f) => isStringFormat(s, f)).join(' ')

// Code points picked for their parts in the segmentation rules.
const points = ['a', ' ', '\r', '\n', '\t', '\u0300', '\u0301', '\u200d', '\u200c', '\ufe0f', '\u1100', '\u1161', '\u11a8', '\uac00', '\uac01',
  '\u0600', '\u0903', '\u0915', '\u094d', '\u0937', '\u093c', '\u0995', '\u09cd', '\u09b7', '\u0c15', '\u0c4d', '\u0d15', '\u0d4d', '\u0e33',
  '\u0b95', '\u0bcd', '\u1000', '\u1039', '\u{1f1e6}', '\u{1f1e7}', '\u{1f600}', '\u{1f468}', '\u{1f3fd}', '\u{1f469}', '\u2764', '#', '\u20e3',
  '\u{e0067}', '\u{e007f}', '\u{1f3f4}', '\u0e01', '\u{110bd}', '\u{11f02}', '\u00ad', '\u2028', '\u1b05', '\u1b44', '\u{16d67}', '\u{113d1}', '\u{11392}', '\u{113d0}']
const graphemes = {}
for (let i = 0; i < 12000; i++) {
  let s = ''
  for (let n = 1 + rand(8); n > 0; n--) s += pick(points)
  graphemes[s] = graphemeLen(s)
}
process.stdout.write(zlib.gzipSync(JSON.stringify({ formats, graphemes }), { level: 9 }))
