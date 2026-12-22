// Loaded into the reference with NODE_OPTIONS=--require: writes for how many
// seconds the collector has held up the main thread so far, and how often, to
// $GC_FILE, which loadgen reads with -metrics file:$GC_FILE.
const { PerformanceObserver } = require('node:perf_hooks')
const fs = require('node:fs')
let ms = 0
let runs = 0
new PerformanceObserver((list) => {
  for (const e of list.getEntries()) {
    ms += e.duration
    runs++
  }
}).observe({ entryTypes: ['gc'] })
setInterval(() => fs.writeFileSync(process.env.GC_FILE, `${ms / 1000} ${runs}`), 200).unref()
