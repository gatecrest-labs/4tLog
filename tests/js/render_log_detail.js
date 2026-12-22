// Test harness for app/static/js/log_detail.js, driven by tests/test_log_detail.py.
// Reads [{name, fn, args}] as JSON on stdin; prints {name: result} as JSON.
const fs = require('fs');
const vm = require('vm');

const ctx = { console, Date, Math, Number, String, JSON, Array, Object, Set };
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[2], 'utf8'), ctx);

const cases = JSON.parse(fs.readFileSync(0, 'utf8'));
const out = {};
for (const c of cases) out[c.name] = ctx[c.fn](...c.args);
process.stdout.write(JSON.stringify(out));
