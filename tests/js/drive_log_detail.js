// Drives the pop-up in app/static/js/log_detail.js against a stand-in page,
// for tests/test_log_detail.py. Runs the script on stdin; prints its result.
const fs = require('fs');
const vm = require('vm');

const elements = {};
const docHandlers = {};
function element(dataset = {}) {
  const classes = new Set(['hidden']);
  return {
    dataset, handlers: {}, disabled: false, textContent: '', innerHTML: '',
    classList: {
      add: (c) => classes.add(c),
      remove: (c) => classes.delete(c),
      contains: (c) => classes.has(c),
      toggle: (c, on) => (on ? classes.add(c) : classes.delete(c)),
    },
    addEventListener(type, fn) { this.handlers[type] = fn; },
    setAttribute() {},
    focus() {},
  };
}
const tabs = ['summary', 'who', 'traffic', 'rule', 'all'].map((tab) => element({ tab }));
const document = {
  body: { style: {} },
  getElementById: (id) => (elements[id] ||= element()),
  querySelectorAll: () => tabs,
  addEventListener: (type, fn) => { docHandlers[type] = fn; },
};
const ctx = {
  document, console, Date, Math, Number, String, JSON, Array, Object, Set,
  press: (key) => docHandlers.keydown({ key, preventDefault() {} }),
  state: () => ({
    open: !document.getElementById('logDetail').classList.contains('hidden'),
    title: document.getElementById('detailTitle').textContent,
    prev: !document.getElementById('detailPrev').disabled,
    next: !document.getElementById('detailNext').disabled,
    body: document.getElementById('detailBody').innerHTML,
  }),
};
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[2], 'utf8') + '\n;wireLogDetail();', ctx);
process.stdout.write(JSON.stringify(vm.runInContext(fs.readFileSync(0, 'utf8'), ctx)));
