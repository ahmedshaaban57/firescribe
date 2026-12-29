// Takes every interface picture in docs/img. Start the page first: python3 -m polc gui --no-browser --port 8899
// Then: node tools/word/shots.js REPO [name ...]        (pngs are reduced to 256 colours at the end, like the old ones)
const {chromium} = require('playwright'), fs = require('fs'), {execFileSync} = require('child_process');
const U = 'http://127.0.0.1:8899/', REPO = process.argv[2], only = process.argv.slice(3);
const wait = (ms) => new Promise(r => setTimeout(r, ms));
const test = (s, d) => async (p) => { await p.click(`#scene .node[data-end=src][data-name="${s}"]`); await p.click(`#scene .node[data-end=dst][data-name="${d}"]`); await p.waitForSelector('#trial .verdict'); await p.mouse.move(5, 700); };
(async () => {
  const T = Object.fromEntries((await (await fetch(U + 'api/meta')).json()).templates.map(t => [t.id, t.text]));
  const SHOTS = {                         // name: [policy, page, width, height, options, steps]
    rules: [T.office, 'rules', 1500, 900, {}, test('guests', 'internal')],
    text: [T.office, 'rules', 1500, 900, {}, (p) => p.click('#m-text')],
    warning: [T.shop, 'rules', 1500, 900, {}, null],
    dark: [T.office, 'rules', 1500, 900, {theme: 'dark'}, test('guests', 'internal')],
    test: [T.office, 'test', 1500, 900, {}, async (p) => { await p.click('#tries button:text-is("GUEST-X")'); await wait(400); }],
    access: [T.office, 'access', 1500, 470, {}, null],
    file: [T.office, 'file', 1500, 900, {}, null],
    arabic: [T.shop, 'rules', 1280, 760, {lang: 'ar'}, null],
    options: [fs.readFileSync(REPO + '/examples/store_hours.pol', 'utf8'), 'rules', 1500, 1000, {}, null],
    import: [T.office, 'rules', 1500, 900, {}, async (p) => { await p.click('#import'); await p.fill('#im-text', fs.readFileSync(REPO + '/examples/other-firewalls/fortigate.conf', 'utf8')); await p.click('#im-read'); await p.waitForSelector('#im-out .primary'); }],
    expect: [T.office.replace(/^rule GUEST-X deny /m, 'rule GUEST-X allow'), 'rules', 1500, 1180, {}, async (p) => { await p.locator('.promises').scrollIntoViewIfNeeded(); await p.locator('#expects').evaluate(e => e.closest('.promises').scrollIntoView({block: 'end'})); }],
    router: [T.router, 'rules', 1500, 960, {}, null],
  };
  const b = await chromium.launch();
  await Promise.all(Object.entries(SHOTS).filter(([n]) => !only.length || only.includes(n)).map(async ([n, [text, page, width, height, o, steps]]) => {
    const c = await b.newContext({viewport: {width, height}, deviceScaleFactor: 2, reducedMotion: 'reduce'}), p = await c.newPage();
    await p.addInitScript((s) => Object.entries(s).forEach(([k, v]) => localStorage.setItem(k, v)), {policy: text, ...o});
    await p.goto(U + '#' + page); await p.waitForSelector('#pill:not(.idle)'); await wait(300);
    if (steps) { await steps(p); await wait(300); }
    const f = `${REPO}/docs/img/gui-${n}.png`; await p.screenshot({path: f}); execFileSync('convert', [f, '-colors', '256', f]); console.log(n);
  }));
  await b.close();
})();
