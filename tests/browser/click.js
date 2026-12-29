// Clicks through the whole page in a real browser (Chromium), in one language, and fails on the first surprise.
// Usage: node click.js http://127.0.0.1:PORT en|ar        (run by tests/test_browser.py; needs the `playwright` package)
// At the end every button, box and list of index.html must have been used at least once: a new one without a step here fails.
const { chromium } = require("playwright");
const assert = require("node:assert/strict"), fs = require("node:fs"), path = require("node:path");
const [url, lang] = process.argv.slice(2), AR = lang === "ar", ROOT = path.join(__dirname, "../..");
const dict = JSON.parse(fs.readFileSync(path.join(ROOT, "polc/gui/ar.json"), "utf8"));
const T = (s) => AR ? dict.exact[s] || (() => { throw new Error("no Arabic for: " + s); })() : s;
let step = "", done = 0;

(async () => {
  const browser = await chromium.launch(process.env.POLC_BROWSER ? { channel: process.env.POLC_BROWSER } : {}), ctx = await browser.newContext({ acceptDownloads: true, viewport: { width: 1360, height: 900 } });
  await ctx.grantPermissions(["clipboard-read", "clipboard-write"], { origin: url });
  await ctx.addInitScript(() => {      // remember every control that was used
    const mark = (e) => { const s = JSON.parse(sessionStorage.used || "{}"); for (let n = e.target; n && n.id !== undefined; n = n.parentElement) if (n.id) s[n.id] = 1; sessionStorage.used = JSON.stringify(s); };
    for (const k of ["click", "change", "input"]) document.addEventListener(k, mark, true); });
  const page = await ctx.newPage(), problems = [];
  page.on("pageerror", (e) => problems.push(`${step}: ${e.message}`));
  page.on("console", (m) => { if (m.type() === "error") problems.push(`${step}: console: ${m.text()}`); });
  page.on("request", (r) => { if (!r.url().startsWith(url) && !/^(blob|data):/.test(r.url())) problems.push(`${step}: asked another server: ${r.url()}`); });
  const $ = (s, o) => page.locator(s, o), text = () => $("#policy").inputValue(), run = async (name, fn) => { step = name; await fn(); done++; };
  const idle = async () => { await page.waitForFunction(() => last && last.text === text && !timer); };
  const has = async (sel, s) => { await page.waitForFunction(([q, x]) => [...document.querySelectorAll(q)].some(e => e.textContent.includes(x)), [sel, s], { timeout: 5000 }).catch(async () => {
    throw new Error(`${sel} should say "${s}" but says: ${(await $(sel).allTextContents()).join(" | ").slice(0, 600)}`); }); };
  const go = async (v) => { await $(`.rail a[href="#${v}"]`).click(); await $("#v-" + v).waitFor({ state: "visible" }); };
  const write = async (s) => { await go("rules"); await $("#m-text").click(); await $("#policy").fill(s); await idle(); await $("#m-cards").click(); };
  const file = async (btn) => { const [d] = await Promise.all([page.waitForEvent("download"), $(btn).click()]); return [d.suggestedFilename(), fs.readFileSync(await d.path(), "utf8")]; };
  const english = async (where) => {   // Arabic page: whole English sentences that a person can see
    if (!AR) return;
    const left = await page.evaluate(() => { const out = [], w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT); let n;
      while ((n = w.nextNode())) { const p = n.parentElement; if (!p.checkVisibility() || p.closest("code,pre,textarea,script,svg,bdi,[dir=ltr],#diff .change,.told b,#fr-say")) continue;
        if (/[A-Za-z]{3,} [a-z]{2,} [a-z]{2,}/.test(n.data.replace(/`[^`]*`/g, ""))) out.push(n.data.trim()); } return out; });
    if (left.length) problems.push(`${where}: still English: ${left.slice(0, 4).join(" | ")}`); };

  await run("open", async () => { await page.goto(url); await page.waitForFunction(() => typeof last !== "undefined" && last);
    if (AR) { await Promise.all([page.waitForNavigation(), $("#lang").click()]); await page.waitForFunction(() => last); assert.equal(await page.evaluate(() => document.documentElement.dir), "rtl"); }
    await english("rules"); });

  await run("every ready example", async () => {
    const n = await $("#templates button").count(); assert.ok(n >= 5);
    for (let i = 0; i < n; i++) { await $("#new").click(); await english("examples"); await $("#templates button").nth(i).click(); await idle();
      assert.equal(await page.evaluate(() => last.ok), true, `example ${i} has errors`); for (const v of ["rules", "access", "test", "file"]) { await go(v); await english(`example ${i}, ${v}`); } }
    await $("#new").click(); await $("#d-new .cancel").click(); });

  await write("policy shop\ndirection forward\ndefault deny\nstateful yes\n\nnet desks = 10.20.0.0/24\nnet pay = 10.50.1.10\nport web = 443\n\nrule R10 allow tcp from desks to pay port web\n");

  await run("add a network", async () => { await $("#add-net").click(); await $("#fn-name").fill("Bad Name"); await $("#fn-values").fill("10.60.0.0/24"); await $("#f-name .primary").click();
    await has("#fn-err", T("Use small letters, digits and _ only, starting with a letter.")); await english("network window");
    await $("#fn-name").fill("guests"); await $("#fn-values").fill("10.60.0.0/33x"); await $("#f-name .primary").click(); assert.equal(await $("#d-name").evaluate(d => d.open), true);
    await $("#fn-values").fill("10.60.0.0/24"); await $("#f-name .primary").click(); await idle(); assert.match(await text(), /^net guests = 10\.60\.0\.0\/24$/m); });
  await run("add a service from the list", async () => { await $("#add-port").click(); await page.getByRole("button", { name: "ssh", exact: true }).first().click(); await english("service window"); await $("#f-name .primary").click(); await idle(); assert.match(await text(), /^port ssh = 22$/m); });
  await run("add a zone", async () => { for (const [n, c] of [["lan", "eth1"], ["wan", "eth0"]]) { await $("#add-zone").click(); await $("#fn-name").fill(n); await $("#fn-values").fill(c); await $("#f-name .primary").click(); await idle(); } assert.match(await text(), /^zone lan = eth1$/m); });
  await run("add hours", async () => { await $("#add-time").click(); await $("#fn-name").fill("office"); await $("#fn-values").fill("monday 8"); await $("#f-name .primary").click(); await has("#fn-err", T("Hours look like mon-fri 08:00-18:00."));
    await $("#fn-values").fill("mon-fri 08:00-18:00"); await $("#f-name .primary").click(); await idle(); assert.match(await text(), /^timezone /m); });
  await run("rename a network", async () => { await $('#nets button[aria-label*="desks"]').first().click(); await $("#fn-name").fill("staff"); await $("#f-name .primary").click(); await idle(); assert.match(await text(), /from staff to pay/); });

  await run("add a rule with every option", async () => {
    await $("#add-rule").click(); await $("#fr-ok").click(); await has("#fr-err", T("Fill in From, To and the service.")); await english("rule window");
    await $("#fr-src-c button", { hasText: "guests" }).click(); await $("#fr-dst").fill("pay"); await $("#fr-port-c button", { hasText: "ssh" }).click();
    await $("#fr-in").selectOption("lan"); await $("#fr-out").selectOption("wan"); await $("#d-rule summary").click();
    await $("#fr-id").fill("GUEST-SSH"); await $("#fr-exp").fill("2099-01-31"); await $("#fr-during").selectOption("office"); await $("#fr-limit").fill("ten"); await $("#fr-conn").fill("20"); await $("#fr-log").check(); await $("#fr-top").check();
    await $("#fr-ok").click(); await has("#fr-err", T("A limit looks like 10/minute, and the number of open connections is a plain number."));
    await $("#fr-limit").fill("10/minute"); await $("#fr-each").uncheck(); await $("#fr-each").check(); await english("rule window"); await $("#fr-ok").click(); await idle();
    assert.match(await text(), /^rule GUEST-SSH allow tcp from guests in lan to pay in wan port ssh during office limit 10\/minute each connections 20 each log expires 2099-01-31$/m);
    assert.equal(await $("#rule-list li .meta b").first().textContent(), "GUEST-SSH"); assert.equal(await page.evaluate(() => last.ok), true); });
  await run("refuse, everyone except, ping", async () => { await $("#add-rule").click(); await $("#f-rule input[value=reject]").check({ force: true }); await $("#fr-src").fill("staff"); await $("#fr-src-not").check(); await $("#fr-dst").fill("guests"); await $("#fr-dst-not").check(); await $("#fr-dst-not").uncheck();
    await $("#fr-proto").selectOption("icmp"); await has("#fr-act-hint", T("Refuse answers at once that the connection is not allowed. Good for your own people.")); await $("#fr-ok").click(); await idle(); assert.match(await text(), /reject icmp from not staff to guests type echo-request/); });
  await run("cancel changes nothing", async () => { const was = await text(); await $("#add-rule").click(); await $("#d-rule .cancel").click(); await $("#add-net").click(); await $("#d-name .cancel").click(); assert.equal(await text(), was); });

  await run("move, edit, delete, undo, redo", async () => {
    const ids = () => $("#rule-list li .meta b").allTextContents(), tool = (i, n) => $("#rule-list li").nth(i).locator(".tools button").nth(n), was = await ids();
    await tool(1, 0).click(); await idle(); assert.deepEqual((await ids()).slice(0, 2), [was[1], was[0]]); await tool(0, 1).click(); await idle(); assert.deepEqual(await ids(), was);
    await $("#rule-list li").nth(1).locator(".grip").dragTo($("#rule-list li").nth(0)); await idle(); assert.equal((await ids())[0], was[1]); await $("#undo").click(); await idle(); assert.deepEqual(await ids(), was);
    await tool(1, 2).click(); await $("#fr-ok").click(); await idle(); const n = was.length; await tool(n - 1, 3).click(); await idle(); assert.equal((await ids()).length, n - 1);
    await $("#toast button").click(); await idle(); assert.equal((await ids()).length, n); await $("#redo").click(); await idle(); assert.equal((await ids()).length, n - 1);
    await page.keyboard.press("Control+z"); await idle(); assert.equal((await ids()).length, n); await page.keyboard.press("Control+y"); await idle(); assert.equal((await ids()).length, n - 1); await $("#undo").click(); await idle(); });
  await run("default action", async () => { await $("#default-row button").click(); await idle(); assert.match(await text(), /^default allow$/m); await $("#default-row button").click(); await idle(); assert.match(await text(), /^default deny$/m); });

  await run("address translation, every kind", async () => {
    const nat = async (kind, boxes) => { await $("#add-nat").click(); await $("#ft-kind").selectOption(kind); for (const [id, v] of Object.entries(boxes)) id === "ft-proto" ? await $("#" + id).selectOption(v) : await $("#" + id).fill(v); await english("translation window"); await $("#f-nat .primary").click(); await idle(); };
    await $("#add-nat").click(); await $("#ft-src").fill(""); await $("#f-nat .primary").click(); await has("#ft-err", T("Fill in the empty boxes.")); await $("#d-nat .cancel").click();
    await nat("snat", { "ft-src": "staff", "ft-oif": "wan", "ft-new": "203.0.113.6" }); await nat("masquerade", { "ft-src": "guests", "ft-oif": "wan" });
    await nat("netmap", { "ft-src": "10.61.0.0/28", "ft-oif": "wan", "ft-net": "198.51.100.16/28" }); await nat("dnat", { "ft-pub": "203.0.113.5", "ft-ports": "8443", "ft-to": "10.30.0.80, 10.30.0.81", "ft-toport": "443", "ft-iif": "wan", "ft-proto": "tcp" });
    const t = await text(); for (const want of [/^snat N1 from staff out wan to 203\.0\.113\.6$/m, /^masquerade N2 from guests out wan$/m, /^netmap N3 /m, /^dnat N4 tcp to 203\.0\.113\.5 port 8443 in wan -> 10\.30\.0\.80, 10\.30\.0\.81 port 443$/m]) assert.match(t, want);
    assert.equal(await page.evaluate(() => last.ok), true, JSON.stringify(await page.evaluate(() => last.errors))); await $("#nat li button").first().click(); await $("#ft-new").fill("203.0.113.7"); await $("#f-nat .primary").click(); await idle(); assert.match(await text(), /to 203\.0\.113\.7$/m);
    await $("#nat li").nth(2).locator("button").nth(1).click(); await idle(); assert.doesNotMatch(await text(), /netmap/); await english("rules with everything"); });

  await run("conditions: true, then broken", async () => {
    await $("#add-expect").click(); await $("#fr-src").fill("guests"); await $("#fr-dst").fill("pay"); await $("#fr-port").fill("web"); await english("condition window"); await $("#fr-ok").click(); await idle();
    assert.match(await text(), /^expect MUST1 deny tcp from guests to pay port web$/m); await has("#expects", T("True"));
    await write((await text()).replace("from staff to pay", "from staff, guests to pay")); await has("#expects", T("Broken")); assert.equal(await $("#download").isDisabled(), true); await english("broken condition");
    await $("#issues button.where").first().click(); assert.equal(await $("#textmode").isVisible(), true); await $("#m-cards").click();
    await $("#undo").click(); await idle(); await has("#expects", T("True")); assert.equal(await page.evaluate(() => last.ok), true); });

  await run("text editor", async () => { await $("#m-text").click(); const was = await text(); await $("#policy").fill(was + "rule BAD allow tcp from nobody to pay port web\n"); await page.keyboard.press("Control+Enter"); await idle();
    await english("an error"); assert.equal(await page.evaluate(() => last.ok), false); await go("file"); await english("file with errors"); await go("access"); await english("table with errors"); await go("rules"); await $("#pill").click(); await $("#undo").click(); await idle(); await $("#check-now").click(); await $("#m-cards").click(); });

  await run("settings", async () => { for (const k of ["antispoof", "log_default", "clamp_mss"]) { await $("#s-" + k).check(); await idle(); assert.match(await text(), new RegExp(`^${k} yes$`, "m")); await $("#s-" + k).uncheck(); await idle(); }
    await $("#s-log_limit").fill("5"); await $("#s-log_limit").blur(); await idle(); await $("#s-timezone").fill("Africa/Cairo"); await $("#s-timezone").blur(); await idle(); assert.match(await text(), /^timezone Africa\/Cairo$/m); await english("clock by city");
    await $("#s-timezone").fill("utc+2"); await $("#s-timezone").blur(); await idle(); });

  await run("try it on the drawing", async () => { await $('#scene .node[data-end=src][data-name="staff"]').click(); await $('#scene .node[data-end=dst][data-name="pay"]').click(); await $("#trial .verdict").waitFor(); await english("drawing test");
    await $("#trial .after button").first().click(); await $("#v-test").waitFor({ state: "visible" }); await $("#steps li").first().waitFor(); });
  await run("test a connection", async () => { await $("#q-src").fill("10.60.0.9"); await $("#q-dst").fill("10.50.1.10"); await $("#q-proto").selectOption("tcp"); await $("#q-port").fill("443"); await $("#q-in").selectOption("lan"); await $("#q-out").selectOption("wan"); await $("#q-at").fill("mon 09:00"); await $("#ask").click();
    await has("#verdict", T("Blocked")); await english("test a connection"); await $("#q-at").fill(""); await $("#q-src").fill("10.20.0.9"); await $("#ask").click(); await has("#verdict", T("Allowed"));
    await $("#q-src").fill("10.20.0.999"); await $("#ask").click(); await $("#verdict .bad").waitFor(); await english("bad address"); await $("#q-proto").selectOption("icmp"); assert.equal(await $("#q-port-l").isVisible(), false);
    await $("#q-proto").selectOption("tcp"); for (let i = 0; i < await $("#tries button").count(); i++) { await $("#tries button").nth(i).click(); await $("#verdict .verdict").waitFor(); }
    await $("#q-src").fill("10.60.0.9"); await $("#q-dst").fill("10.50.1.10"); await $("#q-proto").selectOption("udp"); await $("#q-port").fill("53"); await $("#q-in").selectOption("lan"); await $("#q-out").selectOption("wan"); await $("#ask").click(); await has("#verdict", T("Blocked")); await $("#keep-bar").waitFor({ state: "visible" }); await $("#q-port").fill("54"); await $("#keep").click(); await page.waitForFunction(() => text.includes("MUST2")); await idle();
    assert.match(await text(), /^expect MUST2 deny udp from 10\.60\.0\.9 in lan to 10\.50\.1\.10 in wan port 53$/m); assert.equal(await page.evaluate(() => last.ok), true); });

  await run("an answer that depends on the hour is no condition", async () => { await go("test"); const was = await text(); await $("#q-src").fill("10.60.0.9"); await $("#q-port").fill("22"); await $("#q-proto").selectOption("tcp"); await $("#q-at").fill("mon 09:00"); await $("#ask").click(); await has("#verdict", T("Allowed"));
    await $("#keep").click(); await has("#toast", T("This answer changes with the hours, so it can't be a condition that is always true.")); assert.equal(await text(), was); await $("#q-at").fill(""); });

  await run("compare versions", async () => { await go("compare"); await $("#use-base").click(); await $("#diff .change").first().waitFor(); await english("compare"); await $("#mark-base").click(); await $("#diff .status.ok").waitFor();
    await $("#old-box summary").click(); await $("#old").fill("policy shop\ndirection forward\ndefault deny\n"); await $("#compare-btn").click(); await $("#diff .change").first().waitFor(); await english("compare with pasted text");
    const [ch] = await Promise.all([page.waitForEvent("filechooser"), $("#open-old").click()]); await ch.setFiles(path.join(ROOT, "examples/pos_payments.pol")); await page.waitForFunction(() => document.getElementById("old").value.includes("pos_payments")); await $("#diff .change").first().waitFor(); await $("#old").fill("nonsense"); await $("#compare-btn").click(); await $("#diff .bad").waitFor(); await english("compare with nonsense"); });

  await run("firewall file and downloads", async () => { await go("file"); await $("#full summary").click(); const nft = await $("#nft").textContent(); assert.match(nft, /table inet polc_shop/); await english("firewall file");
    await $("#copy").click(); await has("#toast", T("Copied")); assert.equal((await page.evaluate(() => navigator.clipboard.readText())).replaceAll("\r\n", "\n"), nft);   // Windows gives its own line ends
    assert.deepEqual(await file("#download2"), ["shop.nft", nft]); const [n, sh] = await file("#script"); assert.equal(n, "shop.sh"); assert.match(sh, /^#!\/bin\/sh/);
    await $("#download").click(); await english("download window"); assert.deepEqual(await file("#download3"), ["shop.nft", nft]); await $("#download").click(); await $("#how-load").click(); await $("#load").waitFor({ state: "visible" }); await $("#download").click(); await $("#d-file .cancel").click();
    const [pn, pol] = await file("#save"); assert.equal(pn, "shop.pol"); assert.equal(pol, await text()); });
  await run("open a saved file", async () => { const [ch] = await Promise.all([page.waitForEvent("filechooser"), $("#open").click()]); await ch.setFiles(path.join(ROOT, "examples/store_dualstack.pol")); await page.waitForFunction(() => text.includes("policy    store_dual\n")); await idle();  });

  await run("import every maker", async () => { await go("rules"); await $("#import").click(); await $("#im-read").click(); await has("#im-err", T("Paste the rules first.")); await $("#d-import details summary").click(); await english("import window"); await $("#im-text").fill("hello"); await $("#im-read").click(); await english("import of nonsense"); await page.waitForFunction(() => $("im-err").textContent.length > 12); await $("#d-import .cancel").first().click();
    for (const f of ["asa.cfg", "fortigate.conf", "huawei.cfg", "paloalto.set"]) { await $("#import").click(); const [ch] = await Promise.all([page.waitForEvent("filechooser"), $("#im-file").click()]); await ch.setFiles(path.join(ROOT, "examples/other-firewalls", f)); await $("#im-out").waitFor({ state: "visible" }); await english("import " + f);
      if (await $("#im-out .templates button").count()) await $("#im-out .templates button").first().click(); await english("import result " + f); await $("#im-out .foot .primary").click(); await idle(); await $("#import-note").waitFor({ state: "visible" }); await $("#import-note summary").click(); await english("rules from " + f);
      assert.match(await text(), /^# (imported|converted) from /m); if (await page.evaluate(() => last.draft)) { for (const v of ["access", "test", "file"]) { await go(v); await english(`undecided, ${v}`); } await go("rules"); await $("#issues .fix").first().click(); await english("decide window"); await $("#d-rule .cancel").click(); } } });

  await run("a machine that protects itself", async () => { await write("policy web1\ndirection forward\ndefault deny\n"); await $("#s-direction").selectOption("input"); await idle(); await $("#add-nat").click(); await $("#ft-pub").fill("self"); await $("#ft-ports").fill("80"); await $("#ft-newport").fill("8080"); await $("#f-nat .primary").click(); await idle(); assert.match(await text(), /redirect N1 tcp to self port 80 -> port 8080/);
    await $("#add-rule").click(); await $("#fr-src").fill("any"); await $("#fr-port").fill("22, 23"); await $("#fr-ok").click(); await idle(); await english("risky rules"); await $("#issues li").first().waitFor(); assert.ok(await page.evaluate(() => last.notes.some(n => n.code === "N602") && last.notes.some(n => n.code === "N603")));
    for (const v of ["rules", "access", "test", "file", "learn"]) { await go(v); await english(`own machine, ${v}`); } await go("rules"); await $("#s-direction").selectOption("output"); await idle(); await english("output"); });
  await run("two tabs, reload, theme", async () => { const two = await ctx.newPage(); await two.goto(url); await two.waitForFunction(() => last); await write("policy tabs\ndirection forward\ndefault deny\n"); await two.waitForFunction(() => text.includes("policy tabs")); await two.close();
    await page.reload(); await page.waitForFunction(() => last); assert.match(await text(), /policy tabs/); await $("#theme").click(); assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), "dark"); await $("#theme").click(); });
  await run("nothing runs as code", async () => { await write('policy x\ndirection forward\ndefault deny\nnet a = 10.0.0.1 # <img src=x onerror="window.hacked=1">\nrule <img/src=x/onerror=window.hacked=1> allow tcp from a to any port 1\n'); await $("#m-text").click(); await page.waitForTimeout(200); assert.equal(await page.evaluate(() => window.hacked), undefined); await $("#undo").click(); await idle(); await $("#m-cards").click(); });
  await run("narrow screen", async () => { for (const w of [390, 768]) { await page.setViewportSize({ width: w, height: 800 }); for (const v of ["rules", "access", "test", "compare", "file", "learn"]) { await go(v); const over = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth); if (over > 1) problems.push(`${v} is ${over}px wider than a ${w}px screen`); } } });
  await run("language back", async () => { await page.setViewportSize({ width: 1360, height: 900 }); await Promise.all([page.waitForNavigation(), $("#lang").click()]); await page.waitForFunction(() => last); assert.equal(await page.evaluate(() => document.documentElement.dir || "ltr"), AR ? "ltr" : "rtl"); });

  step = "every control used"; const unused = await page.evaluate(() => { const used = JSON.parse(sessionStorage.used); return [...document.querySelectorAll("button[id],input[id],select[id],textarea[id]")].map(e => e.id).filter(id => !used[id] && !/^upload/.test(id)); });
  if (unused.length) problems.push("never used by this test: " + unused.join(", "));
  await browser.close();
  console.log(JSON.stringify({ steps: done, problems })); process.exit(problems.length ? 1 : 0);
})().catch((e) => { console.log(JSON.stringify({ steps: done, failed: step, error: String(e.message || e).slice(0, 900) })); process.exit(1); });
