// Invoked only by onboarding.py against a disposable PostgreSQL instance.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const {spawnSync} = require("node:child_process");
const path = require("node:path");
const {chromium} = require("playwright");

const {origin, endpoint, password, code, publicKey} = JSON.parse(fs.readFileSync(0, "utf8"));
const screenshots = process.env.REIGN_SCREENSHOTS;
const opts = process.env.CHROMIUM_PATH ? {executablePath:process.env.CHROMIUM_PATH} : {};
(async () => {
  const browser = await chromium.launch(opts);
  try {
    const page = await browser.newPage({viewport:{width:1240,height:880}});
    page.setDefaultTimeout(15000);
    await page.context().grantPermissions(["clipboard-read","clipboard-write"], {origin});
    const issues = [];
    page.on("pageerror", error => issues.push(error.name));
    page.on("console", msg => {if (msg.type() === "error") issues.push(msg.type())});
    await page.route("**/*", r => new URL(r.request().url()).origin === origin ? r.continue() : r.abort());
    async function layout(name) {
      for (const width of [1240, 980, 770, 390, 320]) {
        await page.setViewportSize({width, height:880});
        assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), name + " overflow " + width);
        if (screenshots && (width===1240 || width===390)) {
          await page.screenshot({path:screenshots+"/"+name+"-"+width+".png", fullPage:true});
        }
      }
      await page.setViewportSize({width:1240, height:880});
    }
    async function verifyShare(input, downloadName) {
      const selected = await page.inputValue("#"+input);
      await page.locator('[data-copy="'+input+'"]').click();
      assert.ok(await page.evaluate(v => navigator.clipboard.readText().then(s => s===v), selected));
      const download = page.waitForEvent("download");
      await page.locator("a[download]").click();
      const file = await download;
      assert.equal(file.suggestedFilename(), downloadName);
      const data = fs.readFileSync(await file.path());
      const src = await page.locator("figure img").getAttribute("src");
      assert.ok(src==="data:image/png;base64,"+data.toString("base64"));
      await file.delete();
      assert.ok(await page.locator("figure img").evaluate(img => img.complete && img.naturalWidth>400));
    }
    await page.goto(origin+"/");
    await page.locator("input[name=code]").waitFor();
    await layout("first-boot");
    await page.fill("input[name=code]", code);
    await page.fill("input[name=username]", "operator");
    await page.fill("input[name=password]", password);
    await page.fill("input[name=confirm]", password);
    await page.locator("form[action='/admin/setup'] button").click();
    await page.getByRole("heading",{name:"设置公共存储"}).waitFor();
    assert.ok((await page.innerText('main')).includes('PostgreSQL'));
    await layout("storage");
    await page.getByRole("link",{name:"稍后配置"}).click();
    await page.locator("input[name=public]").waitFor();
    await layout("addresses");
    await page.fill("input[name=public]", endpoint);
    await page.fill("input[name=lan]", "route://192.0.2.18:8788");
    await page.getByRole("button",{name:"保存并生成二维码"}).click();
    await page.locator("#server-link").waitFor();
    await layout("ordinary");
    const server = await page.inputValue("#server-link");
    await verifyShare("server-link", "reign-server.png");
    await page.getByText("旧版客户端分开填写").click();
    assert.equal(await page.inputValue("#server-address"), endpoint);
    await page.getByRole("link", {name:"内网", exact:true}).click();
    assert.ok((await page.inputValue("#server-link")).startsWith("route://192.0.2.18:8788#sha256="));
    await page.getByRole("link", {name:"公网", exact:true}).click();
    await page.fill("input[name=device_public]", publicKey);
    await page.getByRole("button",{name:"生成专属码"}).click();
    await page.locator("#device-link").waitFor();
    assert.ok(!(await page.content()).includes(endpoint));
    await verifyShare("device-link", "reign-device.png");
    await layout("dedicated");
    await page.getByRole("link",{name:"返回接入设置"}).click();
    for (const transport of [[], ["--tcp"]]) {
      const result = spawnSync(path.join(__dirname, "../target/debug/reign-client"),
        ["--server", server, "--approve", "--username", "operator", ...transport],
        {input:password+"\n",timeout:16000});
      assert.equal(result.status, 0);
    }
    await page.goto(origin+"/");
    const grants = page.locator(".grant");
    assert.equal(await grants.count(), 2);
    assert.match(await grants.first().innerText(), /最近来源 IP[\s\S]*127\.0\.0\.1/);
    assert.ok(await grants.first().locator("time").first().getAttribute("title"));
    await grants.first().locator("summary").click();
    assert.match(await grants.first().innerText(), /Route 原生登录/);
    await layout("grants");
    await grants.first().getByRole("button",{name:/撤销授权/}).click();
    await page.waitForFunction(() => document.querySelectorAll(".grant").length===1);
    assert.equal(await grants.count(),1);
    console.log("Two native authorizations, responsive activity details and individual revocation OK");
    await page.getByRole("button",{name:"退出登录"}).click();
    await page.locator("input[name=username]").waitFor();
    assert.deepEqual(issues, []);
    console.log("Browser setup, responsive layout, clipboard, PNG download and logout OK");
  } finally {
    await browser.close();
  }
})().catch(e=>{console.error(String(e.message).replaceAll(password,"[redacted]").replaceAll(code,"[redacted]").slice(0,360));process.exitCode=1});
