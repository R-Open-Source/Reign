// Run against a disposable local instance. Read the test administrator password
// from stdin, never from command-line arguments or a fixture in the repository.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const {spawn} = require('node:child_process');
const {once} = require('node:events');
const {chromium} = require('playwright');

const password = fs.readFileSync(0, 'utf8').trim();
const issuer = process.env.REIGN_TEST_ISSUER || 'http://localhost:8780';
const options = process.env.CHROMIUM_PATH ? {executablePath: process.env.CHROMIUM_PATH} : {};

async function test(browser, device) {
  const page = await browser.newPage({viewport:device ? {width:375, height:812} : {width:1200, height:800}});
  page.setDefaultTimeout(12000);
  const cli = spawn(process.env.REIGN_CLIENT || 'target/debug/reign-client',
    ['--issuer', issuer, '--verify', device ? '--device' : '--no-open']);
  const exit = once(cli, 'close');
  let output = '';
  cli.stdout.on('data', s => { output += s });
  cli.stderr.on('data', s => { output += s });
  try {
    await Promise.race([once(cli.stdout,'data'), exit]);
    const url = output.match(/https?:\/\/\S+/)?.[0];
    assert.ok(url && url.startsWith(issuer+'/'), 'missing login URL');
    await page.goto(url);
    await page.fill('input[name=username]', 'admin');
    await page.fill('input[name=password]', password);
    await page.click('button[type=submit]');
    if (device) {
      const code = output.match(/[A-Z2-9]{4}-[A-Z2-9]{4}/)[0];
      await page.fill('input[name=user_code]', code);
      await page.click('button[type=submit]');
      assert.equal(await page.innerText('.device strong'), code);
    } else {
      // A forged state must not consume the actual local callback.
      const callback = new URL(url).searchParams.get('redirect_uri');
      const invalid = await fetch(callback+'?state=wrong&code=bad');
      assert.equal(invalid.status, 400);
    }
    assert.equal(await page.innerText('h1'), '确认授权');
    assert.ok((await page.innerText('.lead')).includes('Reign CLI'));
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.REIGN_SCREENSHOTS)
      await page.screenshot({path:process.env.REIGN_SCREENSHOTS+(device?'/device.png':'/authorize.png')});
    await page.click('button[value=allow]');
    assert.ok((await page.innerText('body')).includes(device?'设备已获授权':'已登录'));
    const [status] = await Promise.race([exit,new Promise((_,reject)=>setTimeout(()=>reject(new Error('CLI timeout')),20000).unref())]);
    assert.equal(status,0);
    assert.ok(output.includes('刷新成功，已撤销'));
    await page.goto(issuer+'/');
    await page.getByRole('button',{name:'退出登录'}).click();
    await page.getByRole('heading',{name:'登录账号'}).waitFor();
    console.log(device?'device flow + rotation + revocation OK':'loopback + state + PKCE + rotation + revocation OK');
  } finally {
    if(cli.exitCode===null) cli.kill();
    await page.close();
  }
}

async function serviceCenter(browser, directory) {
  const page = await browser.newPage({viewport:{width:1200,height:840}});
  page.setDefaultTimeout(22000);
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  async function capture(name) {
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.REIGN_SCREENSHOTS) await page.screenshot({
      path:process.env.REIGN_SCREENSHOTS+'/'+name+'.png',fullPage:true
    });
  }
  async function upload(version) {
    const chooser = page.waitForEvent('filechooser');
    await page.getByRole('button',{name:'导入签名包'}).click();
    await (await chooser).setFiles(directory+'/'+version+'.reign');
    await page.getByRole('heading',{name:'确认服务包'}).waitFor();
  }
  async function manage(name) {
    await page.locator('details.control summary').click();
    await page.getByRole('button',{name,exact:true}).click();
  }
  try {
    await page.goto(issuer+'/admin/services');
    await page.fill('input[name=username]','admin');
    await page.fill('input[name=password]',password);
    await page.getByRole('button',{name:'登录'}).click();
    await page.getByRole('heading',{name:'服务中心'}).waitFor();
    await capture('services-empty');
    await upload('1.0.0');
    await page.locator('details.manifest summary').click();
    assert.ok((await page.innerText('main')).includes('relay-lab:read'));
    await capture('preview');
    await page.getByRole('button',{name:'批准并安装'}).click();
    await page.locator('.service .enabled').waitFor();
    await capture('running');
    await page.goto(issuer+'/admin/data?service=relay-lab');
    await page.getByRole('button',{name:'立即备份'}).click();
    await page.locator('.backup').waitFor();
    await page.fill('input[name="value.label"]','浏览器验证');
    await page.fill('input[name="value.access_key"]','browser-test-only-value');
    await page.getByRole('button',{name:'保存并重启服务'}).click();
    await page.getByPlaceholder('已设置，留空保留原值').waitFor();
    assert.ok(!(await page.content()).includes('browser-test-only-value'));
    await capture('data');
    await page.setViewportSize({width:375,height:820});
    await page.getByText('恢复此备份',{exact:true}).click();
    await capture('data-small');
    await page.locator('details.confirm[open] input[name=confirm]').fill('relay-lab');
    await page.getByRole('button',{name:'确认恢复'}).click();
    await page.locator('.backup').nth(1).waitFor();
    await page.getByPlaceholder('尚未设置').waitFor();
    await page.getByText('查看日志',{exact:true}).click();
    await page.locator('.policy summary').click();
    await page.locator('input[name=retention_days]').fill('5');
    await page.getByRole('button',{name:'保存策略'}).click();
    await page.getByText('日志策略已更新。').waitFor();
    await page.getByRole('button',{name:'自动刷新'}).click();
    await page.locator('#feed-status').filter({hasText:'已刷新'}).waitFor();
    await page.getByRole('button',{name:'暂停刷新'}).click();
    await page.locator('.log-entry summary').first().click();
    await page.locator('.advanced summary').click();
    await capture('logs-small');
    await page.setViewportSize({width:1200,height:840});
    await page.locator('.policy summary').click();
    await capture('logs');
    const downloading = page.waitForEvent('download');
    await page.getByText('下载诊断包').click();
    const download = await downloading;
    assert.equal(download.suggestedFilename(),'reign-diagnostic.json');
    const diagnostic = JSON.parse(fs.readFileSync(await download.path(),'utf8'));
    assert.ok(diagnostic.logs.length>0);
    assert.equal(diagnostic.components.length,1);
    await download.delete();
    await page.getByRole('link',{name:'审计记录',exact:true}).click();
    await page.fill('input[name=q]','backup.create');
    await page.getByRole('button',{name:'筛选'}).click();
    await page.locator('.log-entry summary').first().click();
    await capture('audit');
    await page.setViewportSize({width:320,height:720});
    await capture('audit-small');
    await page.getByRole('link',{name:'服务中心',exact:true}).click();
    await page.locator('.service .enabled').waitFor();
    console.log('Managed data, config, backup, restore, live log filter, diagnostic and audit UI OK');
    await page.setViewportSize({width:375,height:820});
    await upload('1.1.0');
    await page.locator('details.manifest summary').click();
    await capture('preview-small');
    await page.getByRole('button',{name:'等待空闲后更新'}).click();
    await page.locator('.service .enabled').waitFor();
    assert.ok((await page.innerText('.service')).includes('1.1.0'));
    await capture('running-small');
    await manage('回滚到 1.0.0');
    await page.locator('.service .enabled').waitFor();
    assert.ok((await page.innerText('.service')).includes('1.0.0'));
    await manage('停用并断开连接');
    await page.getByText('已停用',{exact:true}).waitFor();
    await manage('卸载并保留数据');
    await page.getByRole('heading',{name:'已安装（0）'}).waitFor();
    assert.deepEqual(errors,[]);
    console.log('Service Center desktop and mobile upload, approval, update, rollback and uninstall OK');
  } finally { await page.close(); }
}

(async()=>{
  const browser=await chromium.launch(options);
  try {
    await test(browser,false);
    await test(browser,true);
    if (process.env.REIGN_TEST_PACKAGES) await serviceCenter(browser,process.env.REIGN_TEST_PACKAGES);
  }
  finally { await browser.close(); }
})().catch(e=>{console.error(e); process.exitCode=1});
