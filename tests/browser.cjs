// Optional browser inside the same private network. Trust only this run's TLS key.
const {chromium} = require(process.env.PLAYWRIGHT);
const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const {createHash, X509Certificate} = require('node:crypto');
const fs = require('node:fs');
const https = require('node:https');
const http = require('node:http');

async function test() {
    const dir = fs.mkdtempSync('/tmp/browser-');
    process.env.HOME = dir;
    process.env.FONTCONFIG_FILE = dir + "/fonts.conf";
    fs.writeFileSync(process.env.FONTCONFIG_FILE, "<fontconfig><dir>" + process.env.BROWSER_FONTS + "</dir><cachedir>" + dir + "</cachedir></fontconfig>");
    execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
        '-nodes', '-days', '1', '-subj', '/CN=mail.example.test', '-addext', 'subjectAltName=DNS:mail.example.test',
        '-keyout', dir + '/key', '-out', dir + '/cert']);
    const cert = fs.readFileSync(dir + '/cert');
    const pin = createHash('sha256').update(new X509Certificate(cert).publicKey.export({
        type: 'spki', format: 'der'
    })).digest('base64');
    let submissions = 0;
    const proxy = https.createServer({cert, key: fs.readFileSync(dir + '/key')}, (req, res) => {
        if (req.method === 'POST') submissions++;
        const upstream = http.request({host: '127.0.0.1', port: 8080, path: req.url,
            method: req.method, headers: req.headers}, reply => {
            res.writeHead(reply.statusCode, reply.headers);
            reply.pipe(res);
        });
        req.pipe(upstream);
    });
    await new Promise(resolve => proxy.listen(8443, '127.0.0.1', resolve));
    setTimeout(() => {console.error("Browser test timed out"); process.exit(1);}, 41000).unref();
    const browser = await chromium.launch({
        args: ['--disable-dev-shm-usage', '--ignore-certificate-errors-spki-list=' + pin]});
    try {
        const page = await browser.newPage({viewport: {width: 360, height: 800}, hasTouch: true});
        page.setDefaultTimeout(12000);
        await page.goto('https://mail.example.test:8443/');
        await page.fill('input[name=_user]', 'carol@family.test');
        await page.fill('input[name=_pass]', 'synthetic-test-password');
        await page.evaluate(() => document.querySelector('input[name=_pass]').form.submit());
        await page.waitForURL('**/*_action=mailseal');
        assert.equal(await page.locator('progress').getAttribute('value'), '1');
        assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 360);
        console.log('ready');
        await page.getByRole('heading', {name: 'Your mailbox is ready'}).waitFor();
        assert.equal(await page.locator('meta[http-equiv=refresh]').count(), 0);
        assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 360);
        await page.setViewportSize({width: 1280, height: 800});
        await page.locator('summary').click();
        assert.ok(await page.locator('details p').isVisible());
        await page.getByRole('link', {name: 'Return to sign in'}).click();
        await page.locator('input[name=_user]').waitFor();
        assert.equal(submissions, 1);
        await page.setViewportSize({width: 360, height: 800});
        const remember = page.locator('input[name=_mailseal_remember]');
        assert.equal(await remember.isChecked(), false);
        await page.getByText('Keep me signed in on this device', {exact: true}).tap();
        assert.equal(await remember.isChecked(), true);
        assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 360);
        await page.fill('input[name=_user]', 'carol@family.test');
        await page.fill('input[name=_pass]', 'synthetic-test-password');
        await page.evaluate(() => document.querySelector('input[name=_pass]').form.submit());
        await page.waitForURL(/_task=mail/);
        const credentials = (await page.context().cookies()).filter(c => c.name.startsWith('__Host-'));
        assert.equal(credentials.length, 2);
        const fresh = await browser.newContext();
        await fresh.addCookies(credentials);
        const returning = await fresh.newPage();
        await returning.goto('https://mail.example.test:8443/');
        await returning.waitForURL(/_task=mail/, {timeout: 6000});
        for (const old of credentials) {
            const rotated = (await fresh.cookies()).find(c => c.name === old.name);
            assert.ok(rotated && rotated.value !== old.value);
        }
        console.error('PASS opted-in HTTPS login and automatic login with both cookies rotated');
        console.error('PASS concurrent Chromium HTTPS login, mobile layout and automatic progress without resubmission');
    } finally {
        await browser.close();
        proxy.close();
    }
}
test().catch(error => { console.error(error); process.exit(1); });
