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
    setTimeout(() => {console.error("Browser test timed out"); process.exit(1);}, 75000).unref();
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
        const origin = 'https://mail.example.test:8443/';
        const oldCookies = (await fresh.cookies()).filter(c => c.name.startsWith('__Host-'));
        await returning.goto(origin + '?_task=settings');
        await returning.locator('#settings-menu a[href*="mailseal-password"]').click();
        await returning.locator('#ms-current').waitFor();
        assert.ok((await returning.locator('.ms-scope').textContent()).includes('mail.example.test'));
        for (const [width, height] of [[1440, 900], [390, 844], [320, 568]]) {
            await returning.setViewportSize({width, height});
            assert.ok(await returning.locator('#ms-password').evaluate(f => f.scrollWidth <= f.clientWidth + 1));
            assert.equal(await returning.locator('#ms-password input[type=password]').count(), 3);
            assert.equal(await returning.locator('#ms-password .ms-toggle:visible').count(), 3);
        }
        const beforePreview = submissions;
        const generate = returning.getByRole('button', {name: 'Generate a passphrase'});
        const suggestion = returning.locator('#ms-phrase');
        const use = returning.getByRole('button', {name: 'Use this phrase'});
        const password = returning.locator('#ms-new');
        const confirm = returning.locator('#ms-confirm');
        const currentField = returning.locator('#ms-current');
        const meter = returning.locator('#ms-strength');
        await currentField.fill('existing password');
        await password.fill('correct horse battery staple');
        await meter.filter({hasText:'Predictable'}).waitFor();
        await confirm.fill('untouched');
        assert.equal(await returning.evaluate(() => new Set(mailsealWords).size), 7776);
        // Force an out-of-range sample, then six known word indices.
        const knownSamples = () => returning.evaluate(() => {
            const samples = [65535, 0, 1, 2, 3, 4, 5];
            crypto.getRandomValues = array => {
                array[0] = samples.shift();
                if (!samples.length) delete crypto.getRandomValues;
                return array;
            };
        });
        await knownSamples();
        await generate.press('Enter');
        assert.equal(await suggestion.textContent(), 'abacus abdomen abdominal abide abiding ability');
        await returning.getByRole('button', {name:'Try another'}).click();
        const example = await suggestion.textContent();
        assert.match(example, /^[a-z-]+( [a-z-]+){5}$/);
        assert.ok(!example.startsWith('abacus abdomen abdominal abide'));
        assert.equal(await password.inputValue(), 'correct horse battery staple');
        assert.equal(await confirm.inputValue(), 'untouched');
        assert.ok(await returning.locator('#ms-password').evaluate(f => f.scrollWidth <= f.clientWidth + 1));
        assert.ok(await returning.evaluate(() => !new FormData(document.querySelector('#ms-password'))
            .getAll('_new').includes(document.querySelector('#ms-phrase').textContent)));
        await use.click();
        assert.equal(await password.inputValue(), example);
        assert.equal(await confirm.inputValue(), example);
        assert.equal(await currentField.inputValue(), 'existing password');
        assert.equal(await returning.locator('#ms-password input[type=password]').count(), 3);
        assert.equal(await suggestion.textContent(), '');
        assert.match(await meter.textContent(), /strong/i);
        for (const close of ['Escape', 'Dismiss', 'pagehide']) {
            await generate.click();
            if (close === 'Escape') await returning.keyboard.press('Escape');
            if (close === 'Dismiss') await returning.getByRole('button', {name:close}).click();
            if (close === 'pagehide') await returning.evaluate(() => window.dispatchEvent(new Event('pagehide')));
            assert.equal(await suggestion.textContent(), '');
            assert.equal(await password.inputValue(), example);
            assert.equal(await confirm.inputValue(), example);
        }
        assert.equal(submissions, beforePreview);
        console.error('PASS secure passphrase selection, rejection sampling, preview, dismissal and local meter');
        for (const [id, label] of [['current', 'current password'], ['new', 'new password'], ['confirm', 'password confirmation']]) {
            const field = returning.locator('#ms-' + id);
            const value = 'Preview only - ' + id;
            await field.fill(value);
            const button = returning.getByRole('button', {name: 'Show ' + label, exact: true});
            await button.click();
            assert.equal(await field.getAttribute('type'), 'text');
            assert.equal(await field.inputValue(), value);
            assert.equal(await returning.locator('#ms-password input[type=password]').count(), 2);
            await returning.getByRole('button', {name: 'Hide ' + label, exact: true}).press('Space');
            assert.equal(await field.getAttribute('type'), 'password');
            assert.equal(await field.inputValue(), value);
        }
        for (const event of ['Escape', 'pagehide', 'visibilitychange']) {
            await returning.getByRole('button', {name: 'Show new password'}).press('Enter');
            assert.equal(await returning.locator('#ms-new').getAttribute('type'), 'text');
            if (event === 'Escape') {
                await returning.keyboard.press('Escape');
            } else if (event === 'pagehide') {
                await returning.evaluate(() => window.dispatchEvent(new Event('pagehide')));
            } else {
                await returning.evaluate(() => {
                    Object.defineProperty(document, 'hidden', {value: true, configurable: true});
                    document.dispatchEvent(new Event('visibilitychange'));
                    delete document.hidden;
                });
            }
            assert.equal(await returning.locator('#ms-password input[type=password]').count(), 3);
        }
        assert.equal(submissions, beforePreview);
        console.error('PASS individual password preview, keyboard, automatic masking and no form submission');
        const current = 'synthetic-test-password';
        const next = 'abacus abdomen abdominal abide abiding ability';
        const submit = async (old, password, repeat, error) => {
            await returning.fill('#ms-current', old);
            await returning.fill('#ms-new', password);
            await returning.fill('#ms-confirm', repeat);
            await returning.getByRole('button', {name: 'Show new password'}).click();
            await returning.locator('#ms-password button[type=submit]').click();
            if (error) {
                await returning.getByRole('alert').filter({hasText:error}).waitFor();
                assert.equal(await returning.inputValue('#ms-current'), '');
            }
        };
        const bad = await returning.evaluate(async ({current, next}) => {
            const response = await fetch(location.href, {method:'POST', body:new URLSearchParams({
                _token:'bad', _current:current, _new:next, _confirm:next,
            })});
            return [response.status, /Invalid request|Request (?:security )?check failed/i.test(await response.text())];
        }, {current,next});
        assert.ok([400,403].includes(bad[0]) || bad[1]);
        await submit('incorrect', next, next, 'current password is incorrect');
        await submit(current, 'tiny', 'tiny', 'at least 16');
        await submit(current, next, 'different', 'do not match');
        await submit(current, current, current, 'different password');
        await submit(current, 'aaaaaaaaaaaaaaaa', 'aaaaaaaaaaaaaaaa', 'too predictable');
        assert.deepEqual((await fresh.cookies()).filter(c => c.name.startsWith('__Host-')).map(c => c.value).sort(),
            oldCookies.map(c => c.value).sort());
        await page.goto(origin + '?_task=settings');
        await page.locator('#settings-menu').waitFor({state:'attached'});
        console.error('PASS rejected weak passwords leave other sessions and remember cookies intact');
        await returning.locator('#ms-password').evaluate(f => {
            const fake = document.createElement('input');
            fake.name = '_user'; fake.type = 'hidden'; fake.value = 'alice@example.test'; f.append(fake);
        });
        await currentField.fill(current);
        await knownSamples();
        await generate.click();
        await use.click();
        assert.equal(await password.inputValue(), next);
        await returning.getByRole('button', {name: 'Show new password'}).click();
        await returning.locator('#ms-password button[type=submit]').click();
        await returning.getByText('Password changed. Sign in again with your new password.').waitFor();
        assert.equal((await fresh.cookies()).filter(c => c.name.startsWith('__Host-')).length, 0);
        await page.goto(origin + '?_task=settings');
        await page.locator('input[name=_user]').waitFor();
        const replay = await browser.newContext();
        await replay.addCookies(oldCookies);
        const expired = await replay.newPage();
        await expired.goto(origin);
        await expired.locator('input[name=_user]').waitFor();
        await returning.getByRole('link', {name:'Sign in'}).click();
        await returning.fill('input[name=_user]', 'carol@family.test');
        await returning.fill('input[name=_pass]', next);
        await returning.evaluate(() => document.querySelector('input[name=_pass]').form.submit());
        await returning.waitForURL(/_task=mail/);
        console.error('PASS password validation, CSRF, user binding, local change, session and cookie revocation, new login');
    } finally {
        await browser.close();
        proxy.close();
    }
}
test().catch(error => { console.error(error); process.exit(1); });
