import assert from 'node:assert/strict';
import { chromium } from 'playwright';

const [origin, certificatePin] = process.argv.slice(2);
const browser = await chromium.launch({
  args: [`--ignore-certificate-errors-spki-list=${certificatePin}`],
});

async function visit(page, path, expected) {
  const res = await page.goto(origin + path);
  assert.equal(res.status(), 200, path);
  assert.equal((await page.locator('body').innerText()).trim(), expected, path);
  return res;
}

async function session(page) {
  const cookies = await page.context().cookies(origin);
  assert.ok(!cookies.some(c => c.name === 'idp'), 'native identity cookie in browser');
  return cookies.find(c => c.name === 'IDMUX_SESSION');
}

async function rotation() {
  const page = await browser.newPage();
  const login = await visit(page, '/old/login?authuser=new', 'Demo account');
  const first = await session(page);
  assert.ok(first?.secure && first.httpOnly && first.sameSite === 'Lax' && first.path === '/');
  assert.equal(await page.evaluate(() => document.cookie), '');
  await visit(page, '/overlap/account', 'Demo account');
  assert.ok((await session(page))?.value === first.value, 'read-only access replaced the cookie');
  const refresh = await visit(page, '/overlap/refresh', 'Demo account');
  const next = await session(page);
  assert.ok(next && next.value !== first.value, 'refresh did not replace the cookie');
  assert.ok(first.expires > 0 && next.expires > 0 && next.expires <= first.expires + 2,
    'rotation extended the lifetime stored in Chromium');
  // Max-Age is relative to receipt. Compare the absolute deadlines on the wire.
  const expires = async res => (await res.headerValue('set-cookie'))?.match(/; Expires=([^;]+)/i)?.[1];
  const deadline = await expires(login);
  assert.ok(deadline);
  assert.equal(await expires(refresh), deadline);
  await visit(page, '/current/account', 'Demo account');
  await page.close();
}

try {
  await rotation();
} finally {
  await browser.close();
}
