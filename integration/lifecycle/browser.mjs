import assert from 'node:assert/strict';
import { setTimeout as delay } from 'node:timers/promises';
import { chromium } from 'playwright';

const { IDMUX_TEST_ORIGIN: origin, IDMUX_TEST_CERT_PIN: certificatePin } = process.env;
const url = new URL(origin);
assert.ok(url.origin === origin && url.protocol === 'https:' && ['127.0.0.1', '[::1]'].includes(url.hostname),
  'expected the local HTTPS test server');
assert.match(certificatePin, /^[A-Za-z0-9+/]{43}=$/);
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
  const expires = async res => (await res.headerValues('set-cookie'))
    .find(value => value.startsWith('IDMUX_SESSION='))?.match(/; Expires=([^;]+)/i)?.[1];
  const deadline = await expires(login);
  assert.ok(deadline);
  assert.equal(await expires(refresh), deadline);
  await visit(page, '/prepared/account', 'Demo account');
  assert.ok((await session(page))?.value === next.value, 'prepared replica rewrote the new cookie');
  await visit(page, '/current/account', 'Demo account');
  await page.close();
}

async function expectRecovery(page, path) {
  assert.ok(await session(page), 'the browser must still hold the session before recovery');
  assert.ok((await page.context().cookies(origin)).some(c => c.name === 'preference'));
  const res = await visit(page, path, 'Signed out');
  const original = res.request().redirectedFrom();
  assert.ok(original && original.url() === origin + path && !original.redirectedFrom());
  const redirect = await original.response();
  assert.equal(redirect.status(), 303);
  assert.equal(await redirect.headerValue('cache-control'), 'no-store');
  assert.equal(res.url(), origin + path + '?authuser=new');
  assert.ok(!(await session(page)), 'Chromium did not delete the composite cookie');
  const cookies = await page.context().cookies(origin);
  assert.ok(cookies.some(c => c.name === 'preference'), 'recovery cleared an unrelated cookie');
}

async function retiredKey() {
  const page = await browser.newPage();
  await visit(page, '/old/login?authuser=new', 'Demo account');
  await expectRecovery(page, '/current/account');
  await page.close();
}

async function expiry() {
  const long = await browser.newPage();
  const short = await browser.newPage();
  await visit(long, '/old/login?authuser=new', 'Demo account');
  await visit(short, '/short/login?authuser=new', 'Demo account');
  assert.ok(await session(short), 'Chromium did not store the short-lived cookie');

  // No requests while waiting: only the browser can remove this cookie.
  const stop = performance.now() + 12_000;
  while (await session(short)) {
    assert.ok(performance.now() < stop, 'Chromium kept the cookie past its short lifetime');
    await delay(100);
  }
  const anonymous = await visit(short, '/short/account', 'Signed out');
  assert.ok(!anonymous.request().redirectedFrom(), 'the browser sent an expired cookie');

  // The other browser still has its long-lived cookie. The short policy
  // must now clear it, even though the browser considers it live.
  await expectRecovery(long, '/short/account');
  await short.close();
  await long.close();
}

try {
  await rotation();
  await retiredKey();
  await expiry();
} finally {
  await browser.close();
}
