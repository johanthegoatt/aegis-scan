import { test } from 'node:test';
import assert from 'node:assert/strict';
import { isPublicAddress, normalizeTarget, ScanError, safeLookup } from '../lib/net.js';

test('normalizeTarget accepts what people type', () => {
  assert.equal(normalizeTarget('Example.com'), 'example.com');
  assert.equal(normalizeTarget('  https://www.Example.com/about?x=1 '), 'www.example.com');
  assert.equal(normalizeTarget('http://shop.example.co.uk'), 'shop.example.co.uk');
  assert.equal(normalizeTarget('example.com.'), 'example.com');
  assert.equal(normalizeTarget('bücher.de'), 'xn--bcher-kva.de');
});

test('normalizeTarget rejects anything that is not a public domain', () => {
  for (const bad of [
    '', '   ', 'localhost', 'http://localhost:3000', '127.0.0.1', 'http://10.0.0.1/', '[::1]',
    'http://169.254.169.254/latest', 'ftp://example.com', 'file:///etc/passwd', 'javascript:alert(1)',
    'example', 'printer.local', 'db.internal', 'https://user:pw@example.com', 'example.com:8080',
    'http://2130706433', 'http://0x7f.1', 'exa mple.com', '-bad.com', 'x'.repeat(2100),
  ]) {
    assert.throws(() => normalizeTarget(bad), ScanError, `should reject ${JSON.stringify(bad).slice(0, 40)}`);
  }
});

test('isPublicAddress blocks private, loopback, link-local and mapped ranges', () => {
  for (const ip of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.1.1', '169.254.169.254',
    '100.64.0.1', '0.0.0.0', '224.0.0.1', '255.255.255.255', '::1', '::', 'fe80::1', 'fd00::1',
    '::ffff:127.0.0.1', '::ffff:10.0.0.1', '::ffff:7f00:1', '0:0:0:0:0:ffff:a9fe:a9fe', '64:ff9b::a00:1', '2001:db8::1', 'not-an-ip']) {
    assert.equal(isPublicAddress(ip), false, ip);
  }
  for (const ip of ['1.1.1.1', '8.8.8.8', '93.184.216.34', '172.32.0.1', '2606:4700:4700::1111', '::ffff:1.1.1.1']) {
    assert.equal(isPublicAddress(ip), true, ip);
  }
});

test('safeLookup refuses a host that resolves to loopback', async () => {
  const err = await new Promise((resolve) => safeLookup('localhost', {}, (e) => resolve(e)));
  assert.ok(err);
  assert.equal(err.code, 'EPRIVATE');
});

test('safeLookup supports the all:true form Node uses for happy eyeballs', async () => {
  const result = await new Promise((resolve) => safeLookup('one.one.one.one', { all: true }, (e, list) => resolve(e || list)));
  if (result instanceof Error) return; // offline test run; covered by the localhost case
  assert.ok(Array.isArray(result) && result.length > 0);
  assert.ok(result.every((a) => isPublicAddress(a.address)));
});
