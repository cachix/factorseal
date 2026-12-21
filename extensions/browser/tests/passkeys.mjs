// Launched by the Rust Chromium lifecycle test with a private native host registration.
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { cp, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { verifyAuthenticationResponse, verifyRegistrationResponse } from '@simplewebauthn/server';
import { chromium } from 'playwright-core';

const [phase, site, extensionId, origin, registrationOrigin] = process.argv.slice(2);
const config = process.env.XDG_CONFIG_HOME;
// Cold Chromium startup and virtual TPM operations can take longer under KVM.
const guest = Boolean(process.env.FACTORSEAL_VM_ROLE);
const browserTimeout = guest ? 90000 : 15000;
const requestTimeout = guest ? 60000 : 10000;
assert.ok(['register', 'synced', 'restored', 'removed'].includes(phase) && config && extensionId,
  'Run this fixture through the Chromium lifecycle Rust test');
const account = 'alice@example.test';
const expected = { expectedOrigin: origin, expectedRPID: 'example.test', requireUserVerification: true };
const registrations = join(site, 'registrations.json');
const challenge = () => randomBytes(32).toString('base64url');

async function launch() {
  const extension = join(config, 'extension');
  await cp(new URL('../dist/chromium/', import.meta.url), extension, { recursive: true });
  // Grant detection on just the fixture site without a headless permission dialog.
  const path = join(extension, 'manifest.json');
  const manifest = JSON.parse(await readFile(path, 'utf8'));
  manifest.host_permissions = [origin + '/*'];
  await writeFile(path, JSON.stringify(manifest));

  return chromium.launchPersistentContext(join(config, 'chromium'), {
    channel: 'chromium',
    executablePath: process.env.FACTORSEAL_CHROMIUM,
    chromiumSandbox: true,
    args: ['--disable-extensions-except=' + extension, '--load-extension=' + extension],
    timeout: browserTimeout,
  });
}

function creationOptions(algorithms, name = account, exclude = []) {
  return {
    rp: { id: expected.expectedRPID, name: 'Passkey test' },
    user: { id: 'AQID', name, displayName: 'Test' },
    challenge: challenge(),
    pubKeyCredParams: algorithms.map(alg => ({ type: 'public-key', alg })),
    excludeCredentials: exclude.map(id => ({ type: 'public-key', id })),
    authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
    extensions: { credProps: true },
    timeout: requestTimeout,
  };
}

async function create(page, options) {
  return page.evaluate(async options => {
    const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options);
    const credential = await navigator.credentials.create({ publicKey });
    if (!(credential instanceof PublicKeyCredential)
        || !(credential.response instanceof AuthenticatorAttestationResponse)) {
      throw new Error('Invalid registration result');
    }
    return credential.toJSON();
  }, options);
}

async function verifyRegistration({ options, response, algorithm }) {
  assert.equal(response.response.publicKeyAlgorithm, algorithm);
  assert.equal(response.clientExtensionResults.credProps.rk, true);
  const result = await verifyRegistrationResponse({
    ...expected, expectedOrigin: registrationOrigin, response, expectedChallenge: options.challenge, supportedAlgorithmIDs: [algorithm],
  });
  assert.equal(result.verified, true);
  assert.equal(result.registrationInfo.credentialDeviceType, 'multiDevice');
  assert.equal(result.registrationInfo.credentialBackedUp, false);
  return result.registrationInfo.credential;
}

async function authenticate(page, credential, discoverable = false) {
  const options = { rpId: expected.expectedRPID, challenge: challenge(), userVerification: 'required', timeout: requestTimeout };
  if (!discoverable) options.allowCredentials = [{ type: 'public-key', id: credential.id }];
  const response = await page.evaluate(async options => {
    const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options);
    const result = await navigator.credentials.get({ publicKey });
    if (!(result.response instanceof AuthenticatorAssertionResponse)) throw new Error('Invalid assertion');
    return result.toJSON();
  }, options);
  assert.equal(response.id, credential.id);
  assert.equal(response.response.userHandle, 'AQID');
  const result = await verifyAuthenticationResponse({
    ...expected, credential, response, expectedChallenge: options.challenge,
  });
  assert.equal(result.verified, true);
  assert.equal(result.authenticationInfo.newCounter, 0);
}

async function waitForStatus(worker, expectedStatus) {
  for (let attempt = 0; attempt < 100; attempt++) {
    if (await worker.evaluate(() => status) === expectedStatus) return;
    await delay(50);
  }
  assert.equal(await worker.evaluate(() => status), expectedStatus);
}

async function checkCancellation(page, worker) {
  await assert.rejects(create(page, creationOptions([-48, -7], 'deny')), /NotAllowedError/);
  await waitForStatus(worker, 'denied');
  for (const action of ['abort', 'switch tabs', 'navigate']) {
    await page.evaluate(options => {
      const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options);
      window.controller = new AbortController();
      window.pending = navigator.credentials.create({ publicKey, signal: controller.signal })
        .then(() => 'unexpected credential', error => error.name);
    }, creationOptions([-48], 'pending'));
    await waitForStatus(worker, 'awaiting_approval');
    if (action === 'abort') {
      assert.equal(await page.evaluate(() => { controller.abort(); return pending; }), 'AbortError');
    } else if (action === 'switch tabs') {
      const other = await page.context().newPage();
      await other.bringToFront();
      assert.equal(await page.evaluate(() => pending), 'NotAllowedError');
      await other.close();
      await page.bringToFront();
    } else {
      await page.goto(origin + '/next');
    }
    for (let attempt = 0; attempt < 100 && await worker.evaluate(() => !!active); attempt++) {
      await delay(50);
    }
    assert.equal(await worker.evaluate(() => !!active), false);
  }
}

async function enableNative(page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
}

async function register(page, worker) {
  const records = [];
  for (const [algorithm, offered] of [[-48, [-48, -49]], [-49, [-35, -49, -48]], [-35, [-7, -35]]]) {
    const options = creationOptions(offered);
    const response = await create(page, options);
    const record = { options, response, algorithm };
    const credential = await verifyRegistration(record);
    await authenticate(page, credential, records.length === 0);
    records.push(record);
    console.log('Verified registration and assertion for COSE', algorithm);
  }
  await writeFile(registrations, JSON.stringify(records));
  const excluded = creationOptions([-48], account, [records[0].response.id]);
  await assert.rejects(create(page, excluded), /InvalidStateError/);
  await enableNative(page);
  await checkCancellation(page, worker);
  for (const algorithms of [[-7], [-35, -7]]) {
    const native = await create(page, creationOptions(algorithms, 'native'));
    assert.equal(native.response.publicKeyAlgorithm, -7);
  }
  await waitForStatus(worker, 'use_native');
}

async function run(context) {
  context.setDefaultTimeout(browserTimeout);
  const page = context.pages()[0];
  const worker = context.serviceWorkers()[0] ?? await context.waitForEvent('serviceworker');
  assert.equal(new URL(worker.url()).hostname, extensionId);
  await page.goto('chrome-extension://' + extensionId + '/popup.html');
  if (phase !== 'removed') await page.locator('#pair').click();
  await page.locator('#controls').waitFor({ state: 'visible' });
  await page.waitForFunction(async () => (await chrome.scripting.getRegisteredContentScripts())
    .some(script => script.id === 'factorseal-passkey-main'));

  // Serve a local synthetic HTTPS RP without installing a test CA or disabling TLS checks.
  await page.route(origin + '/**', route => route.fulfill({
    contentType: 'text/html',
    body: '<!doctype html><title>Passkey fixture</title><script>window.readyAtStart = Object.hasOwn(navigator.credentials, "create")</script>',
  }));
  await page.goto(origin);
  assert.equal(await page.evaluate(() => window.readyAtStart), true);
  if (phase === 'register') return register(page, worker);
  const records = JSON.parse(await readFile(registrations, 'utf8'));
  for (const record of records) {
    const credential = await verifyRegistration(record);
    if (phase === 'removed' && record.algorithm === -48) {
      await enableNative(page);
      await assert.rejects(authenticate(page, credential), /NotAllowedError/);
      await waitForStatus(worker, 'use_native');
    } else {
      await authenticate(page, credential);
    }
  }
  if (phase === 'restored' || phase === 'removed') {
    const revoke = phase === 'restored';
    const options = creationOptions([-48, -7], revoke ? 'revoke' : 'seal');
    await assert.rejects(create(page, options), /NotAllowedError/);
    await waitForStatus(worker, revoke ? 'revoked' : 'sealed');
  }
}

const context = await launch();
try {
  console.log('Chromium', context.browser().version(), phase);
  await run(context);
  console.log('Passed', phase);
} catch (error) {
  const worker = context.serviceWorkers()[0];
  if (worker) console.error('Extension status:', await worker.evaluate(() => status).catch(() => 'unavailable'));
  throw error;
} finally {
  await context.close();
}
