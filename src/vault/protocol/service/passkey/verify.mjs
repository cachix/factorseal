import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const { verifyRegistrationResponse, verifyAuthenticationResponse } =
  await import(pathToFileURL(process.argv[1]).href);
const fixture = JSON.parse(readFileSync(0, 'utf8'));

const registration = await verifyRegistrationResponse({
  response: fixture.registration,
  expectedChallenge: fixture.registrationChallenge,
  expectedOrigin: fixture.origin,
  expectedRPID: fixture.rpId,
  supportedAlgorithmIDs: [fixture.algorithm],
  requireUserVerification: true,
});
assert.equal(registration.verified, true);
assert.equal(registration.registrationInfo.credential.id, fixture.assertion.id);
assert.equal(registration.registrationInfo.credentialDeviceType, 'multiDevice');
assert.equal(registration.registrationInfo.credentialBackedUp, false);

const expected = {
  expectedChallenge: fixture.assertionChallenge,
  expectedOrigin: fixture.origin,
  expectedRPID: fixture.rpId,
  credential: registration.registrationInfo.credential,
  requireUserVerification: true,
};
const assertion = await verifyAuthenticationResponse({ ...expected, response: fixture.assertion });
assert.equal(assertion.verified, true);

for (const [field, replacement, expectedField] of [
  ['challenge', fixture.registrationChallenge, 'expectedChallenge'],
  ['origin', 'https://other.example.test', 'expectedOrigin'],
]) {
  const response = structuredClone(fixture.assertion);
  const clientData = JSON.parse(Buffer.from(response.response.clientDataJSON, 'base64url'));
  clientData[field] = replacement;
  response.response.clientDataJSON = Buffer.from(JSON.stringify(clientData)).toString('base64url');
  // Change the expected value too so the signature itself must reject the
  // modification, even after the relying party's equality checks pass.
  const result = await verifyAuthenticationResponse({ ...expected, [expectedField]: replacement, response });
  assert.equal(result.verified, false);
}
