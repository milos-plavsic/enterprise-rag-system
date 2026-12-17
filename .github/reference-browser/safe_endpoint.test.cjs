'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { safeEndpoint } = require('../../scripts/reference_url.cjs');

test('safeEndpoint omits URL userinfo, query parameters and fragments', () => {
  assert.equal(
    safeEndpoint('https://client:password@idp.example/realm/auth?session_code=secret&code=secret#access_token=secret'),
    'https://idp.example/realm/auth'
  );
});
