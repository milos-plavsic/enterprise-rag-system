'use strict';

function safeEndpoint(value) {
  const url = value instanceof URL ? value : new URL(value);
  return `${url.origin}${url.pathname}`;
}

module.exports = { safeEndpoint };
