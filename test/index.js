const crypto = require('crypto')
const fs = require('fs')
const jsonist = require('jsonist')
const jwt = require('jsonwebtoken')
const path = require('path')
const tape = require('tape')
const Authentic = require('../')

const publicKey = fs.readFileSync(path.join(__dirname, 'rsa-public.pem'), 'utf8')
const privateKey = fs.readFileSync(path.join(__dirname, 'rsa-private.pem'), 'utf8')
const server = 'https://auth.scalehaus.io'
const audience = 'https://admin.scalehaus.io'
const otherApp = 'https://other.scalehaus.io'
const now = Math.floor(Date.now() / 1000)
const session = {
  email: 'chet@scalehaus.io',
  aud: audience,
  authMethod: 'google',
  iat: now - 10,
  exp: now + 600
}

const get = jsonist.get
const ok = { statusCode: 200 }
const revokedEmail = 'expired@scalehaus.io'
const revokedHash = crypto.createHash('sha256').update(revokedEmail).digest('hex')

jsonist.get = (url, cb) => {
  if (url === server + '/auth/public-key') {
    return setImmediate(cb, null, { data: { publicKey } }, ok)
  }
  if (url === server + '/auth/expired') {
    return setImmediate(cb, null, { [revokedHash]: now }, ok)
  }
  if (url === server + '/offline/public-key') {
    return setImmediate(cb, null, { data: { publicKey } }, ok)
  }
  if (url === server + '/offline/expired') {
    return setImmediate(cb, new Error('No expiry data'))
  }
  if (url.endsWith('/public-key')) {
    const statusCode = url.includes('/key-down/') ? 503 : 200
    return setImmediate(cb, null, { data: { publicKey } }, { statusCode })
  }
  if (url.endsWith('/expired')) {
    const broken = {
      'api-down': [503, {}],
      empty: [200, null],
      array: [200, []],
      message: [200, { error: 'unavailable' }],
      invalid: [200, { [revokedHash]: 'bad cutoff' }]
    }
    const [statusCode, body] = broken[new URL(url).pathname.split('/')[1]]
    return setImmediate(cb, null, body, { statusCode })
  }
  throw new Error('Unexpected URL: ' + url)
}

function sign (claims = {}, opts = {}) {
  const payload = { ...session, ...claims }
  for (const key of Object.keys(payload)) {
    if (payload[key] === undefined) delete payload[key]
  }
  return jwt.sign(payload, privateKey, {
    algorithm: 'RS256',
    ...opts
  })
}

function verify (opts, token, cb) {
  const auth = Authentic({ server, audience, ...opts })
  request(auth, token, cb)
}

function request (auth, token, cb) {
  // Request headers must never select the expected audience.
  const headers = { origin: otherApp, host: new URL(otherApp).host }
  if (token !== undefined) headers.authorization = 'Bearer ' + token
  auth({ method: 'GET', headers }, { setHeader () {} }, cb)
}

tape('validates all configured origins and options at startup', t => {
  for (const invalid of [
    null, '', '*', [], [audience, null], [[audience]], new Array(1),
    {}, 42, 'https://*.scalehaus.io', 'ftp://admin.scalehaus.io', 'https://user@admin.scalehaus.io',
    'https://ADMIN.scalehaus.io', audience + ':443', audience + '/',
    audience + '/login', audience + '?x', audience + '#fragment'
  ]) {
    t.throws(() => Authentic({ server, audience: invalid }), /audience/, String(invalid))
  }
  for (const invalid of ['false', 0, null]) {
    t.throws(() => Authentic({ server, audience, allowLocalhost: invalid }), /allowLocalhost/)
  }
  t.throws(() => Authentic({ server, audience, authMethod: 'typo' }), /authMethod/)
  t.end()
})

tape('no authorization header remains anonymous', t => {
  verify({}, undefined, (err, data) => {
    t.ifError(err)
    t.equal(data, undefined)
    t.end()
  })
})

tape('accepts a matching session with optional Google and expiry checks', t => {
  verify({ authMethod: 'google', checkExpiredList: true }, sign(), (err, data) => {
    t.ifError(err)
    t.deepEqual(data, session)
    t.end()
  })
})

tape('accepts other sign-in methods unless restricted, including on nondefault ports', t => {
  const aud = audience + ':8443'
  verify({ audience: aud }, sign({ aud, authMethod: 'password' }), (err, data) => {
    t.ifError(err)
    t.equal(data && data.aud, aud)
    t.end()
  })
})

tape('fails closed if the configured expiry list cannot be fetched', t => {
  verify({ prefix: '/offline', checkExpiredList: true }, sign(), (err, data) => {
    t.equal(err && err.statusCode, 500)
    t.equal(data, undefined)
    t.end()
  })
})

for (const prefix of ['/key-down', '/api-down', '/empty', '/array', '/message', '/invalid']) {
  tape('fails closed on an unusable trust response: ' + prefix, t => {
    verify({ prefix, checkExpiredList: prefix !== '/key-down' }, sign(), (err, data) => {
      t.equal(err && err.statusCode, 500)
      t.equal(data, undefined)
      t.end()
    })
  })
}

function rejects (name, token, opts = {}, errorName = 'JsonWebTokenError') {
  tape('rejects ' + name, t => {
    verify(opts, token, (err, data) => {
      t.equal(err && err.statusCode, 401)
      t.equal(err && err.name, errorName)
      t.equal(data, undefined)
      t.end()
    })
  })
}

function accepts (name, token, opts) {
  tape('accepts ' + name, t => {
    verify(opts, token, (err, data) => {
      t.ifError(err)
      t.deepEqual(data, jwt.decode(token))
      t.end()
    })
  })
}

const legacy = sign({ aud: undefined, authMethod: undefined, exp: undefined, expiresIn: '30d' })
const unrestricted = { audience: undefined }
accepts('a 1.0 token without aud or exp', legacy, unrestricted)
accepts('fractional expiration on a scoped token', sign({ exp: now + 60.5 }), {})
accepts('a signed audience without imposing new time or email rules', sign({ email: 'chet@internal', exp: undefined }, { noTimestamp: true }), {})
accepts('a 1.0 token with remote expiry checking', legacy, { ...unrestricted, checkExpiredList: true })
accepts('a scoped token without an audience policy', sign({ aud: otherApp }), unrestricted)
accepts('a Google token without aud under method-only policy', sign({ aud: undefined }), { ...unrestricted, authMethod: 'google' })
rejects('a legacy token under method-only policy', legacy, { ...unrestricted, authMethod: 'google' })
rejects('a malformed token with default options', 'not a jwt', unrestricted)
rejects('an expired token with default options', sign({ exp: now - 1 }), unrestricted, 'TokenExpiredError')
rejects('a revoked token with no audience policy', sign({ email: revokedEmail, aud: undefined }), { ...unrestricted, checkExpiredList: true }, 'RemoteExpiryError')

const preview = 'https://branch-42.preview.scalehaus.io'
const previews = /^https:\/\/[\w-]+\.preview\.scalehaus\.io$/
const mixed = { audience: [otherApp, audience, previews] }
accepts('a second exact origin', sign(), mixed)
accepts('a preview matching a mixed list', sign({ aud: preview }), mixed)
accepts('a single regex', sign({ aud: preview }), { audience: previews })
accepts('a trusted origin when localhost is disabled', sign(), { allowLocalhost: false })
accepts('an explicitly configured HTTP origin', sign({ aud: 'http://dev.example.com' }), { audience: 'http://dev.example.com' })
rejects('an unlisted preview', sign({ aud: preview + '.example.com' }), mixed)
rejects('a missing audience under a permissive regex', sign({ aud: undefined }), { audience: /.*/ })
rejects('an array of configured audiences', sign({ aud: [audience, otherApp] }), mixed)
rejects('a path under a permissive regex', sign({ aud: audience + '/login' }), { audience: /.*/ })
rejects('a custom scheme under a permissive regex', sign({ aud: 'app://localhost' }), { audience: /.*/ })

tape('stateful patterns are deterministic across requests without mutating caller state', t => {
  const pattern = /^https:\/\/admin\.scalehaus\.io$/gy
  pattern.lastIndex = 3
  const auth = Authentic({ server, audience: pattern })
  const token = sign()
  request(auth, token, err => {
    t.ifError(err)
    request(auth, token, err => {
      t.ifError(err)
      t.equal(pattern.lastIndex, 3)
      t.end()
    })
  })
})

for (const aud of ['http://localhost', 'https://localhost:8443', 'http://127.0.0.1:3000', 'https://[::1]:5173']) {
  accepts(aud + ' by default', sign({ aud }), {})
  rejects(aud + ' when disabled despite broad regex', sign({ aud }), { audience: /.*/, allowLocalhost: false })
}
for (const aud of ['http://localhost.example.com', 'http://localhost.', 'https://notlocalhost', 'http://127.0.0.2', 'http://127.1', 'http://[::2]', 'http://localhost:3000/cb']) {
  rejects('localhost lookalike ' + aud, sign({ aud }))
}
const local = { aud: 'http://localhost:3000' }
const otherKey = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey
rejects('a local token signed by another issuer', jwt.sign({ ...session, ...local }, otherKey, { algorithm: 'RS256' }))
rejects('a local token even when explicitly matched if disabled', sign(local), { audience: local.aud, allowLocalhost: false })
rejects('an expired local token', sign({ ...local, exp: now - 1 }), {}, 'TokenExpiredError')
rejects('a revoked local token', sign({ ...local, email: revokedEmail }), { checkExpiredList: true }, 'RemoteExpiryError')
rejects('a local password session under Google policy', sign({ ...local, authMethod: 'password' }), { authMethod: 'google' })
rejects('a local token with a different signing algorithm', sign(local, { algorithm: 'RS512' }))

rejects('malformed token', 'not a jwt')
rejects('empty bearer token', '')
rejects('wrong signing algorithm', sign({}, { algorithm: 'RS512' }))
rejects('expired session', sign({ exp: now - 1 }), {}, 'TokenExpiredError')
rejects('future activation', sign({ nbf: now + 300 }), {}, 'NotBeforeError')
rejects('revoked session', sign({ email: revokedEmail }), { checkExpiredList: true }, 'RemoteExpiryError')
rejects('missing audience', sign({ aud: undefined }))
rejects('other app even when request origin matches token', sign({ aud: otherApp }))
rejects('different port', sign({ aud: audience + ':8443' }))
rejects('noncanonical audience', sign({ aud: audience + '/' }))
rejects('single-element audience array', sign({ aud: [audience] }))
rejects('multi-app token', sign({ aud: [audience, otherApp] }))
rejects('missing authentication method under Google policy', sign({ authMethod: undefined }), { authMethod: 'google' })
rejects('password session under Google policy', sign({ authMethod: 'password' }), { authMethod: 'google' })
rejects('missing email during remote expiry checking', sign({ email: undefined }), { checkExpiredList: true })

tape('cleanup', t => {
  jsonist.get = get
  t.end()
})
