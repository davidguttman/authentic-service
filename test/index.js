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
  // Request headers must never select the expected audience.
  const headers = { origin: otherApp, host: new URL(otherApp).host }
  if (token !== undefined) headers.authorization = 'Bearer ' + token
  auth({ method: 'GET', headers }, { setHeader () {} }, cb)
}

tape('requires one canonical HTTPS application origin', t => {
  for (const invalid of [
    undefined, null, '', '*', [audience], /scalehaus/, 'https://*.scalehaus.io',
    'http://admin.scalehaus.io', 'https://user@admin.scalehaus.io',
    'https://ADMIN.scalehaus.io', audience + ':443', audience + '/',
    audience + '/login', audience + '?x', audience + '#fragment'
  ]) {
    t.throws(() => Authentic({ server, audience: invalid }), /audience/, String(invalid))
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
rejects('missing email', sign({ email: undefined }))
rejects('nonstring email', sign({ email: [session.email] }))
rejects('malformed email', sign({ email: 'not an email' }))
rejects('missing issue time', sign({}, { noTimestamp: true }))
rejects('future issue time', sign({ iat: now + 100 }))
rejects('nonpositive issue time', sign({ iat: -10 }))
rejects('missing expiration', sign({ exp: undefined }))
rejects('fractional expiration', sign({ exp: now + 60.5 }))

tape('cleanup', t => {
  jsonist.get = get
  t.end()
})
