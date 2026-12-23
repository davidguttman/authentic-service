const jsonist = require('jsonist')
const Corsify = require('corsify')
const jwt = require('jsonwebtoken')
const crypto = require('crypto')
const AsyncCache = require('async-cache')

const errors = {
  TokenExpiredError: 401,
  JsonWebTokenError: 401,
  NotBeforeError: 401,
  RemoteExpiryError: 401
}

const cors = Corsify({
  'Access-Control-Allow-Headers': 'authorization, accept, content-type'
})

module.exports = function (opts = {}) {
  const { audience, authMethod } = opts
  if (!isAppOrigin(audience)) {
    throw new TypeError('Authentic: audience must be one canonical HTTPS origin')
  }
  if (authMethod !== undefined && authMethod !== 'google') {
    throw new TypeError('Authentic: authMethod must be "google" when specified')
  }

  const prefix = opts.prefix || '/auth'
  const pubKeyUrl = opts.server + prefix + '/public-key'
  const expiredUrl = opts.server + prefix + '/expired'
  const checkExpiredList = opts.checkExpiredList || false

  const cache = createCache({ pubKeyUrl, expiredUrl }, opts.cacheDuration)

  function decode (token, cb) {
    cache.get('pubKey', function (err, pubKey) {
      if (err) return cb(err)
      jwt.verify(
        token,
        pubKey,
        { algorithms: ['RS256'], audience },
        function (err, data) {
          if (err) return cb(err)
          // JWT libraries accept arrays containing the expected audience.
          // Authentic sessions belong to exactly one app.
          if (data.aud !== audience || !validSession(data) ||
              (authMethod && data.authMethod !== authMethod)) {
            return cb(new jwt.JsonWebTokenError('invalid Authentic session'))
          }
          if (!checkExpiredList) return cb(null, data)

          cache.get('expired', function (err, expired) {
            if (err) return cb(err)
            if (!isTokenExpiredByRemote(expired, data)) return cb(null, data)
            const error = new CustomError('jwt expired by remote')
            error.name = 'RemoteExpiryError'
            return cb(error)
          })
        }
      )
    })
  }

  function parseRequest (req, res, cb) {
    cors(function (req, res) {
      const authHeader = req.headers.authorization
      if (!authHeader) return setImmediate(cb)
      const token = authHeader.slice(7)
      decode(token, function (err, authData) {
        if (err) err.statusCode = errors[err.name] || 500
        return cb(err, authData)
      })
    })(req, res)
  }

  return parseRequest
}

function isAppOrigin (audience) {
  if (typeof audience !== 'string' || audience.includes('*')) return false
  try {
    const url = new URL(audience)
    return url.protocol === 'https:' && url.origin === audience
  } catch {
    return false
  }
}

function validSession ({ email, iat, exp }) {
  return typeof email === 'string' && /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) &&
    Number.isSafeInteger(iat) && iat > 0 && iat <= Math.floor(Date.now() / 1000) &&
    Number.isSafeInteger(exp) && exp > iat
}

function createCache (opts, cacheDuration) {
  const pubKeyUrl = opts.pubKeyUrl
  const expiredUrl = opts.expiredUrl

  return new AsyncCache({
    maxAge: cacheDuration || 1000 * 60 * 60,

    load: function (key, cb) {
      if (key === 'pubKey') {
        loadPublicKey(pubKeyUrl, cb)
      } else if (key === 'expired') {
        loadExpired(expiredUrl, cb)
      }
    }
  })
}

function loadPublicKey (url, cb) {
  jsonist.get(url, function (err, body, response) {
    if (err) return cb(err)

    const pubKey = ((body || {}).data || {}).publicKey
    if (response?.statusCode !== 200 || typeof pubKey !== 'string' || !pubKey) {
      return cb(new Error('Could not retrieve public key'))
    }

    cb(null, pubKey)
  })
}

function loadExpired (url, cb) {
  jsonist.get(url, function (err, body, response) {
    if (err) return cb(err)
    if (response?.statusCode !== 200 || !body || typeof body !== 'object' ||
        Array.isArray(body) || !Object.entries(body).every(validCutoff)) {
      return cb(new Error('Could not retrieve expiry list'))
    }
    cb(null, body)
  })
}

function validCutoff ([hash, cutoff]) {
  return /^[a-f0-9]{64}$/.test(hash) && Number.isSafeInteger(cutoff) && cutoff >= 0
}

function hashEmail (email) {
  return crypto.createHash('sha256').update(email).digest('hex')
}

function isTokenExpiredByRemote (expired, data) {
  const emailHash = hashEmail(data.email)
  return expired[emailHash] > data.iat
}

class CustomError extends Error {
  constructor (message) {
    super(message)
    this.name = this.constructor.name
    Object.defineProperty(this, 'message', {
      value: message,
      enumerable: true // Make message enumerable
    })
  }
}
