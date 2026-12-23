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

module.exports = function (opts) {
  const { audience, authMethod, allowLocalhost = true } = opts
  const matchesAudience = createAudienceMatcher(audience, allowLocalhost)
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
        { algorithms: ['RS256'] },
        function (err, data) {
          if (err) return cb(err)
          if ((matchesAudience && !matchesAudience(data.aud)) ||
              (authMethod && data.authMethod !== authMethod) ||
              (checkExpiredList && typeof data.email !== 'string')) {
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

function parseOrigin (value) {
  if (typeof value !== 'string' || value.includes('*')) return
  try {
    const url = new URL(value)
    if ((url.protocol === 'https:' || url.protocol === 'http:') && url.origin === value) return url
  } catch {}
}

function createAudienceMatcher (audience, allowLocalhost) {
  if (typeof allowLocalhost !== 'boolean') {
    throw new TypeError('Authentic: allowLocalhost must be a boolean')
  }
  if (audience === undefined) return

  const rules = Array.isArray(audience) ? [...audience] : [audience]
  if (!rules.length || !rules.every(rule => rule instanceof RegExp || parseOrigin(rule))) {
    throw new TypeError('Authentic: audience must be a canonical HTTP(S) origin, a RegExp or a nonempty array of either')
  }
  // Avoid sharing lastIndex across requests or mutating the caller's patterns.
  const matches = rules.map(rule => {
    if (typeof rule === 'string') return value => value === rule
    const pattern = new RegExp(rule)
    return value => {
      pattern.lastIndex = 0
      return pattern.test(value)
    }
  })

  return function (value) {
    // Multiple frontends may be trusted, but a token has exactly one origin.
    const url = parseOrigin(value)
    if (!url) return false
    if (['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)) return allowLocalhost
    return matches.some(match => match(value))
  }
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
    if (!response || response.statusCode !== 200 || typeof pubKey !== 'string' || !pubKey) {
      return cb(new Error('Could not retrieve public key'))
    }

    cb(null, pubKey)
  })
}

function loadExpired (url, cb) {
  jsonist.get(url, function (err, body, response) {
    if (err) return cb(err)
    if (!response || response.statusCode !== 200 || !body || typeof body !== 'object' ||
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
