# AuthenticService #

This is the service component of [Authentic](https://github.com/davidguttman/authentic). It verifies signed sessions and can restrict them to trusted frontends or Google sign-in.

## Example ##

```js
const http = require('http')
const Authentic = require('authentic-service')

const auth = Authentic({
  server: 'https://auth.scalehaus.io'
})

http.createServer(function (req, res) {
  // Step 1: verify the token
  auth(req, res, function (err, authData) {
    if (err) {
      res.writeHead(err.statusCode || 500)
      return res.end('Authentication failed')
    }

    // Step 2: if we get an email and it's one we like, let them in!
    if (authData && typeof authData.email === 'string' && authData.email.match(/@scalehaus\.io$/)) {
      res.writeHead(200)
      res.end('You\'re in!')

    // otherwise, keep them out!
    } else {
      res.writeHead(403)
      res.end('Nope.')
    }
  })
}).listen(1338)

console.log('Protected microservice listening on port', 1338)
```

## Installation ##

```
npm install --save authentic-service
```

## API ##

### Authentic(opts) ###

This is the main entry point. Accepts an options object and returns a function that verifies bearer tokens from HTTP requests.

```js
const auth = Authentic({
  server: 'https://auth.scalehaus.io',
  audience: 'https://admin.scalehaus.io'
})

// auth is now a function that accepts req, res, and a callback
auth(req, res, function(err, authData) { ... })
```

#### options ####

Required:

* `server`: the trusted URL of the `authentic-server`, e.g. `'https://auth.yourdomain.com'`.

Optional:

* `audience`: an exact HTTP(S) **frontend origin**, a regular expression, or a nonempty array mixing both. Omit to skip audience checking. When configured, each token must have one canonical string `aud`; missing, array-valued and untrusted audiences return 401. Set this in trusted service configuration, **never** from request headers or the incoming token.
* `allowLocalhost`: defaults to `true`. When `audience` is configured, also accept HTTP(S) origins on `localhost`, `127.0.0.1` or `[::1]` on any port. Set to `false` to exclude those hosts even if a pattern matches. Without `audience`, this option has no effect.
* `authMethod`: set to `'google'` to require a signed `authMethod: 'google'` claim, independently of audience checking. This alone does not restrict which app can receive a token.
* `prefix`: defaults to `'/auth'` if you set a custom prefix for your `authentic-server`, use that same prefix here
* `cacheDuration`: defaults to `3600000` (1 hour in milliseconds). To minimize latency and requests, this is how long `authentic-service` will cache the `authentic-server` public key.
* `checkExpiredList`: will check email against the expired list on `authentic-server`, this will reject any token issued before a remote expiration (e.g. password change). This feature must also be enabled on `authentic-server`.

### Multiple frontends ###

```js
const auth = Authentic({
  server: 'https://auth.scalehaus.io',
  audience: [
    'https://app.scalehaus.io',
    'https://admin.scalehaus.io',
    /^https:\/\/[\w-]+\.preview\.scalehaus\.io$/
  ],
  allowLocalhost: false,
  authMethod: 'google'
})
```

Use the frontend's canonical `URL.origin` string, not the API or issuer: no trailing slash, path, query, fragment, explicit default port, or wildcard. Non-default ports are significant. Patterns use JavaScript `RegExp.test` on this string; anchor both ends and escape dots. Trust only origins you control. Use HTTPS outside local development.

To let a local UI call a production API, omit `allowLocalhost: false`. This trusts sessions issued to **any local process** listening on those hosts, not just your dev server. The token still needs a valid signature and must pass all other configured checks. Disable this convenience for services that should accept production frontends only.

### Upgrading from 1.0 ###

`Authentic({ server })` keeps working with old and new tokens. Without an audience policy, a token issued for another app can still be used against this service. To enable isolation, first enable `issueAudience: true` on `authentic-server` 5.1 or use an issuer that already signs the required claims, then configure `audience` on the service. Users with older tokens must sign in again once you require the new claims.

A missing Authorization header still produces an anonymous result. Protected routes must reject anonymous requests and check user permissions separately.

Releases follow SemVer: patch for fixes, minor for backward-compatible features, major for breaking changes.

# License #

MIT
