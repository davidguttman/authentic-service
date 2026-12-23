# AuthenticService #

This is the service component of [Authentic](https://github.com/davidguttman/authentic). It verifies signed sessions for a specific web application.

## Example ##

```js
const http = require('http')
const Authentic = require('authentic-service')

const auth = Authentic({
  server: 'https://auth.scalehaus.io',
  audience: 'https://admin.scalehaus.io',
  authMethod: 'google'
})

http.createServer(function (req, res) {
  // Step 1: verify the token
  auth(req, res, function (err, authData) {
    if (err) {
      res.writeHead(err.statusCode || 500)
      return res.end('Authentication failed')
    }

    // Step 2: if we get an email and it's one we like, let them in!
    if (authData && authData.email.match(/@scalehaus\.io$/)) {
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
* `audience`: the exact HTTPS origin of the **web app** that receives the token, not the authentication server or API. Use the canonical `URL.origin` string: no trailing slash, path, query, fragment, default port, or wildcards. Non-default ports are significant. Set this in trusted service configuration, never from request headers or the incoming token.

Optional:

* `authMethod`: set to `'google'` to require a signed `authMethod: 'google'` claim. Use this for Google-only dashboards; an audience alone doesn't restrict sign-in methods.
* `prefix`: defaults to `'/auth'` if you set a custom prefix for your `authentic-server`, use that same prefix here
* `cacheDuration`: defaults to `3600000` (1 hour in milliseconds). To minimize latency and requests, this is how long `authentic-service` will cache the `authentic-server` public key. 
* `checkExpiredList`: will check email against the expired list on `authentic-server`, this will reject any token issued before a remote expiration (e.g. password change). This feature must also be enabled on `authentic-server`.

### Migrating existing services ###

This is a breaking change. Upgrade the issuer to mint audience-bound tokens, configure each service for its app, and have users sign in again. Services that still ignore `aud` remain vulnerable to replay across apps. No central registration is required.

The verifier requires RS256, a single string `aud` matching `audience` exactly, a valid email, and integer `iat` and `exp` timestamps. Legacy tokens without an audience and tokens with audience arrays are rejected. A missing Authorization header still produces an anonymous result; protected routes must reject anonymous users and enforce their own permissions.

# License #

MIT
