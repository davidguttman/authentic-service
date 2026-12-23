const http = require('http')
const Authentic = require('../')

const auth = Authentic({
  server: 'https://auth.scalehaus.io',
  audience: ['https://app.scalehaus.io', 'https://admin.scalehaus.io'],
  allowLocalhost: false,
  checkExpiredList: true
})

http
  .createServer(function (req, res) {
    // Step 1: verify the token
    auth(req, res, function (err, authData) {
      if (err) {
        res.writeHead(err.statusCode || 500)
        return res.end('Authentication failed')
      }

      // Step 2: if we get an email and it's one we like, let them in!
      if (authData && typeof authData.email === 'string' && authData.email.match(/@scalehaus\.io$/)) {
        res.writeHead(200)
        res.end("You're in!")

        // otherwise, keep them out!
      } else {
        res.writeHead(403)
        res.end('Nope.')
      }
    })
  })
  .listen(1338)

console.log('Protected microservice listening on port', 1338)
