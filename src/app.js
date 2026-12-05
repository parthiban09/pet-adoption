'use strict';
const path = require('node:path');
const express = require('express');
const session = require('express-session');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const config = require('./config');
const { db } = require('./db');
const SqliteStore = require('./session-store')(session);
const {
  SESSION_COOKIE, httpError, csrfLocals, globalCsrf, checkOrigin, loadUser, requireLoginForSite,
} = require('./security');

function createApp() {
  const app = express();
  app.disable('x-powered-by');
  if (config.trustProxy) app.set('trust proxy', 1);
  app.set('view engine', 'ejs');
  app.set('views', path.join(__dirname, '..', 'views'));
  app.locals.fmt = require('./format');
  app.locals.asset = require('./assets').asset;
  require('./pii').migratePlaintext(); // encrypt any applications stored by older versions

  // Security headers: strict CSP (no inline scripts/styles), clickjacking, MIME sniffing, HSTS, etc.
  // Health check for the hosting platform (no session, no redirect).
  app.get('/healthz', (req, res) => res.type('text').send('ok'));

  // RFC 9116: tells researchers how to report a vulnerability. Public, no session needed.
  app.get('/.well-known/security.txt', (req, res) => {
    const expires = new Date(Date.now() + 180 * 24 * 3600 * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');
    res.type('text').set('Cache-Control', 'no-store').send(
      `Contact: ${config.securityContact}\nExpires: ${expires}\nPreferred-Languages: en\nPolicy: ${config.securityContact}\n`
    );
  });

  // HTTPS only: behind Render/any TLS proxy, req.secure comes from X-Forwarded-Proto.
  if (config.forceHttps) {
    if (!config.trustProxy) throw new Error('Set TRUST_PROXY=1 when running behind an HTTPS proxy in production.');
    app.use((req, res, next) => {
      if (req.secure) return next();
      if (req.method !== 'GET' && req.method !== 'HEAD') return res.status(403).type('text').send('HTTPS required.');
      res.redirect(308, `https://${req.hostname}${req.originalUrl}`);
    });
  }

  app.use(
    helmet({
      contentSecurityPolicy: {
        useDefaults: false,
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"],
          styleSrc: ["'self'"],
          imgSrc: ["'self'", 'data:'],
          fontSrc: ["'self'"],
          connectSrc: ["'self'"],
          formAction: ["'self'"],
          frameAncestors: ["'none'"],
          objectSrc: ["'none'"],
          baseUri: ["'none'"],
          manifestSrc: ["'self'"],
          workerSrc: ["'none'"],
          // Trusted Types: the browser refuses to feed raw strings into DOM-XSS sinks such as innerHTML.
          requireTrustedTypesFor: ["'script'"],
          trustedTypes: ["'none'"],
          ...(config.isProd ? { upgradeInsecureRequests: [] } : {}),
        },
      },
      hsts: config.isProd ? { maxAge: 31536000, includeSubDomains: true } : false,
      crossOriginEmbedderPolicy: { policy: 'require-corp' },
      referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
    })
  );
  app.use((req, res, next) => {
    res.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), browsing-topics=()');
    next();
  });

  app.use(
    rateLimit({
      windowMs: 15 * 60 * 1000,
      limit: config.globalRateLimit,
      standardHeaders: 'draft-7',
      legacyHeaders: false,
      handler: (req, res, next) => next(httpError(429, 'Too many requests. Please slow down.')),
    })
  );

  // Asset URLs carry a content hash (see assets.js), so they can be cached long-term safely.
  app.use('/static', express.static(path.join(__dirname, '..', 'public'), { maxAge: '30d', immutable: true, index: false }));

  app.use(express.urlencoded({ extended: false, limit: '20kb', parameterLimit: 50 }));

  app.use(
    session({
      name: SESSION_COOKIE,
      secret: config.sessionSecret,
      store: new SqliteStore(db),
      resave: false,
      saveUninitialized: false,
      rolling: true,
      cookie: {
        httpOnly: true,
        sameSite: 'lax',
        secure: config.isProd,
        maxAge: config.sessionIdleMs,
      },
    })
  );

  // Prevent caching of authenticated/dynamic pages (shared computers, back button after logout).
  app.use((req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  });

  app.use(csrfLocals, checkOrigin, globalCsrf, loadUser);

  // Members-only: everything below (pets, photos, applications, admin) needs a login.
  app.use(requireLoginForSite);

  app.use(
    '/uploads',
    express.static(config.uploadsDir, {
      index: false,
      dotfiles: 'deny',
      maxAge: 0,
      setHeaders: (res) => res.set('Content-Security-Policy', "default-src 'none'; sandbox"),
    })
  );

  app.use((req, res, next) => {
    res.locals.title = 'Pet Adoption';
    res.locals.path = req.path;
    next();
  });

  app.use(require('./routes/auth'));
  app.use(require('./routes/pets'));
  app.use('/applications', require('./routes/applications'));
  app.use('/account', require('./routes/account'));
  app.use('/admin', require('./routes/admin'));

  app.use((req, res, next) => next(httpError(404, 'Page not found.')));

  // Never leak stack traces or internal messages to clients.
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    const status = err.status || err.statusCode || 500;
    if (status >= 500) console.error(err);
    const message = err.expose && status < 500 ? err.message : 'Something went wrong. Please try again later.';
    if (res.headersSent) return;
    res.status(status).render('error', { title: 'Error', status, message, user: req.user || null });
  });

  return app;
}

module.exports = { createApp };
