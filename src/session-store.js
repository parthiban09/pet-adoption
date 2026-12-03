'use strict';

// Minimal express-session store backed by node:sqlite, so sessions survive
// restarts and are not held in an unbounded in-memory map.
module.exports = function createStore(session) {
  class SqliteStore extends session.Store {
    constructor(db, { defaultTtlMs = 86_400_000 } = {}) {
      super();
      this.defaultTtlMs = defaultTtlMs;
      this.q = {
        get: db.prepare('SELECT sess FROM sessions WHERE sid = ? AND expires > ?'),
        set: db.prepare(
          'INSERT INTO sessions (sid, sess, expires) VALUES (?, ?, ?) ' +
            'ON CONFLICT(sid) DO UPDATE SET sess = excluded.sess, expires = excluded.expires'
        ),
        touch: db.prepare('UPDATE sessions SET expires = ? WHERE sid = ?'),
        destroy: db.prepare('DELETE FROM sessions WHERE sid = ?'),
        prune: db.prepare('DELETE FROM sessions WHERE expires <= ?'),
      };
      this.pruneTimer = setInterval(() => this.q.prune.run(Date.now()), 15 * 60 * 1000);
      this.pruneTimer.unref();
    }

    expiry(sess) {
      const exp = sess?.cookie?.expires;
      return exp ? new Date(exp).getTime() : Date.now() + this.defaultTtlMs;
    }

    get(sid, cb) {
      try {
        const row = this.q.get.get(sid, Date.now());
        cb(null, row ? JSON.parse(row.sess) : null);
      } catch (err) {
        cb(err);
      }
    }

    set(sid, sess, cb) {
      try {
        this.q.set.run(sid, JSON.stringify(sess), this.expiry(sess));
        cb?.(null);
      } catch (err) {
        cb?.(err);
      }
    }

    touch(sid, sess, cb) {
      try {
        this.q.touch.run(this.expiry(sess), sid);
        cb?.(null);
      } catch (err) {
        cb?.(err);
      }
    }

    destroy(sid, cb) {
      try {
        this.q.destroy.run(sid);
        cb?.(null);
      } catch (err) {
        cb?.(err);
      }
    }
  }
  return SqliteStore;
};
