'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const multer = require('multer');
const config = require('./config');

const MAX_BYTES = 2 * 1024 * 1024;
const ALLOWED_MIME = new Set(['image/jpeg', 'image/png', 'image/webp']);
const PNG_SIG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const STORED_NAME_RE = /^[a-f0-9]{32}\.(jpg|png|webp)$/;

// Files are held in memory and only written after content sniffing + CSRF checks.
const parser = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_BYTES, files: 1, fields: 40, fieldSize: 16 * 1024, parts: 45 },
  fileFilter(req, file, cb) {
    if (!ALLOWED_MIME.has(file.mimetype)) {
      req.uploadError = 'Photo must be a JPEG, PNG or WebP image.';
      return cb(null, false);
    }
    cb(null, true);
  },
}).single('photo');

function parseUpload(req, res, next) {
  parser(req, res, (err) => {
    req.body ??= {};
    if (err) {
      if (err instanceof multer.MulterError) {
        req.uploadError = err.code === 'LIMIT_FILE_SIZE' ? 'Photo must be 2 MB or smaller.' : `Upload rejected (${err.code}).`;
        return next();
      }
      return next(err);
    }
    next();
  });
}

// Trust file content, not the client-supplied MIME type or filename.
function sniffImage(buf) {
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'jpg';
  if (buf.length >= 8 && buf.subarray(0, 8).equals(PNG_SIG)) return 'png';
  if (
    buf.length >= 12 &&
    buf.subarray(0, 4).toString('latin1') === 'RIFF' &&
    buf.subarray(8, 12).toString('latin1') === 'WEBP'
  )
    return 'webp';
  return null;
}

/** Returns { name } on success or { error } if the content is not an allowed image. */
function savePhoto(file) {
  const ext = sniffImage(file.buffer);
  if (!ext) return { error: 'Photo content is not a valid JPEG, PNG or WebP image.' };
  const name = `${crypto.randomBytes(16).toString('hex')}.${ext}`;
  fs.writeFileSync(path.join(config.uploadsDir, name), file.buffer, { flag: 'wx', mode: 0o644 });
  return { name };
}

function deletePhoto(name) {
  if (typeof name !== 'string' || !STORED_NAME_RE.test(name)) return; // never touch arbitrary paths
  fs.rm(path.join(config.uploadsDir, name), { force: true }, () => {});
}

module.exports = { parseUpload, savePhoto, deletePhoto, sniffImage };
