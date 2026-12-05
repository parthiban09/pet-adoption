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


/* ---------- Metadata removal ----------
 * Phone photos carry EXIF data: GPS coordinates of the foster home, device serial numbers, dates.
 * These functions rebuild the file keeping only what is needed to display the picture, and they
 * double as a structural check: anything that does not parse cleanly is rejected. */

// Drop APP1 (EXIF, XMP), the other application segments and comments. Keep only the colour
// profile (APP2 "ICC_PROFILE") and Adobe's APP14, which decoders need to show colours correctly.
function jpegDrop(marker, seg) {
  if (marker === 0xfe) return true;
  if (marker < 0xe1 || marker > 0xef) return false;
  const id = seg.subarray(4, 16).toString('latin1');
  if (marker === 0xe2 && id.startsWith('ICC_PROFILE')) return false;
  if (marker === 0xee && id.startsWith('Adobe')) return false;
  return true;
}

function stripJpeg(buf) {
  const out = [buf.subarray(0, 2)]; // SOI
  let i = 2;
  while (i + 4 <= buf.length) {
    if (buf[i] !== 0xff) return null;
    const marker = buf[i + 1];
    if (marker === 0xff) { i += 1; continue; } // fill byte
    if (marker === 0xd9) { out.push(buf.subarray(i, i + 2)); return Buffer.concat(out); } // EOI
    const len = buf.readUInt16BE(i + 2);
    if (len < 2 || i + 2 + len > buf.length) return null;
    if (marker === 0xda) { out.push(buf.subarray(i)); return Buffer.concat(out); } // SOS: image data to the end
    const seg = buf.subarray(i, i + 2 + len);
    if (!jpegDrop(marker, seg)) out.push(seg);
    i += 2 + len;
  }
  return null;
}

const PNG_KEEP = new Set(['IHDR', 'PLTE', 'IDAT', 'IEND', 'tRNS', 'gAMA', 'cHRM', 'sRGB', 'sBIT', 'pHYs', 'bKGD', 'acTL', 'fcTL', 'fdAT']);

function stripPng(buf) {
  const out = [PNG_SIG];
  let i = 8;
  let sawEnd = false;
  while (i + 12 <= buf.length) {
    const len = buf.readUInt32BE(i);
    const type = buf.subarray(i + 4, i + 8).toString('latin1');
    if (!/^[A-Za-z]{4}$/.test(type) || i + 12 + len > buf.length) return null;
    if (PNG_KEEP.has(type)) out.push(buf.subarray(i, i + 12 + len));
    i += 12 + len;
    if (type === 'IEND') { sawEnd = true; break; }
  }
  return sawEnd ? Buffer.concat(out) : null;
}

function stripWebp(buf) {
  const chunks = [];
  let i = 12;
  while (i + 8 <= buf.length) {
    const type = buf.subarray(i, i + 4).toString('latin1');
    const len = buf.readUInt32LE(i + 4);
    const padded = len + (len & 1);
    if (i + 8 + len > buf.length) return null;
    if (type !== 'EXIF' && type !== 'XMP ') chunks.push(Buffer.from(buf.subarray(i, i + 8 + padded)));
    i += 8 + padded;
  }
  if (!chunks.length) return null;
  const vp8x = chunks.find((c) => c.subarray(0, 4).toString('latin1') === 'VP8X');
  if (vp8x) vp8x[8] &= ~(0x08 | 0x04); // clear the "has EXIF" and "has XMP" flags
  const body = Buffer.concat(chunks);
  const header = Buffer.alloc(12);
  header.write('RIFF', 0, 'latin1');
  header.writeUInt32LE(body.length + 4, 4);
  header.write('WEBP', 8, 'latin1');
  return Buffer.concat([header, body]);
}

function stripMetadata(buf, ext) {
  try {
    if (ext === 'jpg') return stripJpeg(buf);
    if (ext === 'png') return stripPng(buf);
    if (ext === 'webp') return stripWebp(buf);
  } catch {
    return null;
  }
  return null;
}

/** Returns { name } on success or { error } if the content is not an allowed image. */
function savePhoto(file) {
  const ext = sniffImage(file.buffer);
  if (!ext) return { error: 'Photo content is not a valid JPEG, PNG or WebP image.' };
  const clean = stripMetadata(file.buffer, ext);
  if (!clean) return { error: 'Photo file is damaged or not a well-formed image.' };
  const name = `${crypto.randomBytes(16).toString('hex')}.${ext}`;
  fs.writeFileSync(path.join(config.uploadsDir, name), clean, { flag: 'wx', mode: 0o644 });
  return { name };
}

function deletePhoto(name) {
  if (typeof name !== 'string' || !STORED_NAME_RE.test(name)) return; // never touch arbitrary paths
  fs.rm(path.join(config.uploadsDir, name), { force: true }, () => {});
}

module.exports = { parseUpload, savePhoto, deletePhoto, sniffImage, stripMetadata };
