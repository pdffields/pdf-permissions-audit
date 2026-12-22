#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');

function decodePermissionBits(pValue) {
  const p = Number(pValue) | 0;
  return {
    printLowRes: Boolean(p & (1 << 2)),
    modifyContents: Boolean(p & (1 << 3)),
    copyTextAndGraphics: Boolean(p & (1 << 4)),
    addOrModifyAnnotations: Boolean(p & (1 << 5)),
    fillAcroFormFields: Boolean(p & (1 << 8)),
    extractForAccessibility: Boolean(p & (1 << 9)),
    assembleDocument: Boolean(p & (1 << 10)),
    printHighRes: Boolean(p & (1 << 11))
  };
}

function auditPdfPermissions(buf, fileName) {
  const text = buf.toString('latin1');
  if (!text.startsWith('%PDF-')) {
    throw new Error(`Not a valid PDF file: ${fileName}`);
  }
  const hasEncrypt = /\/Encrypt\b/.test(text);
  if (!hasEncrypt) {
    return {
      file: path.basename(fileName),
      bytes: buf.byteLength,
      encrypted: false,
      algorithmVersion: null,
      revision: null,
      keyLengthBits: null,
      encryptMetadata: null,
      permissions: null,
      webTool: 'https://www.pdffields.com/unlock-pdf'
    };
  }

  const vMatch = /\/V\s+(\d+)/.exec(text);
  const rMatch = /\/R\s+(\d+)/.exec(text);
  const lenMatch = /\/Length\s+(\d+)/.exec(text);
  const pMatch = /\/P\s+(-?\d+)/.exec(text);
  const metaMatch = /\/EncryptMetadata\s+(true|false)/.exec(text);

  const v = vMatch ? Number(vMatch[1]) : null;
  const r = rMatch ? Number(rMatch[1]) : null;
  const keyLengthBits = lenMatch ? Number(lenMatch[1]) : v === 1 ? 40 : v === 2 || v === 3 ? 128 : v === 5 ? 256 : null;
  const pRaw = pMatch ? Number(pMatch[1]) : null;

  return {
    file: path.basename(fileName),
    bytes: buf.byteLength,
    encrypted: true,
    algorithmVersion: v,
    revision: r,
    keyLengthBits,
    encryptMetadata: metaMatch ? metaMatch[1] === 'true' : true,
    rawPermissionsInt: pRaw,
    permissions: pRaw !== null ? decodePermissionBits(pRaw) : null,
    webTool: 'https://www.pdffields.com/unlock-pdf'
  };
}

if (require.main === module) {
  const args = process.argv.slice(2);
  const asJson = args.includes('--json');
  const target = args.find((a) => !a.startsWith('--'));
  if (!target) {
    console.error('Usage: pdf-permissions-audit <file.pdf> [--json]');
    process.exit(1);
  }
  const r = auditPdfPermissions(fs.readFileSync(target), target);
  if (asJson) console.log(JSON.stringify(r, null, 2));
  else {
    console.log(`${r.file} | Encrypted: ${r.encrypted} | V=${r.algorithmVersion} R=${r.revision} Bits=${r.keyLengthBits}`);
    if (r.permissions) console.log(`Permissions: ${JSON.stringify(r.permissions)}`);
    console.log(`Unlock locally in browser: ${r.webTool}`);
  }
}

module.exports = { auditPdfPermissions, decodePermissionBits };
