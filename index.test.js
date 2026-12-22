const test = require('node:test');
const assert = require('node:assert/strict');
const { auditPdfPermissions, decodePermissionBits } = require('./index.js');

test('decodes /Encrypt dictionary and /P permission bitmask accurately', () => {
  const locked = Buffer.from(
    '%PDF-1.7\n5 0 obj<</Filter/Standard/V 4/R 4/Length 128/P -1852/EncryptMetadata false>>endobj\n' +
    'trailer<</Encrypt 5 0 R>>\n%%EOF'
  );
  const r = auditPdfPermissions(locked, 'restricted.pdf');
  assert.equal(r.encrypted, true);
  assert.equal(r.algorithmVersion, 4);
  assert.equal(r.revision, 4);
  assert.equal(r.keyLengthBits, 128);
  assert.equal(r.encryptMetadata, false);
  assert.equal(r.permissions.printLowRes, true);
  assert.equal(r.permissions.modifyContents, false);
  assert.equal(r.permissions.copyTextAndGraphics, false);
  assert.equal(r.permissions.printHighRes, true);
});

test('handles unencrypted PDFs cleanly', () => {
  const open = Buffer.from('%PDF-1.7\n1 0 obj<</Type/Page>>endobj\n%%EOF');
  const r = auditPdfPermissions(open, 'open.pdf');
  assert.equal(r.encrypted, false);
  assert.equal(r.permissions, null);
});
