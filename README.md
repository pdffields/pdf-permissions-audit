# pdf-permissions-audit

Zero-dependency Node.js CLI to inspect a PDF's `/Encrypt` dictionary and decode its 32-bit `/P` permission bitmask locally (printing, text copying, modification, annotations, form filling, accessibility, document assembly, and high-resolution print flags).

## Usage

```bash
node index.js locked.pdf [--json]
```

## Browser-Local PDF Unlocker

Remove authorized owner password restrictions or decrypt your PDF locally in your browser with zero file uploads:
https://www.pdffields.com/unlock-pdf

## License

MIT
