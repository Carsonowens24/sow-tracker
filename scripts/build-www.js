// Copies the app's files into www/, which is what the iPhone app is built from.
// The web version is served straight from the repository root by GitHub Pages.
const fs = require('fs');
const path = require('path');
const root = path.join(__dirname, '..');
const out = path.join(root, 'www');
const files = ['index.html', 'manifest.webmanifest', 'logo.jpg', 'farrowly-icon-180.png', 'farrowly-icon-512.png', 'farrowly-open.svg'];
fs.rmSync(out, { recursive: true, force: true });
fs.mkdirSync(out);
for (const f of files) fs.copyFileSync(path.join(root, f), path.join(out, f));
console.log('Copied ' + files.length + ' files into www/');
