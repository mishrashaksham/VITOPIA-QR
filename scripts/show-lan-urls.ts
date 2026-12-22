import { networkInterfaces } from 'node:os';

const port = Number(process.env.PORT ?? 3000);
const interfaces = networkInterfaces();
const urls: Array<{ name: string; address: string }> = [];

for (const [name, entries] of Object.entries(interfaces)) {
  if (!entries) continue;
  for (const info of entries) {
    if (info.family === 'IPv4' && !info.internal) {
      urls.push({ name, address: info.address });
    }
  }
}

console.log(`VITOPIA-QR single-port URLs (port ${port}):`);
console.log(`  Local:    http://127.0.0.1:${port}/`);

if (urls.length === 0) {
  console.log('  LAN:      (no active non-loopback IPv4 interface detected)');
} else {
  for (const { name, address } of urls) {
    const base = `http://${address}:${port}`;
    console.log(`\n  [${name}] ${base}`);
    console.log(`    Home:     ${base}/`);
    console.log(`    Generate: ${base}/generate`);
    console.log(`    Pass:     ${base}/pass`);
    console.log(`    Scanner:  ${base}/scan`);
    console.log(`    Admin:    ${base}/admin`);
  }
}

console.log(`\nTip (Android Chrome camera & torch HTTPS test):`);
console.log(`  ngrok http ${port}`);
