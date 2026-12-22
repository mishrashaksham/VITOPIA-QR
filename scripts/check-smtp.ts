import {
  createSmtpTransportFromEnv,
  sanitizeEmailError,
} from '../src/mail/vitapMailer.js';

const BASIC_EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function parseToArg(argv: string[]): string | undefined {
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i] ?? '';
    if (arg === '--to') {
      const value = argv[i + 1]?.trim();
      if (!value || !BASIC_EMAIL_REGEX.test(value)) {
        throw new Error('--to requires a valid recipient email address.');
      }
      return value;
    }
    throw new Error(`Unknown argument: ${arg}. Usage: npm run check:smtp [-- --to <email>]`);
  }
  return undefined;
}

async function main(): Promise<void> {
  const to = parseToArg(process.argv.slice(2));
  const host = process.env.SMTP_HOST?.trim() || '(unset)';
  const port = Number(process.env.SMTP_PORT ?? 587);
  const secure = process.env.SMTP_SECURE?.trim() || String(port === 465);
  const requireTLS = process.env.SMTP_REQUIRE_TLS?.trim() || String(secure !== 'true');
  const authConfigured = Boolean(process.env.SMTP_USER?.trim() && process.env.SMTP_PASS);
  const from = process.env.SMTP_FROM?.trim();

  console.log('SMTP configuration summary (secrets redacted):');
  console.log(`  host=${host} port=${port} secure=${secure} requireTLS=${requireTLS} auth=${authConfigured ? 'configured' : 'none'}`);

  const transport = createSmtpTransportFromEnv();

  await transport.verify();
  console.log('PASS: SMTP transport verified successfully.');

  if (to) {
    if (!from) {
      throw new Error('SMTP_FROM environment variable is required to send a test email.');
    }
    const info = await transport.sendMail({
      from,
      to,
      subject: 'VITOPIA-QR SMTP Sanity Check',
      text: [
        'This is a test email from VITOPIA-QR (npm run check:smtp).',
        'Your SMTP configuration can send messages cleanly.',
      ].join('\n'),
    });
    console.log(`PASS: Test email sent to ${to} (messageId=${info.messageId}).`);
  }
}

main().catch((err) => {
  console.error(`FAIL: ${sanitizeEmailError(err)}`);
  process.exitCode = 1;
});
