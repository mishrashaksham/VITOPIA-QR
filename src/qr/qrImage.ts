import QRCode from 'qrcode';

export interface QrRenderOptions {
  width?: number;
  margin?: number;
  errorCorrectionLevel?: 'L' | 'M' | 'Q' | 'H';
}

const DEFAULT_OPTIONS: Required<QrRenderOptions> = {
  width: 320,
  margin: 2,
  errorCorrectionLevel: 'M',
};

export async function generateQrPngBuffer(
  token: string,
  options: QrRenderOptions = {},
): Promise<Buffer> {
  if (!token || token.trim().length === 0) {
    throw new Error('QR token must be a non-empty string.');
  }

  const merged = { ...DEFAULT_OPTIONS, ...options };
  return QRCode.toBuffer(token, {
    type: 'png',
    width: merged.width,
    margin: merged.margin,
    errorCorrectionLevel: merged.errorCorrectionLevel,
  });
}

export async function generateQrDataUrl(
  token: string,
  options: QrRenderOptions = {},
): Promise<string> {
  if (!token || token.trim().length === 0) {
    throw new Error('QR token must be a non-empty string.');
  }

  const merged = { ...DEFAULT_OPTIONS, ...options };
  return QRCode.toDataURL(token, {
    type: 'image/png',
    width: merged.width,
    margin: merged.margin,
    errorCorrectionLevel: merged.errorCorrectionLevel,
  });
}
