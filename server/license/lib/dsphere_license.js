import crypto from 'node:crypto';

const ALGORITHM = 'HS256';

const normalizeLicensePayload = (options = {}) => {
  const version = options.version || 'v2.0.json';
  const rawLicense = options.licenseObject ?? options.licenseJson ?? {};

  let license = rawLicense;
  if (typeof rawLicense === 'string') {
    license = rawLicense.trim() ? JSON.parse(rawLicense) : {};
  }

  return {
    version,
    license,
    issuedAt: new Date().toISOString(),
  };
};

const signPayload = (rowKey, payload) => {
  return crypto
    .createHmac('sha256', String(rowKey || ''))
    .update(JSON.stringify(payload))
    .digest('base64url');
};

export const generateLicense = (rowKey, options = {}) => {
  const payload = normalizeLicensePayload(options);
  const envelope = {
    alg: ALGORITHM,
    payload,
    signature: signPayload(rowKey, payload),
  };

  return {
    licenseCode: Buffer.from(JSON.stringify(envelope), 'utf8').toString('base64url'),
    payload,
  };
};

export const decryptLicense = (rowKey, licenseCodeBase64) => {
  if (!licenseCodeBase64) {
    throw new Error('License code is required');
  }

  const decoded = Buffer.from(String(licenseCodeBase64), 'base64url').toString('utf8');
  const envelope = JSON.parse(decoded);
  const payload = envelope.payload;

  if (!payload || typeof payload !== 'object') {
    throw new Error('Invalid license payload');
  }

  const expectedSignature = signPayload(rowKey, payload);
  if (envelope.signature !== expectedSignature) {
    throw new Error('Invalid license signature');
  }

  return payload;
};
