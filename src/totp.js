const crypto = require("crypto");

function generateTotpSecret() {
  return crypto.randomBytes(20).toString("hex");
}

function getTotpCode(secret, timestamp = Date.now()) {
  const timeStep = Math.floor(timestamp / 1000 / 30);
  const hmac = crypto.createHmac("sha1", Buffer.from(secret, "hex"));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(timeStep));
  const digest = hmac.update(counter).digest();
  const offset = digest[digest.length - 1] & 0xf;
  const binary =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);
  return String(binary % 1000000).padStart(6, "0");
}

function verifyTotpCode(secret, token) {
  const cleaned = String(token).replace(/\s/g, "");
  if (!/^\d{6}$/.test(cleaned)) return false;

  const now = Date.now();
  return [-30000, 0, 30000].some((offset) => getTotpCode(secret, now + offset) === cleaned);
}

module.exports = {
  generateTotpSecret,
  getTotpCode,
  verifyTotpCode,
};
