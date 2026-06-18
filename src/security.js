const crypto = require("crypto");

function createCsrfToken(session) {
  if (!session.csrfToken) {
    session.csrfToken = crypto.randomBytes(32).toString("hex");
  }
  return session.csrfToken;
}

function isValidCsrfToken(session, body) {
  return Boolean(body && body._csrf && body._csrf === session.csrfToken);
}

function escapeHtml(value = "") {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

module.exports = {
  createCsrfToken,
  escapeHtml,
  isValidCsrfToken,
};
