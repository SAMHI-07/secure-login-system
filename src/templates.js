const { escapeHtml } = require("./security");

function layout(title, body) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(title)}</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body>
  <main class="shell">${body}</main>
</body>
</html>`;
}

function alerts(errors = [], flash = "") {
  const errorHtml = errors.map((error) => `<p class="alert alert-error">${escapeHtml(error)}</p>`).join("");
  const flashHtml = flash ? `<p class="alert alert-success">${escapeHtml(flash)}</p>` : "";
  return `${flashHtml}${errorHtml}`;
}

function renderRegister({ csrfToken, errors = [] }) {
  return layout(
    "Register - Secure Login System",
    `<section class="panel">
      <div class="brand">
        <span class="mark">SL</span>
        <div>
          <h1>Create account</h1>
          <p>Register with validated input and bcrypt password hashing.</p>
        </div>
      </div>
      ${alerts(errors)}
      <form method="post" action="/register" class="form">
        <input type="hidden" name="_csrf" value="${escapeHtml(csrfToken)}">
        <label>Username <input name="username" autocomplete="username" required minlength="3" maxlength="24"></label>
        <label>Email <input name="email" type="email" autocomplete="email" required></label>
        <label>Password <input name="password" type="password" autocomplete="new-password" required minlength="8"></label>
        <button type="submit">Register</button>
      </form>
      <p class="muted">Already have an account? <a href="/login">Login</a></p>
    </section>`
  );
}

function renderLogin({ csrfToken, errors = [], flash = "", twoFactor = false }) {
  return layout(
    twoFactor ? "2FA - Secure Login System" : "Login - Secure Login System",
    `<section class="panel">
      <div class="brand">
        <span class="mark">SL</span>
        <div>
          <h1>${twoFactor ? "Two-factor check" : "Welcome back"}</h1>
          <p>${twoFactor ? "Enter your username and current 6-digit authenticator code." : "Login with your protected account."}</p>
        </div>
      </div>
      ${alerts(errors, flash)}
      <form method="post" action="${twoFactor ? "/2fa" : "/login"}" class="form">
        <input type="hidden" name="_csrf" value="${escapeHtml(csrfToken)}">
        <label>Username <input name="username" autocomplete="username" required></label>
        ${
          twoFactor
            ? '<label>2FA Code <input name="token" inputmode="numeric" pattern="[0-9]{6}" required></label>'
            : '<label>Password <input name="password" type="password" autocomplete="current-password" required></label>'
        }
        <button type="submit">${twoFactor ? "Verify" : "Login"}</button>
      </form>
      <p class="muted">Need an account? <a href="/register">Register</a></p>
    </section>`
  );
}

function renderDashboard({ csrfToken, user }) {
  return layout(
    "Dashboard - Secure Login System",
    `<section class="panel wide">
      <div class="topbar">
        <div>
          <h1>Dashboard</h1>
          <p>Signed in as <strong>${escapeHtml(user.username)}</strong></p>
        </div>
        <form method="post" action="/logout">
          <input type="hidden" name="_csrf" value="${escapeHtml(csrfToken)}">
          <button type="submit" class="secondary">Logout</button>
        </form>
      </div>
      <div class="status-grid">
        <div class="status">
          <span>Password Hashing</span>
          <strong>bcrypt enabled</strong>
        </div>
        <div class="status">
          <span>SQL Protection</span>
          <strong>prepared statements</strong>
        </div>
        <div class="status">
          <span>2FA</span>
          <strong>${user.two_factor_enabled ? "enabled" : "not enabled"}</strong>
        </div>
      </div>
      ${
        user.two_factor_enabled
          ? '<p class="alert alert-success">Two-factor authentication is protecting this account.</p>'
          : '<a class="button-link" href="/2fa/setup">Enable 2FA</a>'
      }
    </section>`
  );
}

function renderTwoFactorSetup({ csrfToken, secret, currentCode, errors = [] }) {
  return layout(
    "Enable 2FA - Secure Login System",
    `<section class="panel">
      <h1>Enable 2FA</h1>
      <p class="muted">Use the secret below in an authenticator app, or enter the current generated code for this demo.</p>
      ${alerts(errors)}
      <div class="secret-box">
        <span>Secret</span>
        <strong>${escapeHtml(secret)}</strong>
      </div>
      <div class="secret-box">
        <span>Current demo code</span>
        <strong>${escapeHtml(currentCode)}</strong>
      </div>
      <form method="post" action="/2fa/setup" class="form">
        <input type="hidden" name="_csrf" value="${escapeHtml(csrfToken)}">
        <label>Verification code <input name="token" inputmode="numeric" pattern="[0-9]{6}" required></label>
        <button type="submit">Enable 2FA</button>
      </form>
    </section>`
  );
}

module.exports = {
  renderDashboard,
  renderLogin,
  renderRegister,
  renderTwoFactorSetup,
};
