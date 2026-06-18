const crypto = require("crypto");
const fs = require("fs");
const http = require("http");
const path = require("path");
const querystring = require("querystring");

const { createUser, enableTwoFactor, findUserByUsername, verifyPassword } = require("./src/auth");
const { initDatabase } = require("./src/db");
const { createCsrfToken, isValidCsrfToken } = require("./src/security");
const { renderDashboard, renderLogin, renderRegister, renderTwoFactorSetup } = require("./src/templates");
const { generateTotpSecret, getTotpCode, verifyTotpCode } = require("./src/totp");
const { validateLoginInput, validateRegistrationInput } = require("./src/validation");

const PORT = Number(process.env.PORT || 3000);
const SESSION_SECRET = process.env.SESSION_SECRET || "dev-only-change-this-secret";
const sessions = new Map();

initDatabase();

function sign(value) {
  return crypto.createHmac("sha256", SESSION_SECRET).update(value).digest("hex");
}

function parseCookies(req) {
  return Object.fromEntries(
    String(req.headers.cookie || "")
      .split(";")
      .filter(Boolean)
      .map((cookie) => {
        const index = cookie.indexOf("=");
        return [cookie.slice(0, index).trim(), decodeURIComponent(cookie.slice(index + 1))];
      })
  );
}

function getSession(req, res) {
  const cookie = parseCookies(req).secure_login_sid;
  const [sid, signature] = cookie ? cookie.split(".") : [];
  const expectedSignature = sid ? sign(sid) : "";
  const valid =
    sid &&
    signature &&
    signature.length === expectedSignature.length &&
    crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expectedSignature));

  if (valid && sessions.has(sid)) {
    return sessions.get(sid);
  }

  const newSid = crypto.randomBytes(32).toString("hex");
  const session = { id: newSid, createdAt: Date.now() };
  sessions.set(newSid, session);
  res.setHeader("Set-Cookie", `secure_login_sid=${newSid}.${sign(newSid)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=1800`);
  return session;
}

function redirect(res, location) {
  res.writeHead(302, { Location: location });
  res.end();
}

function sendHtml(res, status, html) {
  res.writeHead(status, {
    "Content-Type": "text/html; charset=utf-8",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
  });
  res.end(html);
}

function sendStatic(req, res) {
  const filePath = path.join(__dirname, "public", path.basename(req.url));
  if (!filePath.endsWith("styles.css") || !fs.existsSync(filePath)) {
    res.writeHead(404);
    return res.end("Not found");
  }
  res.writeHead(200, { "Content-Type": "text/css; charset=utf-8" });
  res.end(fs.readFileSync(filePath));
}

function readBody(req) {
  return new Promise((resolve) => {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk;
      if (body.length > 10000) req.destroy();
    });
    req.on("end", () => resolve(querystring.parse(body)));
  });
}

function requireLogin(session, res) {
  if (!session.userId) {
    redirect(res, "/login");
    return false;
  }
  return true;
}

function requireGuest(session, res) {
  if (session.userId) {
    redirect(res, "/dashboard");
    return false;
  }
  return true;
}

function loginSession(oldSession, res, user) {
  sessions.delete(oldSession.id);
  const sid = crypto.randomBytes(32).toString("hex");
  const session = {
    id: sid,
    userId: user.id,
    username: user.username,
    csrfToken: crypto.randomBytes(32).toString("hex"),
  };
  sessions.set(sid, session);
  res.setHeader("Set-Cookie", `secure_login_sid=${sid}.${sign(sid)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=1800`);
}

async function handleRequest(req, res) {
  if (req.url === "/styles.css") return sendStatic(req, res);

  const session = getSession(req, res);
  createCsrfToken(session);
  const url = new URL(req.url, `http://${req.headers.host}`);

  try {
    if (req.method === "GET" && url.pathname === "/") {
      return redirect(res, session.userId ? "/dashboard" : "/login");
    }

    if (req.method === "GET" && url.pathname === "/register") {
      if (!requireGuest(session, res)) return;
      return sendHtml(res, 200, renderRegister({ csrfToken: session.csrfToken }));
    }

    if (req.method === "POST" && url.pathname === "/register") {
      if (!requireGuest(session, res)) return;
      const body = await readBody(req);
      if (!isValidCsrfToken(session, body)) return sendHtml(res, 403, "Invalid CSRF token.");

      const validation = validateRegistrationInput(body);
      if (!validation.valid) {
        return sendHtml(res, 400, renderRegister({ csrfToken: session.csrfToken, errors: validation.errors }));
      }

      try {
        await createUser(validation.values);
        session.flash = "Account created. Please login.";
        return redirect(res, "/login");
      } catch (error) {
        const message = error.code === "SQLITE_CONSTRAINT_UNIQUE" ? "Username or email is already registered." : "Registration failed.";
        return sendHtml(res, 400, renderRegister({ csrfToken: session.csrfToken, errors: [message] }));
      }
    }

    if (req.method === "GET" && url.pathname === "/login") {
      if (!requireGuest(session, res)) return;
      const flash = session.flash;
      delete session.flash;
      return sendHtml(res, 200, renderLogin({ csrfToken: session.csrfToken, flash }));
    }

    if (req.method === "POST" && url.pathname === "/login") {
      if (!requireGuest(session, res)) return;
      const body = await readBody(req);
      if (!isValidCsrfToken(session, body)) return sendHtml(res, 403, "Invalid CSRF token.");

      const validation = validateLoginInput(body);
      if (!validation.valid) {
        return sendHtml(res, 400, renderLogin({ csrfToken: session.csrfToken, errors: validation.errors }));
      }

      const user = findUserByUsername(validation.values.username);
      const passwordOk = user ? await verifyPassword(validation.values.password, user.password_hash) : false;

      if (!user || !passwordOk) {
        return sendHtml(res, 401, renderLogin({ csrfToken: session.csrfToken, errors: ["Invalid username or password."] }));
      }

      if (user.two_factor_enabled) {
        session.pendingTwoFactorUserId = user.id;
        return redirect(res, "/2fa");
      }

      loginSession(session, res, user);
      return redirect(res, "/dashboard");
    }

    if (req.method === "GET" && url.pathname === "/2fa") {
      if (!requireGuest(session, res)) return;
      if (!session.pendingTwoFactorUserId) return redirect(res, "/login");
      return sendHtml(res, 200, renderLogin({ csrfToken: session.csrfToken, twoFactor: true }));
    }

    if (req.method === "POST" && url.pathname === "/2fa") {
      if (!requireGuest(session, res)) return;
      const body = await readBody(req);
      if (!isValidCsrfToken(session, body)) return sendHtml(res, 403, "Invalid CSRF token.");

      const pendingUserId = session.pendingTwoFactorUserId;
      const user = findUserByUsername(body.username || "");
      if (!pendingUserId || !user || user.id !== pendingUserId || !verifyTotpCode(user.two_factor_secret, body.token || "")) {
        return sendHtml(res, 401, renderLogin({ csrfToken: session.csrfToken, twoFactor: true, errors: ["Invalid 2FA code."] }));
      }

      loginSession(session, res, user);
      return redirect(res, "/dashboard");
    }

    if (req.method === "GET" && url.pathname === "/dashboard") {
      if (!requireLogin(session, res)) return;
      const user = findUserByUsername(session.username);
      return sendHtml(res, 200, renderDashboard({ csrfToken: session.csrfToken, user }));
    }

    if (req.method === "GET" && url.pathname === "/2fa/setup") {
      if (!requireLogin(session, res)) return;
      const secret = generateTotpSecret();
      session.pendingTwoFactorSecret = secret;
      return sendHtml(res, 200, renderTwoFactorSetup({ csrfToken: session.csrfToken, secret, currentCode: getTotpCode(secret) }));
    }

    if (req.method === "POST" && url.pathname === "/2fa/setup") {
      if (!requireLogin(session, res)) return;
      const body = await readBody(req);
      if (!isValidCsrfToken(session, body)) return sendHtml(res, 403, "Invalid CSRF token.");

      const secret = session.pendingTwoFactorSecret;
      if (!secret || !verifyTotpCode(secret, body.token || "")) {
        return sendHtml(res, 400, renderTwoFactorSetup({ csrfToken: session.csrfToken, secret, currentCode: secret ? getTotpCode(secret) : "", errors: ["Invalid verification code."] }));
      }

      enableTwoFactor(session.userId, secret);
      delete session.pendingTwoFactorSecret;
      return redirect(res, "/dashboard");
    }

    if (req.method === "POST" && url.pathname === "/logout") {
      const body = await readBody(req);
      if (!requireLogin(session, res)) return;
      if (!isValidCsrfToken(session, body)) return sendHtml(res, 403, "Invalid CSRF token.");
      sessions.delete(session.id);
      res.setHeader("Set-Cookie", "secure_login_sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0");
      return redirect(res, "/login");
    }

    res.writeHead(404);
    res.end("Not found");
  } catch (error) {
    console.error(error);
    sendHtml(res, 500, "Server error.");
  }
}

http.createServer(handleRequest).listen(PORT, () => {
  console.log(`Secure Login System running at http://localhost:${PORT}`);
});
