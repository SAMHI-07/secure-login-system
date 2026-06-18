const bcrypt = require("../vendor/bcrypt");

const { execute, get } = require("./db");

const SALT_ROUNDS = 12;

async function createUser({ username, email, password }) {
  const passwordHash = await bcrypt.hash(password, SALT_ROUNDS);
  return execute("INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)", [username, email, passwordHash]);
}

function findUserByUsername(username) {
  return get("SELECT * FROM users WHERE username = ?", [username]).row;
}

async function verifyPassword(password, passwordHash) {
  return bcrypt.compare(password, passwordHash);
}

function enableTwoFactor(userId, secret) {
  return execute("UPDATE users SET two_factor_enabled = 1, two_factor_secret = ? WHERE id = ?", [secret, userId]);
}

module.exports = {
  createUser,
  enableTwoFactor,
  findUserByUsername,
  verifyPassword,
};
