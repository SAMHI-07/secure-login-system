const fs = require("fs");
const path = require("path");
const { spawnSync } = require("child_process");

const dataDir = path.join(__dirname, "..", "data");
const dbPath = path.join(dataDir, "secure_login.sqlite");
const bridgePath = path.join(__dirname, "sqlite_bridge.py");

fs.mkdirSync(dataDir, { recursive: true });

function initDatabase() {
  execute(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      two_factor_enabled INTEGER NOT NULL DEFAULT 0,
      two_factor_secret TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
  `);
}

function execute(sql, params = []) {
  return callBridge({ mode: "execute", dbPath, sql, params });
}

function get(sql, params = []) {
  return callBridge({ mode: "get", dbPath, sql, params });
}

function callBridge(payload) {
  const result = spawnSync("python", [bridgePath], {
    input: JSON.stringify(payload),
    encoding: "utf8",
  });

  if (result.error) throw result.error;
  if (result.status !== 0) {
    const error = new Error(result.stderr || "SQLite operation failed.");
    if (result.stderr.includes("UNIQUE constraint failed")) {
      error.code = "SQLITE_CONSTRAINT_UNIQUE";
    }
    throw error;
  }

  return JSON.parse(result.stdout || "{}");
}

module.exports = {
  execute,
  get,
  initDatabase,
};
