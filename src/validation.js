function validateRegistrationInput(body) {
  const username = String(body.username || "").trim().toLowerCase();
  const email = String(body.email || "").trim().toLowerCase();
  const password = String(body.password || "");
  const errors = [];

  if (!/^[a-z0-9_]{3,24}$/.test(username)) {
    errors.push("Username must be 3-24 characters and use only letters, numbers, or underscores.");
  }

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    errors.push("Enter a valid email address.");
  }

  if (password.length < 8 || !/[A-Z]/.test(password) || !/[a-z]/.test(password) || !/\d/.test(password)) {
    errors.push("Password must be at least 8 characters and include uppercase, lowercase, and a number.");
  }

  return {
    valid: errors.length === 0,
    errors,
    values: { username, email, password },
  };
}

function validateLoginInput(body) {
  const username = String(body.username || "").trim().toLowerCase();
  const password = String(body.password || "");
  const errors = [];

  if (!username || !password) {
    errors.push("Username and password are required.");
  }

  return {
    valid: errors.length === 0,
    errors,
    values: { username, password },
  };
}

module.exports = {
  validateLoginInput,
  validateRegistrationInput,
};
