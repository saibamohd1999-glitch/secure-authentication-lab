"use strict";

const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { promisify } = require("node:util");
const scrypt = promisify(crypto.scrypt);

const SESSION_COOKIE = "sid";
const SESSION_TTL_MS = 30 * 60 * 1000;
const RATE_LIMIT_WINDOW_MS = 15 * 60 * 1000;
const RATE_LIMIT_MAX = 5;

function safeEqual(a, b) {
  const aBuffer = Buffer.from(a);
  const bBuffer = Buffer.from(b);
  return aBuffer.length === bBuffer.length && crypto.timingSafeEqual(aBuffer, bBuffer);
}

function passwordError(password) {
  if (typeof password !== "string" || password.length < 12 || password.length > 128) {
    return "Password must be 12-128 characters";
  }
  let classes = 0;
  if (/[a-z]/.test(password)) classes++;
  if (/[A-Z]/.test(password)) classes++;
  if (/[0-9]/.test(password)) classes++;
  if (/[^A-Za-z0-9]/.test(password)) classes++;
  return classes >= 3 ? null : "Password must include at least 3 character types";
}

async function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = await scrypt(password, salt, 64);
  return `scrypt$${salt}$${derived.toString("hex")}`;
}

async function verifyPassword(password, stored) {
  const parts = stored.split("$");
  if (parts.length !== 3 || parts[0] !== "scrypt") return false;
  const derived = await scrypt(password, parts[1], 64);
  return safeEqual(derived.toString("hex"), parts[2]);
}

function createApp(options = {}) {
  const users = options.users || new Map();
  const sessions = options.sessions || new Map();
  const attempts = options.attempts || new Map();

  function json(res, status, body) {
    const payload = JSON.stringify(body);
    res.writeHead(status, {
      "Content-Type": "application/json",
      "Content-Length": Buffer.byteLength(payload),
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff"
    });
    res.end(payload);
  }

  function readJson(req) {
    return new Promise((resolve, reject) => {
      let body = "";
      req.on("data", chunk => {
        body += chunk;
        if (body.length > 4096) {
          reject(new Error("Request too large"));
          req.destroy();
        }
      });
      req.on("end", () => {
        try {
          resolve(body ? JSON.parse(body) : {});
        } catch {
          reject(new Error("Invalid JSON"));
        }
      });
    });
  }

  function cookieValue(req, name) {
    const cookie = req.headers.cookie || "";
    for (const part of cookie.split(";")) {
      const [key, ...value] = part.trim().split("=");
      if (key === name) return decodeURIComponent(value.join("="));
    }
    return null;
  }

  function clearExpired() {
    const now = Date.now();
    for (const [id, session] of sessions) {
      if (session.expiresAt <= now) sessions.delete(id);
    }
  }

  function rateLimited(req) {
    const ip = req.socket.remoteAddress || "unknown";
    const now = Date.now();
    const record = attempts.get(ip);
    if (!record || record.resetAt <= now) {
      attempts.set(ip, { count: 1, resetAt: now + RATE_LIMIT_WINDOW_MS });
      return false;
    }
    if (record.count >= RATE_LIMIT_MAX) return true;
    record.count++;
    return false;
  }

  function sessionFor(req) {
    clearExpired();
    const id = cookieValue(req, SESSION_COOKIE);
    if (!id) return null;
    return sessions.get(id) || null;
  }

  async function handler(req, res) {
    const url = new URL(req.url, "http://localhost");

    if (req.method === "GET" && url.pathname === "/api/health") {
      return json(res, 200, { status: "ok" });
    }

    if (req.method === "POST" && url.pathname === "/api/register") {
      try {
        const body = await readJson(req);
        const username = typeof body.username === "string" ? body.username.trim().toLowerCase() : "";
        if (!/^[a-z0-9_-]{3,32}$/.test(username)) {
          return json(res, 400, { error: "Invalid username" });
        }
        const error = passwordError(body.password);
        if (error) return json(res, 400, { error });
        if (users.has(username)) {
          return json(res, 409, { error: "Account already exists" });
        }
        users.set(username, { username, passwordHash: await hashPassword(body.password) });
        return json(res, 201, { message: "Account created" });
      } catch (error) {
        return json(res, 400, { error: error.message === "Invalid JSON" ? "Invalid JSON" : "Request rejected" });
      }
    }

    if (req.method === "POST" && url.pathname === "/api/login") {
      try {
        if (rateLimited(req)) {
          res.setHeader("Retry-After", "900");
          return json(res, 429, { error: "Too many attempts" });
        }
        const body = await readJson(req);
        const username = typeof body.username === "string" ? body.username.trim().toLowerCase() : "";
        const password = typeof body.password === "string" ? body.password : "";
        const user = users.get(username);
        const valid = user ? await verifyPassword(password, user.passwordHash) : false;
        if (!valid) return json(res, 401, { error: "Invalid username or password" });

        const id = crypto.randomBytes(32).toString("base64url");
        sessions.set(id, { username, expiresAt: Date.now() + SESSION_TTL_MS });
        res.setHeader("Set-Cookie", `${SESSION_COOKIE}=${id}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=1800`);
        return json(res, 200, { message: "Login successful" });
      } catch (error) {
        return json(res, 400, { error: "Request rejected" });
      }
    }

    if (req.method === "GET" && url.pathname === "/api/me") {
      const session = sessionFor(req);
      if (!session) return json(res, 401, { error: "Not authenticated" });
      return json(res, 200, { username: session.username });
    }

    if (req.method === "POST" && url.pathname === "/api/logout") {
      const id = cookieValue(req, SESSION_COOKIE);
      if (id) sessions.delete(id);
      res.setHeader("Set-Cookie", `${SESSION_COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`);
      return json(res, 200, { message: "Logged out" });
    }

    if (req.method === "GET") {
      const publicFiles = {
        "/": "index.html",
        "/index.html": "index.html",
        "/style.css": "style.css",
        "/app.js": "app.js"
      };
      const file = publicFiles[url.pathname];
      if (file) {
        const fullPath = path.join(__dirname, "public", file);
        const contentType = file.endsWith(".css") ? "text/css" : file.endsWith(".js") ? "text/javascript" : "text/html";
        try {
          res.writeHead(200, { "Content-Type": contentType, "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" });
          return res.end(fs.readFileSync(fullPath));
        } catch {
          res.writeHead(404);
          return res.end("Not found");
        }
      }
    }

    res.writeHead(404);
    res.end("Not found");
  }

  return http.createServer((req, res) => {
    handler(req, res).catch(() => json(res, 500, { error: "Server error" }));
  });
}

if (require.main === module) {
  const port = Number(process.env.PORT) || 3000;
  createApp().listen(port, () => console.log(`Secure auth lab listening on http://localhost:${port}`));
}

module.exports = { createApp, hashPassword, verifyPassword, passwordError, SESSION_TTL_MS };
