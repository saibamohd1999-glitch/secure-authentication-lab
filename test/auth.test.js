"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const { createApp, hashPassword, verifyPassword } = require("../server");

function request(server, method, path, body, cookie) {
  const address = server.address();
  return new Promise((resolve, reject) => {
    const payload = body ? JSON.stringify(body) : "";
    const req = http.request({
      host: "127.0.0.1",
      port: address.port,
      path,
      method,
      headers: {
        "Content-Type": "application/json",
        "Content-Length": Buffer.byteLength(payload),
        ...(cookie ? { Cookie: cookie } : {})
      }
    }, res => {
      let data = "";
      res.on("data", chunk => data += chunk);
      res.on("end", () => resolve({ status: res.statusCode, body: data ? JSON.parse(data) : {}, headers: res.headers }));
    });
    req.on("error", reject);
    req.end(payload);
  });
}

async function start(options) {
  const server = createApp(options);
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  return server;
}

test("password is hashed and verifies correctly", async () => {
  const hash = await hashPassword("StrongPass123!");
  assert.match(hash, /^scrypt\$/);
  assert.notEqual(hash, "StrongPass123!");
  assert.equal(await verifyPassword("StrongPass123!", hash), true);
  assert.equal(await verifyPassword("WrongPass123!", hash), false);
});

test("valid login creates a secure session", async () => {
  const users = new Map();
  users.set("alice", { username: "alice", passwordHash: await hashPassword("StrongPass123!") });
  const server = await start({ users });
  try {
    const login = await request(server, "POST", "/api/login", { username: "alice", password: "StrongPass123!" });
    assert.equal(login.status, 200);
    const setCookie = login.headers["set-cookie"][0];
    assert.match(setCookie, /HttpOnly/);
    assert.match(setCookie, /Secure/);
    assert.match(setCookie, /SameSite=Strict/);
    const cookie = setCookie.split(";")[0];
    const me = await request(server, "GET", "/api/me", null, cookie);
    assert.equal(me.status, 200);
    assert.equal(me.body.username, "alice");
  } finally {
    server.close();
  }
});

test("brute-force attempts are limited", async () => {
  const users = new Map();
  users.set("alice", { username: "alice", passwordHash: await hashPassword("StrongPass123!") });
  const server = await start({ users });
  try {
    for (let i = 0; i < 5; i++) {
      const response = await request(server, "POST", "/api/login", { username: "alice", password: "wrongpassword" });
      assert.equal(response.status, 401);
    }
    const limited = await request(server, "POST", "/api/login", { username: "alice", password: "wrongpassword" });
    assert.equal(limited.status, 429);
  } finally {
    server.close();
  }
});

test("invalid and expired sessions are rejected", async () => {
  const sessions = new Map();
  sessions.set("expired", { username: "alice", expiresAt: Date.now() - 1 });
  const server = await start({ sessions });
  try {
    const invalid = await request(server, "GET", "/api/me", null, "sid=unknown");
    assert.equal(invalid.status, 401);
    const expired = await request(server, "GET", "/api/me", null, "sid=expired");
    assert.equal(expired.status, 401);
  } finally {
    server.close();
  }
});
