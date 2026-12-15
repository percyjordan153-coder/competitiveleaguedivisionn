
import { hashPassword, verifyPassword } from "./auth.js";

function createToken() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));

  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "");
}

async function hashToken(token) {
  const bytes = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(token)
  );

  return Array.from(new Uint8Array(bytes))
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // DATABASE CONNECTION TEST
    if (url.pathname === "/api/test") {
      return Response.json({
        success: true,
        database: env.DB ? "Connected" : "Missing"
      });
    }

    // ACCOUNT REGISTRATION
    if (url.pathname === "/api/register" && request.method === "POST") {
      try {
        if (!env.DB) {
          throw new Error("Database binding is missing.");
        }

        const { username, password } = await request.json();

        if (
          typeof username !== "string" ||
          !/^[a-zA-Z0-9_]{3,20}$/.test(username) ||
          typeof password !== "string" ||
          password.length < 12 ||
          password.length > 128
        ) {
          return Response.json({
            error: "Username must be 3–20 characters and password must be 12–128 characters."
          }, { status: 400 });
        }

        const existing = await env.DB.prepare(
          "SELECT id FROM accounts WHERE username = ?"
        ).bind(username).first();

        if (existing) {
          return Response.json({
            error: "Username is already taken."
          }, { status: 409 });
        }

        const passwordHash = await hashPassword(password);

        await env.DB.prepare(
          "INSERT INTO accounts (username, password_hash, role) VALUES (?, ?, 'member')"
        ).bind(username, passwordHash).run();

        return Response.json({
          success: true,
          message: "Account created successfully."
        }, { status: 201 });

      } catch (error) {
        console.error("REGISTRATION ERROR:", error);

        return Response.json({
          error: "Registration failed. Please try again."
        }, { status: 500 });
      }
    }

    // ACCOUNT LOGIN
    if (url.pathname === "/api/login" && request.method === "POST") {
      try {
        if (!env.DB) {
          throw new Error("Database binding is missing.");
        }

        const { username, password } = await request.json();

        if (
          typeof username !== "string" ||
          typeof password !== "string" ||
          username.length > 20 ||
          password.length > 128
        ) {
          return Response.json({
            error: "Invalid username or password."
          }, { status: 400 });
        }

        const account = await env.DB.prepare(
          "SELECT id, username, password_hash, role, status FROM accounts WHERE username = ?"
        ).bind(username).first();

        if (
          !account ||
          account.status !== "active" ||
          !(await verifyPassword(password, account.password_hash))
        ) {
          return Response.json({
            error: "Invalid username or password."
          }, { status: 401 });
        }

        const token = createToken();
        const tokenHash = await hashToken(token);

        const expiresAt = new Date(
          Date.now() + 7 * 24 * 60 * 60 * 1000
        ).toISOString();

        await env.DB.prepare(
          "DELETE FROM sessions WHERE expires_at <= ?"
        ).bind(new Date().toISOString()).run();

        await env.DB.prepare(
          "INSERT INTO sessions (account_id, token_hash, expires_at) VALUES (?, ?, ?)"
        ).bind(account.id, tokenHash, expiresAt).run();

        await env.DB.prepare(
          "UPDATE accounts SET last_login = CURRENT_TIMESTAMP WHERE id = ?"
        ).bind(account.id).run();

        return new Response(JSON.stringify({
          success: true,
          message: "Login successful.",
          username: account.username,
          role: account.role
        }), {
          status: 200,
          headers: {
            "Content-Type": "application/json",
            "Set-Cookie": `cld_session=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=604800`
          }
        });

      } catch (error) {
        console.error("LOGIN ERROR:", error);

        return Response.json({
          error: "Login failed. Please try again."
        }, { status: 500 });
      }
    }

    // SERVE WEBSITE PAGES
    return env.ASSETS.fetch(request);
  }
};
