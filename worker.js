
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

function json(data, status = 200, headers = {}) {
  return Response.json(data, { status, headers });
}

function getCookie(request, name) {
  const cookies = request.headers.get("Cookie") || "";

  for (const cookie of cookies.split(";")) {
    const [key, ...value] = cookie.trim().split("=");

    if (key === name) {
      return value.join("=");
    }
  }

  return null;
}

// Identify the currently logged-in account.
async function getSession(request, env) {
  const token = getCookie(request, "cld_session");

  if (!token) return null;

  const tokenHash = await hashToken(token);

  const result = await env.DB.prepare(`
    SELECT
      accounts.id,
      accounts.username,
      accounts.role,
      accounts.status
    FROM sessions
    JOIN accounts ON accounts.id = sessions.account_id
    WHERE sessions.token_hash = ?
      AND sessions.expires_at > ?
    LIMIT 1
  `).bind(tokenHash, new Date().toISOString()).first();

  if (!result || result.status !== "active") {
    return null;
  }

  return result;
}

// Check whether an account has a specific JD permission.
async function hasPermission(env, account, permission) {
  if (account.role === "admin") return true;

  if (account.role !== "jd_staff") return false;

  const result = await env.DB.prepare(`
    SELECT id
    FROM jd_staff_permissions
    WHERE account_id = ?
      AND permission = ?
    LIMIT 1
  `).bind(account.id, permission).first();

  return Boolean(result);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // DATABASE CONNECTION TEST
    if (url.pathname === "/api/test") {
      return json({
        success: true,
        database: env.DB ? "Connected" : "Missing"
      });
    }

    // ACCOUNT REGISTRATION
   
if (url.pathname === "/api/register" && request.method === "POST") {
  try {
    if (!env.DB) throw new Error("Database binding is missing.");

    const { username, password } = await request.json();

    if (
      typeof username !== "string" ||
      !/^[a-zA-Z0-9_]{3,20}$/.test(username) ||
      typeof password !== "string" ||
      password.length < 12 ||
      password.length > 128
    ) {
      return json({
        error: "Username must be 3–20 characters and password must be 12–128 characters."
      }, 400);
    }

    const existing = await env.DB.prepare(
      "SELECT id FROM accounts WHERE username = ?"
    ).bind(username).first();

    if (existing) {
      return json({ error: "Username is already taken." }, 409);
    }

    const passwordHash = await hashPassword(password);

    const result = await env.DB.prepare(`
      INSERT INTO accounts (username, password_hash, role, status)
      VALUES (?, ?, 'member', 'active')
    `).bind(username, passwordHash).run();

    const account = await env.DB.prepare(
      "SELECT id, username, role FROM accounts WHERE username = ?"
    ).bind(username).first();

    if (!account) throw new Error("Account creation failed.");

    const token = createToken();
    const tokenHash = await hashToken(token);

    const expiresAt = new Date(
      Date.now() + 7 * 24 * 60 * 60 * 1000
    ).toISOString();

    await env.DB.prepare(`
      INSERT INTO sessions (account_id, token_hash, expires_at)
      VALUES (?, ?, ?)
    `).bind(account.id, tokenHash, expiresAt).run();

    return json({
      success: true,
      message: "Account created successfully.",
      username: account.username,
      role: account.role
    }, 201, {
      "Set-Cookie": `cld_session=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=604800`
    });

  } catch (error) {
    console.error("REGISTRATION ERROR:", error);
    return json({ error: "Registration failed. Please try again." }, 500);
  }
}

    // ACCOUNT LOGIN
    if (url.pathname === "/api/login" && request.method === "POST") {
      try {
        if (!env.DB) throw new Error("Database binding is missing.");

        const { username, password } = await request.json();

        if (
          typeof username !== "string" ||
          typeof password !== "string" ||
          username.length > 20 ||
          password.length > 128
        ) {
          return json({ error: "Invalid username or password." }, 400);
        }

        const account = await env.DB.prepare(`
          SELECT id, username, password_hash, role, status
          FROM accounts
          WHERE username = ?
        `).bind(username).first();

        if (
          !account ||
          account.status !== "active" ||
          !(await verifyPassword(password, account.password_hash))
        ) {
          return json({ error: "Invalid username or password." }, 401);
        }

        const token = createToken();
        const tokenHash = await hashToken(token);

        const expiresAt = new Date(
          Date.now() + 7 * 24 * 60 * 60 * 1000
        ).toISOString();

        await env.DB.prepare(
          "DELETE FROM sessions WHERE expires_at <= ?"
        ).bind(new Date().toISOString()).run();

        await env.DB.prepare(`
          INSERT INTO sessions (account_id, token_hash, expires_at)
          VALUES (?, ?, ?)
        `).bind(account.id, tokenHash, expiresAt).run();

        await env.DB.prepare(
          "UPDATE accounts SET last_login = CURRENT_TIMESTAMP WHERE id = ?"
        ).bind(account.id).run();

        return json({
          success: true,
          message: "Login successful.",
          username: account.username,
          role: account.role
        }, 200, {
          "Set-Cookie":
            `cld_session=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=604800`
        });

      } catch (error) {
        console.error("LOGIN ERROR:", error);
        return json({ error: "Login failed. Please try again." }, 500);
      }
    }

    // CURRENT ACCOUNT
    if (url.pathname === "/api/me" && request.method === "GET") {
      try {
        const account = await getSession(request, env);

        if (!account) {
          return json({ error: "Not logged in." }, 401);
        }

        return json({
          success: true,
          username: account.username,
          role: account.role
        });

      } catch (error) {
        console.error("ACCOUNT CHECK ERROR:", error);
        return json({ error: "Could not verify account." }, 500);
      }
    }

    // LOAD JUSTICE DATABASE RECORDS
    if (url.pathname === "/api/jd/records" && request.method === "GET") {
      try {
        const account = await getSession(request, env);

        if (!account) {
          return json({ error: "Please log in first." }, 401);
        }

        const type = url.searchParams.get("type");
        const search = (url.searchParams.get("search") || "").trim().slice(0, 100);

        let sql = `
          SELECT
            id,
            username,
            record_type,
            reason,
            evidence_url,
            added_by,
            status,
            created_at
          FROM jd_database_records
          WHERE status = 'active'
        `;

        const values = [];

        if (type) {
          sql += " AND record_type = ?";
          values.push(type);
        }

        if (search) {
          sql += " AND (username LIKE ? OR reason LIKE ?)";
          values.push(`%${search}%`, `%${search}%`);
        }

        sql += " ORDER BY created_at DESC LIMIT 100";

        const result = await env.DB.prepare(sql).bind(...values).all();

        return json({
          success: true,
          records: result.results || []
        });

      } catch (error) {
        console.error("JD RECORD LOAD ERROR:", error);
        return json({ error: "Could not load database records." }, 500);
      }
    }

    // CREATE JUSTICE DATABASE RECORD
    if (url.pathname === "/api/jd/records" && request.method === "POST") {
      try {
        const account = await getSession(request, env);

        if (!account) {
          return json({ error: "Please log in first." }, 401);
        }

        const allowed = await hasPermission(
          env,
          account,
          "database:create"
        );

        if (!allowed) {
          return json({
            error: "You do not have permission to create database records."
          }, 403);
        }

        const {
          username,
          record_type,
          reason,
          evidence_url
        } = await request.json();

        const allowedTypes = ["cheating", "scamming", "exile"];

        if (
          typeof username !== "string" ||
          username.trim().length < 1 ||
          username.length > 50 ||
          !allowedTypes.includes(record_type) ||
          typeof reason !== "string" ||
          reason.trim().length < 5 ||
          reason.length > 2000
        ) {
          return json({
            error: "Please provide a valid username, record type, and reason."
          }, 400);
        }

        let evidence = null;

        if (evidence_url) {
          if (typeof evidence_url !== "string" || evidence_url.length > 500) {
            return json({ error: "Invalid evidence link." }, 400);
          }

          try {
            const parsed = new URL(evidence_url);

            if (!["https:", "http:"].includes(parsed.protocol)) {
              throw new Error("Invalid protocol");
            }

            evidence = parsed.href;
          } catch {
            return json({ error: "Please enter a valid evidence URL." }, 400);
          }
        }

        await env.DB.prepare(`
          INSERT INTO jd_database_records
            (username, record_type, reason, evidence_url, added_by, status)
          VALUES (?, ?, ?, ?, ?, 'active')
        `).bind(
          username.trim(),
          record_type,
          reason.trim(),
          evidence,
          account.id
        ).run();

        return json({
          success: true,
          message: "Database record created."
        }, 201);

      } catch (error) {
        console.error("JD RECORD CREATE ERROR:", error);
        return json({ error: "Could not create database record." }, 500);
      }
    }

    // SERVE WEBSITE PAGES
    return env.ASSETS.fetch(request);
  }
};
