import { hashPassword, verifyPassword } from "./auth.js";

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/test") {
      return Response.json({
        success: true,
        database: env.DB ? "Connected" : "Missing"
      });
    }

    if (url.pathname === "/api/register" && request.method === "POST") {
      try {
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
        return Response.json({
          error: "Registration failed."
        }, { status: 500 });
      }
    }

    return env.ASSETS.fetch(request);
  }
};
