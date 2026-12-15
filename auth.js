
const ITERATIONS = 310000;
const encoder = new TextEncoder();

function toBase64(bytes) {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

function fromBase64(value) {
  return Uint8Array.from(atob(value), c => c.charCodeAt(0));
}

async function derive(password, salt) {
  try {
    const passwordKey = await crypto.subtle.importKey(
      "raw",
      encoder.encode(password),
      { name: "PBKDF2" },
      false,
      ["deriveBits"]
    );

    const derivedBits = await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt: salt,
        iterations: ITERATIONS,
        hash: "SHA-256"
      },
      passwordKey,
      256
    );

    return new Uint8Array(derivedBits);
  } catch (error) {
    console.error("PBKDF2 DERIVE FAILED:", error.name, error.message);
    throw error;
  }
}

export async function hashPassword(password) {
  if (typeof password !== "string" || password.length < 8) {
    throw new Error("Password must contain at least 8 characters.");
  }

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await derive(password, salt);

  return [
    "pbkdf2",
    ITERATIONS,
    toBase64(salt),
    toBase64(hash)
  ].join("$");
}

export async function verifyPassword(password, stored) {
  try {
    const parts = stored.split("$");

    if (parts.length !== 4 || parts[0] !== "pbkdf2") {
      return false;
    }

    const iterations = Number(parts[1]);

    if (iterations !== ITERATIONS) return false;

    const salt = fromBase64(parts[2]);
    const expected = fromBase64(parts[3]);

    const actual = await derive(password, salt);

    if (actual.length !== expected.length) return false;

    let difference = 0;

    for (let i = 0; i < actual.length; i++) {
      difference |= actual[i] ^ expected[i];
    }

    return difference === 0;
  } catch (error) {
    console.error("PASSWORD VERIFY FAILED:", error);
    return false;
  }
}
