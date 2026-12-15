
const ITERATIONS = 310000;

function toBase64(bytes) {
  return btoa(String.fromCharCode(...bytes));
}

function fromBase64(value) {
  return Uint8Array.from(atob(value), c => c.charCodeAt(0));
}

async function derive(password, salt) {
  const passwordBytes = new TextEncoder().encode(password);
  const saltBytes = new Uint8Array(salt);

  const key = await crypto.subtle.importKey(
    "raw",
    passwordBytes,
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const result = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: saltBytes,
      iterations: ITERATIONS,
      hash: { name: "SHA-256" }
    },
    key,
    256
  );

  return new Uint8Array(result);
}

export async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await derive(password, salt);

  return `pbkdf2$${ITERATIONS}$${toBase64(salt)}$${toBase64(hash)}`;
}

export async function verifyPassword(password, stored) {
  try {
    const [algorithm, iterations, salt, expected] = stored.split("$");

    if (
      algorithm !== "pbkdf2" ||
      Number(iterations) !== ITERATIONS ||
      !salt ||
      !expected
    ) {
      return false;
    }

    const actual = await derive(password, fromBase64(salt));
    const target = fromBase64(expected);

    if (actual.length !== target.length) return false;

    let difference = 0;

    for (let i = 0; i < actual.length; i++) {
      difference |= actual[i] ^ target[i];
    }

    return difference === 0;
  } catch (error) {
    console.error("PASSWORD VERIFY ERROR:", error);
    return false;
  }
}
