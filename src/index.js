/*
 * TEMPS PROJETS
 * Backend Cloudflare Workers + D1
 *
 * Base D1 : temps-projets-db
 * Binding : DB
 *
 * Secrets :
 * API_SECRET
 * TP_PASSWORD
 */

const encoder = new TextEncoder();

const COOKIE_NAME = "tp_session";
const SESSION_DURATION = 24 * 60 * 60;
const MAX_BODY_SIZE = 5_000_000;

// --------------------------------------
// OUTILS
// --------------------------------------

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...extraHeaders
    }
  });
}

function getCookie(request, name) {
  const cookies = request.headers.get("Cookie") || "";

  for (const part of cookies.split(";")) {
    const index = part.indexOf("=");

    if (index < 0) continue;

    const key = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();

    if (key === name) {
      return value;
    }
  }

  return null;
}

function toBase64Url(bytes) {
  let binary = "";

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function fromBase64Url(value) {
  const normalized = value
    .replace(/-/g, "+")
    .replace(/_/g, "/");

  const binary = atob(normalized);

  return Uint8Array.from(binary, char => char.charCodeAt(0));
}

async function sign(value, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    {
      name: "HMAC",
      hash: "SHA-256"
    },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(value)
  );

  return toBase64Url(new Uint8Array(signature));
}

async function verifySignature(value, signature, secret) {
  try {
    const key = await crypto.subtle.importKey(
      "raw",
      encoder.encode(secret),
      {
        name: "HMAC",
        hash: "SHA-256"
      },
      false,
      ["verify"]
    );

    return await crypto.subtle.verify(
      "HMAC",
      key,
      fromBase64Url(signature),
      encoder.encode(value)
    );
  } catch {
    return false;
  }
}

// --------------------------------------
// SESSIONS
// --------------------------------------

async function createSession(env) {
  const expiration =
    Math.floor(Date.now() / 1000) + SESSION_DURATION;

  const csrf = crypto.randomUUID();

  const payload = JSON.stringify({
    exp: expiration,
    csrf
  });

  const encodedPayload = toBase64Url(
    encoder.encode(payload)
  );

  const signature = await sign(
    encodedPayload,
    env.API_SECRET
  );

  return {
    token: `${encodedPayload}.${signature}`,
    csrf
  };
}

async function getSession(request, env) {
  const token = getCookie(request, COOKIE_NAME);

  if (!token) return null;

  const parts = token.split(".");

  if (parts.length !== 2) return null;

  const [payload, signature] = parts;

  const valid = await verifySignature(
    payload,
    signature,
    env.API_SECRET
  );

  if (!valid) return null;

  try {
    const decoded = new TextDecoder().decode(
      fromBase64Url(payload)
    );

    const session = JSON.parse(decoded);

    if (
      !Number.isFinite(session.exp) ||
      session.exp <= Math.floor(Date.now() / 1000) ||
      typeof session.csrf !== "string"
    ) {
      return null;
    }

    return session;
  } catch {
    return null;
  }
}

function requireCsrf(request, session) {
  const supplied = request.headers.get("X-CSRF-Token");

  return supplied &&
    supplied === session.csrf;
}

// --------------------------------------
// PAGE DE CONNEXION
// --------------------------------------

function loginPage() {
  return new Response(`
<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Temps projets - Connexion</title>

<style>
body {
  font-family: Arial, sans-serif;
  background: #f4f6fa;
  display: flex;
  justify-content: center;
  align-items: center;
  min-height: 100vh;
  margin: 0;
}

.card {
  background: white;
  padding: 32px;
  border-radius: 14px;
  box-shadow: 0 5px 25px #00000015;
  width: 320px;
  max-width: 90%;
}

h1 {
  font-size: 24px;
  margin-bottom: 25px;
}

input {
  width: 100%;
  padding: 12px;
  box-sizing: border-box;
  margin-bottom: 15px;
  border: 1px solid #ccc;
  border-radius: 7px;
}

button {
  width: 100%;
  padding: 12px;
  background: #2457d6;
  color: white;
  border: none;
  border-radius: 7px;
  cursor: pointer;
}

#error {
  color: #b00020;
}
</style>
</head>

<body>
<div class="card">

<h1>Temps projets</h1>

<form id="loginForm">
  <input
    id="password"
    type="password"
    placeholder="Mot de passe"
    autocomplete="current-password"
    required
  >

  <button type="submit">
    Se connecter
  </button>
</form>

<p id="error" role="alert"></p>

</div>

<script>
document.getElementById("loginForm")
  .addEventListener("submit", async function(event) {

    event.preventDefault();

    const password =
      document.getElementById("password").value;

    const response = await fetch("/api/login", {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ password })
    });

    if (response.ok) {
      window.location.href = "/";
    } else {
      document.getElementById("error").textContent =
        "Connexion refusée";
    }
  });
</script>

</body>
</html>
`, {
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff"
    }
  });
}

// --------------------------------------
// LECTURE DES DONNÉES
// --------------------------------------

async function readState(env, session) {
  const row = await env.DB.prepare(
    "SELECT version, data FROM app_state WHERE id = 1"
  ).first();

  if (!row) {
    return json({
      version: 0,
      state: null,
      csrf: session.csrf
    });
  }

  return json({
    version: row.version,
    state: JSON.parse(row.data),
    csrf: session.csrf
  });
}

// --------------------------------------
// SAUVEGARDE DES DONNÉES
// --------------------------------------

async function saveState(request, env) {
  const text = await request.text();

  if (text.length > MAX_BODY_SIZE) {
    return json({
      error: "Données trop volumineuses"
    }, 413);
  }

  let payload;

  try {
    payload = JSON.parse(text);
  } catch {
    return json({
      error: "JSON invalide"
    }, 400);
  }

  const { version, state } = payload;

  if (
    !Number.isSafeInteger(version) ||
    version < 0 ||
    !state ||
    typeof state !== "object" ||
    Array.isArray(state) ||
    !Array.isArray(state.projects) ||
    !Array.isArray(state.sessions)
  ) {
    return json({
      error: "Structure de données invalide"
    }, 422);
  }

  const serialized = JSON.stringify(state);

  if (serialized.length > MAX_BODY_SIZE) {
    return json({
      error: "Données trop volumineuses"
    }, 413);
  }

  // Première sauvegarde si la base est vide.
  if (version === 0) {
    const result = await env.DB.prepare(`
      INSERT INTO app_state
        (id, version, data, updated_at)
      VALUES
        (1, 1, ?, CURRENT_TIMESTAMP)
      ON CONFLICT(id) DO NOTHING
    `).bind(serialized).run();

    if (result.meta.changes === 1) {
      return json({ version: 1 });
    }

    return json({
      error: "Les données ont été modifiées ailleurs"
    }, 409);
  }

  // Contrôle de version atomique.
  const result = await env.DB.prepare(`
    UPDATE app_state
    SET
      version = version + 1,
      data = ?,
      updated_at = CURRENT_TIMESTAMP
    WHERE id = 1 AND version = ?
  `).bind(serialized, version).run();

  if (result.meta.changes !== 1) {
    return json({
      error: "Conflit de synchronisation",
      message: "Rechargez les données avant de modifier."
    }, 409);
  }

  return json({
    version: version + 1
  });
}

// --------------------------------------
// WORKER PRINCIPAL
// --------------------------------------

export default {

  async fetch(request, env) {

    try {

      if (
        !env.DB ||
        !env.API_SECRET ||
        !env.TP_PASSWORD
      ) {
        return json({
          error: "Configuration serveur incomplète"
        }, 503);
      }

      const url = new URL(request.url);
      const path = url.pathname;
      const method = request.method;

      // Connexion
      if (path === "/api/login" && method === "POST") {

        const data = await request.json().catch(() => null);

        if (
          !data ||
          typeof data.password !== "string" ||
          data.password !== env.TP_PASSWORD
        ) {
          return json({
            error: "Identifiants incorrects"
          }, 401);
        }

        const session = await createSession(env);

        return json({
          ok: true
        }, 200, {
          "Set-Cookie":
            `${COOKIE_NAME}=${session.token}; ` +
            `HttpOnly; Secure; SameSite=Strict; ` +
            `Path=/; Max-Age=${SESSION_DURATION}`
        });
      }

      // Vérification de session
      const session = await getSession(request, env);

      if (path === "/" && method === "GET") {
  if (!session) {
    return loginPage();
  }

  return env.ASSETS.fetch(request);

      }

      if (!session) {
        return json({
          error: "Authentification requise"
        }, 401);
      }

      // Lecture
      if (path === "/api/state" && method === "GET") {
        return await readState(env, session);
      }

      // Écriture
      if (path === "/api/state" && method === "PUT") {

        if (!requireCsrf(request, session)) {
          return json({
            error: "Jeton CSRF invalide"
          }, 403);
        }

        return await saveState(request, env);
      }

      // Déconnexion
      if (path === "/api/logout" && method === "POST") {

        if (!requireCsrf(request, session)) {
          return json({
            error: "Jeton CSRF invalide"
          }, 403);
        }

        return json({
          ok: true
        }, 200, {
          "Set-Cookie":
            `${COOKIE_NAME}=; HttpOnly; Secure; ` +
            "SameSite=Strict; Path=/; Max-Age=0"
        });
      }

      return json({
        error: "Route inconnue"
      }, 404);

    } catch (error) {

      console.error("Erreur Temps projets", error);

      return json({
        error: "Erreur interne du serveur"
      }, 500);
    }
  }
};