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
const MFA_COOKIE_NAME = "tp_mfa_pending";
const MFA_PENDING_DURATION = 5 * 60;
const SESSION_DURATION = 8 * 60 * 60;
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
// --------------------------------------
// CHIFFREMENT DES SECRETS TOTP
// AES-256-GCM
// --------------------------------------

async function getTotpKey(env) {
  if (!env.TOTP_ENCRYPTION_KEY) {
    throw new Error("TOTP_ENCRYPTION_KEY manquante");
  }

  const raw = Uint8Array.from(
    atob(env.TOTP_ENCRYPTION_KEY),
    c => c.charCodeAt(0)
  );

  if (raw.length !== 32) {
    throw new Error("Clé TOTP invalide");
  }

  return crypto.subtle.importKey(
    "raw",
    raw,
    { name: "AES-GCM" },
    false,
    ["encrypt", "decrypt"]
  );
}

async function encryptTotpSecret(secret, env) {
  const key = await getTotpKey(env);
  const iv = crypto.getRandomValues(new Uint8Array(12));

  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    encoder.encode(secret)
  );

  return (
    toBase64Url(iv) +
    "." +
    toBase64Url(new Uint8Array(encrypted))
  );
}

// --------------------------------------
// TOTP - RFC 6238
// --------------------------------------

const TOTP_PERIOD = 30;
const TOTP_DIGITS = 6;

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function generateTotpSecret() {
  const bytes = crypto.getRandomValues(new Uint8Array(20));

  let bits = 0;
  let value = 0;
  let result = "";

  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;

    while (bits >= 5) {
      result += BASE32_ALPHABET[
        (value >>> (bits - 5)) & 31
      ];
      bits -= 5;
    }
  }

  if (bits > 0) {
    result += BASE32_ALPHABET[
      (value << (5 - bits)) & 31
    ];
  }

  return result;
}

function base32Decode(input) {
  const clean = input.toUpperCase().replace(/=+$/, "");
  let bits = 0;
  let value = 0;
  const output = [];

  for (const char of clean) {
    const index = BASE32_ALPHABET.indexOf(char);

    if (index < 0) {
      throw new Error("Secret TOTP invalide");
    }

    value = (value << 5) | index;
    bits += 5;

    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }

  return new Uint8Array(output);
}

async function generateTotpCode(secret, counter) {
  const key = await crypto.subtle.importKey(
    "raw",
    base32Decode(secret),
    { name: "HMAC", hash: "SHA-1" },
    false,
    ["sign"]
  );

  const buffer = new ArrayBuffer(8);
  const view = new DataView(buffer);

  view.setUint32(0, Math.floor(counter / 4294967296));
  view.setUint32(4, counter >>> 0);

  const signature = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, buffer)
  );

  const offset = signature[signature.length - 1] & 15;

  const binary =
    ((signature[offset] & 127) << 24) |
    (signature[offset + 1] << 16) |
    (signature[offset + 2] << 8) |
    signature[offset + 3];

  return String(binary % 1000000).padStart(6, "0");
}
// --------------------------------------
// ENRÔLEMENT MICROSOFT AUTHENTICATOR
// --------------------------------------

function createTotpUri(username, secret) {
  const issuer = "Temps projets";

  const label = encodeURIComponent(
    `${issuer}:${username}`
  );

  const params = new URLSearchParams({
    secret,
    issuer,
    algorithm: "SHA1",
    digits: "6",
    period: "30"
  });

  return `otpauth://totp/${label}?${params.toString()}`;
}
// --------------------------------------
// MFA - CODES DE RÉCUPÉRATION
// --------------------------------------

const RECOVERY_CODE_COUNT = 8;

function generateRecoveryCode() {
  const bytes = crypto.getRandomValues(new Uint8Array(16));

  const hex = Array.from(bytes)
    .map(b => b.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase();

  return hex.match(/.{1,8}/g).join("-");
}

async function hashRecoveryCode(code, userId, env) {
  const normalized = code
    .replace(/-/g, "")
    .trim()
    .toUpperCase();

  return await sign(
    `recovery:${userId}:${normalized}`,
    env.API_SECRET
  );
}

async function generateRecoveryCodes(userId, env) {
  const codes = [];

  for (let i = 0; i < RECOVERY_CODE_COUNT; i++) {
    const code = generateRecoveryCode();

    codes.push({
      id: crypto.randomUUID(),
      code,
      hash: await hashRecoveryCode(code, userId, env)
    });
  }

  return codes;
}
async function saveRecoveryCodes(userId, env) {
  const codes = await generateRecoveryCodes(userId, env);

  const statements = [
    env.DB.prepare(
      "DELETE FROM tp_mfa_recovery WHERE user_id = ?"
    ).bind(userId),

    ...codes.map(item =>
      env.DB.prepare(`
        INSERT INTO tp_mfa_recovery
          (id, user_id, code_hash)
        VALUES (?, ?, ?)
      `).bind(item.id, userId, item.hash)
    )
  ];

  // Enregistrement groupé dans D1
  await env.DB.batch(statements);

  return codes.map(item => item.code);
}


// --------------------------------------
// UTILISATION D'UN CODE DE RÉCUPÉRATION
// --------------------------------------

async function useRecoveryCode(userId, code, env) {
  if (
    typeof code !== "string" ||
    !/^[A-Fa-f0-9]{8}(-[A-Fa-f0-9]{8}){3}$/.test(code)
  ) {
    return false;
  }

  const hash = await hashRecoveryCode(code, userId, env);

  const result = await env.DB.prepare(`
    UPDATE tp_mfa_recovery
    SET used_at = CURRENT_TIMESTAMP
    WHERE user_id = ?
      AND code_hash = ?
      AND used_at IS NULL
  `).bind(userId, hash).run();

  return result.meta.changes === 1;
}
async function verifyTotp(secret, code, lastUsedStep = -1) {
  if (!/^\d{6}$/.test(code)) {
    return null;
  }

  const currentStep = Math.floor(
    Date.now() / 1000 / TOTP_PERIOD
  );

  for (let offset = -1; offset <= 1; offset++) {
    const step = currentStep + offset;

    if (step <= lastUsedStep) {
      continue;
    }

    const expected = await generateTotpCode(secret, step);

    if (expected === code) {
      return step;
    }
  }

  return null;
}


async function decryptTotpSecret(value, env) {
  const [ivEncoded, encryptedEncoded] = value.split(".");

  const key = await getTotpKey(env);

  const decrypted = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: fromBase64Url(ivEncoded)
    },
    key,
    fromBase64Url(encryptedEncoded)
  );

  return new TextDecoder().decode(decrypted);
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
// SESSION TEMPORAIRE MFA
// --------------------------------------

async function createMfaPendingToken(env, user, type = "mfa_pending") {
  const payload = JSON.stringify({
    type,
    uid: user.id,
    sv: user.session_version,
    exp: Math.floor(Date.now() / 1000) + MFA_PENDING_DURATION
  });

  const encoded = toBase64Url(encoder.encode(payload));
  const signature = await sign(encoded, env.API_SECRET);

  return `${encoded}.${signature}`;
}

async function getMfaPendingSession(
  request,
  env,
  expectedType = "mfa_pending"
) {
  const token = getCookie(request, MFA_COOKIE_NAME);

  if (!token) return null;

  const parts = token.split(".");
  if (parts.length !== 2) return null;

  const [payload, signature] = parts;

  if (!await verifySignature(payload, signature, env.API_SECRET)) {
    return null;
  }

  try {
    const data = JSON.parse(
      new TextDecoder().decode(fromBase64Url(payload))
    );

    if (
      data.type !== expectedType  ||
      typeof data.uid !== "string" ||
      !Number.isInteger(data.sv) ||
      !Number.isFinite(data.exp) ||
      data.exp <= Math.floor(Date.now() / 1000)
    ) {
      return null;
    }

    const user = await env.DB.prepare(
      `SELECT id, username, role, enabled, session_version
       FROM tp_users WHERE id = ?`
    ).bind(data.uid).first();

    if (
      !user ||
      !user.enabled ||
      user.session_version !== data.sv
    ) {
      return null;
    }

    return { ...data, user };

  } catch {
    return null;
  }
}
// --------------------------------------
// SESSIONS
// --------------------------------------

async function createSession(env, user) {
  const expiration =
    Math.floor(Date.now() / 1000) + SESSION_DURATION;

  const csrf = crypto.randomUUID();

const payload = JSON.stringify({
  exp: expiration,
  csrf,
  uid: user.id,
  sv: user.session_version,
  mfa: true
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
  typeof session.csrf !== "string" ||
  session.mfa !== true
) {
  return null;
}

      // Vérifier que la session appartient à un utilisateur
    if (
      typeof session.uid !== "string" ||
      !Number.isInteger(session.sv)
    ) {
      return null;
    }

    // Charger l'utilisateur depuis D1
    const user = await env.DB.prepare(
      `SELECT id, username, role, enabled, session_version
       FROM tp_users
       WHERE id = ?`
    ).bind(session.uid).first();

    // Rejeter les comptes désactivés ou les sessions révoquées
    if (
      !user ||
      !user.enabled ||
      user.session_version !== session.sv
    ) {
      return null;
    }
    // Refuser les sessions si la MFA n'est pas activée
    const mfa = await env.DB.prepare(`
      SELECT enabled
      FROM tp_user_mfa
      WHERE user_id = ?
    `).bind(user.id).first();

    if (!mfa || mfa.enabled !== 1) {
      return null;
    }

    return {
      ...session,
      user
    };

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
      min-height: 100vh;
      margin: 0;
      display: grid;
      place-items: center;
    }

    .card {
      background: white;
      padding: 30px;
      border-radius: 14px;
      box-shadow: 0 4px 20px #0002;
      width: min(340px, 85vw);
    }

    input, button {
      box-sizing: border-box;
      width: 100%;
      padding: 12px;
      margin: 8px 0;
      border-radius: 6px;
    }

    button {
      background: #2457d6;
      color: white;
      border: 0;
      cursor: pointer;
    }

    button:disabled {
      opacity: 0.6;
      cursor: wait;
    }

    #error {
      color: #a00020;
    }

    [hidden] {
      display: none !important;
    }
  </style>
</head>

<body>
  <div class="card">
    <h1>Temps projets</h1>

    <form id="loginForm">
      <label>
        Identifiant
        <input
          id="username"
          autocomplete="username"
          required
        >
      </label>

      <label>
        Mot de passe
        <input
          id="password"
          type="password"
          autocomplete="current-password"
          required
        >
      </label>

      <button type="submit">
        Se connecter
      </button>
    </form>

    <form id="mfaForm" hidden>
      <h2>Double authentification</h2>

      <p>
        Saisis le code à 6 chiffres affiché
        dans Microsoft Authenticator.
      </p>

      <label>
        Code de sécurité
        <input
          id="mfaCode"
          type="text"
          inputmode="numeric"
          autocomplete="one-time-code"
          pattern="[0-9]{6}"
          maxlength="6"
        >
      </label>
<p>
  Tu n'as plus accès à Microsoft Authenticator ?
  Utilise un code de récupération.
</p>

<label for="recoveryCode">
  Code de récupération (facultatif)
</label>

<input
  id="recoveryCode"
  type="text"
  autocomplete="off"
  placeholder="XXXXXXXX-XXXXXXXX-XXXXXXXX-XXXXXXXX"
>
      <button type="submit">
        Vérifier le code
      </button>

      <button type="button" id="backButton">
        Retour
      </button>
    </form>
<form id="enrollmentForm" hidden>
  <h2>Configurer Microsoft Authenticator</h2>

  <p>
    Pour sécuriser ton compte, configure la double
    authentification avant d'accéder à Temps projets.
  </p>

  <button type="button" id="setupMfaButton">
    Configurer Authenticator
  </button>

  <div id="enrollmentDetails" hidden>
    <p>
      Ajoute un compte dans Microsoft Authenticator
      avec la clé affichée ci-dessous.
    </p>

    <label for="totpSecret">Clé de configuration</label>
    <input
      id="totpSecret"
      type="text"
      readonly
      autocomplete="off"
    >

    <label for="enrollmentCode">
      Code Authenticator à 6 chiffres
    </label>

    <input
      id="enrollmentCode"
      type="text"
      inputmode="numeric"
      autocomplete="one-time-code"
      pattern="[0-9]{6}"
      maxlength="6"
      required
    >

    <button type="submit">
      Activer la double authentification
    </button>
  </div>
</form>
    <p id="error" role="alert"></p>
  </div>

  <script>
    const loginForm = document.getElementById("loginForm");
    const mfaForm = document.getElementById("mfaForm");
    const error = document.getElementById("error");

    function showLogin() {
      mfaForm.hidden = true;
      loginForm.hidden = false;
      error.textContent = "";
    }

    function showMfa() {
      loginForm.hidden = true;
      mfaForm.hidden = false;
      error.textContent = "";
      document.getElementById("mfaCode").focus();
    }
function showEnrollment() {
  loginForm.hidden = true;
  mfaForm.hidden = true;

  document.getElementById("enrollmentForm").hidden = false;

  error.textContent = "";
}
    async function postJson(path, data) {
      const response = await fetch(path, {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify(data)
      });

      const result = await response.json();

      return { response, result };
    }

    loginForm.addEventListener("submit", async event => {
      event.preventDefault();
      error.textContent = "";

      const button = loginForm.querySelector(
        'button[type="submit"]'
      );

      button.disabled = true;

      try {
        const { response, result } = await postJson(
          "/api/login",
          {
            username: document.getElementById("username").value,
            password: document.getElementById("password").value
          }
        );

        if (!response.ok) {
          error.textContent =
            result.error || "Connexion refusée";
          return;
        }

        if (result.mfaRequired) {
          document.getElementById("password").value = "";
          showMfa();
          return;
        }
if (result.enrollmentRequired) {
  document.getElementById("password").value = "";
  showEnrollment();
  return;
}
        window.location.replace("/");

      } catch {
        error.textContent = "Connexion indisponible";
      } finally {
        button.disabled = false;
      }
    });

    mfaForm.addEventListener("submit", async event => {
      event.preventDefault();
      error.textContent = "";

      const button = mfaForm.querySelector(
        'button[type="submit"]'
      );

      button.disabled = true;

      try {
const code = document.getElementById("mfaCode").value.trim();

const recoveryCode = document
  .getElementById("recoveryCode")
  .value.trim();

if (!code && !recoveryCode) {
  error.textContent =
    "Saisis un code Authenticator ou un code de récupération.";
  return;
}

if (code && recoveryCode) {
  error.textContent =
    "Utilise un seul type de code à la fois.";
  return;
}
const { response, result } = await postJson(
  "/api/mfa/verify",
  recoveryCode
    ? { recoveryCode }
    : { code }
);
        if (!response.ok) {
          error.textContent =
            result.error || "Code incorrect";

          if (response.status === 401) {
            error.textContent +=
              ". Si la session MFA a expiré, reconnecte-toi.";
          }

          return;
        }

        window.location.replace("/");

      } catch {
        error.textContent = "Vérification indisponible";
      } finally {
        button.disabled = false;
      }
    });

    document.getElementById("backButton")
      .addEventListener("click", showLogin);
document.getElementById("setupMfaButton")
  .addEventListener("click", async () => {
    error.textContent = "";

    const button = document.getElementById("setupMfaButton");
    button.disabled = true;

    try {
      const { response, result } = await postJson(
        "/api/mfa/setup",
        {}
      );

      if (!response.ok) {
        error.textContent = result.error || "Erreur de configuration";
        return;
      }

      const uri = result.otpauthUrl;

      if (typeof uri !== "string") {
        error.textContent = "Clé Authenticator introuvable";
        return;
      }

      const secret = new URL(uri).searchParams.get("secret");

      document.getElementById("totpSecret").value = secret || "";
      document.getElementById("enrollmentDetails").hidden = false;

    } catch {
      error.textContent = "Configuration indisponible";
    } finally {
      button.disabled = false;
    }
  });
document.getElementById("enrollmentForm")
  .addEventListener("submit", async event => {

    event.preventDefault();
    error.textContent = "";

    const code = document.getElementById("enrollmentCode").value;

    try {
      const { response, result } = await postJson(
        "/api/mfa/confirm",
        { code }
      );

      if (!response.ok) {
        error.textContent = result.error || "Code incorrect";
        return;
      }

      // Effacer la clé affichée après activation
      document.getElementById("totpSecret").value = "";

const codes = result.recoveryCodes;

if (!Array.isArray(codes) || codes.length !== 8) {
  error.textContent =
    "MFA activée, mais codes de récupération indisponibles.";
  return;
}

document.getElementById("enrollmentForm").hidden = true;

const container = document.createElement("div");
container.id = "recoveryCodes";

const title = document.createElement("h2");
title.textContent = "Codes de récupération";

const message = document.createElement("p");
message.textContent =
  "Conserve ces 8 codes dans un endroit sûr. " +
  "Ils ne seront plus affichés.";

const list = document.createElement("pre");
list.textContent = codes.join("\\n");
list.style.whiteSpace = "pre-wrap";

const button = document.createElement("button");
button.type = "button";
button.textContent = "J'ai enregistré mes codes";

button.addEventListener("click", () => {
  list.textContent = "";
  window.location.replace("/");
});

container.append(title, message, list, button);

document.querySelector(".card").append(container);

    } catch {
      error.textContent = "Confirmation indisponible";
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

function adminPage() {
 return new Response(`<!doctype html><html lang="fr"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Administration Temps projets</title><style>body{font:16px Arial;max-width:900px;margin:24px auto;padding:12px}input,select,button{padding:8px;margin:4px}table{border-collapse:collapse;width:100%}td,th{padding:8px;border-bottom:1px solid #ddd}button{cursor:pointer}</style><h1>Administration</h1><p><a href="/">Retour aux projets</a></p><p id="status" role="status"></p><h2>Créer un utilisateur</h2><form id="create"><input name="username" placeholder="Identifiant" required><input name="displayName" placeholder="Nom" required><input name="password" type="password" minlength="16" placeholder="Mot de passe (16 caractères minimum)" required><button>Créer</button></form><h2>Comptes</h2><div style="overflow-x:auto"><table><thead><tr><th>Compte</th><th>Rôle</th><th>Échecs</th><th>Bloqué jusqu'à</th><th>Actions</th></tr></thead><tbody id="users"></tbody></table></div><h2>100 dernières tentatives</h2><ul id="attempts"></ul><script>
let csrf='';const status=document.getElementById('status');const api=async(path,method='GET',data)=>{const r=await fetch(path,{method,headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:data?JSON.stringify(data):undefined});const j=await r.json();if(!r.ok)throw Error(j.error||'Erreur');return j;};
async function action(path,data){try{await api(path,'POST',data);status.textContent='Action effectuée';await refresh();}catch(e){status.textContent=e.message;}}
async function refresh(){const data=await api('/api/admin/users');const tbody=document.getElementById('users');tbody.replaceChildren();for(const u of data.users){const tr=document.createElement('tr');for(const v of [u.username,u.role,String(u.failed_attempts),u.locked_until?new Date(u.locked_until*1000).toLocaleString('fr-FR'):'—']){const td=document.createElement('td');td.textContent=v;tr.append(td);}const actions=document.createElement('td');const add=(label,fn)=>{const b=document.createElement('button');b.textContent=label;b.addEventListener('click',fn);actions.append(b);};add('Débloquer',()=>action('/api/admin/unlock',{id:u.id}));if(u.role!=='admin'){add(u.enabled?'Désactiver':'Activer',()=>action('/api/admin/enable',{id:u.id,enabled:!u.enabled}));add('Mot de passe',()=>{const p=prompt('Nouveau mot de passe (16 caractères minimum)');if(p!==null)action('/api/admin/password',{id:u.id,password:p});});}tr.append(actions);tbody.append(tr);}const log=await api('/api/admin/attempts');const ul=document.getElementById('attempts');ul.replaceChildren();for(const a of log.attempts){const li=document.createElement('li');li.textContent=new Date(a.attempted_at*1000).toLocaleString('fr-FR')+' : '+(a.username_hint||'?')+' : '+a.outcome;ul.append(li);}}
document.getElementById('create').addEventListener('submit',async e=>{e.preventDefault();const f=e.currentTarget;await action('/api/admin/users',{username:f.elements.namedItem('username').value,displayName:f.elements.namedItem('displayName').value,password:f.elements.namedItem('password').value,role:'user'});f.elements.namedItem('password').value='';});
(async()=>{try{csrf=(await api('/api/me')).csrf;await refresh();}catch(e){status.textContent=e.message;}})();</script></html>`,{headers:{"Content-Type":"text/html; charset=utf-8","Cache-Control":"no-store","X-Content-Type-Options":"nosniff"}});
}

// AUTHENTIFICATION MULTI-UTILISATEUR
const WINDOW_SEC = 15 * 60;
const LOCK_SEC = 15 * 60;
const MAX_ATTEMPTS = 5;
const HASH_ITERATIONS = 10000;
const nowSec = () => Math.floor(Date.now()/1000);
const normalizeName = value => typeof value === "string" ? value.trim().toLowerCase() : "";
const validName = value => /^[a-z0-9._-]{3,40}$/.test(value);
const validPassword = value => typeof value === "string" && value.length >= 16 && value.length <= 256;
function bytesToB64(bytes) { return btoa(String.fromCharCode(...bytes)); }
function b64ToBytes(s) { return Uint8Array.from(atob(s), c => c.charCodeAt(0)); }
async function passwordHash(password, salt, iterations) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({name:"PBKDF2", salt:b64ToBytes(salt), iterations, hash:"SHA-256"},key,256);
  return new Uint8Array(bits);
}
function equalBytes(a,b) { if(a.length!==b.length)return false;let x=0;for(let i=0;i<a.length;i++)x|=a[i]^b[i];return x===0; }
async function ipDigest(request, env) {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  return sign("ip:"+ip, env.API_SECRET);
}
async function logAttempt(env, user, username, ipHash, outcome, time) {
  await env.DB.prepare("INSERT INTO tp_login_attempts(user_id,username_hint,ip_hash,outcome,attempted_at) VALUES(?,?,?,?,?)")
    .bind(user?.id || null, username.slice(0,40), ipHash, outcome, time).run();
}
async function login(request,env) {
  const body = await request.json().catch(()=>null);
  const username = normalizeName(body?.username);
  const password = body?.password;
  if (!validName(username) || typeof password !== "string" || password.length > 256) return json({error:"Identifiants incorrects"},401);
  const time=nowSec(), ipHash=await ipDigest(request,env);
  const recentIp = await env.DB.prepare("SELECT COUNT(*) AS n FROM tp_login_attempts WHERE ip_hash=? AND outcome!='success' AND attempted_at>?").bind(ipHash,time-WINDOW_SEC).first();
  if (recentIp.n >= 30) return json({error:"Trop de tentatives depuis cette adresse",retryAfter:LOCK_SEC},429,{"Retry-After":String(LOCK_SEC)});
  const user = await env.DB.prepare("SELECT * FROM tp_users WHERE username=?").bind(username).first();
  if (user?.locked_until && user.locked_until>time) {
    await logAttempt(env,user,username,ipHash,"blocked",time);
    return json({error:"Compte temporairement bloqué",retryAfter:user.locked_until-time},429,{"Retry-After":String(user.locked_until-time)});
  }
  if(user?.locked_until && user.locked_until<=time) {
    await env.DB.prepare("UPDATE tp_users SET failed_attempts=0,failure_window_start=NULL,locked_until=NULL WHERE id=?").bind(user.id).run();
    user.failed_attempts=0; user.failure_window_start=null; user.locked_until=null;
  }
  let valid=false;
  if(user && user.enabled && password.length<=256) {
    const candidate=await passwordHash(password,user.password_salt,user.password_iterations);
    valid=equalBytes(candidate,b64ToBytes(user.password_hash));
  }
  if(!valid) {
    await logAttempt(env,user,username,ipHash,"failure",time);
    if(user && user.enabled) {
      // Condition atomique pour ne pas perdre les échecs concurrents.
      await env.DB.prepare(`UPDATE tp_users SET failed_attempts=CASE WHEN failure_window_start>? THEN failed_attempts+1 ELSE 1 END,
        failure_window_start=CASE WHEN failure_window_start>? THEN failure_window_start ELSE ? END,
        locked_until=CASE WHEN (CASE WHEN failure_window_start>? THEN failed_attempts+1 ELSE 1 END)>=? THEN ? ELSE NULL END,
        updated_at=CURRENT_TIMESTAMP WHERE id=?`)
        .bind(time-WINDOW_SEC,time-WINDOW_SEC,time,time-WINDOW_SEC,MAX_ATTEMPTS,time+LOCK_SEC,user.id).run();
      const latest=await env.DB.prepare("SELECT failed_attempts,locked_until FROM tp_users WHERE id=?").bind(user.id).first();
      if(latest.locked_until>time) return json({error:"Compte temporairement bloqué",retryAfter:LOCK_SEC,remaining:0},429,{"Retry-After":String(LOCK_SEC)});
      return json({error:"Identifiants incorrects",remaining:Math.max(0,MAX_ATTEMPTS-latest.failed_attempts)},401);
    }
    return json({error:"Identifiants incorrects"},401);
  }
  // Mot de passe valide : vérifier si la MFA est activée.
  const mfa = await env.DB.prepare(
    "SELECT enabled FROM tp_user_mfa WHERE user_id = ?"
  ).bind(user.id).first();

  if (mfa?.enabled) {
    const token = await createMfaPendingToken(env, user);

    return json(
      { ok: true, mfaRequired: true },
      200,
      {
        "Set-Cookie":
          `${MFA_COOKIE_NAME}=${token}; HttpOnly; Secure; ` +
          `SameSite=Strict; Path=/; Max-Age=${MFA_PENDING_DURATION}`
      }
    );
  }

  // MFA non activée : connexion classique temporairement autorisée
  // pour permettre l'enrôlement initial.
  await env.DB.prepare(
    "UPDATE tp_users SET failed_attempts=0,failure_window_start=NULL,locked_until=NULL,updated_at=CURRENT_TIMESTAMP WHERE id=?"
  ).bind(user.id).run();

  await logAttempt(env, user, username, ipHash, "success", time);

  // MFA non activée : enrôlement obligatoire.
  // Aucune session complète n'est créée.

  const token = await createMfaPendingToken(
    env,
    user,
    "mfa_enrollment"
  );

  const response = json({
    ok: true,
    enrollmentRequired: true
  });

  response.headers.append(
    "Set-Cookie",
    `${MFA_COOKIE_NAME}=${token}; HttpOnly; Secure; ` +
    `SameSite=Strict; Path=/; Max-Age=${MFA_PENDING_DURATION}`
  );

  return response;

  return json(
    { ok: true, role: user.role },
    200,
    {
      "Set-Cookie":
        `${COOKIE_NAME}=${session.token}; HttpOnly; Secure; ` +
        `SameSite=Strict; Path=/; Max-Age=${SESSION_DURATION}`
    }
  );}
async function adminAction(request,env,session,path,method) {
  if(session.user.role!=="admin") return json({error:"Accès réservé à l'administrateur"},403);
  if(method==="GET" && path==="/api/admin/users") {
    const result=await env.DB.prepare("SELECT id,username,display_name,role,enabled,failed_attempts,locked_until,created_at FROM tp_users ORDER BY username").all();
    return json({users:result.results});
  }
  if(method==="GET" && path==="/api/admin/attempts") {
    const result=await env.DB.prepare("SELECT username_hint,outcome,attempted_at FROM tp_login_attempts ORDER BY attempted_at DESC,id DESC LIMIT 100").all();
    return json({attempts:result.results});
  }
  if(method!=="POST") return json({error:"Méthode non autorisée"},405);
  if(!requireCsrf(request,session)) return json({error:"Jeton CSRF invalide"},403);
  const body=await request.json().catch(()=>null);
  if(!body || typeof body!=="object")return json({error:"Requête invalide"},400);
  if(path==="/api/admin/users") {
    const username=normalizeName(body.username);
    if(!validName(username)||!validPassword(body.password)||typeof body.displayName!=="string"||body.displayName.trim().length<1||body.displayName.length>100||body.role!=="user")return json({error:"Utilisateur invalide (mot de passe : 16 caractères minimum)"},422);
    const salt=bytesToB64(crypto.getRandomValues(new Uint8Array(16)));
    const hash=bytesToB64(await passwordHash(body.password,salt,HASH_ITERATIONS));
    try {
      await env.DB.prepare("INSERT INTO tp_users(id,username,display_name,role,password_salt,password_hash,password_iterations) VALUES(?,?,?,?,?,?,?)")
      .bind(crypto.randomUUID(),username,body.displayName.trim(),"user",salt,hash,HASH_ITERATIONS).run();
      return json({ok:true});
    } catch {return json({error:"Identifiant déjà utilisé ou création impossible"},409);}
  }
  if(typeof body.id!=="string")return json({error:"Utilisateur requis"},422);
  const target=await env.DB.prepare("SELECT id,role FROM tp_users WHERE id=?").bind(body.id).first();
  if(!target)return json({error:"Utilisateur introuvable"},404);
  if(path==="/api/admin/unlock") {
    await env.DB.prepare("UPDATE tp_users SET failed_attempts=0,failure_window_start=NULL,locked_until=NULL,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(body.id).run();
    return json({ok:true});
  }
  if(path==="/api/admin/enable") {
    if(target.role==="admin")return json({error:"Modification d'un administrateur interdite ici"},403);
    if(typeof body.enabled!=="boolean")return json({error:"Statut invalide"},422);
    await env.DB.prepare("UPDATE tp_users SET enabled=?,session_version=session_version+1,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(body.enabled?1:0,body.id).run();
    return json({ok:true});
  }
  if(path==="/api/admin/password") {
    if(!validPassword(body.password))return json({error:"Mot de passe trop court (16 caractères minimum)"},422);
    const salt=bytesToB64(crypto.getRandomValues(new Uint8Array(16)));
    const hash=bytesToB64(await passwordHash(body.password,salt,HASH_ITERATIONS));
    await env.DB.prepare("UPDATE tp_users SET password_salt=?,password_hash=?,password_iterations=?,session_version=session_version+1,failed_attempts=0,failure_window_start=NULL,locked_until=NULL,updated_at=CURRENT_TIMESTAMP WHERE id=?")
      .bind(salt,hash,HASH_ITERATIONS,body.id).run();
    return json({ok:true});
  }
  return json({error:"Route inconnue"},404);
}

// --------------------------------------
// MFA - ENROLEMENT TOTP
// --------------------------------------

async function setupMfa(request, env) {

  // Vérifier la session temporaire d'enrôlement
  const session = await getMfaPendingSession(
    request,
    env,
    "mfa_enrollment"
  );

  if (!session?.user?.id) {
    return json({
      error: "Session d'inscription MFA invalide ou expirée"
    }, 401);
  }

  // Vérifier l'origine de la requête
  const origin = request.headers.get("Origin");
  const expectedOrigin = new URL(request.url).origin;

  if (origin !== expectedOrigin) {
    return json({
      error: "Origine de requête non autorisée"
    }, 403);
  }

  const existing = await env.DB.prepare(
    "SELECT enabled FROM tp_user_mfa WHERE user_id = ?"
  ).bind(session.user.id).first();

  if (existing?.enabled) {
    return json({
      error: "Double authentification déjà activée"
    }, 409);
  }

  const secret = generateTotpSecret();
  const encrypted = await encryptTotpSecret(secret, env);

  await env.DB.prepare(`
    INSERT INTO tp_user_mfa (user_id, secret_encrypted, enabled)
    VALUES (?, ?, 0)
    ON CONFLICT(user_id)
    DO UPDATE SET
      secret_encrypted = excluded.secret_encrypted,
      enabled = 0,
      last_used_step = NULL
  `).bind(session.user.id, encrypted).run();

  return json({
    ok: true,
    otpauthUrl: createTotpUri(
      session.user.username,
      secret
    )
  });
}
// --------------------------------------
// MFA - CONFIRMATION DE L'ENROLEMENT
// --------------------------------------

async function confirmMfa(request, env) {
  const session = await getMfaPendingSession(
    request,
    env,
    "mfa_enrollment"
  );

  if (!session?.user?.id) {
    return json({
      error: "Session d'inscription MFA invalide ou expirée"
    }, 401);
  }

  const origin = request.headers.get("Origin");
  const expectedOrigin = new URL(request.url).origin;

  if (origin !== expectedOrigin) {
    return json({
      error: "Origine non autorisée"
    }, 403);
  }

const body = await request.json().catch(() => null);

const code = body?.code;
const recoveryCode = body?.recoveryCode;

const isRecovery =
  typeof recoveryCode === "string" &&
  recoveryCode.length > 0;

if (isRecovery) {
  if (
    !/^[A-Fa-f0-9]{8}(-[A-Fa-f0-9]{8}){3}$/.test(recoveryCode)
  ) {
    return json({ error: "Code de récupération invalide" }, 422);
  }
} else if (
  typeof code !== "string" ||
  !/^\d{6}$/.test(code)
) {
  return json({ error: "Code Authenticator invalide" }, 422);
}

  if (typeof code !== "string" || !/^\d{6}$/.test(code)) {
    return json({ error: "Code invalide" }, 422);
  }

  const record = await env.DB.prepare(
    `SELECT secret_encrypted, enabled, last_used_step
     FROM tp_user_mfa
     WHERE user_id = ?`
  ).bind(session.user.id).first();

  if (!record) {
    return json({ error: "Configuration MFA introuvable" }, 404);
  }

  if (record.enabled) {
    return json({ error: "MFA déjà activée" }, 409);
  }

  const secret = await decryptTotpSecret(
    record.secret_encrypted,
    env
  );

  const step = await verifyTotp(
    secret,
    code,
    record.last_used_step ?? -1
  );

  if (step === null) {
    return json({ error: "Code incorrect ou expiré" }, 401);
  }

  await env.DB.prepare(`
    UPDATE tp_user_mfa
    SET enabled = 1,
        last_used_step = ?
    WHERE user_id = ?
      AND enabled = 0
  `).bind(step, session.user.id).run();

  // Révoquer toutes les sessions créées avant l'activation MFA
  await env.DB.prepare(`
    UPDATE tp_users
    SET session_version = session_version + 1,
        updated_at = CURRENT_TIMESTAMP
    WHERE id = ?
  `).bind(session.user.id).run();

const recoveryCodes = await saveRecoveryCodes(
  session.user.id,
  env
);

const response = json({
  ok: true,
  message: "Double authentification activée",
  recoveryCodes
});

// Supprimer le cookie temporaire d'enrôlement
response.headers.append(
  "Set-Cookie",
  `${MFA_COOKIE_NAME}=; HttpOnly; Secure; ` +
  "SameSite=Strict; Path=/; Max-Age=0"
);

return response;
}
// --------------------------------------
// MFA - VALIDATION DU SECOND FACTEUR
// --------------------------------------

async function verifyMfaLogin(request, env) {
  const pending = await getMfaPendingSession(request, env);

  if (!pending) {
    return json({ error: "Session MFA expirée" }, 401);
  }

  const user = pending.user;
  const time = nowSec();

  // Réserver une tentative avant de vérifier le code.
  // Limite : 5 tentatives sur 15 minutes.
  const reserved = await env.DB.prepare(`
    UPDATE tp_user_mfa
    SET
      attempt_count = CASE
        WHEN attempt_window_start IS NULL
          OR attempt_window_start <= ?
        THEN 1
        ELSE attempt_count + 1
      END,
      attempt_window_start = CASE
        WHEN attempt_window_start IS NULL
          OR attempt_window_start <= ?
        THEN ?
        ELSE attempt_window_start
      END
    WHERE user_id = ?
      AND enabled = 1
      AND (
        attempt_window_start IS NULL
        OR attempt_window_start <= ?
        OR attempt_count < 5
      )
    RETURNING attempt_count
  `).bind(
    time - 900,
    time - 900,
    time,
    user.id,
    time - 900
  ).first();

  if (!reserved) {
    return json(
      { error: "Trop de tentatives MFA", retryAfter: 900 },
      429,
      { "Retry-After": "900" }
    );
  }
  // Lire le code fourni
  const body = await request.json().catch(() => null);

  const code = body?.code;
  const recoveryCode = body?.recoveryCode;

  const isRecovery =
    typeof recoveryCode === "string" &&
    recoveryCode.length > 0;

  // Un seul type de code à la fois
  if (isRecovery && code) {
    return json({
      error: "Utilise un seul type de code"
    }, 422);
  }

  // Vérifier que la MFA est activée
  const record = await env.DB.prepare(`
    SELECT secret_encrypted, enabled, last_used_step
    FROM tp_user_mfa
    WHERE user_id = ?
  `).bind(user.id).first();

  if (!record?.enabled) {
    return json({
      error: "MFA non activée"
    }, 403);
  }

  let valid = false;

  if (isRecovery) {

    // Validation du code de récupération
    valid = await useRecoveryCode(
      user.id,
      recoveryCode,
      env
    );

  } else {

    // Validation du code Microsoft Authenticator
    if (
      typeof code !== "string" ||
      !/^\d{6}$/.test(code)
    ) {
      return json({
        error: "Code Authenticator invalide"
      }, 422);
    }

    const secret = await decryptTotpSecret(
      record.secret_encrypted,
      env
    );

    const step = await verifyTotp(
      secret,
      code,
      record.last_used_step ?? -1
    );

    if (step !== null) {

      // Empêcher la réutilisation du même code TOTP
      const updated = await env.DB.prepare(`
        UPDATE tp_user_mfa
        SET last_used_step = ?
        WHERE user_id = ?
          AND enabled = 1
          AND (
            last_used_step IS NULL
            OR last_used_step < ?
          )
      `).bind(step, user.id, step).run();

      valid = updated.meta.changes === 1;
    }
  }

  // Code incorrect ou déjà utilisé
  if (!valid) {

    await env.DB.prepare(`
      INSERT INTO tp_mfa_attempts
        (id, user_id, attempted_at, success)
      VALUES (?, ?, ?, 0)
    `).bind(
      crypto.randomUUID(),
      user.id,
      time
    ).run();

    return json({
      error: "Code incorrect, expiré ou déjà utilisé"
    }, 401);
  }

  await env.DB.prepare(`
    INSERT INTO tp_mfa_attempts
    (id, user_id, attempted_at, success)
    VALUES (?, ?, ?, 1)
  `).bind(crypto.randomUUID(), user.id, time).run();

  const session = await createSession(env, user);

  const response = json({ ok: true, role: user.role });

response.headers.append(
  "Set-Cookie",
  `${COOKIE_NAME}=${session.token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${SESSION_DURATION}`
);

response.headers.append(
  "Set-Cookie",
  `${MFA_COOKIE_NAME}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`
);

return response;     
}

// --------------------------------------
// WORKER PRINCIPAL
// --------------------------------------
// --------------------------------------
// EN-TETES HTTP DE SECURITE
// --------------------------------------

function secureResponse(response, request) {

  const headers = new Headers(response.headers);

  headers.set(
    "X-Content-Type-Options",
    "nosniff"
  );

  headers.set(
    "X-Frame-Options",
    "DENY"
  );

  headers.set(
    "Referrer-Policy",
    "no-referrer"
  );

  headers.set(
    "Permissions-Policy",
    "camera=(), microphone=(), geolocation=()"
  );

  // HSTS uniquement en HTTPS
  if (new URL(request.url).protocol === "https:") {
    headers.set(
      "Strict-Transport-Security",
      "max-age=31536000"
    );
  }

  // Politique compatible avec les scripts HTML actuels.
  // À renforcer ultérieurement avec des nonces ou des hashes.
  headers.set(
    "Content-Security-Policy",
    [
      "default-src 'self'",
      "script-src 'self' 'unsafe-inline'",
      "style-src 'self' 'unsafe-inline'",
      "img-src 'self' data:",
      "connect-src 'self'",
      "font-src 'self'",
      "object-src 'none'",
      "base-uri 'self'",
      "frame-ancestors 'none'",
      "form-action 'self'"
    ].join("; ")
  );

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers
  });
}
const appHandler = {
  async fetch(request, env) 
  {
    try {

      if (!env.DB || !env.API_SECRET) {
  console.log("Diagnostic bindings :", {
    DB: Boolean(env.DB),
    API_SECRET: Boolean(env.API_SECRET)
  });

  return json({
    error: "Configuration serveur incomplète"
  }, 503);
}
      const url = new URL(request.url);
      const path = url.pathname;
      const method = request.method;
      if (path === "/api/login" && method === "POST") return await login(request,env);
if (path === "/api/mfa/verify" && method === "POST") {
  return await verifyMfaLogin(request, env);
}      // Vérification de session
      const session = await getSession(request, env);
if (path === "/api/mfa/setup" && method === "POST") {
  return await setupMfa(request, env);
}
if (path === "/api/mfa/confirm" && method === "POST") {
  return await confirmMfa(request, env);
}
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

      if (path === "/admin" && method === "GET") {
        if(session.user.role!=="admin")return json({error:"Accès refusé"},403);
        return adminPage();
      }
      if (path === "/api/me" && method === "GET") return json({username:session.user.username,role:session.user.role,csrf:session.csrf});
      if (path.startsWith("/api/admin/")) return await adminAction(request,env,session,path,method);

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

export default {
  async fetch(request, env, ctx) {
    const response = await appHandler.fetch(
      request,
      env,
      ctx
    );

    return secureResponse(response, request);
  }
};