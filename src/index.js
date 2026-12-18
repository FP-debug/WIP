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

async function createSession(env, user) {
  const expiration =
    Math.floor(Date.now() / 1000) + SESSION_DURATION;

  const csrf = crypto.randomUUID();

  const payload = JSON.stringify({
    exp: expiration,
    csrf,
    uid: user.id,
    sv: user.session_version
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
  return new Response(`<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Temps projets - Connexion</title>
  <style>body{font:16px Arial;background:#f4f6fa;min-height:100vh;display:grid;place-items:center;margin:0}.card{background:white;padding:30px;border-radius:14px;box-shadow:0 4px 20px #0002;width:min(340px,85vw)}input,button{box-sizing:border-box;width:100%;padding:12px;margin:8px 0;border-radius:6px}button{background:#2457d6;color:white;border:0;cursor:pointer}#error{color:#a00020}</style></head><body><div class="card"><h1>Temps projets</h1>
  <form id="login"><label>Identifiant<input id="username" autocomplete="username" required></label><label>Mot de passe<input id="password" type="password" autocomplete="current-password" required></label><button>Se connecter</button></form><p id="error" role="alert"></p></div>
  <script>document.getElementById('login').addEventListener('submit',async e=>{e.preventDefault();const error=document.getElementById('error');error.textContent='';try{const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:document.getElementById('username').value,password:document.getElementById('password').value})});const data=await r.json();if(r.ok)location.href='/';else error.textContent=data.error+(data.retryAfter?(' Réessayez dans '+Math.ceil(data.retryAfter/60)+' min.'):data.remaining!==undefined?(' ('+data.remaining+' essai(s) restant(s))'):'');}catch{error.textContent='Connexion indisponible';}});</script></body></html>`, {headers:{"Content-Type":"text/html; charset=utf-8","Cache-Control":"no-store","X-Content-Type-Options":"nosniff"}});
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
  await env.DB.prepare("UPDATE tp_users SET failed_attempts=0,failure_window_start=NULL,locked_until=NULL,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(user.id).run();
  await logAttempt(env,user,username,ipHash,"success",time);
  const session=await createSession(env,user);
  return json({ok:true,role:user.role},200,{"Set-Cookie":`${COOKIE_NAME}=${session.token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${SESSION_DURATION}`});
}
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
// WORKER PRINCIPAL
// --------------------------------------

export default {

  async fetch(request, env) {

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