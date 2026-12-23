// Plaques Sira : page publique du QR code et signalement sans compte.
//
//   GET  /P/<numéro>            page de la plaque (lieu, adresse, « Ouvrir dans Sira »)
//   POST /P/<numéro>/signaler   formulaire « Signaler un problème » (sans compte)
//   GET  /.well-known/assetlinks.json
//                               autorise l'app Android à ouvrir ces liens
//
// Lecture : plaques_publiques et places avec la clé Firebase publique (les
// règles Firestore les rendent lisibles par tous). Écriture d'une demande
// (source « lien_p ») : compte de service seulement, comme /domicile.
//
// Variables d'environnement :
//   FIREBASE_SERVICE_ACCOUNT_BASE64   pour enregistrer les signalements
//   ANDROID_SHA256_CERT_FINGERPRINTS  empreinte(s) SHA-256 de la clé de
//                                     signature de l'app, séparées par des virgules
//   SIRA_PLAY_STORE_URL               (facultatif) lien d'installation de l'app

const crypto = require('crypto');

const ANDROID_PACKAGE = 'com.fsira.app';
const PLATE_ID = /^[2-9A-HJKMNP-Z]{6}$/;
const FINGERPRINT = /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/;

const CATEGORIES = {
  plaque_abimee: 'Plaque abîmée ou cassée',
  plaque_qr: 'Le QR code ou la puce ne marche pas',
  mauvaise_adresse: 'Mauvaise adresse ou mauvais lieu',
  demande_plaque: 'Je voudrais une plaque',
  autre: 'Autre',
};

const LIMITS = {
  plateView: { max: 120, windowSec: 60 },       // pages par IP et par minute
  plateReport: { max: 5, windowSec: 3600 },     // signalements par IP et par heure
  plateReportId: { max: 20, windowSec: 86400 }, // signalements par plaque et par jour
};

/** « c4h-gsv » → « C4HGSV », ou null si ce n'est pas un numéro de plaque. */
function normalizePlateId(raw) {
  let text;
  try {
    text = decodeURIComponent(String(raw || ''));
  } catch (err) {
    return null;
  }
  text = text.toUpperCase().replace(/[\s\-_.]/g, '');
  return PLATE_ID.test(text) ? text : null;
}

const display = (id) => `${id.slice(0, 3)}-${id.slice(3)}`;

function escapeHtml(value) {
  return String(value == null ? '' : value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function value(field) {
  if (!field || typeof field !== 'object') return undefined;
  if ('stringValue' in field) return field.stringValue;
  if ('doubleValue' in field) return Number(field.doubleValue);
  if ('integerValue' in field) return Number(field.integerValue);
  if ('booleanValue' in field) return field.booleanValue;
  return undefined;
}

function fields(doc) {
  const out = {};
  for (const [key, field] of Object.entries((doc && doc.fields) || {})) out[key] = value(field);
  return out;
}

function documentUrl(projectId, path) {
  return `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(projectId)}` +
    `/databases/(default)/documents/${path}`;
}

/** Document public (clé Firebase) ; null s'il n'existe pas ou n'est pas lisible. */
async function readPublic(projectId, apiKey, path) {
  const response = await fetch(`${documentUrl(projectId, path)}?key=${encodeURIComponent(apiKey)}`);
  if (response.ok) return fields(await response.json());
  if (response.status === 404 || response.status === 403) return null;
  throw new Error(`Firestore ${response.status}`);
}

/** Ce que la page montre : jamais le poseur, l'historique ni le client. */
async function plateInfo(projectId, apiKey, id) {
  const plate = await readPublic(projectId, apiKey, `plaques_publiques/${id}`);
  if (!plate) return { id, statut: '' };
  const info = { id, statut: String(plate.statut || '') };
  const placeId = typeof plate.placeId === 'string' ? plate.placeId : '';
  if (placeId && /^[A-Za-z0-9_-]{1,80}$/.test(placeId)) {
    const place = await readPublic(projectId, apiKey, `places/${placeId}`);
    if (place && place.isPrivate !== true && place.deleted !== true) {
      info.placeId = placeId;
      info.name = String(place.name || '').slice(0, 150);
      info.addressCode = String(place.addressCode || '').slice(0, 120);
      info.pays = String(place.pays || '').slice(0, 60);
      const lat = Number(place.latitude ?? place.lat);
      const lng = Number(place.longitude ?? place.lng);
      if (Number.isFinite(lat) && Number.isFinite(lng)) {
        info.latitude = lat;
        info.longitude = lng;
      }
    } else if (place) {
      // Domicile ou lieu masqué : on dit seulement que la plaque est posée.
      info.private = true;
    }
  }
  return info;
}

function htmlHeaders(res, { cache = false } = {}) {
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  // Pas de JavaScript : styles en ligne seulement ; formulaire vers ce site.
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; " +
      "form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  );
  res.setHeader('Cache-Control', cache ? 'public, max-age=60, s-maxage=300' : 'no-store');
  res.setHeader('X-Robots-Tag', 'noindex');
}

const STYLE = `
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;
background:#f4f7f5;color:#13201a;line-height:1.5}main{max-width:520px;margin:0 auto;padding:24px 18px 48px}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;color:#0f5234;font-size:20px}
.dot{width:34px;height:34px;border-radius:50%;background:#1b8b5a;color:#fff;display:grid;place-items:center}
.card{background:#fff;border-radius:16px;padding:20px;margin-top:18px;border:1px solid #dde7e1}
.code{font-size:13px;color:#5a7565;letter-spacing:.08em}h1{font-size:24px;margin:6px 0 4px}
.addr{font-family:ui-monospace,Consolas,monospace;font-size:14px;background:#e8f5ee;border-radius:10px;
padding:10px 12px;word-break:break-all;margin:12px 0}.muted{color:#5a7565}
.btn{display:block;text-align:center;text-decoration:none;font-weight:600;border-radius:12px;padding:14px;
margin-top:12px;border:0;width:100%;font-size:16px;cursor:pointer}.primary{background:#1b8b5a;color:#fff}
.secondary{background:#fff;color:#0f5234;border:1px solid #b9d4c4}.warn{background:#fff4e5;color:#8a4b00}
label{display:block;font-weight:600;margin:14px 0 6px}select,textarea,input{width:100%;font:inherit;
padding:10px;border:1px solid #c9d6cf;border-radius:10px;background:#fff}textarea{min-height:110px}
.hp{position:absolute;left:-5000px;height:0;overflow:hidden}details summary{cursor:pointer;font-weight:600;
color:#0f5234}.ok{background:#e8f5ee;color:#0f5234}`;

function page(title, body) {
  return `<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>${escapeHtml(title)}</title>
<style>${STYLE}</style></head><body><main>
<div class="brand"><span class="dot">S</span>Sira</div>${body}</main></body></html>`;
}

function openInAppUrl(id) {
  const fallback = process.env.SIRA_PLAY_STORE_URL || `https://sira-maps.app/P/${id}`;
  return `intent://sira-maps.app/P/${id}#Intent;scheme=https;package=${ANDROID_PACKAGE};` +
    `S.browser_fallback_url=${encodeURIComponent(fallback)};end`;
}

function reportForm(id, message = '') {
  const options = Object.entries(CATEGORIES)
    .map(([key, label]) => `<option value="${key}">${escapeHtml(label)}</option>`)
    .join('');
  return `<div class="card"><details${message ? ' open' : ''}>
<summary>Signaler un problème avec cette plaque</summary>
${message ? `<p class="card warn">${escapeHtml(message)}</p>` : ''}
<form method="post" action="/P/${id}/signaler">
<label for="categorie">Problème</label><select id="categorie" name="categorie">${options}</select>
<label for="message">Décrivez le problème</label>
<textarea id="message" name="message" maxlength="2000" required minlength="5"></textarea>
<label for="contact">Téléphone ou WhatsApp (facultatif, pour être rappelé)</label>
<input id="contact" name="contact" maxlength="120" autocomplete="tel">
<div class="hp" aria-hidden="true"><label for="site">Ne pas remplir</label>
<input id="site" name="site" tabindex="-1" autocomplete="off"></div>
<button class="btn primary" type="submit">Envoyer à Sira</button>
<p class="muted">Pas besoin de compte. Votre message est lu par l'équipe Sira.</p>
</form></details></div>`;
}

function platePage(info, message = '') {
  const code = display(info.id);
  let main;
  if (info.statut === 'posee' && info.name) {
    const map = info.latitude != null
      ? `<a class="btn secondary" href="https://www.openstreetmap.org/?mlat=${info.latitude}&amp;mlon=${info.longitude}#map=18/${info.latitude}/${info.longitude}" rel="noopener">Voir sur une carte</a>`
      : '';
    main = `<div class="card"><div class="code">PLAQUE ${escapeHtml(code)}</div>
<h1>${escapeHtml(info.name)}</h1>
${info.addressCode ? `<div class="addr">${escapeHtml(info.addressCode)}</div>` : ''}
<a class="btn primary" href="${escapeHtml(openInAppUrl(info.id))}">Ouvrir dans Sira</a>${map}</div>`;
  } else if (info.statut === 'posee') {
    main = `<div class="card"><div class="code">PLAQUE ${escapeHtml(code)}</div>
<h1>Plaque Sira</h1><p class="muted">Cette plaque est en service.</p>
<a class="btn primary" href="${escapeHtml(openInAppUrl(info.id))}">Ouvrir dans Sira</a></div>`;
  } else if (['abimee', 'perdue', 'remplacee', 'retiree'].includes(info.statut)) {
    main = `<div class="card"><div class="code">PLAQUE ${escapeHtml(code)}</div>
<h1>Plaque hors service</h1><p class="muted">${info.statut === 'remplacee'
      ? 'Cette plaque a été remplacée par une nouvelle plaque.'
      : "Cette plaque n'est plus en service."}${info.name ? ` Lieu : ${escapeHtml(info.name)}.` : ''}</p></div>`;
  } else {
    main = `<div class="card"><div class="code">PLAQUE ${escapeHtml(code)}</div>
<h1>Plaque pas encore posée</h1><p class="muted">Cette plaque n'est pas encore enregistrée sur un
lieu. Si elle est déjà fixée sur un mur, signalez-le ci-dessous.</p></div>`;
  }
  return page(`Plaque ${code} — Sira`, main + reportForm(info.id, message));
}

function notFoundPage() {
  return page('Plaque inconnue — Sira', `<div class="card"><h1>Plaque inconnue</h1>
<p class="muted">Ce numéro ne correspond à aucune plaque Sira. Vérifiez les 6 caractères
imprimés sur la plaque (par exemple C4H-GSV).</p></div>`);
}

function thanksPage(id) {
  return page('Merci — Sira', `<div class="card ok"><h1>Merci !</h1>
<p>Votre signalement pour la plaque ${escapeHtml(display(id))} a été envoyé à l'équipe Sira.</p></div>
<a class="btn secondary" href="/P/${id}">Retour à la plaque</a>`);
}

function sendHtml(res, status, html, options) {
  htmlHeaders(res, options);
  res.statusCode = status;
  res.end(html);
}

/** Corps du formulaire : objet (Vercel le lit déjà) ou texte urlencodé. */
function formBody(req) {
  const body = req.body;
  if (body && typeof body === 'object' && !Buffer.isBuffer(body)) return body;
  if (typeof body === 'string' || Buffer.isBuffer(body)) {
    return Object.fromEntries(new URLSearchParams(String(body)));
  }
  return {};
}

const text = (v, max) => (typeof v === 'string' ? v.trim().slice(0, max) : '');

/** Demande Firestore (source « lien_p ») écrite avec le compte de service. */
function reportDocument({ id, info, categorie, message, contact }) {
  const s = (v) => ({ stringValue: v });
  const docFields = {
    source: s('lien_p'),
    categorie: s(categorie),
    message: s(message),
    plaqueId: s(id),
    statut: s('nouvelle'),
    messages: { arrayValue: {} },
  };
  if (contact) docFields.contact = s(contact);
  if (info.placeId) docFields.placeId = s(info.placeId);
  if (info.name) docFields.placeName = s(info.name);
  if (info.addressCode) docFields.addressCode = s(info.addressCode);
  if (info.pays) docFields.pays = s(info.pays);
  return docFields;
}

/**
 * Route les adresses des plaques. Renvoie true si la requête est traitée.
 * deps : { projectId, apiKey, hitLimit, hashId, adminAccessToken, securityLog, ip }
 */
async function handlePlate(req, res, path, deps) {
  if (path === '/.well-known/assetlinks.json') {
    if (req.method !== 'GET') return sendHtml(res, 405, notFoundPage()), true;
    const prints = (process.env.ANDROID_SHA256_CERT_FINGERPRINTS || '')
      .split(',')
      .map((p) => p.trim().toUpperCase())
      .filter((p) => FINGERPRINT.test(p));
    res.statusCode = prints.length ? 200 : 404;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', prints.length ? 'public, max-age=3600' : 'no-store');
    res.end(JSON.stringify(prints.length ? [{
      relation: ['delegate_permission/common.handle_all_urls'],
      target: { namespace: 'android_app', package_name: ANDROID_PACKAGE, sha256_cert_fingerprints: prints },
    }] : []));
    return true;
  }

  const match = /^\/[pP]\/([^/]+)(\/signaler)?\/?$/.exec(path);
  if (!match) return false;
  const id = normalizePlateId(match[1]);
  const isReport = Boolean(match[2]);
  const ipKey = deps.hashId(deps.ip);

  if (!id) return sendHtml(res, 404, notFoundPage()), true;
  // Adresse « propre » (majuscules, sans tiret) : une seule page en cache par plaque.
  if (!isReport && req.method === 'GET' && match[1] !== id) {
    res.statusCode = 301;
    res.setHeader('Location', `/P/${id}`);
    res.setHeader('Cache-Control', 'public, max-age=86400');
    res.end();
    return true;
  }

  if (!isReport) {
    if (req.method !== 'GET' && req.method !== 'HEAD') return sendHtml(res, 405, notFoundPage()), true;
    if (await deps.hitLimit('plateview', ipKey, LIMITS.plateView)) {
      return sendHtml(res, 429, page('Sira', '<div class="card"><h1>Trop de requêtes</h1><p>Réessayez dans une minute.</p></div>')), true;
    }
    try {
      const info = await plateInfo(deps.projectId, deps.apiKey, id);
      return sendHtml(res, 200, platePage(info), { cache: true }), true;
    } catch (err) {
      console.error('[plaque] lecture impossible');
      return sendHtml(res, 503, page('Sira', '<div class="card"><h1>Service indisponible</h1><p>Réessayez dans quelques minutes.</p></div>')), true;
    }
  }

  // ── Signalement ──────────────────────────────────────────────────────
  if (req.method !== 'POST') {
    res.statusCode = 303;
    res.setHeader('Location', `/P/${id}`);
    res.end();
    return true;
  }
  const form = formBody(req);
  // Piège à robots : un humain ne voit pas ce champ.
  if (text(form.site, 200)) {
    deps.securityLog('plate_report_honeypot', { ip: ipKey });
    return sendHtml(res, 200, thanksPage(id)), true;
  }
  const categorie = Object.prototype.hasOwnProperty.call(CATEGORIES, form.categorie) ? form.categorie : 'autre';
  const message = text(form.message, 2000);
  const contact = text(form.contact, 120);

  let info = { id, statut: '' };
  try {
    info = await plateInfo(deps.projectId, deps.apiKey, id);
  } catch (err) {
    // Le signalement reste possible sans le nom du lieu.
  }
  if (message.length < 5) {
    return sendHtml(res, 400, platePage(info, 'Décrivez le problème en quelques mots.')), true;
  }
  if (await deps.hitLimit('platereport', ipKey, LIMITS.plateReport)
      || await deps.hitLimit('platereportid', id, LIMITS.plateReportId)) {
    deps.securityLog('plate_report_limited', { ip: ipKey });
    return sendHtml(res, 429, platePage(info, 'Trop de signalements envoyés. Réessayez plus tard.')), true;
  }
  const token = await deps.adminAccessToken();
  if (!token) {
    return sendHtml(res, 503, platePage(info, 'Envoi impossible pour le moment. Réessayez plus tard.')), true;
  }
  const docId = `${Date.now()}${crypto.randomBytes(4).toString('hex')}`;
  try {
    const response = await fetch(
      `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(deps.projectId)}` +
        '/databases/(default)/documents:commit',
      {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          writes: [{
            update: {
              name: `projects/${deps.projectId}/databases/(default)/documents/demandes/${docId}`,
              fields: reportDocument({ id, info, categorie, message, contact }),
            },
            currentDocument: { exists: false },
            updateTransforms: [
              { fieldPath: 'creeLe', setToServerValue: 'REQUEST_TIME' },
              { fieldPath: 'majLe', setToServerValue: 'REQUEST_TIME' },
            ],
          }],
        }),
      },
    );
    if (!response.ok) throw new Error(`Firestore ${response.status}`);
  } catch (err) {
    console.error('[plaque] signalement non enregistré');
    return sendHtml(res, 502, platePage(info, 'Envoi impossible pour le moment. Réessayez plus tard.')), true;
  }
  return sendHtml(res, 200, thanksPage(id)), true;
}

module.exports = { handlePlate, normalizePlateId, platePage, reportDocument, escapeHtml, CATEGORIES };
