// Tests locaux des pages de plaques (/P/…) : Firestore simulé, aucun réseau.
process.env.FIREBASE_API_KEY = 'AIzaTEST'; process.env.FIREBASE_PROJECT_ID = 'sira-test';
process.env.CLOUDINARY_CLOUD_NAME = 'demo'; process.env.CLOUDINARY_API_KEY = 'k'; process.env.CLOUDINARY_API_SECRET = 's';
process.env.ALLOWED_ORIGINS = 'https://sira.example';
const crypto = require('crypto');
const keys = crypto.generateKeyPairSync('rsa', { modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
process.env.FIREBASE_SERVICE_ACCOUNT_BASE64 = Buffer.from(JSON.stringify({
  client_email: 'test@sira-test.iam.gserviceaccount.com', private_key: keys.privateKey })).toString('base64');

const docs = {
  'plaques_publiques/C4HGSV': { placeId: { stringValue: 'lieu1' }, statut: { stringValue: 'posee' } },
  'plaques_publiques/R8EVA5': { statut: { stringValue: 'remplacee' }, placeId: { stringValue: 'lieu1' } },
  'plaques_publiques/HMEHME': { statut: { stringValue: 'posee' }, placeId: { stringValue: 'maison' } },
  'places/lieu1': { name: { stringValue: 'Pharmacie <du> Fleuve' }, addressCode: { stringValue: '9441-CommuneII-ML090102-Bamako-Bamako-Mali' },
    pays: { stringValue: 'Mali' }, latitude: { doubleValue: 12.62 }, longitude: { doubleValue: -7.99 },
    createdByUid: { stringValue: 'secret-uid' } },
  'places/maison': { name: { stringValue: 'Domicile Traoré' }, isPrivate: { booleanValue: true } },
};
const commits = [];
let firestoreDown = false;
global.fetch = async (url, opts = {}) => {
  url = String(url);
  if (url.includes('oauth2.googleapis.com/token')) return { ok: true, status: 200, json: async () => ({ access_token: 'admin-token', expires_in: 3600 }) };
  if (url.endsWith('/documents:commit')) {
    if ((opts.headers || {}).Authorization !== 'Bearer admin-token') return { ok: false, status: 403 };
    commits.push(JSON.parse(opts.body)); return { ok: true, status: 200, json: async () => ({}) };
  }
  const m = /\/documents\/(.+?)\?key=AIzaTEST$/.exec(url);
  if (m) {
    if (firestoreDown) return { ok: false, status: 500 };
    const doc = docs[m[1]];
    return doc ? { ok: true, status: 200, json: async () => ({ fields: doc }) } : { ok: false, status: 404 };
  }
  throw new Error('fetch inattendu ' + url);
};
const h = require('../api/handler.js');
const { normalizePlateId } = require('../api/plaque.js');

let ipCounter = 0;
function call({ method = 'GET', url, headers = {}, body }) {
  return new Promise((resolve) => {
    const res = { statusCode: 200, h: {}, setHeader(k, v) { this.h[k.toLowerCase()] = v; },
      end(b) { resolve({ status: this.statusCode, headers: this.h, body: b ? String(b) : '' }); } };
    h({ method, url, body, socket: {}, headers: Object.assign({ 'x-forwarded-proto': 'https',
      'x-forwarded-for': headers.ip || `10.0.0.${++ipCounter}` }, headers) }, res);
  });
}
const tests = [];
const t = (n, ok, info = '') => { tests.push(ok); console.log((ok ? 'OK  ' : 'ÉCHEC') + ' ' + n + (ok ? '' : ' → ' + JSON.stringify(info).slice(0, 300))); };

(async () => {
  t('numéro : minuscules, tirets', normalizePlateId('c4h-gsv') === 'C4HGSV');
  t('numéro : caractères ambigus refusés', normalizePlateId('C4HGS0') === null && normalizePlateId('%E0') === null);

  let r = await call({ url: '/P/C4HGSV' });
  t('plaque posée : 200 + nom + adresse', r.status === 200 && r.body.includes('9441-CommuneII') && r.body.includes('Pharmacie'), r);
  t('nom échappé (pas de HTML injecté)', r.body.includes('Pharmacie &lt;du&gt; Fleuve') && !r.body.includes('<du>'));
  t('jamais l\'auteur du lieu', !r.body.includes('secret-uid'));
  t('bouton « Ouvrir dans Sira » (intent Android)', r.body.includes('intent://sira-maps.app/P/C4HGSV#Intent;scheme=https;package=com.fsira.app'));
  t('page HTML sans script, mise en cache courte', r.headers['content-type'].startsWith('text/html') && !/<script/i.test(r.body)
    && r.headers['content-security-policy'].includes("default-src 'none'") && r.headers['cache-control'].includes('s-maxage=300'), r.headers);

  r = await call({ url: '/p/c4h-gsv' });
  t('adresse en minuscules → redirection vers /P/C4HGSV', r.status === 301 && r.headers.location === '/P/C4HGSV', r);
  r = await call({ url: '/P/C4HGSV?utm=qr' });
  t('paramètres ignorés', r.status === 200);
  r = await call({ url: '/P/ZZZ' });
  t('numéro invalide → 404', r.status === 404 && r.body.includes('Plaque inconnue'));
  r = await call({ url: '/P/K7KK7K' });
  t('plaque pas encore posée', r.status === 200 && r.body.includes('pas encore posée'));
  r = await call({ url: '/P/R8EVA5' });
  t('plaque remplacée', r.status === 200 && r.body.includes('remplacée par une nouvelle plaque'));
  r = await call({ url: '/P/HMEHME' });
  t('domicile : jamais le nom ni l\'adresse', r.status === 200 && !r.body.includes('Traoré') && r.body.includes('en service'));

  firestoreDown = true;
  r = await call({ url: '/P/C4HGSV' });
  t('Firestore en panne → 503 lisible', r.status === 503 && r.body.includes('indisponible'));
  firestoreDown = false;

  // Signalement
  r = await call({ method: 'POST', url: '/P/C4HGSV/signaler', headers: { origin: 'https://sira-maps.app' },
    body: { categorie: 'plaque_abimee', message: 'La plaque est tombée', contact: '+223 70 00 00 00' } });
  const c = commits[0] && commits[0].writes[0];
  t('signalement enregistré (origine du site acceptée)', r.status === 200 && r.body.includes('Merci') && commits.length === 1, r);
  t('demande : source lien_p, plaque, lieu, pays', c && c.update.fields.source.stringValue === 'lien_p'
    && c.update.fields.plaqueId.stringValue === 'C4HGSV' && c.update.fields.placeId.stringValue === 'lieu1'
    && c.update.fields.pays.stringValue === 'Mali' && c.update.fields.statut.stringValue === 'nouvelle'
    && c.currentDocument.exists === false && c.updateTransforms.length === 2, c);
  r = await call({ method: 'POST', url: '/P/C4HGSV/signaler', body: 'categorie=hack&message=Plaque+illisible+sous+la+pluie' });
  t('formulaire en texte urlencodé, catégorie inconnue → autre', r.status === 200 && commits[1].writes[0].update.fields.categorie.stringValue === 'autre');
  r = await call({ method: 'POST', url: '/P/C4HGSV/signaler', body: { message: 'abc' } });
  t('message trop court → 400, rien écrit', r.status === 400 && commits.length === 2);
  r = await call({ method: 'POST', url: '/P/C4HGSV/signaler', body: { message: 'Achetez des montres', site: 'http://spam' } });
  t('piège à robots : « merci » mais rien écrit', r.status === 200 && commits.length === 2);
  let limited = false;
  for (let i = 0; i < 7; i++) {
    r = await call({ method: 'POST', url: '/P/K7KK7K/signaler', headers: { ip: '9.9.9.9' }, body: { message: 'Plaque cassée numéro ' + i } });
    if (r.status === 429) limited = true;
  }
  t('5 signalements par heure et par IP', limited);
  r = await call({ url: '/P/C4HGSV/signaler' });
  t('GET du formulaire → retour à la plaque', r.status === 303 && r.headers.location === '/P/C4HGSV');

  // assetlinks
  r = await call({ url: '/.well-known/assetlinks.json' });
  t('assetlinks sans empreinte → 404', r.status === 404);
  const fp = Array.from({ length: 32 }, (_, i) => (i * 7 % 256).toString(16).padStart(2, '0')).join(':');
  process.env.ANDROID_SHA256_CERT_FINGERPRINTS = `${fp}, pas-une-empreinte`;
  r = await call({ url: '/.well-known/assetlinks.json' });
  const al = r.status === 200 && JSON.parse(r.body);
  t('assetlinks : paquet et empreinte valide seulement', al && al[0].target.package_name === 'com.fsira.app'
    && al[0].target.sha256_cert_fingerprints.length === 1 && al[0].target.sha256_cert_fingerprints[0] === fp.toUpperCase(), r);

  // Les autres routes gardent leur contrôle CORS.
  r = await call({ url: '/api/health', headers: { origin: 'https://pirate.example' } });
  t('les routes /api gardent le contrôle CORS', r.status === 403);

  const ko = tests.filter((x) => !x).length;
  console.log(`\n${tests.length - ko}/${tests.length} tests réussis`);
  process.exit(ko ? 1 : 0);
})();
