// Tests locaux de l'API : simule Firebase et Cloudinary.
process.env.FIREBASE_API_KEY='AIzaTEST'; process.env.FIREBASE_PROJECT_ID='sira-test';
process.env.CLOUDINARY_CLOUD_NAME='demo'; process.env.CLOUDINARY_API_KEY='k'; process.env.CLOUDINARY_API_SECRET='s';
process.env.ALLOWED_ORIGINS='https://sira.example';
const cloudinary=require('../api/node_modules/cloudinary').v2;
let uploads=0;
cloudinary.uploader.upload=async(data,opts)=>{uploads++; return {secure_url:'https://res.cloudinary.com/demo/image/upload/x.jpg', public_id:opts.folder+'/'+opts.public_id};};
global.fetch=async(url,opts={})=>{
  url=String(url);
  if(url.includes('accounts:lookup')){ const t=JSON.parse(opts.body).idToken;
    if(t==='aaa.bbb.ccc') return {ok:true,json:async()=>({users:[{localId:'uid1'}]})};
    if(t==='dis.abl.ed') return {ok:true,json:async()=>({users:[{localId:'uid2',disabled:true}]})};
    if(t==='hhh.iii.jjj') return {ok:true,json:async()=>({users:[{localId:'uid3'}]})};
    if(t==='kkk.lll.mmm') return {ok:true,json:async()=>({users:[{localId:'uid4'}]})};
    return {ok:false,json:async()=>({})}; }
  if(url.includes('/documents/places/osm-')){
    if(url.includes('/osm-node-1?')) return {ok:false,status:404,json:async()=>({})};
    if(url.includes('/osm-way-2?')) return {ok:false,status:403,json:async()=>({})};
    if(url.includes('/osm-node-3?')) return {ok:true,status:200,json:async()=>({fields:{deleted:{booleanValue:true}}})};
    return {ok:false,status:429,json:async()=>({})}; }
  if(url.includes('/documents/places/')){ return url.includes('/places/lieu1?')? {ok:true,json:async()=>({fields:{}})} : {ok:false,json:async()=>({})}; }
  if(url.includes('oauth2.googleapis.com/token')){ tokenCalls++;
    const assertion=new URLSearchParams(opts.body).get('assertion')||'';
    const [h,p,s]=assertion.split('.');
    const valid=crypto.verify('RSA-SHA256',Buffer.from(h+'.'+p),testKeys.publicKey,Buffer.from(s,'base64url'));
    return valid? {ok:true,status:200,json:async()=>({access_token:'admin-token',expires_in:3600})} : {ok:false,status:400,json:async()=>({})}; }
  if(url.includes('/documents/homeCodes/')){
    if((opts.headers||{}).Authorization!=='Bearer admin-token') return {ok:false,status:403,json:async()=>({})};
    if(url.endsWith('/homeCodes/'+encodeURIComponent('9441-communeii-ml090102-bamako-bamako-mali'))) return {ok:true,status:200,json:async()=>({fields:{
      latitude:{doubleValue:12.62},longitude:{doubleValue:-7.99},addressCode:{stringValue:'9441-CommuneII-ML090102-Bamako-Bamako-Mali'},
      adm3Name:{stringValue:'Commune II'},adm2Name:{stringValue:'Bamako'},adm1Name:{stringValue:'Bamako'},pays:{stringValue:'ML'},
      createdByUid:{stringValue:'proprietaire'},placeId:{stringValue:'123'},quartier:{stringValue:'Rue 12 porte 4'},name:{stringValue:'Domicile'}}})};
    return {ok:false,status:404,json:async()=>({})}; }
  throw new Error('fetch inattendu '+url);
};
const crypto=require('crypto');
const testKeys=crypto.generateKeyPairSync('rsa',{modulusLength:2048,publicKeyEncoding:{type:'spki',format:'pem'},privateKeyEncoding:{type:'pkcs8',format:'pem'}});
let tokenCalls=0;
const h=require('../api/handler.js');
const jpeg=Buffer.concat([Buffer.from('ffd8ffe000104a464946','hex'),Buffer.alloc(100)]).toString('base64');
const fakePng=Buffer.from('<script>alert(1)</script>'+'x'.repeat(50)).toString('base64');
function call({method='GET',url='/api/health',headers={},body}){return new Promise(r=>{const res={statusCode:200,h:{},setHeader(k,v){this.h[k.toLowerCase()]=v},end(b){r({status:this.statusCode,headers:this.h,body:b?JSON.parse(b):null})}};
  h({method,url,headers:Object.assign({'x-forwarded-proto':'https','x-forwarded-for':headers.ip||'1.2.3.4'},headers),body,socket:{}},res);});}
const tests=[]; const t=(n,ok,info='')=>{tests.push([n,ok]); console.log((ok?'OK  ':'ÉCHEC')+' '+n+(ok?'':' → '+JSON.stringify(info)));};
(async()=>{
  let r=await call({}); t('health répond 200', r.status===200);
  t('en-têtes de sécurité présents', r.headers['strict-transport-security']&&r.headers['x-content-type-options']==='nosniff'&&r.headers['content-security-policy'], r.headers);
  r=await call({headers:{'x-forwarded-proto':'http'}}); t('HTTP refusé', r.status===400);
  r=await call({headers:{origin:'https://pirate.example'}}); t('CORS : site inconnu refusé', r.status===403);
  r=await call({headers:{origin:'https://sira.example'}}); t('CORS : site autorisé accepté', r.status===200 && r.headers['access-control-allow-origin']==='https://sira.example');
  r=await call({}); t('Sans Origin (appli mobile) : pas d\'en-tête CORS ouvert', !r.headers['access-control-allow-origin']);
  r=await call({url:'/api/config'}); t('config publique', r.status===200 && r.body.apiKey==='AIzaTEST');
  r=await call({method:'POST',url:'/api/config'}); t('mauvaise méthode → 405', r.status===405);
  r=await call({url:'/api/admin'}); t('route inconnue → 404', r.status===404);
  r=await call({method:'POST',url:'/api/upload',body:{}}); t('upload sans jeton → 401', r.status===401);
  r=await call({method:'POST',url:'/api/upload',headers:{authorization:'Bearer faux'},body:{}}); t('jeton mal formé → 401', r.status===401);
  r=await call({method:'POST',url:'/api/upload',headers:{authorization:'Bearer dis.abl.ed'},body:{}}); t('compte désactivé → 401', r.status===401);
  const A={authorization:'Bearer aaa.bbb.ccc'};
  r=await call({method:'POST',url:'/api/upload',headers:A,body:{placeId:'../../etc',imageBase64:'data:image/jpeg;base64,'+jpeg}}); t('placeId piégé refusé', r.status===400);
  r=await call({method:'POST',url:'/api/upload',headers:A,body:{placeId:'lieu1',imageBase64:'https://evil.example/x.jpg'}}); t('URL distante refusée', r.status===400);
  r=await call({method:'POST',url:'/api/upload',headers:A,body:{placeId:'lieu1',imageBase64:'data:image/png;base64,'+fakePng}}); t('faux PNG (script) refusé', r.status===400);
  r=await call({method:'POST',url:'/api/upload',headers:A,body:{placeId:'lieu1',imageBase64:'data:image/svg+xml;base64,'+fakePng}}); t('SVG refusé', r.status===400);
  const big=Buffer.concat([Buffer.from('ffd8ffe0','hex'),Buffer.alloc(3.2*1024*1024)]).toString('base64');
  r=await call({method:'POST',url:'/api/upload',headers:A,body:{placeId:'lieu1',imageBase64:'data:image/jpeg;base64,'+big}}); t('image > 3 Mo → 413', r.status===413);
  r=await call({method:'POST',url:'/api/upload',headers:A,body:{placeId:'inconnu',imageBase64:'data:image/jpeg;base64,'+jpeg}}); t('lieu inexistant/privé → 404', r.status===404);
  r=await call({method:'POST',url:'/api/upload',headers:A,body:{placeId:'lieu1',imageBase64:'data:image/jpeg;base64,'+jpeg}}); t('upload valide → 200', r.status===200 && r.body.success, r);
  const O={authorization:'Bearer kkk.lll.mmm',ip:'6.6.6.6'};
  const photo=(placeId)=>call({method:'POST',url:'/api/upload',headers:O,body:{placeId,imageBase64:'data:image/jpeg;base64,'+jpeg}});
  r=await photo('osm-node-1'); t('lieu OSM absent de Firestore (404) → photo acceptée', r.status===200, r);
  r=await photo('osm-way-2'); t('lieu OSM absent de Firestore (403) → photo acceptée', r.status===200, r);
  r=await photo('osm-node-3'); t('lieu OSM retiré de la carte → 404', r.status===404, r);
  r=await photo('osm-node-4'); t('Firestore indisponible → photo refusée', r.status===404, r);
  r=await photo('osm-node-abc'); t('faux identifiant OSM → 404', r.status===404, r);
  let last; for(let i=0;i<25;i++){ last=await call({method:'POST',url:'/api/upload',headers:A,body:{placeId:'lieu1',imageBase64:'data:image/jpeg;base64,'+jpeg}}); }
  t('limite : 20 photos/heure puis 429', last.status===429, last);
  for(let i=0;i<55;i++){ last=await call({method:'POST',url:'/api/upload',headers:{authorization:'Bearer x.y.z',ip:'9.9.9.9'},body:{}}); }
  t('force brute : jetons faux en série → 429', last.status===429, last);
  for(let i=0;i<305;i++){ last=await call({url:'/api/config',headers:{ip:'5.5.5.5'}}); }
  t('limite /config : 300/min puis 429', last.status===429);
  r=await call({method:'POST',url:'/api/upload',headers:A,body:{placeId:'lieu1',imageBase64:'data:image/jpeg;base64,'+jpeg}});
  t('erreurs : aucun détail technique renvoyé', !JSON.stringify(r.body).match(/stack|Error:|at /));

  // ── /api/domicile ──
  const H={authorization:'Bearer hhh.iii.jjj',ip:'7.7.7.7'};
  const homeCode='9441-CommuneII-ML090102-Bamako-Bamako-Mali';
  r=await call({method:'POST',url:'/api/domicile',body:{code:homeCode}}); t('domicile sans jeton → 401', r.status===401);
  r=await call({method:'GET',url:'/api/domicile',headers:H}); t('domicile en GET → 405', r.status===405);
  r=await call({method:'POST',url:'/api/domicile',headers:H,body:{code:homeCode}}); t('sans compte de service → 503 (l\'app lit Firestore comme avant)', r.status===503, r);
  process.env.FIREBASE_SERVICE_ACCOUNT_BASE64=Buffer.from(JSON.stringify({client_email:'sira@test.iam.gserviceaccount.com',private_key:testKeys.privateKey})).toString('base64');
  h._internals.resetAdminToken();
  r=await call({method:'POST',url:'/api/domicile',headers:H,body:{code:homeCode}});
  t('domicile trouvé → position et adresse', r.status===200 && r.body.found===true && r.body.home.latitude===12.62 && r.body.home.adm3Name==='Commune II', r);
  const sent=JSON.stringify(r.body);
  t('ni propriétaire, ni identifiant du lieu, ni quartier', !sent.includes('proprietaire') && !sent.includes('"123"') && !sent.includes('Rue 12') && !sent.includes('placeId') && !sent.includes('createdByUid'), r.body);
  r=await call({method:'POST',url:'/api/domicile',headers:H,body:{code:homeCode.toUpperCase()}}); t('majuscules indifférentes', r.status===200 && r.body.found===true, r);
  r=await call({method:'POST',url:'/api/domicile',headers:H,body:{code:'1234-CommuneII-ML090102-Bamako-Bamako-Mali'}}); t('adresse inconnue → found:false', r.status===200 && r.body.found===false, r);
  r=await call({method:'POST',url:'/api/domicile',headers:H,body:{code:'10234-CommuneII-ML090102-Bamako-Bamako-Mali'}}); t('numéro à 5 chiffres accepté', r.status===200, r);
  for(const bad of ['../users/x','9441-a/b-c-d-e-f','abc','9441-Commune II-ML-B-B-M', 'x'.repeat(130)]){
    r=await call({method:'POST',url:'/api/domicile',headers:H,body:{code:bad}}); t('adresse piégée refusée : '+bad.slice(0,20), r.status===400, r);
  }
  t('jeton Google réutilisé (1 seul appel)', tokenCalls===1, tokenCalls);
  const warns=[]; const origWarn=console.warn; console.warn=(m)=>warns.push(String(m));
  for(let i=0;i<12;i++){ await call({method:'POST',url:'/api/domicile',headers:{authorization:'Bearer kkk.lll.mmm',ip:'8.8.8.8'},body:{code:`${String(1000+i)}-CommuneII-ML090102-Bamako-Bamako-Mali`}}); }
  console.warn=origWarn;
  t('essais en série journalisés (home_lookup_suspect)', warns.some(w=>w.includes('home_lookup_suspect')), warns);
  for(let i=0;i<40;i++){ last=await call({method:'POST',url:'/api/domicile',headers:H,body:{code:homeCode}}); }
  t('limite : 30 recherches de domicile par jour puis 429', last.status===429 && /Limite/.test(last.body.error), last);
  const ko=tests.filter(x=>!x[1]).length; console.log(`\n${tests.length-ko}/${tests.length} tests réussis`); process.exit(ko?1:0);
})();
