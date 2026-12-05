const scope = self.registration.scope;
const salt = Uint8Array.from('3becf7c49e021705118263782f696410'.match(/../g), x => parseInt(x, 16));
const crypt = crypto.subtle;
const db = new Promise((resolve, reject) => {
  const req = indexedDB.open(scope + 'preview', 1);
  req.onupgradeneeded = () => req.result.createObjectStore('access');
  req.onsuccess = () => resolve(req.result);
  req.onerror = () => reject(req.error);
});
async function access(mode, action) {
  const tx = (await db).transaction('access', mode);
  const req = action(tx.objectStore('access'));
  return new Promise((resolve,reject) => {
    tx.oncomplete = () => resolve(req.result);
    tx.onabort = () => reject(tx.error);
  });
}
async function decrypt(key, url) {
  const response = await fetch(new URL(url,scope), {cache:'no-store'});
  if (!response.ok) throw Error();
  const bytes = new Uint8Array(await response.arrayBuffer());
  return crypt.decrypt({name:'AES-GCM',iv:bytes.slice(0,12)},key,bytes.slice(12));
}
async function manifest(key) {
  return JSON.parse(new TextDecoder().decode(await decrypt(key,'manifest-3becf7c49e021705118263782f696410.bin')));
}
self.oninstall = e => e.waitUntil(self.skipWaiting());
self.onactivate = e => e.waitUntil(self.clients.claim());
let current;
self.onmessage = e => e.waitUntil((async()=>{
  try {
    const raw = await crypt.importKey('raw',new TextEncoder().encode(e.data.password),'PBKDF2',false,['deriveKey']);
    const key = await crypt.deriveKey({name:'PBKDF2',salt,iterations:600000,hash:'SHA-256'},raw,{name:'AES-GCM',length:256},false,['decrypt']);
    const files = await manifest(key);
    const until = Date.now()+3600000;
    await access('readwrite',store=>store.put({key,until},'3becf7c49e021705118263782f696410')).catch(()=>{});
    current = {key,until,files};
    await self.clients.claim();
    e.ports[0].postMessage(true);
  } catch { e.ports[0].postMessage(false); }
})());
self.onfetch = e => {
  if(e.request.method!=='GET'||!e.request.url.startsWith(scope)) return;
  e.respondWith((async()=>{
    if(!current) {
      const saved = await access('readonly',store=>store.get('3becf7c49e021705118263782f696410')).catch(()=>null);
      if(saved && saved.until>Date.now()) current={...saved,files:await manifest(saved.key)};
    }
    if(!current || current.until<=Date.now()) {
      current=null;
      return e.request.mode==='navigate'?fetch(new URL('gate.html',scope),{cache:'no-store'}):new Response('',{status:403});
    }
    const path=decodeURIComponent(e.request.url.slice(scope.length).split('?')[0]);
    if(path && !path.endsWith('/') && current.files[path+'/index.html']) return Response.redirect(new URL(path+'/',scope));
    const file=current.files[path.endsWith('/')||!path?path+'index.html':path];
    if(!file)return new Response('',{status:404});
    const data=await decrypt(current.key,'locked/'+file[0]);
    return new Response(data,{headers:{'Content-Type':file[1],'Cache-Control':'no-store'}});
  })());
};
