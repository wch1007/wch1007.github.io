(() => {
  'use strict';
  const config = {"id":"32371bbb5e429002318651c6","salt":"Ovwat7rO4qRcSEbe3zggmHx5e8lDJzTW","rounds":2100000,"box":"FVI32axY0zoRVeLd8UEdo0gI0KKLiYkdd0MAI8yNgCdu6kD3WZb2ydpN+2Uh4xei3H+4l3584fZ7b/hM","length":19392646,"parts":13,"size":1572864,"device":"46796a572534455782d43282"};
  const form = document.querySelector('form');
  const field = document.getElementById('secret');
  const keep = document.getElementById('keep');
  const note = document.querySelector('p[role=status]');
  const button = form.querySelector('button');
  const encode = s => new TextEncoder().encode(s);
  const decode = a => new TextDecoder().decode(a);
  const un64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const works = window.isSecureContext && window.crypto && crypto.subtle;
  let busy = false;

  // A remembered device only holds a non-extractable data key for this edition.
  function device(op, key) {
    return new Promise((resolve, reject) => {
      const db = indexedDB.open('mw-envelope-v1', 1);
      db.onupgradeneeded = () => db.result.createObjectStore('reader');
      db.onerror = db.onblocked = () => reject(new Error('storage'));
      db.onsuccess = () => {
        const store = db.result;
        const tx = store.transaction('reader', op === 'get' ? 'readonly' : 'readwrite');
        const entries = tx.objectStore('reader');
        let read;
        tx.oncomplete = () => {store.close(); resolve(read && read.result)};
        tx.onabort = tx.onerror = () => {store.close(); reject(new Error('storage'))};
        try {
          if (op === 'get') read = entries.get(config.device || config.id);
          else {
            entries.clear();
            if (op === 'put') entries.put(key, config.device || config.id);
          }
        } catch (err) {store.close(); reject(err)}
      };
    });
  }

  function params(prefix, data) {
    return {name:'AES-GCM', iv:data.subarray(0,12), additionalData:encode('mw.v1/'+config.id+'/'+prefix), tagLength:128};
  }

  async function unlock(text) {
    const raw = encode(text.normalize('NFC'));
    const material = await crypto.subtle.importKey('raw',raw,'PBKDF2',false,['deriveKey']);
    raw.fill(0);
    const wrapping = await crypto.subtle.deriveKey({
      name:'PBKDF2', hash:'SHA-256', salt:un64(config.salt), iterations:config.rounds
    },material,{name:'AES-GCM',length:256},false,['unwrapKey']);
    const box = un64(config.box);
    return crypto.subtle.unwrapKey('raw',box.subarray(12),wrapping,params('wrap',box),
      {name:'AES-GCM',length:256},false,['decrypt']);
  }

  async function fetchBook(key) {
    const book = new Uint8Array(config.length);
    let next = 0, received = 0;
    const controller = new AbortController();
    async function worker() {
      while (next < config.parts) {
        const i = next++;
        const url = 's-'+config.id+'/'+i+'.bin';
        let bytes;
        for (let n = 0; n < 2; n++) {
          if (controller.signal.aborted) throw Error('cancelled');
          try {
            const r = await fetch(url, {credentials:'omit', cache:n ? 'reload' : 'default', signal:controller.signal});
            if (!r.ok) throw Error('download');
            const packet = new Uint8Array(await r.arrayBuffer());
            const opened = await crypto.subtle.decrypt(params('part/'+i,packet),key,packet.subarray(12));
            bytes = new Uint8Array(opened);
            break;
          } catch (err) {
            if (n) throw err;
          }
        }
        book.set(bytes, i*config.size);
        received += bytes.length;
        const progress = Math.round(100 * received / book.length)+'%';
        note.textContent = '正在拆信 · '+progress;
        form.style.setProperty('--read',progress);
      }
    }
    try {
      await Promise.all(Array.from({length:Math.min(5,config.parts)},worker));
    } catch(err) {
      controller.abort();
      throw err;
    }
    if (received !== config.length) throw Error('incomplete');
    return book;
  }

  function unpack(book) {
    const n = new DataView(book.buffer).getUint32(0);
    const {assets,html} = JSON.parse(decode(book.subarray(4,n+4)));
    let at = n+4;
    const links = assets.map(([type,length]) => {
      const content = book.subarray(at,at+length);
      at += length;
      return URL.createObjectURL(new Blob([content],{type}));
    });
    if (at !== book.length) throw Error('format');
    book.fill(0);
    return html.replace(/@@asset(\d+)@@/g,(_,i)=>links[Number(i)]);
  }

  async function read(html, remembered) {
    const page = new DOMParser().parseFromString(html, 'text/html');
    const scripts = Array.from(page.scripts, s=>s.textContent);
    page.querySelectorAll('script').forEach(s=>s.remove());
    const styles = [...page.querySelectorAll('style')];
    document.title = page.title;
    document.querySelectorAll('style').forEach(s=>s.remove());
    document.head.append(...styles);
    document.body.replaceWith(page.body);
    if (remembered) {
      const lock = document.createElement('button');
      lock.type = 'button';
      lock.style.cssText='font:inherit;color:inherit;background:none;border:0;border-bottom:1px solid currentColor;padding:.5em;cursor:pointer';
      lock.textContent = '锁好这封信';
      lock.onclick = async () => {
        try {
          await device('delete');
          location.replace(location.pathname);
        } catch {lock.textContent='请清除此页的站点数据'}
      };
      document.querySelector('footer').append(lock);
    }
    for (const code of scripts) {
      await new Promise((resolve,reject) => {
        const s = document.createElement('script');
        s.src = URL.createObjectURL(new Blob([code],{type:'text/javascript'}));
        s.onload = () => {URL.revokeObjectURL(s.src); s.remove(); resolve()};
        s.onerror = reject;
        document.body.append(s);
      });
    }
  }

  const pinText = text => text.normalize('NFKC').replace(/\s/g, '');
  field.addEventListener('input', () => {
    const digits = pinText(field.value).replace(/[^0-9]/g,'');
    if (digits !== field.value) field.value = digits;
    if (!busy) {form.className = ''; note.textContent = ''}
  });
  field.addEventListener('paste', event => {
    const text = event.clipboardData?.getData('text');
    if (!text) return;
    const digits = pinText(text);
    if (/^[0-9]{8}$/.test(digits)) {
      event.preventDefault();
      field.value = digits;
      field.dispatchEvent(new Event('input'));
    }
  });

  async function open(key) {
    if (busy || !works) return;
    if (!key && !/^[0-9]{8}$/.test(field.value)) {
      note.textContent = '一共是八位数字哦。';
      field.focus();
      return;
    }
    busy = true;
    const saved = !!key;
    const remember = saved || keep.checked;
    let usingPass = !saved;
    try {
      form.className = 'busy';
      form.style.setProperty('--read','0%');
      button.disabled = keep.disabled = field.readOnly = true;
      note.textContent = '正在启封…';
      if (!key) {
        const pending = unlock(field.value);
        field.value = '';
        field.blur();
        key = await pending;
      }
      usingPass = false;
      const html = unpack(await fetchBook(key));
      let retained = saved;
      if (!saved && remember) {
        try {await device('put',key); retained = true}
        catch {note.textContent='本次打开，不在这台设备上保存。'; await new Promise(r=>setTimeout(r,1200))}
      }
      await read(html,retained);
    } catch (err) {
      const bad = usingPass && ['OperationError','DataError'].includes(err.name);
      form.className = 'mistake';
      button.disabled = keep.disabled = field.readOnly = false;
      note.textContent = bad ? '再想想呀，八位数字。' : '信还没送到，刷新再试一次吧。';
      if (bad) field.focus();
      busy = false;
    }
  }

  form.addEventListener('submit',event=>{event.preventDefault(); open(null)});
  if (!works) {note.textContent='请用支持安全连接的浏览器打开。'; button.disabled = true; return}
  device('get').then(k => {if (k && !field.value) open(k)}).catch(()=>{keep.closest('label').hidden=true});
})();
