  const msg = document.getElementById('msg');
  const btn = document.getElementById('copy');
  let text = '';
  function der(pem) {
    const b64 = pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
    return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  }
  document.getElementById('f').addEventListener('change', async (e) => {
    const file = e.target.files[0];
    btn.disabled = true;
    text = '';
    if (!file) return;
    try {
      const sa = JSON.parse(await file.text());
      if (sa.type !== 'service_account' || !sa.private_key || !sa.client_email)
        throw new Error('ce n’est pas une clé de compte de service Firebase');
      await crypto.subtle.importKey('pkcs8', der(sa.private_key), { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
      text = JSON.stringify(sa);
      msg.innerHTML = '<span class="ok">✓ Clé valide.</span> Appuie sur le bouton pour la copier.';
      btn.disabled = false;
    } catch (err) {
      msg.innerHTML = '<span class="ko">✗ Fichier abîmé ou incorrect</span> (' + (err.message || err) + '). Génère une nouvelle clé dans Firebase.';
    }
  });
  btn.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(text);
      msg.innerHTML = '<span class="ok">✓ Copiée !</span> Va dans Cloudflare et colle-la (Ctrl+V) dans FIREBASE_SA.';
    } catch {
      msg.innerHTML = '<span class="ko">Copie impossible.</span> Réessaie.';
    }
  });
