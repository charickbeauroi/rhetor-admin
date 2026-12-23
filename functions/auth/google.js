// Retour de la connexion Google (Cloudflare Pages Function, servie sur /auth/google).
//
// Google envoie ici, par un formulaire, le jeton d'identité choisi par l'utilisateur.
// On ne le garde pas et on ne le vérifie pas ici : on le replace dans l'adresse après « # »
// (jamais envoyé à un serveur ni transmis dans le « Referer ») et c'est la page qui ouvre la
// session Firebase, après avoir vérifié le nonce ; Firebase vérifie la signature du jeton.

const TOKEN_RE = /^[\w-]+\.[\w-]+\.[\w-]+$/;

function back(request, hash) {
  const url = new URL('/', request.url);
  url.hash = hash;
  return new Response(null, {
    status: 303,
    headers: {
      Location: url.toString(),
      'Cache-Control': 'no-store',
      'Referrer-Policy': 'no-referrer',
    },
  });
}

export async function onRequestPost({ request }) {
  let credential = null;
  try {
    credential = (await request.formData()).get('credential');
  } catch {
    // formulaire illisible : traité comme un échec ci-dessous
  }
  if (typeof credential === 'string' && credential.length < 8192 && TOKEN_RE.test(credential)) {
    return back(request, `google_credential=${credential}`);
  }
  return back(request, 'google_error=1');
}

export function onRequestGet({ request }) {
  return back(request, '');
}
