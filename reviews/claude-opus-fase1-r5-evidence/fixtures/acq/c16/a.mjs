export const h = d => document.defaultView.crypto.subtle.digest(localStorage.alg, d);
