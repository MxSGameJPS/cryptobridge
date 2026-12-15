import { shareCard } from './share-card.mjs';

const officialOrigin = null;
const routes = Object.freeze({
  en: { path: '/', language: 'en', openGraph: 'en_US' },
  'pt-br': { path: '/pt-br/', language: 'pt-BR', openGraph: 'pt_BR' },
  es: { path: '/es/', language: 'es', openGraph: 'es_ES' }
});

export function landingUrls(origin = officialOrigin) {
  if (origin === null) return null;
  const url = new URL(origin);
  if (url.protocol !== 'https:' || url.username || url.password || url.port || url.pathname !== '/' || url.search || url.hash || url.hostname === 'localhost' || url.hostname === 'vercel.app' || url.hostname.endsWith('.vercel.app')) {
    throw new TypeError('Expected an approved HTTPS origin, not a preview address');
  }
  return Object.fromEntries(Object.values(routes).map(route => [route.language, new URL(route.path, url).href]));
}

export function landingMetadata(locale, text, origin = officialOrigin) {
  if (!Object.hasOwn(routes, locale)) throw new RangeError('Unsupported landing locale');
  const route = routes[locale];
  const title = 'CryptoBridge — ' + text.title;
  const description = text.description;
  const urls = landingUrls(origin);
  const metadata = {
    title, description,
    other: { google: 'notranslate' },
    icons: { icon: '/icon.svg' },
    robots: { index: false, follow: false },
    openGraph: {
      type: 'website', siteName: 'CryptoBridge', title, description,
      locale: route.openGraph,
      alternateLocale: Object.values(routes).filter(item => item !== route).map(item => item.openGraph)
    }
  };
  if (urls) {
    metadata.alternates = { canonical: urls[route.language], languages: { ...urls, 'x-default': urls.en } };
    metadata.openGraph.url = urls[route.language];
    const image = { url: new URL(shareCard.path, urls.en).href, width: shareCard.width, height: shareCard.height, type: shareCard.type, alt: shareCard.alt };
    metadata.openGraph.images = [image];
    metadata.twitter = { card: 'summary_large_image', title, description, images: [{ url: image.url, alt: image.alt }] };
  }
  return metadata;
}
