import { notFound } from 'next/navigation';
import '../globals.css';
import { copy } from '../../content/copy.js';
import { landingMetadata } from '../../lib/metadata.mjs';
import { reviewOrigin, indexingEnabled } from '../../lib/site-review.mjs';

export const dynamicParams = false;
export function generateStaticParams() {
  return [{ locale: 'pt-br' }, { locale: 'es' }];
}

export async function generateMetadata({ params }) {
  const { locale } = await params;
  if (!['pt-br', 'es'].includes(locale)) notFound();
  return landingMetadata(locale, copy[locale], reviewOrigin(), indexingEnabled());
}

export default async function Layout({ children, params }) {
  const { locale } = await params;
  if (!['pt-br', 'es'].includes(locale)) notFound();
  return <html lang={locale === 'pt-br' ? 'pt-BR' : 'es'} translate="no" className="notranslate"><body>{children}</body></html>;
}
