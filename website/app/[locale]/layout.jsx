import { notFound } from 'next/navigation';
import '../globals.css';
import { copy } from '../../content/copy.js';

export const dynamicParams = false;
export function generateStaticParams() {
  return [{ locale: 'pt-br' }, { locale: 'es' }];
}

export async function generateMetadata({ params }) {
  const { locale } = await params;
  const t = copy[locale];
  if (!t || locale === 'en') notFound();
  return { title: 'CryptoBridge — ' + t.title, description: t.description, robots: { index: false, follow: false }, other: { google: 'notranslate' }, icons: { icon: '/icon.svg' } };
}

export default async function Layout({ children, params }) {
  const { locale } = await params;
  if (!['pt-br', 'es'].includes(locale)) notFound();
  return <html lang={locale === 'pt-br' ? 'pt-BR' : 'es'} translate="no" className="notranslate"><body>{children}</body></html>;
}
