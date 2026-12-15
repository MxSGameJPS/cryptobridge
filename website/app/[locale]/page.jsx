import Landing from '../../components/Landing.jsx';

export default async function Page({ params }) {
  const { locale } = await params;
  return <Landing locale={locale} />;
}
