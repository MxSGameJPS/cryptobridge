import Landing from '../../components/Landing.jsx';
import { copy } from '../../content/copy.js';

export const metadata = {
  title: 'CryptoBridge — ' + copy.en.title,
  other: { google: 'notranslate' },
  icons: { icon: '/icon.svg' },
  description: copy.en.description,
  robots: { index: false, follow: false }
};

export default function Page() {
  return <Landing locale="en" />;
}
