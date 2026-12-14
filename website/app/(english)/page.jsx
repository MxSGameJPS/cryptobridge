import Landing from '../../components/Landing.jsx';
import { copy } from '../../content/copy.js';

export const metadata = {
  title: 'CryptoBridge — Cryptographic agility, grounded in evidence',
  description: copy.en.description,
  robots: { index: false, follow: true }
};

export default function Page() {
  return <Landing locale="en" />;
}
