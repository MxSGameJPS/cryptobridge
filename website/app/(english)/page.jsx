import Landing from '../../components/Landing.jsx';
import { copy } from '../../content/copy.js';
import { landingMetadata } from '../../lib/metadata.mjs';

export const metadata = landingMetadata('en', copy.en);

export default function Page() {
  return <Landing locale="en" />;
}
