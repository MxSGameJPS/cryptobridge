import Landing from '../../components/Landing.jsx';
import { copy } from '../../content/copy.js';
import { landingMetadata } from '../../lib/metadata.mjs';
import { reviewOrigin, indexingEnabled } from '../../lib/site-review.mjs';

export const metadata = landingMetadata('en', copy.en, reviewOrigin(), indexingEnabled());

export default function Page() {
  return <Landing locale="en" />;
}
