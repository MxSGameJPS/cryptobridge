import { fileURLToPath } from 'node:url';

const config = {
  turbopack: { root: fileURLToPath(new URL('.', import.meta.url)) },
  output: 'export',
  trailingSlash: true,
  poweredByHeader: false,
  images: { unoptimized: true }
};

export default config;
