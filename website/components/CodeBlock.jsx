'use client';

import { useState } from 'react';
import styles from './CodeBlock.module.css';

export default function CodeBlock({ code, label, t }) {
  const [status, setStatus] = useState('');
  async function copyText() {
    try {
      await navigator.clipboard.writeText(code);
      setStatus(t.copied);
    } catch {
      setStatus(t.copyFailed);
    }
  }
  return <div className={styles.block} translate="no">
    <div className={styles.bar}><span>{label}</span><button type="button" onClick={copyText}>{t.copy}</button></div>
    <pre tabIndex={0}><code>{code}</code></pre>
    <span className={styles.status} role="status">{status}</span>
  </div>;
}
