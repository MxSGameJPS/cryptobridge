'use client';

import { useState } from 'react';
import { capture, fixture, release } from '../content/evidence.js';
import CodeBlock from './CodeBlock.jsx';
import styles from './DemoPanel.module.css';

export default function DemoPanel({ t }) {
  const [step, setStep] = useState(0);
  const data = [fixture, JSON.stringify(capture.operations, null, 2), JSON.stringify(capture.cbom, null, 2), JSON.stringify(capture.migration, null, 2)];
  const notes = [t.sourceNote, t.discoveryNote, t.cbomNote, t.migrationNote];
  const commands = "npm install --save-exact --ignore-scripts cryptobridge-research@" + release.packages[0].version + "\nnpx --no-install cryptobridge scan ./fixture > scan.json\nnpx --no-install cryptobridge cbom scan.json > cbom.json\nnpx --no-install cryptobridge plan ./fixture > plan.json";
  return <div className={styles.shell}>
    <div className={styles.steps} role="group" aria-label={t.demoTitle}>
      {t.demoTabs.map((label, index) => <button key={label} type="button" aria-pressed={step === index} onClick={() => setStep(index)}>{label}</button>)}
    </div>
    <div className={styles.panel}>
      <CodeBlock code={data[step]} label={step === 0 ? 'demo.mjs' : t.captureLabel} t={t}/>
      <p aria-live="polite">{notes[step]}</p>
    </div>
    <div className={styles.reproduce}>
      <h3>{t.runCommands}</h3>
      <a href="/examples/demo.mjs.txt" download="demo.mjs">{t.fixtureLink} ↓</a>
    </div>
    <CodeBlock code={commands} label="CLI" t={t}/>
  </div>;
}
