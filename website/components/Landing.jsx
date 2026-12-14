import { copy } from '../content/copy.js';
import { release, repo, capture, signatureExample } from '../content/evidence.js';
import CodeBlock from './CodeBlock.jsx';
import DemoPanel from './DemoPanel.jsx';
import styles from './Landing.module.css';

const ids = ['architecture', 'demo', 'evidence', 'roadmap'];
const languages = [['en', '/', 'English'], ['pt-br', '/pt-br/', 'Português'], ['es', '/es/', 'Español']];

function SectionHead({ kicker, title, description }) {
  return <div className={styles.sectionHead}><p className={styles.kicker}>{kicker}</p><h2>{title}</h2>{description && <p>{description}</p>}</div>;
}

export default function Landing({ locale }) {
  const t = copy[locale];
  const evidenceLinks = [release.ci, release.consumer, repo + '/blob/main/doc/external-evaluations.html'];
  return <>
    <a className={styles.skip} href="#main">{t.skip}</a>
    <header className={styles.header}>
      <div className={styles.navInner}>
        <a className={styles.brand} href={languages.find(item => item[0] === locale)[1]}><span className={styles.mark} aria-hidden="true"><i/><i/><i/></span>Crypto<span>Bridge</span></a>
        <nav className={styles.nav} aria-label={t.nav[0]}>{t.nav.map((label, i) => <a key={ids[i]} href={'#' + ids[i]}>{label}</a>)}</nav>
        <nav className={styles.languages} aria-label={t.language}>{languages.map(([key, path, label]) => <a key={key} href={path} hrefLang={key} lang={key} aria-current={locale === key ? 'page' : undefined}>{label}</a>)}</nav>
      </div>
    </header>
    <main id="main" className={styles.main}>
      <section className={styles.hero}>
        <div className={styles.heroCopy}><p className={styles.kicker}>{t.eyebrow}</p><div className={styles.release}><span/> {t.status}</div>
          <h1>{t.title}</h1><p className={styles.lead}>{t.lead}</p><p className={styles.heroText}>{t.heroText}</p>
          <div className={styles.actions}><a className={styles.primary} href="#install">{t.primary} <span aria-hidden="true">↗</span></a><a className={styles.secondary} href="#evidence">{t.secondary}</a></div>
        </div>
        <div className={styles.visual}>
          <div className={styles.orbit} aria-hidden="true"><div/><div/><div/></div>
          <div className={styles.terminal}>
            <div className={styles.terminalBar}><span><i/><i/><i/></span><span>cryptobridge · 0.1.0</span></div>
            <div className={styles.terminalBody}>
              <p className={styles.consoleLabel}>{t.consoleLabel}</p><p className={styles.command}>$ cryptobridge scan ./fixture</p>
              <div className={styles.dataGrid}><span>scannerVersion</span><code>{capture.scannerVersion}</code><span>policyVersion</span><code>{capture.policyVersion}</code><span>operations</span><code>{capture.operations.length}</code></div>
              {capture.operations.map(op => <div key={op.line} className={styles.operation}><code>{op.algorithm}</code><span className={op.status === 'review' ? styles.amber : styles.green}>{op.status}</span></div>)}
              <p className={styles.consoleFoot}>{t.consoleHint}</p>
              <a className={styles.textLink} href="#demo">{t.runCommands} ↗</a>
            </div>
          </div>
        </div>
      </section>
      <div className={styles.metrics}>{t.metrics.map(([n,label]) => <div key={label}><strong>{n}</strong><span>{label}</span></div>)}</div>
      <section className={styles.problem}><SectionHead kicker={t.problemKicker} title={t.problemTitle}/><p>{t.problem}</p></section>
      <section id="architecture" className={styles.section}><SectionHead kicker={t.flowKicker} title={t.flowTitle} description={t.flowIntro}/>
        <div className={styles.pipeline}>{t.modules.slice(0,4).map(([name, description],i) => <article key={name}><span className={styles.number}>0{i+1}</span><h3>{name}</h3><p>{description}</p></article>)}</div>
        <div className={styles.modules}>{t.modules.slice(4).map(([name, description]) => <article key={name}><h3>{name}</h3><p>{description}</p></article>)}</div>
      </section>
      <section id="demo" className={styles.section}><SectionHead kicker={t.demoKicker} title={t.demoTitle} description={t.demoIntro}/><DemoPanel t={t}/></section>
      <section id="install" className={styles.section}><SectionHead kicker={t.installKicker} title={t.installTitle} description={t.installIntro}/>
        <div className={styles.packageGrid}>{release.packages.map((p,i) => <article key={p.id} className={styles.package}>
          <div className={styles.packageHeader}><div><p className={styles.kicker}>{p.name}</p><h3>{t.packageLabels[i][0]}</h3></div><span className={styles.version}>v{release.version}</span></div>
          <p>{t.packageLabels[i][1]}</p><div className={styles.packageStats}><div><strong>{p.compressed}</strong><small>{t.compressed}</small></div><div><strong>{p.dependencies}</strong><small>{t.dependencies}</small></div><div><strong>{p.files}</strong><small>{t.files}</small></div></div>
          <CodeBlock code={'npm install --save-exact --ignore-scripts ' + p.name + '@0.1.0'} label="npm" t={t}/>
          <a className={styles.textLink} href={'https://www.npmjs.com/package/' + p.name}>{t.registry} ↗</a>
        </article>)}</div>
        <div className={styles.example}><div><h3>{t.signatureTitle}</h3><p>{t.signatureNote}</p></div><CodeBlock code={signatureExample} label="verify.mjs" t={t}/></div>
      </section>
      <section id="evidence" className={styles.section}><SectionHead kicker={t.evidenceKicker} title={t.evidenceTitle} description={t.evidenceIntro}/>
        <div className={styles.modules}>{t.evidenceCards.map(([name,description],i) => <article key={name}><h3>{name}</h3><p>{description}</p><a className={styles.textLink} href={evidenceLinks[i]}>{t.secondary} ↗</a></article>)}</div>
        <div className={styles.hashes}><h3>{t.hashTitle}</h3><p>{t.hashNote}</p>{release.packages.map(p => <details key={p.id}><summary>{p.name}@{release.version}</summary><CodeBlock code={'SHA-256\n' + p.sha256 + '\n\nSHA-512\n' + p.integrity} label="Archive integrity" t={t}/></details>)}</div>
        <div className={styles.limits}><h3>{t.limitsTitle}</h3><ul>{t.limits.map(value => <li key={value}>{value}</li>)}</ul><a className={styles.textLink} href={repo + '/blob/main/doc/phase-1-readiness.html'}>{t.documentation} ↗</a></div>
      </section>
      <section id="roadmap" className={styles.section}><SectionHead kicker={t.roadmapKicker} title={t.roadmapTitle}/>
        <div className={styles.roadmap}>{t.roadmap.map(([n,title,description]) => <article key={n}><span className={styles.number}>{n}</span><div><h3>{title}</h3><p>{description}</p></div></article>)}</div>
      </section>
      <section className={styles.contribute}><p className={styles.kicker}>OPEN SOURCE / RESEARCH</p><h2>{t.contributeTitle}</h2><p>{t.contribute}</p><div className={styles.actions}><a className={styles.primary} href={repo}>{t.github} ↗</a><a className={styles.secondary} href={repo + '/blob/main/SECURITY.md'}>{t.security}</a></div></section>
    </main>
    <footer className={styles.footer}><div><strong>CryptoBridge</strong><p>{t.footer}</p><p>{t.disclaimer}</p></div><div><a href={repo + '/tree/main/doc'}>{t.documentation} ↗</a><a href={repo + '/blob/main/LICENSE'}>Apache-2.0 ↗</a></div></footer>
  </>;
}
