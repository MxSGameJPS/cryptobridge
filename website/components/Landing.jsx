import { copy } from '../content/copy.js';
import { release, repo, capture, signatureExample, recognition } from '../content/evidence.js';
import CodeBlock from './CodeBlock.jsx';
import DemoPanel from './DemoPanel.jsx';
import Playground from './Playground.jsx';
import styles from './Landing.module.css';

const ids = ['architecture', 'demo', 'evidence', 'roadmap'];
const languages = [['en', '/', 'EN', 'English'], ['pt-br', '/pt-br/', 'PT', 'Português do Brasil'], ['es', '/es/', 'ES', 'Español']];

function Brand() {
  return <><svg viewBox="0 0 40 30" width="40" height="30" fill="none" aria-hidden="true"><path d="M1 24H39M5 24V15L14 6H26L35 15V24M14 6V24M26 6V24M5 15H35" stroke="currentColor" strokeWidth="2" strokeLinejoin="round"/></svg><span>CryptoBridge</span></>;
}

function SectionHead({ kicker, title, description }) {
  return <div className={styles.sectionHead}><p className={styles.kicker}>{kicker}</p><h2>{title}</h2>{description && <p className={styles.intro}>{description}</p>}</div>;
}

function Specimen({ t }) {
  return <figure className={styles.specimen}>
    <figcaption className={styles.specimenTop}><span>{t.specimen}</span><span>CB / 001</span></figcaption>
    <div className={styles.sourceExcerpt}>
      <div className={styles.specimenLabel}><span>{t.sourceLabel}</span><code>demo.mjs</code></div>
      <pre><code><span className={styles.line}>02</span> createHash(<b>'sha256'</b>)<br/><span className={styles.line}>03</span> createHash(<b>'md5'</b>)</code></pre>
    </div>
    <div className={styles.connector} aria-hidden="true"><span/><span>↓</span><span/></div>
    <div className={styles.report}>
      <div className={styles.specimenLabel}><span>{t.report}</span><code>{capture.scannerVersion}</code></div>
      <p className={styles.command}>$ cryptobridge scan ./fixture</p>
      <div className={styles.operations}>{capture.operations.map(op => <div key={op.line} className={styles.operation}><span className={styles.line}>0{op.line}</span><code>{op.algorithm}</code><code className={op.status === 'review' ? styles.amber : styles.green}>{op.status}</code></div>)}</div>
      <div className={styles.reportMeta}><span>CBOM</span><code>CycloneDX 1.6</code><span>Policy</span><code>{capture.policyVersion}</code></div>
    </div>
    <div className={styles.specimenBottom}><p>{t.figureCaption}</p><a href="#demo">{t.runCommands} ↗</a></div>
  </figure>;
}

export default function Landing({ locale }) {
  const t = copy[locale];
  const docs = (page = 'index') => '/docs/' + page + '.html' + (locale === 'en' ? '' : '?lang=' + (locale === 'pt-br' ? 'pt' : 'es'));
  const evidenceLinks = [release.ci, release.consumer, docs('external-evaluations')];
  return <>
    <a className={styles.skip} href="#main">{t.skip}</a>
    <header className={styles.header}>
      <div className={styles.navInner}>
        <a className={styles.brand} href={languages.find(item => item[0] === locale)[1]}><Brand/></a>
        <nav className={styles.nav} aria-label={t.navLabel}>{t.nav.map((label, i) => <a key={ids[i]} href={'#' + ids[i]}>{label}</a>)}<a href={docs()} className={styles.docsNav}>{t.documentation}</a></nav>
        <div className={styles.navEnd}>
          <nav className={styles.languages} aria-label={t.language}>{languages.map(([key, path, label, name]) => <a key={key} href={path} hrefLang={key === 'pt-br' ? 'pt-BR' : key} lang={key === 'pt-br' ? 'pt-BR' : key} title={name} aria-label={name} aria-current={locale === key ? 'page' : undefined}>{label}</a>)}</nav>
          <a className={styles.github} href={repo}>GitHub ↗</a>
        </div>
      </div>
    </header>
    <main id="main" tabIndex={-1}>
      <div className={styles.main}>
        <section className={styles.hero}>
          <div className={styles.heroCopy}><div className={styles.issue}><span>{t.eyebrow}</span><span>{t.status}</span></div>
            <div className={styles.recognitions}>
              <a className={styles.recognition} data-recognition="openssf-baseline" href={recognition.url} referrerPolicy="no-referrer"><span className={styles.recognitionMark} aria-hidden="true">✓</span><span><strong>{recognition.label}</strong><small>{t.recognitionAction}</small></span><span className={styles.recognitionArrow} aria-hidden="true">↗</span></a>
              <a className={styles.recognition} data-recognition="openssf-passing" href={recognition.passingUrl} referrerPolicy="no-referrer"><span className={styles.recognitionMark} aria-hidden="true">✓</span><span><strong>{recognition.passingLabel}</strong><small>{t.recognitionAction}</small></span><span className={styles.recognitionArrow} aria-hidden="true">↗</span></a>
              <a className={styles.silverRecognition} data-recognition="openssf-silver" href={recognition.silverUrl} referrerPolicy="no-referrer"><strong>{t.silverLabel}</strong><small>{t.silverAction} ↗</small></a>
            </div>
            <h1>{t.title}</h1><p className={styles.lead}>{t.lead}</p><p className={styles.heroText}>{t.heroText}</p>
            <div className={styles.actions}><a className={styles.primary} href="#install">{t.primary} <span aria-hidden="true">↓</span></a><a className={styles.secondary} href="#evidence">{t.secondary} <span aria-hidden="true">↗</span></a><a className={styles.secondary} href={docs("getting-started")}>{t.documentation} <span aria-hidden="true">↗</span></a></div>
          </div>
          <Specimen t={t}/>
        </section>
        <div className={styles.metrics}>{t.metrics.map(([n,label]) => <div key={label}><strong>{n}</strong><span>{label}</span></div>)}</div>
        <section className={styles.problem}><SectionHead kicker={t.problemKicker} title={t.problemTitle}/><p>{t.problem}</p></section>
        <section id="architecture" className={styles.section}><SectionHead kicker={t.flowKicker} title={t.flowTitle} description={t.flowIntro}/>
          <div className={styles.architecture}>
            <div className={styles.pipeline}>{t.modules.slice(0,4).map(([name, description],i) => <article key={name}><span className={styles.number}>0{i+1}</span><h3>{name}</h3><p>{description}</p></article>)}</div>
            <div className={styles.modules}>{t.modules.slice(4).map(([name, description]) => <article key={name}><h3>{name}</h3><p>{description}</p></article>)}</div>
          </div>
        </section>
      </div>
      <section id="demo" className={styles.darkSection}><div className={styles.main}><SectionHead kicker={t.demoKicker} title={t.demoTitle} description={t.demoIntro}/><DemoPanel t={t}/><a className={styles.secondary} href="#playground">CryptoBridge Playground ↗</a></div></section>
      <div className={styles.main}>
        <Playground locale={locale}/>
        <section className={styles.docsEntry} aria-labelledby="docs-entry-title"><div><p className={styles.kicker}>{t.docsKicker}</p><h2 id="docs-entry-title">{t.docsTitle}</h2><p>{t.docsIntro}</p><a className={styles.primary} href={docs()}>{t.documentation} ↗</a></div><div className={styles.docsLinks}>{t.docsLinks.map(([name,label,description]) => <a key={name} href={docs(name)}><strong>{label}</strong><span>{description}</span><span aria-hidden="true">↗</span></a>)}</div></section>
        <section id="install" className={styles.section}><SectionHead kicker={t.installKicker} title={t.installTitle} description={t.installIntro}/>
          <div className={styles.example}><div><h3>{t.quickTitle}</h3><p>{t.quickText}</p></div><CodeBlock code={'npx ' + release.launcher + '@latest'} label="npx" t={t}/></div>
          <div className={styles.packageGrid}>{release.packages.map((p,i) => <article key={p.id} className={styles.package}>
            <div className={styles.packageHeader}><div><p className={styles.kicker}>{p.name}</p><h3>{t.packageLabels[i][0]}</h3></div><span className={styles.version}>v{p.version}</span></div>
            <p>{t.packageLabels[i][1]}</p><div className={styles.packageStats}><div><strong>{p.compressed}</strong><small>{t.compressed}</small></div><div><strong>{p.dependencies}</strong><small>{t.dependencies}</small></div><div><strong>{p.files}</strong><small>{t.files}</small></div></div>
            <CodeBlock code={'npm install --save-exact --ignore-scripts ' + p.name + '@' + p.version} label="npm" t={t}/>
            <a className={styles.textLink} href={'https://www.npmjs.com/package/' + p.name}>{t.registry} ↗</a>
          </article>)}</div>
          <div className={styles.example}><div><h3>{t.signatureTitle}</h3><p>{t.signatureNote}</p></div><CodeBlock code={signatureExample} label="verify.mjs" t={t}/></div>
        </section>
        <section id="evidence" className={styles.section}><SectionHead kicker={t.evidenceKicker} title={t.evidenceTitle} description={t.evidenceIntro}/>
          <p className={styles.recognitionNote}>{t.recognitionNote} <a className={styles.textLink} href={docs('openssf-compliance') + '#recognition-status'}>{t.documentation} ↗</a></p>
          <div className={styles.evidenceList}>{t.evidenceCards.map(([name,description],i) => <article key={name}><span className={styles.number}>0{i+1}</span><h3>{name}</h3><p>{description}</p><a className={styles.textLink} href={evidenceLinks[i]}>{t.secondary} ↗</a></article>)}</div>
          <div className={styles.evidenceColumns}>
            <div className={styles.hashes}><h3>{t.hashTitle}</h3><p>{t.hashNote}</p>{release.packages.map(p => <details key={p.id}><summary>{p.name}@{p.version}</summary><CodeBlock code={'SHA-256\n' + p.sha256 + '\n\nSHA-512\n' + p.integrity} label={t.integrityLabel} t={t}/></details>)}</div>
            <div className={styles.limits}><h3>{t.limitsTitle}</h3><ul>{t.limits.map(value => <li key={value}>{value}</li>)}</ul><a className={styles.textLink} href={docs('phase-1-readiness')}>{t.documentation} ↗</a></div>
          </div>
        </section>
        <section id="roadmap" className={styles.section}><SectionHead kicker={t.roadmapKicker} title={t.roadmapTitle}/>
          <div className={styles.roadmap}>{t.roadmap.map(([n,title,description]) => <article key={n}><span className={styles.number}>{n}</span><div><h3>{title}</h3><p>{description}</p></div></article>)}</div>
        </section>
        <section className={styles.contribute}><div><p className={styles.kicker}>{t.contributionLabel}</p><h2>{t.contributeTitle}</h2></div><div><p>{t.contribute}</p><div className={styles.actions}><a className={styles.primary} href={repo + '/discussions'}>{t.github} ↗</a><a className={styles.secondary} href={repo + '/blob/main/SECURITY.md'}>{t.security}</a></div></div></section>
      </div>
    </main>
    <footer className={styles.footer}><div className={styles.footerInner}><div><strong className={styles.brand}><Brand/></strong><p>{t.footer}</p><p>{t.disclaimer}</p></div><div><a href={docs()}>{t.documentation} ↗</a><a href={repo + '/blob/main/LICENSE'}>Apache-2.0 ↗</a></div></div></footer>
  </>;
}
