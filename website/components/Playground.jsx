'use client';

import { useEffect, useRef, useState } from 'react';
import styles from './Playground.module.css';

const content = {
  en: { title: 'Digital signature laboratory', intro: 'Run CryptoBridge with synthetic messages in a dedicated browser worker. No private key or message is uploaded. Experimental, not a security assessment.', suite: 'Signature suite', run: 'Run experiment', cancel: 'Cancel', download: 'Export result (JSON)', status: { idle: 'Ready', running: 'Running', passed: 'Expected outcomes confirmed', failed: 'Unexpected verification outcome', unavailable: 'Unavailable in this browser', unknown: 'Operation failed or is inconclusive', timeout: 'Time limit reached', cancelled: 'Cancelled', 'invalid-request': 'Invalid request' } },
  'pt-br': { title: 'Laboratório de assinaturas digitais', intro: 'Execute o CryptoBridge com mensagens sintéticas em um worker do navegador. Nenhuma chave privada ou mensagem é enviada. Experimental, não é uma avaliação de segurança.', suite: 'Suíte de assinatura', run: 'Executar experimento', cancel: 'Cancelar', download: 'Exportar resultado (JSON)', status: { idle: 'Pronto', running: 'Executando', passed: 'Resultados esperados confirmados', failed: 'Resultado de verificação inesperado', unavailable: 'Indisponível neste navegador', unknown: 'Operação falhou ou é inconclusiva', timeout: 'Tempo limite atingido', cancelled: 'Cancelado', 'invalid-request': 'Solicitação inválida' } },
  es: { title: 'Laboratorio de firmas digitales', intro: 'Ejecuta CryptoBridge con mensajes sintéticos en un worker del navegador. No se envían claves privadas ni mensajes. Experimental, no es una evaluación de seguridad.', suite: 'Suite de firma', run: 'Ejecutar experimento', cancel: 'Cancelar', download: 'Exportar resultado (JSON)', status: { idle: 'Listo', running: 'Ejecutando', passed: 'Resultados esperados confirmados', failed: 'Resultado de verificación inesperado', unavailable: 'No disponible en este navegador', unknown: 'Operación fallida o inconclusa', timeout: 'Tiempo límite alcanzado', cancelled: 'Cancelado', 'invalid-request': 'Solicitud inválida' } }
};

export default function Playground({ locale }) {
  const t = content[locale];
  const [suite, setSuite] = useState('ed25519');
  const [result, setResult] = useState({ status: 'idle' });
  const active = useRef(null);
  function dispose() {
    const run = active.current;
    if (!run) return;
    active.current = null;
    clearTimeout(run.timer);
    run.worker.terminate();
  }
  useEffect(() => () => dispose(), []);
  function start() {
    if (active.current) return;
    setResult({ status: 'running' });
    try {
      const worker = new Worker('/playground/worker.mjs', { type: 'module' });
      const run = { worker, timer: null };
      active.current = run;
      function finish(value) {
        if (active.current !== run) return;
        dispose();
        setResult(value);
      }
      worker.onmessage = event => finish(event.data);
      worker.onerror = event => { event.preventDefault(); finish({ status: 'unknown' }); };
      worker.onmessageerror = () => finish({ status: 'unknown' });
      run.timer = setTimeout(() => finish({ status: 'timeout' }), 10000);
      worker.postMessage({ experiment: 'signature', suite });
    } catch {
      dispose();
      setResult({ status: 'unknown' });
    }
  }
  function download() {
    const url = URL.createObjectURL(new Blob([JSON.stringify(result, null, 2) + '\n'], { type: 'application/json' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = 'cryptobridge-signature.json';
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  const running = result.status === 'running';
  return <section id="playground" className={styles.section} aria-labelledby="playground-title">
    <p className={styles.kicker}>CryptoBridge Playground / Research Preview</p>
    <h2 id="playground-title">{t.title}</h2>
    <p>{t.intro}</p>
    <div className={styles.controls}>
      <label htmlFor="playground-suite">{t.suite}</label>
      <select id="playground-suite" value={suite} disabled={running} onChange={event => { setSuite(event.target.value); setResult({ status: 'idle' }); }}>
        <option value="ed25519">Ed25519</option>
        <option value="ecdsa-p256-sha256">ECDSA P-256 / SHA-256</option>
      </select>
      <button id="playground-run" onClick={start} disabled={running}>{t.run}</button>
      <button id="playground-cancel" disabled={!running} onClick={() => { dispose(); setResult({ status: 'cancelled' }); }}>{t.cancel}</button>
    </div>
    <p id="playground-status" role="status" data-status={result.status}>{t.status[result.status] ?? t.status.unknown}</p>
    {result.revision && <><pre id="playground-result" tabIndex={0}>{JSON.stringify(result, null, 2)}</pre><button id="playground-download" onClick={download}>{t.download}</button></>}
  </section>;
}
