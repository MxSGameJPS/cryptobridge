import {execFileSync} from 'node:child_process';
import {pathToFileURL,fileURLToPath} from 'node:url';
import {resolve} from 'node:path';
const {chromium}=await import(pathToFileURL(resolve(process.argv[2])));
const dir=fileURLToPath(new URL('./', import.meta.url));
const html=execFileSync('pandoc',['-f','gfm','-t','html5','--wrap=none','parecer.md'],{cwd:dir,encoding:'utf8'});
const browser=await chromium.launch({headless:true});
try {
 const page=await browser.newPage();
 await page.setContent(`<!DOCTYPE html><html lang="pt-BR"><meta charset=utf-8><title>CryptoBridge | Parecer externo da Fase 1</title>
 <style>
 @page {size:A4;margin:19mm 16mm 18mm}
 body{font-family:"Liberation Sans",Arial,sans-serif; font-size:10.3pt; line-height:1.38; color:#192b3a;margin:0;-webkit-print-color-adjust:exact}
 h1{font-size:24pt;letter-spacing:-.85pt;color:#103551;line-height:1.09;margin:4pt 0 16pt}
 h1+p{font-size:14pt;line-height:1.22;background:#e4f5ed;border-left:4pt solid #087955;color:#065842;padding:10pt 13pt}
 h2,h3{break-after:avoid;break-inside:avoid;line-height:1.17}
 h2{font-size:15pt;color:#113a55;margin:17pt 0 6pt;padding-top:8pt;border-top:1.3pt solid #2d7881}
 h3{font-size:12pt;margin:12pt 0 5pt;color:#106764}
 p,li{orphans:3;widows:3;margin:6pt 0}
 li{padding-left:3pt}
 ul,ol{padding-left:14pt}
 a{color:#155e85;text-decoration:underline}
 code{font:8.5pt "DejaVu Sans Mono",monospace;overflow-wrap:anywhere;color:#0c5568}
 table{font-size:9.2pt;width:100%;border-collapse:collapse;line-height:1.26;margin:8pt 0 10pt}
 th,td{padding:4.5pt 5pt;vertical-align:top;text-align:left;border-bottom:.5pt solid #cacfd3}
 th a{color:#d1f7f3}
 th{color:white;background:#123a55}tbody tr:nth-child(odd){background:#eff5f7}
 th:first-child,td:first-child{font-weight:600}
 tr{break-inside:avoid}table code{font-size:7.5pt}
 table.tres td:first-child {width:17%}
 table.id td:first-child{width:10%;white-space:nowrap;color:#10546b}
 table.id td:nth-child(2){width:19%}
 table.grande {font-size:8.6pt}
 table.grande td,table.grande th{padding:4.5pt 3pt}
 table.grande td:first-child{white-space:nowrap}
 table.bin{table-layout:fixed}
 table.bin td,table.bin th{overflow-wrap:anywhere}
 table.bin th:nth-child(1){width:26%}table.bin th:nth-child(2){width:10%}table.bin th:nth-child(3){width:19%}
 </style><body>${html}</body></html>`);
 await page.evaluate(()=>{
  document.querySelectorAll('colgroup').forEach(c=>c.remove());
  document.querySelectorAll('a').forEach(a=>{if(!a.getAttribute('href').startsWith('https:'))a.replaceWith(...a.childNodes)});
  for(const t of document.querySelectorAll('table')){
   const th=t.querySelector('th').innerText;
   if(th==='ID') t.className='id';
   else if(th==='Arquivo') t.className='bin';
   else if(t.rows[0].cells.length>=5)t.className='grande';
   else if(t.rows[0].cells.length===3)t.className='tres';
   if(th==='Série'||th==='Área')t.style.breakInside='avoid';
  }
  for(const h of document.querySelectorAll('h2'))if(h.textContent.startsWith('11.'))h.style.breakBefore='page';
 });
 await page.pdf({path:resolve(dir,'parecer.pdf'),format:'A4',printBackground:true,displayHeaderFooter:true,tagged:true,outline:true,
 headerTemplate:'<div style="font-family:Arial,sans-serif;font-size:8pt;color:#336278;width:100%;padding:0 16mm;display:flex;justify-content:space-between"><b>CRYPTOBRIDGE &nbsp; / &nbsp; FASE 1</b><span>AVALIAÇÃO EXTERNA &nbsp; · &nbsp; 13 DEZ 2026</span></div>',
 footerTemplate:'<div style="font-family:Arial,sans-serif;font-size:8pt;color:#416076;width:100%;padding:0 16mm;display:flex;justify-content:space-between"><span>Research Preview 0.1.0 &nbsp; · &nbsp; 7e8502a &nbsp; · &nbsp; CI #1611</span><span><span class="pageNumber"></span> / <span class="totalPages"></span></span></div>'});
} finally {await browser.close()}

