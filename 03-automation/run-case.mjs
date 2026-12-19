import {readFile,writeFile,mkdir,rename} from 'node:fs/promises';
import {spawn} from 'node:child_process';
import {randomUUID} from 'node:crypto';
import {dirname,join,resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const here=dirname(fileURLToPath(import.meta.url));
const args=process.argv.slice(2);
const inputFile=resolve(args.find(x=>!x.startsWith('--'))??join(here,'firewall-alert.json'));
const htmlEscape=value=>String(value??'Unavailable').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

export function casePage(run) {
  const c=run.result, e=c.evidence??{}, d=c.draft, tr=c.trace??{}, search=c.related_event_search;
  const fields=[['Wazuh alert ID',e.alert_id],['Alert time',e.timestamp],['Rule',e.rule_id],['Level',e.rule_level],
    ['Manager',e.manager],['Reporting agent',e.reporting_agent],['Action',e.action],['Source',e.source_ip],
    ['Destination',e.destination_ip],['Port / protocol',e.destination_port+' / '+e.protocol]];
  const heading=d?'Draft for analyst review':'Manual review needed';
  return ['<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">',
    '<title>TRACE-SOC | Alert review</title><style>',
    '*{box-sizing:border-box}body{margin:0;background:#f4f6f7;color:#152b38;font:17px/1.52 "Segoe UI",Arial,sans-serif}',
    'main{max-width:1050px;margin:32px auto;padding:0 22px 30px}header{border-bottom:3px solid #17796f;margin-bottom:22px}',
    'h1{font-size:32px;margin:4px 0 10px}h2{font-size:20px;margin:0 0 12px}h3{margin:14px 0 2px;font-size:16px}',
    'p{margin:0 0 12px}.source{color:#446275}section{background:#fff;border:1px solid #d6dee1;padding:19px 22px;border-radius:8px}',
    '.columns{display:grid;grid-template-columns:minmax(265px,0.95fr) minmax(320px,1.4fr);gap:16px;margin:16px 0}',
    'dl{display:grid;grid-template-columns:auto 1fr;gap:5px 14px;margin:0}dt{color:#435969}dd{margin:0;font-family:Consolas,monospace;font-size:14px;overflow-wrap:anywhere}',
    'pre{white-space:pre-wrap;overflow-wrap:anywhere;font:13px/1.5 Consolas,monospace}summary{cursor:pointer;font-weight:600}',
    '@media(max-width:720px){.columns{display:block}section{margin-bottom:12px}}@media print{body{background:white}main{margin:0}section{break-inside:avoid}}</style></head><body><main>',
    '<header><p>TRACE-SOC</p><h1>'+heading+'</h1><p class="source">'+htmlEscape(run.input_kind)+' &nbsp; | &nbsp; Processed '+htmlEscape(run.processed_at)+'</p></header>',
    '<div class="columns"><section><h2>Recorded Wazuh evidence</h2><dl>',
    ...fields.map(([k,v])=>'<dt>'+htmlEscape(k)+'</dt><dd>'+htmlEscape(v)+'</dd>'),
    '</dl></section><section><h2>'+htmlEscape(d?'AI analyst note':'Processing result')+'</h2>',
    ...(d?[['Observation',d.observation],['What remains unknown',d.unknown],['Suggested check',d.next_check]]
      .map(([k,v])=>'<h3>'+k+'</h3><p>'+htmlEscape(v)+'</p>'):['<p>'+htmlEscape(c.reason)+'</p>']),
    d?'<p class="source">Model: '+htmlEscape(c.model)+' &nbsp; | &nbsp; Human review pending</p>':'',
    '</section></div>', search?'<section><h2>Related events in Wazuh</h2><p>UTC window '+htmlEscape(search.start_utc)+' to '+htmlEscape(search.end_utc)+'</p><pre>'+htmlEscape(search.query)+'</pre></section>':'',
    '<section><details><summary>Original firewall record</summary><pre>'+htmlEscape(tr.original_record)+'</pre></details></section>',
    '</main></body></html>'].join('');
}
export async function submitAlert(document) {
  const start=Date.now();
  let response;
  try {
    response=await fetch('http://127.0.0.1:5688/webhook/trace-soc-review',{
      method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(document),signal:AbortSignal.timeout(530000)
    });
  } catch(e) {throw Error('The local workflow did not answer. Check the 01 Start TRACE window. '+e.message);}
  if (!response.ok) throw Error('n8n returned HTTP '+response.status+'. Check that the TRACE workflow is published.');
  const returned=await response.json();
  const result=Array.isArray(returned)?returned[0]:returned;
  if(!result || !['awaiting_analyst_review','manual_review','outside_scope'].includes(result.status)) throw Error('Unexpected workflow output. Open the latest execution in n8n.');
  return {processed_at:new Date().toISOString(),elapsed_seconds:(Date.now()-start)/1000,result};
}
async function run() {
  let document;
  try { document=JSON.parse((await readFile(inputFile,'utf8')).replace(/^\uFEFF/,'')); }
  catch(e){throw Error('Could not read the alert JSON: '+e.message);}
  console.log('Submitting one saved alert to the local TRACE workflow...');
  const meta={input_kind:document.sample === true ? 'Synthetic lab alert (replay)' : 'Replay of a supplied Wazuh alert',...(await submitAlert(document))};
  const {result}=meta;
  if(result.status==='outside_scope'){console.log(result.reason);return;}
  const dir=join(here,'cases'); await mkdir(dir,{recursive:true});
  const name='case-'+meta.processed_at.replace(/[:.]/g,'-')+'-'+randomUUID().slice(0,8);
  const json=join(dir,name+'.json'), html=join(dir,name+'.html');
  await writeFile(json+'.tmp',JSON.stringify(meta,null,2)+'\n','utf8');
  await writeFile(html+'.tmp',casePage(meta),'utf8');
  await rename(json+'.tmp',json);await rename(html+'.tmp',html);
  console.log(result.status+' | '+html);
  if(!args.includes('--no-open')){
    const child=spawn('explorer.exe',[html],{detached:true,stdio:'ignore',windowsHide:true});
    child.on('error',()=>console.log('Open the HTML file shown above.'));child.unref();
  }
  if(result.status==='manual_review')process.exitCode=2;
}
if(process.argv[1] && resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  run().catch(e=>{console.error(e.message);process.exitCode=1;});
}
