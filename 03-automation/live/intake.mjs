import {createHash, randomUUID, timingSafeEqual} from 'node:crypto';
import {access, mkdir, readFile, readdir, rename, rm, writeFile} from 'node:fs/promises';
import {createServer} from 'node:https';
import {dirname, join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {casePage, submitAlert} from '../run-case.mjs';
import {getPairing, liveDirectory} from './pair.mjs';
import {redeemOffer} from './offer-pairing.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const alertLimit = 128*1024;

async function exists(file) {
  try { await access(file); return true; }
  catch(error){ if(error.code==='ENOENT') return false; throw error; }
}
async function atomicWrite(file, content) {
  const tmp = file+'.'+randomUUID()+'.tmp';
  await writeFile(tmp,content,'utf8');
  try { await rename(tmp,file); }
  finally { await rm(tmp,{force:true}); }
}
function respond(res,code,body) {
  res.writeHead(code,{'Content-Type':'application/json','Cache-Control':'no-store'});
  res.end(JSON.stringify(body));
}
async function n8nReady() {
  try {
    const r = await fetch('http://127.0.0.1:5688/healthz',{signal:AbortSignal.timeout(2500)});
    return r.ok;
  } catch { return false; }
}

export async function startIntake({directory, cases, processAlert=submitAlert, inputKind='Forwarded automatically by Wazuh'}) {
  const pairing = await getPairing(directory);
  const queue = join(directory,'queued');
  await mkdir(queue,{recursive:true});
  await mkdir(cases,{recursive:true});
  const expected = Buffer.from('Bearer '+pairing.token);
  const enqueues = new Map();
  const retryAfter = new Map();
  let processing = false;
  let closed = false;

  async function drain() {
    if (processing || closed) return;
    processing=true;
    try {
      for (const name of await readdir(queue)) {
        if (closed) return;
        if (!/^live-[a-f0-9]{40}\.json$/.test(name) || (retryAfter.get(name) ?? 0)>Date.now()) continue;
        const pending=join(queue,name);
        const record=join(cases,name);
        try {
          if (!(await exists(record))) {
            const item=JSON.parse(await readFile(pending,'utf8'));
            const run=await processAlert(item.event);
            const meta={input_kind:inputKind,received_at:item.received_at,...run};
            const details=join(cases,name.replace(/\.json$/,'.html'));
            await atomicWrite(details,casePage(meta));
            await atomicWrite(record,JSON.stringify(meta,null,2)+'\n');
            console.log('Case saved for alert '+item.event.id+' | '+meta.result.status+' | '+details);
          }
          await rm(pending,{force:true});
          retryAfter.delete(name);
        } catch(error) {
          retryAfter.set(name,Date.now()+15000);
          console.error('Case queued. Retrying in 15 seconds. '+error.message);
        }
      }
    } finally { processing=false; }
  }
  const notifyWorker=()=>drain().catch(error=>console.error('Queue error: '+error.message));

  const server=createServer({
    key:await readFile(join(pairing.tlsDir,'receiver-key.pem')),
    cert:await readFile(join(pairing.tlsDir,'receiver.pem')),
    minVersion:'TLSv1.2',
    requestTimeout:12000,
    headersTimeout:9000
  },async (req,res)=>{
    try {
      if(!pairing.asusIps.includes(req.socket.remoteAddress)){
        respond(res,403,{status:'forbidden'});return;
      }
      if(req.url==='/pairing' && req.method==='GET'){
        const bundle=await redeemOffer(directory,req.headers.authorization);
        if(!bundle){respond(res,403,{status:'pairing_unavailable'});return;}
        res.writeHead(200,{'Content-Type':'application/gzip','Cache-Control':'no-store'});
        res.end(bundle);
        return;
      }
      const auth=Buffer.from(req.headers.authorization ?? '');
      if(auth.length!==expected.length || !timingSafeEqual(auth,expected)){
        respond(res,403,{status:'forbidden'});return;
      }
      if(req.url==='/ready' && req.method==='GET'){
        const ready=await n8nReady();
        respond(res,ready?200:503,{status:ready?'ready':'start_n8n'});return;
      }
      if(req.url!=='/trace-alert' || req.method!=='POST'){respond(res,404,{status:'unknown_route'});return;}
      if(!/^application\/json(?:;|$)/i.test(req.headers['content-type']??'')){
        respond(res,415,{status:'use_json'});return;
      }
      const chunks=[];
      let size=0;
      if(Number(req.headers['content-length'])>alertLimit){respond(res,413,{status:'alert_too_large'});return;}
      for await (const chunk of req){
        size+=chunk.length;
        if(size>alertLimit){respond(res,413,{status:'alert_too_large'});return;}
        chunks.push(chunk);
      }
      let event;
      try { event=JSON.parse(Buffer.concat(chunks).toString('utf8')); }
      catch { respond(res,400,{status:'invalid_json'});return; }
      if(String(event?.rule?.id)!=='100110' || event.manager?.name!=='soc01' ||
        typeof event.id!=='string' || !/^[A-Za-z0-9._-]{1,96}$/.test(event.id)){
        respond(res,422,{status:'out_of_scope'});return;
      }
      const key=createHash('sha256').update(event.manager.name+':'+event.id).digest('hex').slice(0,40);
      const name='live-'+key+'.json';
      let writing=enqueues.get(name);
      if(!writing) {
        writing=(async ()=>{
          if (await exists(join(queue,name)) || await exists(join(cases,name))) return;
          const item={event,received_at:new Date().toISOString()};
          await atomicWrite(join(queue,name),JSON.stringify(item)+'\n');
          console.log('Accepted Wazuh alert '+event.id);
        })().finally(()=>enqueues.delete(name));
        enqueues.set(name,writing);
      }
      await writing;
      respond(res,202,{status:'queued',alert_id:event.id});
      void notifyWorker();
    } catch(error) {
      console.error('Intake error: '+error.message);
      if(!res.headersSent && !res.destroyed) respond(res,500,{status:'receiver_error'});
    }
  });

  await new Promise((resolve,reject)=>{
    server.once('error',reject);
    server.listen(pairing.port,pairing.listenIp,resolve);
  });
  const timer=setInterval(notifyWorker,3000);
  server.once('close',()=>{closed=true;clearInterval(timer);});
  console.log('TRACE-SOC receiver ready on https://'+pairing.listenIp+':'+pairing.port);
  console.log('Allowed ASUS sources: '+pairing.asusIps.join(', ')+' | Wazuh rule 100110 | Local n8n 5688');
  console.log('Drafts folder: '+cases);
  return server;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const cases = resolve(process.argv[2] ?? join(here,'live-cases'));
  startIntake({directory:liveDirectory(),cases})
    .catch(error=>{console.error(error.message);process.exitCode=1;});
}
