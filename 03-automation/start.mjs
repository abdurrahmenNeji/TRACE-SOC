import {spawn} from 'node:child_process';
import {existsSync, mkdirSync, readFileSync, writeFileSync} from 'node:fs';
import {dirname, join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {setTimeout as delay} from 'node:timers/promises';

const here = dirname(fileURLToPath(import.meta.url));
const base = join(process.env.LOCALAPPDATA, 'TRACE-SOC-Example', 'part3');
const engine = join(base, 'engine');
const bin = join(engine, 'node_modules', 'n8n', 'bin', 'n8n');
const editor = 'http://127.0.0.1:5688';
const workflowFile = join(here, 'trace-soc-workflow.json');
const workflow = JSON.parse(readFileSync(workflowFile, 'utf8'));
const environment = {...process.env, N8N_USER_FOLDER:join(base,'instance'),
  N8N_LISTEN_ADDRESS:'127.0.0.1', N8N_HOST:'127.0.0.1', N8N_PORT:'5688',
  N8N_RUNNERS_BROKER_PORT:'5689', N8N_PROTOCOL:'http',
  WEBHOOK_URL:editor+'/', N8N_EDITOR_BASE_URL:editor+'/',
  N8N_DIAGNOSTICS_ENABLED:'false', N8N_VERSION_NOTIFICATIONS_ENABLED:'false',
  N8N_PERSONALIZATION_ENABLED:'false', N8N_TEMPLATES_ENABLED:'false'};

function run(exe,args) {
  return new Promise((resolve,reject) => {
    const child=spawn(exe,args,{stdio:'inherit',env:environment,windowsHide:true});
    child.once('error',reject);
    child.once('exit',(code,signal)=>code===0?resolve():reject(Error('Command stopped ('+(signal??code)+'). See the message above.')));
  });
}
async function query(url) {
  try {
    const response=await fetch(url,{signal:AbortSignal.timeout(2500)});
    return response.ok ? await response.json() : null;
  } catch { return null; }
}
async function start() {
  if (await query(editor+'/healthz')) {
    console.log('A service is already running on '+editor+'. If this is your TRACE instance, open 02 Run firewall case.cmd.');
    return;
  }
  let tags=await query('http://127.0.0.1:11434/api/tags');
  if (!tags) {
    const exe=join(process.env.LOCALAPPDATA,'Programs','Ollama','ollama.exe');
    if (!existsSync(exe)) throw Error('Install Ollama for Windows, then open this file again.');
    console.log('Starting the local Ollama service...');
    const child=spawn(exe,['serve'],{detached:true,windowsHide:true,stdio:'ignore',
      env:{...process.env,OLLAMA_HOST:'127.0.0.1:11434',OLLAMA_NO_CLOUD:'1'}});
    child.on('error',err=>console.error(err.message)); child.unref();
    for(let i=0;i<40 && !tags;i++){await delay(1000);tags=await query('http://127.0.0.1:11434/api/tags');}
  }
  if (!tags) throw Error('Ollama did not answer. Open Ollama on the Lenovo, then retry.');
  if (!tags.models?.some(m=>m.name==='qwen3:4b')) throw Error('Install the model once with: ollama pull qwen3:4b');
  mkdirSync(engine,{recursive:true});
  const pkg=join(engine,'node_modules','n8n','package.json');
  if (!existsSync(bin) || !existsSync(pkg) || JSON.parse(readFileSync(pkg,'utf8')).version!=='2.50.9') {
    console.log('First use: installing the pinned n8n version into the TRACE folder. Internet is needed for this download.');
    const npm=join(dirname(process.execPath),'node_modules','npm','bin','npm-cli.js');
    await run(process.execPath,[npm,'install','--prefix',engine,'--no-audit','--no-fund','--save-exact','n8n@2.50.9']);
  }
  const marker=join(base,'installed-'+workflow.id+'-'+workflow.versionId);
  if (!existsSync(marker)) {
    console.log('Adding the workflow to the dedicated TRACE instance...');
    await run(process.execPath,[bin,'import:workflow','--input',workflowFile]);
    await run(process.execPath,[bin,'publish:workflow','--id',workflow.id]);
    writeFileSync(marker,'Installed and published.\n');
  }
  console.log('Keep this window open. Once n8n is ready, open 02 Run firewall case.cmd.');
  console.log('Workflow editor: '+editor);
  await run(process.execPath,[bin,'start']);
}
start().catch(e=>{console.error(e.message);process.exitCode=1;});
