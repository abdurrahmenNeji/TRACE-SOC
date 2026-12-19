import {createHash, randomBytes, X509Certificate} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {readFile, readdir, rm, writeFile} from 'node:fs/promises';
import {join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {getPairing, liveDirectory} from './pair.mjs';

const offerName = code => 'transfer-'+createHash('sha256').update(code).digest('hex');
export async function issueOffer(directory) {
  const config = await getPairing(directory);
  const code = randomBytes(8).toString('hex');
  const offer = offerName(code);
  const kit = join(directory,'TRACE-Wazuh-pairing');
  const expires = Date.now()+30*60000;
  for (const name of await readdir(directory)) {
    if (/^transfer-[a-f0-9]{64}\.(json|tgz)$/.test(name)) await rm(join(directory,name),{force:true});
  }
  execFileSync('tar.exe',['-czf',join(directory,offer+'.tgz'),'-C',kit,
    'receiver.json','receiver.pem','custom-trace-soc','install-on-soc01.py'],{windowsHide:true});
  await writeFile(join(directory,offer+'.json'),JSON.stringify({expires}),{flag:'wx'});
  const pin = createHash('sha256').update(new X509Certificate(await readFile(join(kit,'receiver.pem')))
    .publicKey.export({type:'spki',format:'der'})).digest('base64');
  const file = join(directory,'Pairing code.txt');
  await writeFile(file,'One-time code for the soc01 setup: '+code+'\nExpires at '+new Date(expires).toLocaleString()+'\n','utf8');
  return {code,pin,file,host:config.listenIp,port:config.port};
}

export async function redeemOffer(directory,authorization) {
  const match = /^Bearer ([a-f0-9]{16})$/i.exec(authorization ?? '');
  if (!match) return null;
  const offer = offerName(match[1].toLowerCase());
  const marker = join(directory,offer+'.json');
  const archive = join(directory,offer+'.tgz');
  try {
    const {expires}=JSON.parse(await readFile(marker,'utf8'));
    if (expires<Date.now()) {
      await rm(marker,{force:true});
      await rm(archive,{force:true});
      return null;
    }
    const data = await readFile(archive);
    await rm(marker);
    await rm(archive,{force:true});
    return data;
  } catch(error) {
    if (error.code==='ENOENT') return null;
    throw error;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  issueOffer(liveDirectory()).then(({pin,host,port,file})=>{
    console.log('Public-key pin: sha256//'+pin);
    console.log('One-time HTTPS download: https://'+host+':'+port+'/pairing');
    console.log('Open the one-time pairing code locally: '+file);
  }).catch(error=>{console.error(error.message);process.exitCode=1;});
}
