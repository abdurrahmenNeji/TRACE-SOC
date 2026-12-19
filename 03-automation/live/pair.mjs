import {execFileSync} from 'node:child_process';
import {X509Certificate, randomBytes} from 'node:crypto';
import {copyFile, mkdir, mkdtemp, readFile, rename, writeFile} from 'node:fs/promises';
import {isIPv4} from 'node:net';
import {networkInterfaces} from 'node:os';
import {dirname, join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const defaultPort = 5690;
export const liveDirectory = () => join(process.env.LOCALAPPDATA,'TRACE-SOC-Example','part3','live');
const publicName = 'receiver.pem';
const privateName = 'receiver-key.pem';

export async function getPairing(directory) {
  return JSON.parse(await readFile(join(directory,'pairing.json'),'utf8'));
}

export async function createPairing({directory, bundle, listenIp, asusIps, port=defaultPort}) {
  if (!isIPv4(listenIp) || !asusIps.length || !asusIps.every(ip=>isIPv4(ip))) {
    throw Error('Use the Windows Wi-Fi IPv4 addresses.');
  }
  const peers = [...new Set(asusIps)].sort();
  await mkdir(directory,{recursive:true});
  let data;
  try {
    data = await getPairing(directory);
  } catch(error) {
    if (error.code !== 'ENOENT') throw error;
  }
  const sameAddresses = data && data.listenIp === listenIp && data.port === port &&
    JSON.stringify(data.asusIps) === JSON.stringify(peers);
  const existingCert = sameAddresses && await readFile(join(data.tlsDir,publicName));
  if (!existingCert || Date.parse(new X509Certificate(existingCert).validTo) <= Date.now() + 7*86400000) {
    const tlsDir = await mkdtemp(join(directory,'certificate-'));
    const certificate = join(tlsDir,publicName);
    const privateKey = join(tlsDir,privateName);
    const openssl = join(process.env.ProgramFiles ?? 'C:/Program Files','Git','mingw64','bin','openssl.exe');
    execFileSync(openssl,[
      'req','-x509','-newkey','rsa:2048','-nodes','-days','365','-sha256',
      '-subj','/CN=TRACE-SOC alert receiver',
      '-addext','subjectAltName=IP:'+listenIp,
      '-addext','basicConstraints=critical,CA:FALSE',
      '-addext','keyUsage=critical,digitalSignature,keyEncipherment',
      '-addext','extendedKeyUsage=serverAuth',
      '-keyout',privateKey,'-out',certificate
    ],{windowsHide:true,stdio:['ignore','ignore','pipe']});
    data={listenIp,asusIps:peers,port,tlsDir,token:randomBytes(32).toString('hex')};
    const tmp=join(directory,'pairing.tmp');
    await writeFile(tmp,JSON.stringify(data,null,2)+'\n');
    await rename(tmp,join(directory,'pairing.json'));
  }
  await mkdir(bundle,{recursive:true});
  await writeFile(join(bundle,'receiver.json'),JSON.stringify({
    url:'https://'+listenIp+':'+port+'/trace-alert',
    token:data.token,
  },null,2)+'\n');
  await copyFile(join(data.tlsDir,publicName),join(bundle,publicName));
  for(const name of ['custom-trace-soc','install-on-soc01.py']) {
    await copyFile(join(here,'wazuh',name),join(bundle,name));
  }
  return data;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [listenIp,...asusIps] = process.argv.slice(2);
  const addresses = Object.values(networkInterfaces()).flat().map(entry=>entry.address);
  if (!listenIp || !asusIps.length || !addresses.includes(listenIp) || asusIps.includes(listenIp)) {
    console.error('Usage: node live/pair.mjs LENOVO_WIFI_IPV4 ASUS_WIFI_IPV4 [SECOND_ASUS_WIFI_IPV4]');
    console.error('Enter the Lenovo Wi-Fi IPv4 first and the ASUS Wi-Fi addresses next.');
    process.exitCode=1;
  } else {
    const directory = liveDirectory();
    const bundle=join(directory,'TRACE-Wazuh-pairing');
    createPairing({directory,bundle,listenIp,asusIps}).then(()=>{
      console.log('Copy this whole pairing folder to the ASUS, then to soc01:');
      console.log(bundle);
      console.log('Receiver: https://'+listenIp+':'+defaultPort);
    }).catch(error=>{console.error(error.message);process.exitCode=1;});
  }
}
