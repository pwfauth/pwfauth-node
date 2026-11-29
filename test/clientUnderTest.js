// Test-only copy: substitutes a generated public key and loopback origin policy.
// Production-pin security tests import ../src directly and never use this helper.
import {mkdtempSync, cpSync, readFileSync, writeFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {generateKeyPairSync, createHash, sign} from 'node:crypto';
const keys=generateKeyPairSync('rsa',{modulusLength:3072});
const directory=mkdtempSync(join(tmpdir(),'pwfauth-regression-'));
cpSync(new URL('../src/',import.meta.url),join(directory,'src'),{recursive:true});
writeFileSync(join(directory,'package.json'),' {"type":"module"}');
const file=join(directory,'src/serverAuth.js');
let source=readFileSync(file,'utf8').replace(/-----BEGIN PUBLIC KEY-----[\s\S]*?-----END PUBLIC KEY-----/, keys.publicKey.export({type:'spki',format:'pem'}).trim());
source=source.replace("url.replace(/\\/+$/, '') !== 'https://pwfauth.com'", "(url.replace(/\\/+$/, '') !== 'https://pwfauth.com' && !url.startsWith('http://127.0.0.1:'))");
writeFileSync(file,source);
process.on('exit',()=>{ if(!directory.startsWith(join(tmpdir(),'pwfauth-regression-'))) throw Error('Unexpected test directory'); rmSync(directory,{recursive:true,force:true}); });
const sdk=await import(pathToFileURL(join(directory,'src/index.js')));
export const {CryptoEnvelope,PwfClient,PwfError,PwfHttpError,PwfSecurityError,PwfHardwareIdError,PwfRefusedError,PwfResponse,endsSession,PwfErrorCodes,VERSION}=sdk;
// The copy's own hardware-id module, so a test can say what this PC answers (null: the real PC)
export const {_setProbesForTests:setProbes}=await import(pathToFileURL(join(directory,'src/hardwareId.js')));
// As the server signs: PWF-REPLY-V2 when the request asks for it (query string, Authorization, X-App-Secret), else V1
// lie: what a proxy could try instead ('v1' for a V2 request, 'other_app', 'other_key', 'added_query')
export function signReply(req,request,status,body,lie='') {
    const hash=x=>createHash('sha256').update(x??'').digest('hex');
    const q=req.url.indexOf('?');
    const path=q<0?req.url:req.url.slice(0,q), query=q<0?'':req.url.slice(q+1);
    let head=['PWF-REPLY-V1',req.headers['x-pwf-nonce'],req.method,path];
    if(req.headers['x-pwf-reply-version']==='2'&&lie!=='v1'){
        const auth=lie==='other_key'?'Bearer SOMEONE-ELSE':(req.headers.authorization??'');
        const app=lie==='other_app'?'e'.repeat(64):(req.headers['x-app-secret']??'');
        head=['PWF-REPLY-V2',req.headers['x-pwf-nonce'],req.method,path,hash(lie==='added_query'?'x=1':query),hash(auth),hash(app)];
    }
    const material=[...head,hash(request),String(status),hash(body)].join('\n');
    return sign('sha256',Buffer.from(material),keys.privateKey).toString('base64');
}
