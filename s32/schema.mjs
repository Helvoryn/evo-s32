import fs from 'node:fs';
import {createHash} from 'node:crypto';
export const sha=b=>createHash('sha256').update(b).digest('hex');
export const read=p=>fs.readFileSync(p);
export const digest=p=>sha(read(p));
export const need=(b,m)=>{if(!b)throw Error(m)};
export const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
export const numeric=x=>typeof x==='string'&&/^[1-9][0-9]{0,19}$/.test(x);
export const same=(a,b,m)=>need(JSON.stringify(a)===JSON.stringify(b),m);
export function keys(o,s,label='SCHEMA'){
  need(o!==null&&typeof o==='object'&&!Array.isArray(o),label);
  same(Object.keys(o).sort(),s.split(' ').filter(Boolean).sort(),label+' unexpected/missing fields');
}
export function canonical(b){const s=new TextDecoder('utf-8',{fatal:true}).decode(b),x=JSON.parse(s);need(s===JSON.stringify(x)+'\n','NON_CANONICAL');return x}
export function freezeParse(b){
  const s=new TextDecoder('utf-8',{fatal:true}).decode(b),f=JSON.parse(s);
  need(s===JSON.stringify(f),'FREEZE_CANONICAL_NO_LF');
  keys(f,'repository repositoryId owner commit ref workflow challenge sourceSha workerSha collectorSha gateSha schemaSha certSha verifySha workflowSha nodeSha rustSha libcSha lldSha rustCommit');
  need(/^[\w.-]+\/[\w.-]+$/.test(f.repository)&&f.repository.split('/')[0]===f.owner&&numeric(f.repositoryId)&&/^[a-f0-9]{40}$/.test(f.commit)&&/^refs\/heads\/[A-Za-z0-9._/-]+$/.test(f.ref)&&f.workflow==='.github/workflows/s32.yml'&&hex(f.challenge),'FREEZE_IDENTITY');
  for(const k of ['sourceSha','workerSha','collectorSha','gateSha','schemaSha','certSha','verifySha','workflowSha','nodeSha','rustSha','libcSha','lldSha'])need(hex(f[k]),'FREEZE_SHA '+k);
  need(f.nodeSha==='c43f3f73f6917481d2364daf7b7bf8c4fc4a7643580b4626f13f003131ec8716'&&f.rustSha==='c6ac0142c05a60b0f6c15e1a118bd5ac3bd04924cd6dc0c328f501c5f86e4142'&&f.libcSha==='0471db5bb536cb7817615d94f4c0f4897d63e84d5383f8bbcedc3f964173d529'&&f.lldSha==='d3ee7ed974df995e7eb1725612b3d6b9448ad4ec458ddde6f1b7ea0e493259f1'&&f.rustCommit==='29483883eed69d5fb4db01964cdf2af4d86e9cb2','TOOL_PINS');
  return f;
}
export const counts=(phase)=>({metadataChecks:phase==='dry'?1:0,compilations:phase==='live'?1:0,wasmProduced:phase==='live'?1:0,executions:phase==='live'?3:0,notations:0,modelCalls:0,repetitions:0});
export function context(c,f,freezeSha,phase,runId){
  need(c.challenge===f.challenge&&c.repository===f.repository&&c.repositoryId===f.repositoryId&&c.commit===f.commit&&c.ref===f.ref&&c.workflow===f.workflow&&c.runId===runId&&numeric(runId)&&c.attempt===1&&c.freezeSha===freezeSha&&c.phase===phase&&c.event==='workflow_dispatch'&&c.runner==='github-hosted'&&c.actor===f.owner,'CONTEXT');
  need(c.retryOf===null||numeric(c.retryOf)&&c.retryOf!==runId,'RETRY_ID');
}
export function identity(x){
  keys(x,'pid ppid uid euid gid egid groups linuxStatus','IDENTITY');
  for(const k of ['pid','ppid','uid','euid','gid','egid'])need(Number.isSafeInteger(x[k])&&x[k]>=0,'IDENTITY_NUMBER');
  need(x.pid>0&&x.ppid>0&&x.uid===x.euid&&x.euid!==0&&x.gid===x.egid&&Array.isArray(x.groups)&&x.groups.every(g=>Number.isSafeInteger(g)&&g>=0)&&typeof x.linuxStatus==='string'&&/^CapEff:\s*0+$/m.test(x.linuxStatus),'IDENTITY');
}
export function blob(o,cap=524288){keys(o,'bytes sha256 base64','BLOB');need(typeof o.base64==='string'&&Number.isSafeInteger(o.bytes)&&o.bytes>=0&&o.bytes<=cap&&hex(o.sha256),'BLOB');const b=Buffer.from(o.base64,'base64');need(b.toString('base64')===o.base64&&b.length===o.bytes&&sha(b)===o.sha256,'BLOB_DIGEST');return b}
export function toolsCheck(t,f){
  keys(t,'nodeVersion nodeSha rustVersion rustCommit rustSha libcSha lldSha rustPath libcPath lldPath','TOOLS');
  need(t.nodeVersion==='v22.15.0'&&t.nodeSha===f.nodeSha&&typeof t.rustVersion==='string'&&t.rustVersion.startsWith('rustc 1.89.0 ')&&t.rustVersion.split('\n').includes('commit-hash: '+f.rustCommit)&&t.rustCommit===f.rustCommit&&t.rustSha===f.rustSha&&t.libcSha===f.libcSha&&t.lldSha===f.lldSha,'TOOLS');
  need([t.rustPath,t.libcPath,t.lldPath].every(x=>typeof x==='string'&&x.startsWith('/')&&!x.includes('\n'))&&t.rustPath.endsWith('/bin/rustc')&&t.libcPath.endsWith('/wasm32-wasip1/lib/self-contained/libc.a')&&t.lldPath.endsWith('/x86_64-unknown-linux-gnu/bin/rust-lld'),'TOOL_PATH');
}
export const contextFields='challenge repository repositoryId commit ref workflow runId attempt freezeSha phase event runner actor retryOf';
export function dryCheck(c,f,freezeSha,runId){
  keys(c,'schema '+contextFields+' tools who metadata counts','DRY');
  need(c.schema==='s32-public-dry/v2','DRY_SCHEMA'); context(c,f,freezeSha,'dry',runId);
  toolsCheck(c.tools,f); identity(c.who); same(c.counts,counts('dry'),'DRY_COUNTS');
  const m=c.metadata;keys(m,'start end status signal source metadata stdout stderr args','METADATA');
  need(m.status===0&&m.signal===null&&Number.isFinite(Date.parse(m.start))&&Date.parse(m.end)>=Date.parse(m.start),'METADATA_STATUS');
  need(sha(blob(m.source))===f.sourceSha,'DRY_SOURCE');
  const bytes=blob(m.metadata);need(bytes.length>0&&bytes.subarray(0,4).toString('hex')!=='0061736d','DRY_ARTIFACT_NOT_METADATA');blob(m.stdout);blob(m.stderr);
  need(Array.isArray(m.args)&&m.args.length===23&&typeof m.args[0]==='string'&&m.args[0].endsWith('/s32-capture/selector.rs')&&typeof m.args.at(-1)==='string'&&m.args.at(-1).endsWith('/s32-capture/selector.rmeta'),'DRY_ARGS');
  same(m.args.slice(1,-1),['--crate-name','report_selector','--crate-type=lib','--edition=2021','--error-format=json','--target','wasm32-wasip1','-C','panic=abort','-C','opt-level=1','-C','strip=symbols','-C','link-arg='+c.tools.libcPath,'-C','link-arg=--max-memory=8388608','-C','link-arg=-zstack-size=524288','--emit=metadata','-o'],'DRY_ARGS');
  return c;
}
