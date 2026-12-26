import fs from 'node:fs';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {freezeParse,keys,counts,identity,toolsCheck,context,canonical,same,contextFields,numeric} from './schema.mjs';
const sha=b=>createHash('sha256').update(b).digest('hex');
const need=(b,m)=>{if(!b)throw Error(m)};
const hex=x=>/^[a-f0-9]{64}$/.test(x);
const read=p=>fs.readFileSync(p);
const digest=p=>sha(read(p));
const blob=b=>({bytes:b.length,sha256:sha(b),base64:b.toString('base64')});
const put=(p,b)=>fs.writeFileSync(p,b,{flag:'wx'});
const utc=()=>new Date().toISOString();
const env=process.env, dst=path.resolve(env.S32_OUT), op=process.argv[2], phase=env.S32_PHASE;
const file=n=>path.join(dst,n);
const stamp=(n,o)=>put(file(n),Buffer.from(JSON.stringify(o)+'\n'));
const freeze=freezeParse(read(file('run-freeze.json')));
const base={challenge:env.S32_CHALLENGE,repository:env.GITHUB_REPOSITORY,repositoryId:env.GITHUB_REPOSITORY_ID,commit:env.GITHUB_SHA,ref:env.GITHUB_REF,workflow:'.github/workflows/s32.yml',runId:env.GITHUB_RUN_ID,attempt:Number(env.GITHUB_RUN_ATTEMPT),freezeSha:digest(file('run-freeze.json')),phase,event:env.GITHUB_EVENT_NAME,runner:env.RUNNER_ENVIRONMENT,actor:env.GITHUB_ACTOR,retryOf:env.S32_RETRY||null};
need(base.freezeSha===env.S32_FREEZE_SHA&&env.GITHUB_ACTIONS==='true'&&env.RUNNER_OS==='Linux'&&env.S32_REVIEWED_SHA===freeze.commit&&env.S32_VISIBILITY==='public'&&env.GITHUB_TRIGGERING_ACTOR===freeze.owner,'RUN_CONTEXT');
context(base,freeze,base.freezeSha,phase,base.runId);
need(['dry','live'].includes(phase)&&['preflight','dry','live','terminal'].includes(op),'OP');
if(op==='terminal'){
 const n=fs.readdirSync(dst).filter(x=>/^execution-\d-start\.json$/.test(x)).length;
 stamp('terminal.json',{schema:'s32-terminal/v2',...base,status:env.S32_JOB_STATUS||'unknown',compileStarted:fs.existsSync(file('compile-start.json')),executionStarts:n,dryComplete:fs.existsSync(file('dry-capture.json')),liveComplete:fs.existsSync(file('capture.json'))});
 process.exit(0);
}
const gate=canonical(read(file('gate.json')));keys(gate,'schema phase runId freezeSha dryRunId drySha retryOf','GATE');
need(gate.schema==='s32-gate/v2'&&gate.phase===phase&&gate.runId===base.runId&&gate.freezeSha===base.freezeSha&&gate.retryOf===base.retryOf&&(phase==='dry'?gate.dryRunId===null&&gate.drySha===null:gate.dryRunId===env.S32_DRY&&numeric(gate.dryRunId)&&hex(gate.drySha)),'GATE_BINDING');
const cmd=(p,args)=>{const r=spawnSync(p,args,{timeout:5000,encoding:'utf8',maxBuffer:524288});need(!r.error&&r.status===0&&!r.signal,'TOOL_QUERY');return r.stdout.trim()};
const node=process.execPath,rust=cmd('rustup',['which','--toolchain','1.89.0','rustc']),rv=cmd(rust,['-vV']),libc=path.join(cmd(rust,['--print','target-libdir','--target','wasm32-wasip1']),'self-contained','libc.a'),lld=path.join(cmd(rust,['--print','sysroot']),'lib','rustlib','x86_64-unknown-linux-gnu','bin','rust-lld');
const tool={nodeVersion:process.version,nodeSha:digest(node),rustVersion:rv,rustCommit:freeze.rustCommit,rustSha:digest(rust),libcSha:digest(libc),lldSha:digest(lld),rustPath:rust,libcPath:libc,lldPath:lld};
toolsCheck(tool,freeze);
for(const [p,h] of [['s32/worker.mjs',freeze.workerSha],['s32/selector.rs',freeze.sourceSha],['s32/collect.mjs',freeze.collectorSha],['s32/gate.mjs',freeze.gateSha],['s32/schema.mjs',freeze.schemaSha],['s32/cert-policy.mjs',freeze.certSha],['s32/verify.mjs',freeze.verifySha],[freeze.workflow,freeze.workflowSha]])need(hex(h)&&digest(p)===h,'FREEZE_MISMATCH '+p);
const who={pid:process.pid,ppid:process.ppid,uid:process.getuid(),euid:process.geteuid(),gid:process.getgid(),egid:process.getegid(),groups:process.getgroups(),linuxStatus:read('/proc/self/status').toString().split('\n').filter(x=>/^(Uid|Gid|Groups|Cap(Inh|Prm|Eff|Bnd|Amb)|NoNewPrivs):/.test(x)).join('\n')};
identity(who);
if(op==='preflight'){stamp('preflight.json',{schema:'s32-preflight/v2',...base,tools:tool,who,gateSha:digest(file('gate.json'))});process.exit(0)}
const pre=canonical(read(file('preflight.json')));keys(pre,'schema '+contextFields+' tools who gateSha','PREFLIGHT');
context(pre,freeze,base.freezeSha,phase,base.runId);need(pre.schema==='s32-preflight/v2'&&pre.gateSha===digest(file('gate.json'))&&pre.retryOf===base.retryOf,'PREFLIGHT_BINDING');same(pre.tools,tool,'TOOL_CHANGED');
need(op===phase,'PHASE_MISMATCH');
const src=file('selector.rs'),wasm=file('selector.wasm');put(src,read('s32/selector.rs'));fs.chmodSync(src,0o444);
const common=[src,'--crate-name','report_selector','--crate-type=cdylib','--edition=2021','--error-format=json','--target','wasm32-wasip1','-C','panic=abort','-C','opt-level=1','-C','strip=symbols','-C','link-arg='+libc,'-C','link-arg=--max-memory=8388608','-C','link-arg=-zstack-size=524288'];
function recordRaw(name,r,start,end){stamp(name,{start,end,pid:r.pid??null,status:r.status??null,signal:r.signal??null,error:r.error?.message??null,stdout:r.stdout?blob(r.stdout):null,stderr:r.stderr?blob(r.stderr):null,trace:r.output?.[3]?blob(r.output[3]):null})}
if(phase==='dry'){
 const mp=file('selector.rmeta'),args=[...common.map(x=>x==='--crate-type=cdylib'?'--crate-type=lib':x),'--emit=metadata','-o',mp],start=utc();
 stamp('metadata-start.json',{start,args});
 const q=spawnSync(rust,args,{cwd:dst,timeout:20000,maxBuffer:524288,encoding:null});const end=utc();recordRaw('metadata-raw.json',q,start,end);
 need(!q.error&&q.status===0&&!q.signal&&digest(src)===freeze.sourceSha,'METADATA_INCOMPLETE');
 const mb=read(mp);need(mb.length>0&&mb.length<=524288&&mb.subarray(0,4).toString('hex')!=='0061736d'&&!fs.readdirSync(dst).some(x=>x.endsWith('.wasm')),'NO_WASM');
 stamp('dry-capture.json',{schema:'s32-public-dry/v2',...base,tools:tool,who,metadata:{start,end,status:q.status,signal:q.signal,source:blob(read(src)),metadata:blob(mb),stdout:blob(q.stdout),stderr:blob(q.stderr),args},counts:counts('dry')});
 process.exit(0);
}
const args=[...common,'-C','linker='+lld,'-o',wasm];
const buildStarted=utc();
stamp('compile-start.json',{start:buildStarted,args});
const p=spawnSync(rust,args,{cwd:dst,timeout:20000,maxBuffer:524288,encoding:null});
const buildEnded=utc();recordRaw('compile-raw.json',p,buildStarted,buildEnded);need(!p.error&&p.status===0&&!p.signal,'COMPILE_INCOMPLETE');need(digest(src)===freeze.sourceSha,'SOURCE_CHANGED');
const wb=read(wasm);need(wb.length>8&&wb.length<=524288,'WASM_SIZE');fs.chmodSync(wasm,0o444);
const build={start:buildStarted,end:buildEnded,source:blob(read(src)),wasm:blob(wb),args,compilerSha:freeze.rustSha,libcSha:freeze.libcSha,nodeSha:freeze.nodeSha,lldSha:freeze.lldSha,version:rv,status:p.status,signal:p.signal,stdout:blob(p.stdout),stderr:blob(p.stderr)};
const cases=[['T01','010002003032'],['T02','010002003033'],['D01','01000000']];
const events=[];
for(let n=0;n<3;n++){
 const [id,raw]=cases[n],stdin=Buffer.from(raw,'hex');
 need(digest(wasm)===build.wasm.sha256,'WASM_CHANGED');
 const start=utc();
 stamp('execution-'+n+'-start.json',{id,ordinal:n,start,stdin:blob(stdin),wasmSha:digest(wasm)});
 const q=spawnSync(node,['--max-old-space-size=48',path.resolve('s32/worker.mjs'),wasm,build.wasm.sha256],{input:stdin,stdio:['pipe','pipe','pipe','pipe'],timeout:2000,maxBuffer:524288,encoding:null});
 const end=utc();recordRaw('execution-'+n+'-raw.json',q,start,end);need(!q.error&&!q.signal&&q.pid>0&&[0,42].includes(q.status),'INCOMPLETE_WORKER');
 need(q.stdout.length<=524288&&q.stderr.length<=524288&&q.output[3].length<=524288,'TRUNCATED');
 const meta=q.output[3].toString('utf8').trimEnd().split('\n').map(JSON.parse);need(meta.length===2&&meta[0].type==='start'&&meta[1].type==='return','META_INCOMPLETE');
 need(meta[0].identity.pid===q.pid&&meta[0].identity.ppid===process.pid&&meta[1].pid===q.pid&&meta[1].ppid===process.pid&&meta[0].stdinSha===sha(stdin)&&meta[0].wasmSha===build.wasm.sha256,'WORKER_BINDING');
 let projection;
 if(q.status===42){need(meta[1].code===4294967295&&q.stdout.length===0&&q.stderr.toString()==='ABI_INVALID_AFTER_RUN_REPORT','NOT_ABI');projection={id,critical:true,indices:[]}}
 else {need(q.stderr.length===0,'STDERR');projection={id,critical:false,indices:JSON.parse(q.stdout.toString())};need(JSON.stringify(projection.indices)===JSON.stringify(meta[1].code===65536?[0]:meta[1].code===0?[]:null),'ABI_PROJECTION')}
 events.push({id,ordinal:n,start,end,pid:q.pid,ppid:process.pid,stdin:blob(stdin),stdout:blob(q.stdout),stderr:blob(q.stderr),trace:blob(q.output[3]),status:q.status,signal:q.signal,wasmSha:digest(wasm),projection});
}
need(digest(wasm)===build.wasm.sha256,'WASM_CHANGED_AFTER');
const capture={schema:'s32-public-capture/v2',...base,dryRunId:gate.dryRunId,drySha:gate.drySha,tools:tool,who,build,events,counts:counts('live')};
stamp('capture.json',capture);
