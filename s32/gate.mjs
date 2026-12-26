import fs from 'node:fs';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {sha,read,digest,need,numeric,keys,freezeParse,canonical,context,dryCheck,contextFields} from './schema.mjs';
import {verifySigned,dryType,terminalType} from './verify.mjs';
const e=process.env, out=e.S32_OUT, f=freezeParse(read(path.join(out,'run-freeze.json')));
const phase=e.S32_PHASE,dry=e.S32_DRY||'',retry=e.S32_RETRY||'',run=e.GITHUB_RUN_ID,freezeSha=e.S32_FREEZE_SHA;
need(['dry','live'].includes(phase)&&numeric(run)&&e.GITHUB_ACTIONS==='true'&&e.RUNNER_OS==='Linux'&&e.RUNNER_ENVIRONMENT==='github-hosted'&&e.GITHUB_EVENT_NAME==='workflow_dispatch'&&e.GITHUB_RUN_ATTEMPT==='1','RUN_CONTEXT');
need(e.S32_VISIBILITY==='public'&&f.owner===e.S32_OWNER&&e.GITHUB_ACTOR===f.owner&&e.GITHUB_TRIGGERING_ACTOR===f.owner&&e.GITHUB_REPOSITORY===f.repository&&e.GITHUB_REPOSITORY_ID===f.repositoryId&&e.GITHUB_SHA===f.commit&&e.S32_REVIEWED_SHA===f.commit&&e.GITHUB_WORKFLOW_SHA===f.commit&&e.GITHUB_REF===f.ref&&e.GITHUB_WORKFLOW_REF===f.repository+'/'+f.workflow+'@'+f.ref&&e.S32_CHALLENGE===f.challenge&&digest(path.join(out,'run-freeze.json'))===freezeSha,'FREEZE_CONTEXT');
for(const [p,h] of [['s32/worker.mjs',f.workerSha],['s32/selector.rs',f.sourceSha],['s32/collect.mjs',f.collectorSha],['s32/gate.mjs',f.gateSha],['s32/schema.mjs',f.schemaSha],['s32/cert-policy.mjs',f.certSha],['s32/verify.mjs',f.verifySha],[f.workflow,f.workflowSha]])need(digest(p)===h,'PUBLIC_FILE '+p);
const title=(p,d='',r='')=>'s32-v2 phase='+p+' challenge='+f.challenge+' dry='+d+' retry='+r;
const match=/^s32-v2 phase=(dry|live) challenge=([a-f0-9]{64}) dry=([1-9][0-9]{0,19})? retry=([1-9][0-9]{0,19})?$/;
need(e.GH_TOKEN,'API_TOKEN');
async function get(p){const r=await fetch('https://api.github.com/repos/'+f.repository+'/actions/'+p,{redirect:'error',signal:AbortSignal.timeout(15000),headers:{authorization:'Bearer '+e.GH_TOKEN,accept:'application/vnd.github+json','x-github-api-version':'2022-11-28'}});need(r.ok,'API_UNAVAILABLE');return r.json()}
function idcheck(r){need(r.event==='workflow_dispatch'&&r.path===f.workflow&&r.actor?.login===f.owner&&r.triggering_actor?.login===f.owner&&r.run_attempt===1&&String(r.repository?.id)===f.repositoryId&&r.head_sha===f.commit,'RUN_IDENTITY')}
let gh='gh', trust=null;
function cli(args){const p=spawnSync(gh,args,{env:{...e,GH_PROMPT_DISABLED:'1',GH_NO_UPDATE_NOTIFIER:'1',GH_NO_EXTENSION_UPDATE_NOTIFIER:'1'},encoding:null,timeout:60000,maxBuffer:8*1024*1024});need(!p.error&&p.status===0&&!p.signal,'GITHUB_ARTIFACT_UNAVAILABLE');return p.stdout}
function archive(id,p){
  if(!trust){trust=path.join(e.RUNNER_TEMP,'s32-trusted-root.jsonl');fs.writeFileSync(trust,cli(['attestation','trusted-root']),{flag:'wx'})}
  const dest=path.join(e.RUNNER_TEMP,'s32-prior-'+id);
  cli(['run','download',id,'--repo',f.repository,'--name','s32-v2-'+p+'-'+id+'-attempt-1','--dir',dest]);
  return dest
}
const current=await get('runs/'+run);idcheck(current);need(String(current.id)===run&&current.display_title===title(phase,dry,retry),'RUN_TITLE');
const h=await get('workflows/s32.yml/runs?per_page=100');
need(h.total_count<=100&&h.workflow_runs.length===h.total_count&&h.workflow_runs.some(r=>String(r.id)===run),'HISTORY_INCOMPLETE');
const older=[];
for(const r of h.workflow_runs.filter(r=>String(r.id)!==run)){
  const m=match.exec(r.display_title??'');
  need(r.status==='completed'&&r.path===f.workflow,'OTHER_RUN_HOLD');
  const j=await get('runs/'+r.id+'/jobs?filter=all&per_page=100');
  need(Number.isSafeInteger(j.total_count)&&j.total_count>=0&&j.total_count<=100&&Array.isArray(j.jobs)&&j.jobs.length===j.total_count,'JOBS_HISTORY_INCOMPLETE');
  const c=j.jobs.flatMap(x=>x.steps??[]).filter(x=>x.name==='Compile real once and observe');
  // Non-consumption requires an explicit skipped compile step, or a known dry with no observed compile.
  const libre=(m?.[1]==='dry'||c.length>0)&&c.every(x=>x.status==='completed'&&x.conclusion==='skipped');
  if(String(r.id)===dry)need(m&&m[1]==='dry'&&libre,'DRY_COMPILED');
  else if(libre)continue;
  else {idcheck(r);need(m&&m[2]===f.challenge,'OTHER_RUN_OR_COMMIT_HOLD');older.push(r)}
}
need(retry==='','RETRY_NOT_USED');
need(older.length===0,'PRIOR_REAL_COMPILE_OR_UNPROVED_HOLD');
let drySha=null;
if(phase==='dry')need(dry==='','DRY_ID_FORBIDDEN');
else {
  need(numeric(dry)&&dry!==run&&h.workflow_runs.some(r=>String(r.id)===dry),'DRY_ID_REQUIRED');
  const d=await get('runs/'+dry);idcheck(d);
  const m=match.exec(d.display_title??'');need(String(d.id)===dry&&d.status==='completed'&&d.conclusion==='success'&&m&&m[1]==='dry'&&m[2]===f.challenge&&!m[3]&&!m[4],'DRY_RUN_NOT_SUCCESS');
  const dest=archive(dry,'dry'),cap=path.join(dest,'dry-capture.json'),sig=path.join(dest,'dry-attestation.json');
  verifySigned(cap,sig,f,dry,dryType,gh,trust,{...e,GH_PROMPT_DISABLED:'1',GH_NO_UPDATE_NOTIFIER:'1'});
  const dc=dryCheck(canonical(read(cap)),f,freezeSha,dry);need(dc.retryOf===null,'DRY_RETRY_BINDING');
  drySha=digest(cap);
}
fs.writeFileSync(path.join(out,'gate.json'),JSON.stringify({schema:'s32-gate/v2',phase,runId:run,freezeSha,dryRunId:dry||null,drySha,retryOf:retry||null})+'\n',{flag:'wx'});
