import {spawnSync} from 'node:child_process';
import {validCertificate} from './cert-policy.mjs';
import {read,digest,need,keys,same} from './schema.mjs';
export const dryType='urn:evo:s32:public-dry:v2',liveType='urn:evo:s32:public-observation:v2',terminalType='urn:evo:s32:public-terminal:v2';
export function verifySigned(cap,bundle,f,runId,type,gh,root,env){
  const args=['attestation','verify',cap,'--repo',f.repository,'--signer-workflow',f.repository+'/'+f.workflow,'--source-digest',f.commit,'--signer-digest',f.commit,'--source-ref',f.ref,'--deny-self-hosted-runners','--predicate-type',type,'--bundle',bundle,'--custom-trusted-root',root,'--format','json'];
  const q=spawnSync(gh,args,{encoding:null,timeout:60000,maxBuffer:8*1024*1024,env});
  need(!q.error&&q.status===0&&!q.signal,'SIGNATURE_INVALID_OR_UNAVAILABLE');
  const a=JSON.parse(q.stdout.toString('utf8'));need(Array.isArray(a)&&a.length===1,'SIGNATURE_COUNT');
  const v=a[0].verificationResult;
  need(validCertificate(a[0],{repo:f.repository,repoId:f.repositoryId,sha:f.commit,runId})&&v?.signature?.certificate?.runnerEnvironment==='github-hosted'&&Array.isArray(v.verifiedTimestamps)&&v.verifiedTimestamps.length>0,'CERT_REPO_RUN_ATTEMPT_TRIGGER');
  need(v.statement.predicateType===type&&v.statement.subject.length===1&&v.statement.subject[0].digest?.sha256===digest(cap),'SIGNED_SUBJECT');
  const expected=type===dryType?{kind:'metadata-only',wasmProduced:0,executions:0,scoreCalls:0}:type===liveType?{kind:'public-raw-observation',scoreCalls:0}:{kind:'terminal-or-stop',scoreCalls:0};
  keys(v.statement.predicate,Object.keys(expected).join(' '),'PREDICATE');for(const [k,n] of Object.entries(expected))need(v.statement.predicate[k]===n,'PREDICATE_VALUE');
  return {stdout:q.stdout.toString('base64'),stderr:q.stderr.toString('base64')};
}
