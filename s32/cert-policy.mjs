import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {pathToFileURL} from 'node:url';
export function validCertificate(item, {repo,repoId,sha,runId}) {
  const cert=item?.verificationResult?.signature?.certificate;
  if(!cert)return false;
  const uri='https://github.com/'+repo;
  const shaFields=[cert.sourceRepositoryDigest,cert.buildSignerDigest].filter(Boolean);
  const triggerFields=[cert.buildTrigger,cert.githubWorkflowTrigger].filter(Boolean);
  return cert.sourceRepositoryIdentifier===repoId &&
    cert.runInvocationURI===uri+'/actions/runs/'+runId+'/attempts/1' &&
    triggerFields.length>0&&triggerFields.every(x=>x==='workflow_dispatch') &&
    shaFields.length>0&&shaFields.every(x=>x===sha) &&
    (!cert.runnerEnvironment||cert.runnerEnvironment==='github-hosted');
}
if(process.argv[1]&&pathToFileURL(process.argv[1]).href===import.meta.url){
  const [path,repo,repoId,sha,runId]=process.argv.slice(2);
  assert.ok(JSON.parse(readFileSync(path)).some(x=>validCertificate(x,{repo,repoId,sha,runId})),'Wrong signed trigger/repo/run/attempt');
}
