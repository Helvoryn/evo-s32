import fs from 'node:fs';
import {createHash} from 'node:crypto';
const sha=b=>createHash('sha256').update(b).digest('hex');
const need=(x,m)=>{if(!x)throw Error(m)};
const report=o=>fs.writeSync(3,JSON.stringify(o)+'\n');
try {
  need(process.argv.length===4,'ARGUMENTS');
  const b=fs.readFileSync(process.argv[2]),input=fs.readFileSync(0);
  need(sha(b)===process.argv[3]&&b.length>8&&b.length<=524288,'WASM_DIGEST_OR_SIZE');
  need(input.length<=16384,'STDIN_SIZE');
  const mod=new WebAssembly.Module(b);
  need(WebAssembly.Module.imports(mod).length===0,'IMPORTS');
  const ex=WebAssembly.Module.exports(mod);
  need(ex.length===3&&[['memory','memory'],['input_ptr','function'],['run_report','function']].every(([name,kind])=>ex.some(x=>x.name===name&&x.kind===kind)),'EXPORTS');
  let p=8,memory=null;
  function u(){let n=0;for(let i=0;i<5&&p<b.length;i++){let x=b[p++];n+=(x&127)*2**(7*i);if(!(x&128))return n}throw Error('LEB')}
  while(p<b.length){let s=b[p++],len=u(),end=p+len;need(end<=b.length,'SECTION');if(s===5){need(memory===null&&u()===1&&u()===1,'MEMORY_TYPE');let min=u(),max=u();need(min<=max&&max<=128&&p===end,'MEMORY_BOUND');memory={min,max}}p=end}
  need(memory!==null,'MEMORY_MISSING');
  const identity={pid:process.pid,ppid:process.ppid,uid:process.getuid(),euid:process.geteuid(),gid:process.getgid(),egid:process.getegid(),groups:process.getgroups(),linuxStatus:fs.readFileSync('/proc/self/status','utf8').split('\n').filter(x=>/^(Uid|Gid|Groups|Cap(Inh|Prm|Eff|Bnd|Amb)|NoNewPrivs):/.test(x)).join('\n')};
  need(identity.euid!==0&&/^CapEff:\s*0+$/m.test(identity.linuxStatus),'PRIVILEGED');
  report({type:'start',identity,wasmSha:sha(b),stdinSha:sha(input),stdinBytes:input.length,utc:new Date().toISOString(),memory});
  const w=new WebAssembly.Instance(mod,{}).exports;
  const ptr=w.input_ptr()>>>0;
  need(ptr+input.length<=w.memory.buffer.byteLength,'INPUT_AREA');
  new Uint8Array(w.memory.buffer,ptr,input.length).set(input);
  const code=w.run_report(input.length)>>>0;
  report({type:'return',pid:process.pid,ppid:process.ppid,code,utc:new Date().toISOString()});
  if(code===0xffffffff){process.stderr.write('ABI_INVALID_AFTER_RUN_REPORT');process.exitCode=42}
  else{need((code>>>16)<=2,'COUNT');const indices=Array.from({length:code>>>16},(_,i)=>(code>>>(8*i))&255);need(indices.length<=1&&indices.every(i=>i===0),'INDEX');process.stdout.write(JSON.stringify(indices))}
} catch(e){process.stderr.write('INFRA:'+String(e.message));process.exitCode=70}
