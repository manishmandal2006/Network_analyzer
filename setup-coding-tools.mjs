// Run from project root with Node 18+, npx and uv. Preview by default.
// node setup-coding-tools.mjs --apply
// Restart Claude Code after setup. Set CONTEXT7_API_KEY in the local shell.
// Authenticate 21st via OAuth. Only send public library queries and generic UI prompts.
// Review generated changes before committing. Never commit secrets or graph output.
import fs from 'node:fs'
import { spawnSync } from 'node:child_process'
const apply = process.argv.includes('--apply')
const file = '.mcp.json'
if (fs.lstatSync(file,{throwIfNoEntry:false})?.isSymbolicLink()) throw Error('Refusing symlink')
const old = fs.existsSync(file) ? fs.readFileSync(file,'utf8') : null
const config = old === null ? {} : JSON.parse(old)
const object = x => x && typeof x === 'object' && !Array.isArray(x)
if (!object(config)) throw Error('Invalid config')
if (!('mcpServers' in config)) config.mcpServers={}
if (!object(config.mcpServers)) throw Error('Invalid mcpServers')
let changed=false
for (const [name,entry] of Object.entries({
  context7:{type:'http',url:'https://mcp.context7.com/mcp',headers:{Authorization:'Bearer ${CONTEXT7_API_KEY}'}},
  '21st':{type:'http',url:'https://21st.dev/api/mcp'}
})) {
  if (name in config.mcpServers || Object.values(config.mcpServers).some(v=>v?.url===entry.url)) {
    console.log('Keeping existing server for', name)
    continue
  }
  console.log('New server',name)
  config.mcpServers[name]=entry
  changed=true
}
for(const cmd of ['npx skills add addyosmani/agent-skills -a claude-code','uvx --from graphifyy graphify install --project']){
  console.log(cmd)
  if(apply){
    const result=spawnSync(cmd,{shell:true,stdio:'inherit'})
    if(result.status!==0) throw Error('Setup failed: '+cmd)
  }
}
if(apply && changed){
  const now=fs.existsSync(file)?fs.readFileSync(file,'utf8'):null
  if(old!==now) throw Error('Config changed during setup. Review and rerun.')
  const data=JSON.stringify(config,null,2)+'\n'
  if(old===null) fs.writeFileSync(file,data,{flag:'wx',mode:0o600})
  else {
    fs.writeFileSync(file+'.new',data,{flag:'wx',mode:0o600})
    fs.renameSync(file+'.new',file)
  }
}
console.log(apply?'Review git diff and check claude mcp list':'Preview only. Pass --apply to install.')
