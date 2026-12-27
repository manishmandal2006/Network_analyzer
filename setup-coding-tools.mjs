// Run from a trusted project root. Preview by default. --apply installs local tools.
// Optional --mcp registers user-wide services. Set CONTEXT7_API_KEY outside git.
// Run codex mcp login 21st for OAuth. Send only public queries to remote services.
import {execFileSync} from 'node:child_process'
const apply = process.argv.includes('--apply')
function run(cmd) {
  console.log(cmd)
  if (apply) execFileSync(cmd.split(' ')[0],cmd.split(' ').slice(1),{stdio:'inherit',shell:process.platform==='win32'})
}
if(process.argv.includes('--mcp')||process.argv.includes('--mcp-only')){
  const servers=JSON.parse(execFileSync('codex',['mcp','list','--json'],{encoding:'utf8'}))
  for(const [name,url,extra] of [['context7','https://mcp.context7.com/mcp',' --bearer-token-env-var CONTEXT7_API_KEY'],['21st','https://21st.dev/api/mcp','']]){
    if(!servers.some(s=>s.name===name||s.transport?.url===url)) run('codex mcp add '+name+' --url '+url+extra)
  }
}
if(!process.argv.includes('--mcp-only')){
  run('uvx --from graphifyy==0.9.134 graphify extract . --code-only --max-workers 2')
  run('npx --yes skills@1.12.2 add addyosmani/agent-skills -a codex')
}
console.log(apply?'Review changes. Keep graphify-out private.':'Preview only. Add --apply to run.')
