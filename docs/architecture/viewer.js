import {pages,snapshot} from './catalog.mjs'
const repo = 'https://github.com/kthaisociety/identity-service'
const byId = id => pages.find(page=>page.id===id)
const $ = selector => document.querySelector(selector)
const graph = $('#graph'), canvas = $('#canvas')
let scale = 1, revision = 0, ratio
function zoom(value) {
  scale = Math.min(4, Math.max(.25,value))
  graph.style.width = 40 + (canvas.clientWidth-40)*scale + 'px'
}
function fit() {
  zoom(Math.min(1,(canvas.clientHeight-42)*ratio/(canvas.clientWidth-40)))
}
$('#minus').onclick = () => zoom(scale/1.25)
$('#plus').onclick = () => zoom(scale*1.25)
$('#fit').onclick = fit
$('#expand').onclick = () => document.fullscreenElement ? document.exitFullscreen() : $('section').requestFullscreen()
document.onfullscreenchange = () => $('#expand').textContent = document.fullscreenElement ? 'Exit full screen' : 'Full screen'
function resetZoom(){
  fit()
  if(innerWidth<800 || ratio<1.8)zoom(Math.max(scale,Math.min(800,Math.max(650,canvas.clientWidth-40))/(canvas.clientWidth-40)))
}
window.onresize = resetZoom
$('#compare').onclick = () => location.hash = location.hash==='#compare' ? 'map' : 'compare'
function note(title,body) {
  const box = document.createElement('article')
  for(const [tag,text] of [['h2',title],['p',body]]) {
    const el = document.createElement(tag)
    el.textContent = text
    box.append(el)
  }
  return box
}

function link(title,url,cls='chip'){
  const a=document.createElement('a')
  a.textContent=title
  a.className=cls
  a.href=url
  if(url.startsWith('https://')){
    a.target='_blank'
    a.rel='noopener noreferrer'
  }
  return a
}
function label(text,tag='small'){
  const el=document.createElement(tag)
  el.textContent=text
  return el
}
async function markdown(id){
  const res=await fetch('/'+id+'.md')
  if(!res.ok)throw Error('Cannot read '+id+'.md')
  return (await res.text()).trim().replaceAll('\r','')
}
function diagram(raw){
  const match=raw.match(/```mermaid\n([\s\S]+?)\n```/)
  if(!match)throw Error('Expected a Mermaid diagram')
  return match[1]
}
function sections(raw){
  return raw.split('\n## ').slice(1).map(block=>block.trim().split('\n\n'))
}
const historyText=await markdown('history')
const changes=sections(historyText).map(([title,summary,links])=>{
  const [key]=title.split(' — ')
  return {title,summary,key,hash:'#history/'+key.replace(' · ','-').toLowerCase(),
    links:[...links.matchAll(/\[([^\]]+)\]\(([^)]+)\)/g)].map(([,name,url])=>{
      const id=url.endsWith('.md')?url.slice(0,-3):null
      return {name,id,url:id?'#'+id:url}
    })}
})
function menu(open){
  $('aside').classList.toggle('open',open)
  $('#mobile').setAttribute('aria-expanded',String(open))
}
$('#mobile').onclick=()=>menu(!$('aside').classList.contains('open'))
function navigation(){
  const nav=$('nav')
  nav.replaceChildren()
  const query=$('#search').value.toLowerCase().trim()
  const matches=text=>text.toLowerCase().includes(query.replace(/^(it-92 )?item (\d+)/,'it-92 · $2'))
  let group
  pages.forEach(({id,title,group:g},i)=>{
    if(!matches(title+' '+g+' '+id))return
    if(group!==g){
      const heading=label(g,'div')
      heading.className='group'
      nav.append(heading)
      group=g
    }
    const a=link(title,'#'+id,'')
    a.dataset.num=String(i+1).padStart(2,'0')
    if(id===current().id){
      a.className='active'
      a.setAttribute('aria-current','page')
    }
    nav.append(a)
  })
  if(query)for(const c of changes){
    if(matches(c.title+' '+c.summary+' '+c.links.map(l=>l.name).join(' ')))nav.append(link(c.title,c.hash,'result'))
  }
  $('#empty').hidden=!!nav.childElementCount
}
$('#search').oninput=navigation
$('nav').onclick=e=>{
  if(e.target.closest('a')){
    menu(false)
    $('#search').value=''
    navigation()
  }
}
function current(){
  const id=location.hash.slice(1).split('/')[0]
  return byId(id)||pages[0]
}
function historyView(){
  const panel=$('#notes')
  let selected
  for(const c of changes){
    const card=note(c.title,c.summary)
    for(const l of c.links)card.append(link(l.name,l.url))
    card.append(link('Permalink',c.hash))
    if(c.hash===location.hash){
      selected=card
      card.classList.add('selected')
    }
    panel.append(card)
  }
  if(selected)selected.scrollIntoView({block:'center'})
}
function mapView(notes){
  const destinations={
    Browser:['login','binding'], Backend:['exchange','refresh','status','logout'],
    Public:['components','routes','limits','errors'],Internal:['components','routes','exchange','userinfo','status','replay'],
    Google:['login','users'], DB:['data','import','cleanup'], Cache:['status','limits'],
    Onboarding:['proposal']
  }
  const nodes=[...graph.querySelectorAll('.node')]
  for(const node of nodes){
    const key=node.id.split('-')[1]
    if(!notes[key])throw Error('Missing map note for '+key)
    node.setAttribute('role','button')
    node.setAttribute('tabindex','0')
    node.onclick=()=>{
      nodes.forEach(n=>n.setAttribute('aria-pressed',String(n===node)))
      const card=note(node.textContent.trim(),notes[key])
      for(const id of destinations[key]||[])card.append(link(byId(id).title,'#'+id))
      $('#notes').replaceChildren(card)
    }
    node.onkeydown=e=>{if(['Enter',' '].includes(e.key)){e.preventDefault();node.onclick()}}
  }
  nodes.find(n=>n.id.includes('-Internal-')).onclick()
}
async function render(){
  const rev=++revision
  const overview=!location.hash || location.hash==='#overview'
  document.body.classList.toggle('overview',overview)
  $('#guide').hidden=!overview
  if(overview){
    document.title='How Identity works'
    window.scrollTo(0,0)
    return
  }
  const {id,title,files}=current()
  const comparing=location.hash==='#compare'
  const raw=id==='history'?historyText:await markdown(id)
  if(rev!==revision)return
  navigation()
  window.scrollTo(0,0)
  document.title=title+' · Identity'
  $('h1').textContent=raw.split('\n')[0].slice(2)
  $('#description').textContent=raw.split('\n\n')[1]
  $('#source').href=id+'.md'
  $('#version').href=repo+'/tree/'+snapshot
  $('#version').textContent=snapshot.slice(0,7)
  const draft=comparing||id==='proposal'
  $('#badge').textContent=draft?'Proposal · IT-146':id==='history'?'Change log':'Branch view'
  $('#badge').classList.toggle('draft',draft)
  $('section').hidden=id==='history'
  $('#notes').replaceChildren()
  const related=$('#related'),refs=$('#refs')
  related.replaceChildren()
  refs.replaceChildren()
  if(files.length){
    refs.append(label('Inspect'))
    for(const f of files)refs.append(link(f.split('/').pop(),repo+'/blob/'+snapshot+'/'+f))
  }
  const affected=changes.filter(c=>c.links.some(l=>l.id===id))
  if(affected.length)related.append(label('Changes'),...affected.map(c=>link(c.key,c.hash)))
  if(draft)related.append(link('IT-146 discussion','https://linear.app/kthais/issue/IT-146#comment-dc18ba2a-94b9-4f15-928c-f79a7bce5e55'),link(comparing?'Open proposal':'Compare on map',comparing?'#proposal':'#compare'))
  if(id==='history'){
    related.append(link('IT-92 in Linear','https://linear.app/kthais/issue/IT-92'),link('IT-146 proposal','#proposal'))
    return historyView()
  }
  let chart=diagram(raw)
  const notes=Object.fromEntries(sections(raw))
  if(comparing){
    chart+='\n'+diagram(await markdown('impact')).replace('flowchart LR','')
    notes.Onboarding='Proposed caller for account activation and deactivation. Service authentication remains undecided.'
    notes.Internal='Gold outlines show components affected by IT-146. The private API would authorize Onboarding, revoke credentials in PostgreSQL and invalidate cache entries. Public sign-in would enforce account status.'
  }
  const {svg}=await mermaid.render('view'+rev,chart)
  if(rev!==revision)return
  $('#compare').hidden=id!=='map'
  $('#compare').setAttribute('aria-pressed',String(comparing))
  $('#compare').textContent=comparing?'Hide IT-146 changes':'Show IT-146 changes'
  canvas.classList.toggle('tall',id!=='map')
  $('#label').textContent=({map:'Components',data:'Relationships',proposal:'Proposed flow'})[id]||(chart.startsWith('sequence')?'Sequence':'Flow')
  graph.innerHTML=svg
  const vb=graph.querySelector('svg').viewBox.baseVal
  ratio=vb.width/vb.height
  if(id==='map')mapView(notes)
  else $('#notes').replaceChildren(...Object.entries(notes).map(entry=>note(...entry)))
  resetZoom()
  canvas.scrollTo(0,0)
}
mermaid.initialize({startOnLoad:false,theme:'base',htmlLabels:false,themeVariables:{
  fontFamily:'Arial, sans-serif',primaryColor:'#f1f6ff',primaryTextColor:'#163460',primaryBorderColor:'#9db6da',
  lineColor:'#6885aa',edgeLabelBackground:'#fff',actorBkg:'#e6efff',actorTextColor:'#173d80',
  signalColor:'#29476f',secondaryColor:'#e0f6f1',tertiaryColor:'#f5f7fb'
},flowchart:{nodeSpacing:40,rankSpacing:56,curve:'bumpX'}})
function load(){render().catch(err=>{$('section').hidden=false;graph.textContent=err.message;console.error(err)})}
window.onhashchange = load
load()

