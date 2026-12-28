const api=globalThis.browser||globalThis.chrome;
const element=id=>document.getElementById(id);
const status=element('status');
const labels=globalThis.FactorSealLabels;
let busy=false,notice='',previousStatus,site,fillKind;
const categories={card:'financialAndPaymentInfo',identity:'personallyIdentifyingInfo'};
const fillLabels={username:'Fill username',password:'Fill password',code:'Fill verification code',card:'Fill card',identity:'Fill identity',login:'Fill login'};
const key='M14 14a6 6 0 1 0-4-4L2.5 17.5V22H7v-3h3v-3h2ZM17 7h.01';
const person='M16 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0Z M4 21v-2a5 5 0 0 1 5-5h6a5 5 0 0 1 5 5v2';
const icons={
  login:key,password:key,username:person,identity:person,
  code:'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0Z M12 6v6l4 2',
  card:'M2 5h20v14H2z M2 10h20 M6 15h4',
  auto:'M3 4h18v16H3z M3 9h18 M7 14h6'
};
// Preserve keyboard focus across status polls. Each row requests exactly
// the kind it names, even if the form changes while this menu is open.
const alternatives=new Map();
function renderActions(state,pending) {
  const kinds=state.paused?undefined:state.kinds;
  const current=[...new Set(kinds?.filter(kind=>Object.hasOwn(fillLabels,kind)))];
  // A manual request can be the first time we learn what a site needs.
  const requested={allow_card:'card',allow_identity:'identity'}[state.status];
  if(!kinds && requested && state.missing?.includes(categories[requested]))current.push(requested);
  const multiple=current.length>1;
  fillKind=current[0]||'auto';
  const setAction=(button,label,kind)=>{
    button.value=state.missing?.includes(categories[kind])?kind:'';
    label.textContent=button.value?element(kind).textContent:
      fillLabels[kind]||(state.paused?'Fill manually':'Fill this page');
  };
  setAction(element('fill'),element('fill-label'),fillKind);
  element('fill-icon').setAttribute('d',icons[fillKind]);
  element('shortcut').textContent=element('fill').value?'':state.shortcut||'';
  element('fill').hidden=!site||pending||multiple||(!!kinds&&!current.length);
  element('alternatives').hidden=!site||pending||!multiple;
  if(multiple)for(const kind of current){
    if(alternatives.has(kind))continue;
    const button=document.createElement('button');
    const icon=element('fill-icon').parentElement.cloneNode(true);
    icon.firstElementChild.removeAttribute('id');
    icon.firstElementChild.setAttribute('d',icons[kind]);
    button.append(icon,document.createElement('span'));
    button.onclick=()=>act(button,'fill',kind);
    alternatives.set(kind,button);
    element('alternatives').append(button);
  }
  for(const [kind,button] of alternatives){
    button.hidden=!multiple||!current.includes(kind);
    button.disabled=busy||pending;
    setAction(button,button.children[1],kind);
  }
  for(const id of Object.keys(categories)){
    element(id).hidden=current.includes(id)||!state.missing?.includes(categories[id]);
    element(id).disabled=pending||busy;
  }
  element('generate').hidden=!site||pending||state.paused||!kinds?.includes('generate');
  element('save-page').hidden=!site||pending||state.paused||!state.canSave;
  element('manual-save').hidden=!site||pending||!!kinds;
  element('empty').hidden=!site||pending||kinds?.length!==0||state.canSave||state.detected;
}
function render(state) {
  site=state.site;
  const paired=state.paired===true;
  const pending=Boolean(state.pending);
  const unavailable=['desktop_missing','desktop_unavailable','native_disconnected','native_timeout'].includes(state.status)&&!pending;
  const platform={win:'Windows',mac:'macOS',linux:'Linux'}[state.platform];
  element('install').hidden=pending||state.status!=='desktop_missing';
  element('install').textContent=platform?`Get FactorSeal for ${platform}`:'Get FactorSeal Desktop';
  element('onboarding').hidden=paired;
  element('controls').hidden=!paired;
  element('profile').hidden=!paired;
  element('heading').textContent=pending?(state.status==='connecting'?'Connecting to Desktop…':'Continue in Desktop'):'Connect to Desktop';
  element('intro').hidden=pending||unavailable;
  element('pair').textContent=unavailable?'Try again':'Pair with Desktop';
  element('pair').hidden=pending;
  element('cancel').hidden=!pending;
  element('site').textContent=site||'Open an HTTPS page to fill';
  renderActions(state,pending);
  element('detection').hidden=!paired||!site||pending||state.detection;
  element('pause').hidden=!paired||!state.detection||pending;
  element('pause').setAttribute('aria-checked',String(!state.paused));
  element('open').disabled=!paired||!!state.demo||busy||pending;
  element('open').title=paired&&!state.demo?'Open FactorSeal Desktop':'FactorSeal';
  for(const id of ['fill','generate','save-page','manual-save','pause','enable'])element(id).disabled=pending||busy||!site;
  element('revoke').disabled=pending||busy;
  element('pairing-key').hidden=paired||unavailable||!state.profile;
  const key=state.profile?`Profile key: ${state.profile}…`:'';
  element('profile-key').textContent=key;
  element('pairing-key').textContent=key;
  if(state.status!==previousStatus){notice='';previousStatus=state.status;}
  const inHeading=!paired && pending && ['connecting','awaiting_approval'].includes(state.status);
  const needsPermission=['allow_card','allow_identity'].includes(state.status);
  status.textContent=notice||(inHeading||needsPermission?'':labels[state.status]??state.status??'');
}
async function refresh() {try{render(await api.runtime.sendMessage({type:'status'}));}catch{status.textContent='Extension unavailable. Reload it and try again.';}}
async function act(button,type,kind){
  if(busy)return;busy=true;button.disabled=true;
  try {
    const permission=button.value||button.id;
    if(Object.hasOwn(categories,permission)){
      // Consent grants a capability. It never fills without a separate click.
      const allowed=await api.permissions.request({data_collection:[categories[permission]]});
      notice=allowed?'':'Permission declined.';
    }else if(button.id==='enable'){
      // The browser requires the permission prompt to start from the click.
      const allowed=await api.permissions.request({origins:[globalThis.FactorSealCore.sitePattern(site)]});
      notice=allowed?'Detection enabled. Reload the login page.':'Site access declined.';
    } else {
      const result=await api.runtime.sendMessage(kind?{type,kind}:{type});
      notice=type==='save-page'&&!result?.offered?result?.status||'':'';
      // The page checks itself, or offers its login, once it has focus again,
      // which the open popup keeps.
      if(result?.opened||(['fill','generate'].includes(type)&&result?.found)||(type==='save-page'&&result?.offered))globalThis.close();
    }
  } catch {notice='Request unavailable. Open Desktop and try again.';}
  finally {busy=false;button.disabled=false;await refresh();}
}
for(const button of document.querySelectorAll('button')){
  button.onclick=()=>act(button,button.id==='manual-save'?'save-page':button.id,button.id==='fill'?fillKind:undefined);
}
async function watch(){await refresh();setTimeout(watch,500);}
void watch();
