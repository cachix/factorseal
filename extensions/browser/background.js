/* Shared coordinator for Firefox and Chromium. */
if (typeof importScripts === 'function') importScripts('core.js');
const api = globalThis.browser || globalThis.chrome;
const core = globalThis.FactorSealCore;
const chromium = ['chrome','chromium','edge'].includes(core.browserKind(globalThis.navigator,typeof api.runtime.getBrowserInfo==='function'));
let port, waiting, session, sequence=0, active, keyPromise;
let status='Disconnected';
// The tab and site a request's status is about; the popup shows it only there.
let statusScope=null;
let queue=Promise.resolve();
let registration=Promise.resolve();
let recovery, nextRecovery=0;
const pendingSaves=new Map();
const pages=[api.runtime.getURL('field.html'),api.runtime.getURL('notice.html')];
const connectionFailures=new Set(['desktop_missing','desktop_unavailable','native_disconnected','native_timeout']);
const sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms));
const serialized=fn=>{ const result=queue.then(fn); queue=result.catch(()=>{}); return result; };
// Closing the port ourselves does not fire its onDisconnect, so forget it and
// its session here; the next request then connects again.
function disconnect() {const closed=port;port=null;session=null;closed?.disconnect();}
function rpc(request) {
  return new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>{waiting=null;disconnect();reject(new Error('native_timeout'));},10000);
    waiting={resolve:value=>{clearTimeout(timer);resolve(core.validateResponse(value));},reject:error=>{clearTimeout(timer);reject(error);}};
    // The host can be gone (Desktop restarted) before onDisconnect fires; the
    // browser then throws here. Handle it as that disconnect, so recovery
    // reconnects instead of leaving the raw error as the status.
    try { port.postMessage(request); }
    catch { waiting=null;session=null;port=null;active=null;status='Disconnected';clearTimeout(timer);reject(new Error('native_disconnected')); }
  });
}
async function keys() {
  if (!keyPromise) keyPromise=(async()=>{
    if (api.storage.local.setAccessLevel) await api.storage.local.setAccessLevel({accessLevel:'TRUSTED_CONTEXTS'});
    const saved=(await api.storage.local.get('pairing')).pairing;
    if (saved) return {key:await crypto.subtle.importKey('jwk',saved.private,{name:'Ed25519'},false,['sign']),public:saved.public};
    const pair=await crypto.subtle.generateKey({name:'Ed25519'},true,['sign','verify']);
    const publicKey=core.hex(await crypto.subtle.exportKey('raw',pair.publicKey));
    await api.storage.local.set({pairing:{private:await crypto.subtle.exportKey('jwk',pair.privateKey),public:publicKey}});
    return {key:pair.privateKey,public:publicKey};
  })().catch(error=>{keyPromise=null;throw error;});
  return keyPromise;
}
async function connect() {
  if (port && session) return;
  const previous=port;port=null;previous?.disconnect();
  const connected=api.runtime.connectNative('dev.factorseal.browser');port=connected;
  connected.onMessage.addListener(value=>{if(port!==connected)return;const w=waiting;waiting=null;try{w?.resolve(value);}catch(e){w?.reject(e);}});
  connected.onDisconnect.addListener(()=>{
    const error=api.runtime.lastError?.message||'';
    if(port!==connected)return;
    const reason=/specified native messaging host not found|no such native application/i.test(error)?'desktop_missing':'native_disconnected';
    const w=waiting;waiting=null;session=null;port=null;active=null;status='Disconnected';
    w?.reject(new Error(reason));
  });
  const hello=await rpc({type:'hello',version:1});
  if (hello.type!=='hello') throw new Error(hello.reason||'desktop_unavailable');
  session=hello.session;sequence=0;
}
function recoverConnection() {
  if(active || recovery || !connectionFailures.has(status) || Date.now()<nextRecovery)return;
  nextRecovery=Date.now()+3000;
  recovery=serialized(async()=>{
    if(active || !connectionFailures.has(status))return;
    try {
      await connect();
      if(!active)status='idle';
    } catch(error) {
      if(!active)status=String(error.message||'desktop_unavailable');
    }
  }).finally(()=>{recovery=null;});
}
function send(action,idleOnly=false,expectedFlow) {
  return serialized(async()=>{
    if((idleOnly&&active) || (expectedFlow&&active!==expectedFlow))return;
    await connect(); const pair=await keys();
    let browser=core.browserKind(globalThis.navigator,typeof api.runtime.getBrowserInfo==='function');
    if(browser==='firefox' && !(await api.permissions.getAll()).data_collection?.includes('technicalAndInteraction'))browser=undefined;
    const payload=JSON.stringify({version:1,session,sequence:++sequence,action,browser});
    const signature=core.hex(await crypto.subtle.sign('Ed25519',pair.key,new TextEncoder().encode(payload)));
    if((idleOnly&&active) || (expectedFlow&&active!==expectedFlow))return;
    const response=await rpc({type:'signed',message:{key:pair.public,payload,signature}});
    // A native host can outlive Desktop. Reconnect for the next request.
    // The failed exchange may already have reached Desktop, so never replay it.
    if(response.type==='finished' && response.reason==='desktop_unavailable')disconnect();
    return response;
  });
}
async function current(flow) {
  const required=category(flow.fields);
  if(required && (await missingCategories()).includes(required))return false;
  const tab=await api.tabs.get(flow.tab);
  if (tab.incognito || !tab.active || core.origin(tab.url)!==flow.origin) return false;
  if(flow.kind==='passkey'){
    const {paired,paused,detection}=await settings(flow.origin);
    if(!paired || paused || !detection)return false;
    const check=await api.tabs.sendMessage(flow.tab,{type:'passkey-check',id:flow.id},{documentId:flow.document,frameId:0}).catch(()=>null);
    return check?.valid===true;
  }
  const check=await api.tabs.sendMessage(flow.tab,{type:'check',document:flow.document,target:flow.target},{frameId:0});
  return check?.valid===true && check.document===flow.document;
}
async function cancel() {
  if (!active) return;
  active=null;status='cancelled';
  try {await send({type:'cancel'});} catch {}
}
async function run(action,context) {
  const passkey=action.type==='passkey';
  if (active) return passkey?{type:'denied'}:{status:'Another browser request is pending'};
  const flow={...context,kind:action.type,fields:action.fields}; active=flow;
  status='connecting';statusScope=context?{tab:context.tab,origin:context.origin}:null;
  try {
    const dispatch=command=>send(command,false,passkey?flow:undefined);
    let response=await dispatch(action);
    // Desktop forgets a session when it restarts or after ten idle minutes,
    // and refuses it before acting on anything. Connect again and ask once more.
    if(active===flow && response?.type==='finished' && response.reason==='unauthorized'){disconnect();response=await dispatch(action);}
    const deadline=Date.now()+300000;
    while (response && active===flow && Date.now()<deadline) {
      if (response.type==='finished') {
        status=response.reason==='done' && action.type==='save'?'saved':response.reason;
        if(action.type==='save' && flow.review && ['done','already_saved'].includes(response.reason)){
          await tell(flow.tab,{type:'reviewed',document:flow.document,review:flow.review});
        }
        if(response.reason==='done' && action.type==='pair'){
          await api.storage.local.set({paired:true});
          await register().catch(()=>{});
          await refreshTabs();
        }
        if((response.reason==='done' && action.type==='revoke') || ['pair_required','revoked','vault_rejected'].includes(response.reason)){
          await api.storage.local.set({paired:false});
          for(const tab of pendingSaves.keys())clearPendingSave(tab);
          await register().catch(()=>{});
          await refreshTabs();
        }
        if(response.reason==='no_match' && action.type==='fields'){
          status=category(action.fields)?'No item has all the requested fields.':action.fields[0]==='one-time-code'?'No verification code for this site.':'no_match';
        }
        if(response.reason==='no_match' && flow.tab!=null){
          await tell(flow.tab,{type:'notice',noMatch:true,document:flow.document});
        }
        if(response.reason==='unauthorized')disconnect();
        if(passkey && response.reason==='use_native' && await current(flow) && active===flow)return {type:'native'};
        if(passkey && response.reason==='passkey_excluded' && await current(flow) && active===flow)return {type:'excluded'};
        break;
      }
      if (passkey && response.type==='passkey') {
        if(response.credential.type===action.request.ceremony.type && await current(flow) && active===flow){
          status='done';
          return response;
        }
        break;
      }
      if (response.type==='fill' || response.type==='fields') {
        const expected=response.type==='fill' ? action.type==='detect' :
          action.type==='fields' && (response.saved===undefined || !!action.registration) &&
          action.fields.length===response.values.length &&
          response.values.every(([name],i)=>name===action.fields[i]);
        if (expected && flow.confirmed && await current(flow) && active===flow) {
          const payload=response.type==='fill'
            ? {username:core.decode(response.username),password:core.decode(response.password)}
            : {values:response.values.map(([name,bytes])=>[name,core.decode(bytes)])};
          if(response.saved!==undefined)payload.saved=response.saved;
          const result=await tell(flow.tab,{type:response.type,document:flow.document,target:flow.target,...payload});
          if(active===flow)status=result?.filled===true?'Filled':({
            partial:'Check the form. Some fields may already be filled.',
            incompatible:'The value does not fit this field.',
            account_mismatch:'The selected account differs from the username on the page.'
          }[result?.result]||'fill_discarded');
        } else if(active===flow){status='fill_discarded';}
        if(expected && active===flow && response.saved && status!=='Filled'){
          status='Login saved, but the form could not be filled. Check the fields.';
        }
        response=null;break;
      }
      if (response.type==='context') {
        const valid=context && await current(flow);
        if(active!==flow)break;
        if(!valid){await cancel();if(!passkey)status='fill_discarded';break;}
        flow.confirmed=true;
        response=await dispatch({type:'confirm',nonce:response.nonce});
      } else {
        status=passkey?({
          matching:'matching_passkeys', releasing:'releasing_passkey',
        }[response.state]||response.state):response.state;
        await sleep(response.state==='releasing'?80:350);
        if (active!==flow) break;
        response=await dispatch({type:'poll'});
      }
    }
    if (active===flow && Date.now()>=deadline) await cancel();
  } catch (error) {status=error.message==='NotSupportedError'?'This browser does not support Ed25519 pairing':String(error.message||'Request failed');}
  finally {if(active===flow)active=null;}
  return passkey?{type:'denied'}:{status};
}
function detectionEnabled(site,origins) {
  return !!site && (origins.includes('https://*/*') || origins.includes(core.sitePattern(site)));
}
async function settings(site) {
  const {paired,paused}=await api.storage.local.get(['paired','paused']);
  const detection=detectionEnabled(site,(await api.permissions.getAll()).origins||[]);
  return {paired:paired===true,paused:(paused||[]).includes(site),detection};
}
async function tell(tab,message) {
  return api.tabs.sendMessage(tab,message,{frameId:0}).catch(()=>null);
}
async function start(action,context) {
  void run(action,context);
  await tell(context.tab,{type:'notice'});
}
// Firefox consent for payments and contact data is independent of login access.
async function missingCategories(){
  if(typeof api.runtime.getBrowserInfo!=='function')return [];
  const granted=(await api.permissions.getAll()).data_collection||[];
  return ['financialAndPaymentInfo','personallyIdentifyingInfo'].filter(category=>!granted.includes(category));
}
function category(fields) {
  if(!fields?.length || ['one-time-code','username','new-password','current-password'].includes(fields[0]))return null;
  return fields[0].startsWith('cc-')?'financialAndPaymentInfo':'personallyIdentifyingInfo';
}
async function fill(tab,site,document,explicit,{fields=[],target,occupied,kind,registration:username,limits}) {
  const {paired,paused,detection}=await settings(site);
  if(tab.incognito || !tab.active || active || !paired || (!explicit && (paused || !detection)))return false;
  if(occupied){
    status=kind==='generate'?'Clear the new password fields before generating.':
      kind==='card'?'Clear the card fields before filling another card.':'These fields already have values.';
    statusScope={tab:tab.id,origin:site};
    await tell(tab.id,{type:'notice'});
    return false;
  }
  const required=category(fields);
  if(required && (await missingCategories()).includes(required)){
    status=required==='financialAndPaymentInfo'?'allow_card':'allow_identity';
    statusScope={tab:tab.id,origin:site};
    await tell(tab.id,{type:'notice'});
    return false;
  }
  const action=fields.length?{type:'fields',fields}:{type:'detect'};
  if(fields.length===1 && fields[0]==='new-password'){
    if(typeof username==='string' && username)action.registration=username;
    if(limits)action.limits=limits;
  }
  await start({...action,origin:site,document},{tab:tab.id,window:tab.windowId,origin:site,document,target});
  return true;
}
async function requestFill(kind,shortcut=false) {
  const [tab]=await api.tabs.query({active:true,currentWindow:true});
  if(!tab || tab.incognito || active)return {found:false};
  const origin=core.origin(tab.url);
  if(!(await settings(origin)).paired)return {found:false};
  await api.scripting.executeScript({target:{tabId:tab.id},files:['content.js']});
  const result=await tell(tab.id,{type:'find',kind,origin});
  if(!result?.document){
    status=kind==='generate'?'No new password field found.':'No supported fields found on this page.';
    if(result?.ambiguous)status='Select a field on the page, then try again.';
    statusScope={tab:tab.id,origin};
    if(shortcut)await tell(tab.id,{type:'notice'});
    return {status,found:false};
  }
  const live=await api.tabs.get(tab.id);
  if(core.origin(live.url)!==origin)return {found:false};
  return {status:'connecting',found:await fill(live,origin,result.document,true,result)};
}
api.commands?.onCommand.addListener(command=>{
  if(command==='fill')void requestFill('auto',true).catch(()=>{status='Request unavailable';});
});
function related(site,origin) {
  const [host,saved]=[site,origin].map(url=>new URL(url).hostname.replace(/^www\./,''));
  return host===saved || host.endsWith(`.${saved}`) || saved.endsWith(`.${host}`);
}
function clearPendingSave(tab) {
  const save=pendingSaves.get(tab);
  if(save)clearTimeout(save.timer);
  pendingSaves.delete(tab);
}
function pendingSave(tab,site) {
  const save=pendingSaves.get(tab);
  if(save && Date.now()>=save.until)clearPendingSave(tab);
  return save && Date.now()<save.until && related(site,save.origin)?save:null;
}
async function refreshTabs() {
  for(const tab of await api.tabs.query({}).catch(()=>[]))void tell(tab.id,{type:'site-changed'});
}
function register() {
  const update=registration.then(async()=>{
    const {paired}=await api.storage.local.get('paired');
    const {origins=[]}=await api.permissions.getAll();
    const matches=paired===true?origins.filter(origin=>origin.startsWith('https://')).sort():[];
    const scripts=[{id:'factorseal-login',js:['content.js'],runAt:'document_idle'}];
    if(chromium)scripts.push(
      {id:'factorseal-passkey-bridge',js:['core.js','passkey-bridge.js'],runAt:'document_start'},
      {id:'factorseal-passkey-main',js:['passkey-main.js'],runAt:'document_start',world:'MAIN'},
    );
    const ids=scripts.map(script=>script.id);
    const registered=new Map((await api.scripting.getRegisteredContentScripts({ids})).map(script=>[script.id,script]));
    if(!matches.length){
      if(registered.size)await api.scripting.unregisterContentScripts({ids:[...registered.keys()]});
      return;
    }
    const missing=scripts.filter(script=>!registered.has(script.id));
    if(missing.length)await api.scripting.registerContentScripts(missing.map(script=>({...script,matches,allFrames:false})));
    const changed=scripts.filter(script=>{
      const previous=registered.get(script.id);
      return previous && (JSON.stringify([...previous.matches].sort())!==JSON.stringify(matches)
        || JSON.stringify(previous.js)!==JSON.stringify(script.js)
        || previous.runAt!==script.runAt || (previous.world||'ISOLATED')!==(script.world||'ISOLATED'));
    });
    if(changed.length)await api.scripting.updateContentScripts(changed.map(script=>({...script,matches,allFrames:false})));
  });
  registration=update.catch(()=>{});
  return update;
}
function permissionsChanged(){void register().then(refreshTabs).catch(()=>{});}
api.permissions.onAdded.addListener(permissionsChanged);
api.permissions.onRemoved.addListener(({origins:removed,data_collection:categories})=>{
  if(categories?.includes(category(active?.fields)))void cancel();
  if(removed?.length){
    void cancel();
    void api.permissions.getAll().then(({origins=[]})=>{
      for(const [tab,save] of pendingSaves){
        if(!detectionEnabled(save.origin,origins))clearPendingSave(tab);
      }
    }).catch(()=>{});
  }
  permissionsChanged();
});
api.runtime.onInstalled.addListener(()=>{void register().catch(()=>{});});
void register().then(async()=>{
  if((await api.storage.local.get('paired')).paired===true)await send({type:'poll'},true);
}).catch(()=>{});
api.tabs.onRemoved.addListener(tab=>{if(active?.tab===tab)void cancel();clearPendingSave(tab);});
api.tabs.onActivated.addListener(({tabId})=>{if(active?.tab!=null && active.tab!==tabId)void cancel();});
api.windows.onFocusChanged.addListener(windowId=>{if(windowId>=0 && active?.window!=null && active.window!==windowId)void cancel();});
api.tabs.onUpdated.addListener((tab,change)=>{
  if(change.status!=='loading' && !change.url)return;
  if(active?.tab===tab && active.kind!=='save')void cancel();
  if(statusScope?.tab===tab && !active){statusScope=null;status='idle';}
});
function saveValues(message) {
  const {username,password}=message||{};
  if(typeof username!=='string' || typeof password!=='string' || !username || !password)return null;
  const encoder=new TextEncoder();
  const bytes=encoder.encode(password);
  if(encoder.encode(username).length>512 || bytes.length>4096)return null;
  return {username,password:btoa(String.fromCharCode(...bytes))};
}
async function passkeyMessage(message,sender) {
  const tabId=sender.tab?.id;
  const document=sender.documentId;
  if(!chromium || sender.id!==api.runtime.id || sender.frameId!==0 || sender.documentLifecycle!=='active'
      || !Number.isInteger(tabId) || typeof document!=='string' || !document || document.length>128
      || typeof message.id!=='string' || !/^[a-f0-9-]{36}$/.test(message.id))return {type:'denied'};
  if(message.type==='passkey-cancel'){
    if(active?.kind==='passkey' && active.tab===tabId && active.document===document && active.id===message.id)await cancel();
    return {type:'denied'};
  }
  const origin=core.origin(sender.url);
  if(sender.origin!==origin || !core.passkeyRequest(message.request,origin))return {type:'denied'};
  const tab=await api.tabs.get(tabId);
  const context={kind:'passkey',tab:tabId,window:tab.windowId,origin,document,id:message.id};
  if(!tab.active || tab.incognito || !(await api.windows.get(tab.windowId)).focused)return {type:'native'};
  const site=await settings(origin);
  if(!site.paired || site.paused || !site.detection)return {type:'native'};
  if(!await current(context))return {type:'denied'};
  return run({type:'passkey',origin,document,request:message.request},context);
}
api.runtime.onMessage.addListener((message,sender,reply)=>{
  (async()=>{
    if(message?.type==='passkey-request' || message?.type==='passkey-cancel')return passkeyMessage(message,sender);
    const popupUrl=api.runtime.getURL('popup.html');
    // The browser supplies a tab for our own popup opened as a page too.
    // Only that extension's top-level page may use the popup controls.
    const popupTab=sender.id===api.runtime.id && sender.frameId===0 && sender.tab?.url===popupUrl;
    if (sender.url===popupUrl && (!sender.tab || popupTab)) {
      if (message.type==='status') {
        recoverConnection();
        const [tab]=await api.tabs.query?.({active:true,currentWindow:true})||[];
        let site;try{if(!tab?.incognito)site=core.origin(tab?.url);}catch{}
        const {paired,detection,paused}=await settings(site);
        const page=paired && detection && !paused && !active
          ? await tell(tab.id,{type:'inspect',origin:site}):null;
        const shortcut=(await api.commands?.getAll?.())?.find(c=>c.name==='fill')?.shortcut;
        const missing=await missingCategories();
        // Another page's result ("Request denied.") would read as this page's.
        const elsewhere=!active && statusScope && (statusScope.tab!==tab?.id || statusScope.origin!==site) && !connectionFailures.has(status);
        return {status:elsewhere?'idle':status,paired,platform:(await api.runtime.getPlatformInfo?.())?.os,pending:active?.kind||null,profile:(await keys()).public.slice(0,16),
          detection,site,paused,shortcut,missing,kinds:page?.kinds,canSave:page?.canSave,detected:page?.detected};
      }
      if (message.type==='pair') {void run({type:'pair'});return {status:'Approve pairing in Desktop'};}
      if (message.type==='revoke') {void run({type:'revoke'});return {status:'Approve disconnection in Desktop'};}
      if (message.type==='cancel') {await cancel();return {status:'Cancelled'};}
      if(message.type==='save-page'){
        const [tab]=await api.tabs.query({active:true,currentWindow:true});
        const origin=core.origin(tab?.url);
        const {paired}=await settings(origin);
        if(tab.incognito || !paired)return {offered:false};
        await api.scripting.executeScript({target:{tabId:tab.id},files:['content.js']});
        const result=await tell(tab.id,{type:'save-current',origin});
        const values=saveValues(result);
        if(!values || typeof result.document!=='string' || !result.document || result.document.length>128){
          return {status:'Enter a username and password on the page first.',offered:false};
        }
        const live=await api.tabs.get(tab.id);
        if(live.incognito || !live.active || core.origin(live.url)!==origin)return {offered:false};
        if(active){
          if(active.kind!=='detect' || active.tab!==tab.id || active.document!==result.document)return {offered:false};
          await cancel();
        }
        await start({type:'save',origin,document:result.document,...values},{tab:tab.id,window:tab.windowId,origin,document:result.document,review:result.review});
        return {status,offered:true};
      }
      if(message.type==='fill'){
        if(message.kind && !['login','password','username','card','identity','code','auto'].includes(message.kind))throw new Error('unknown_kind');
        return requestFill(message.kind);
      }
      if(message.type==='generate')return requestFill('generate');
      if(message.type==='open'){
        if(active || !(await settings()).paired)return {opened:false};
        const result=await run({type:'open_desktop'});
        return {opened:result.status==='done'};
      }
      if (message.type==='pause') {
        const [tab]=await api.tabs.query({active:true,currentWindow:true});
        if(tab.incognito)return {accepted:false};
        const site=core.origin(tab.url);const paused=(await api.storage.local.get('paused')).paused||[];
        await api.storage.local.set({paused:paused.includes(site)?paused.filter(x=>x!==site):[...paused,site]});
        clearPendingSave(tab.id);
        for(const [id,save] of pendingSaves){
          if(save.origin===site)clearPendingSave(id);
        }
        await cancel();await refreshTabs();return {status:'Site pause toggled'};
      }
      throw new Error('unknown_action');
    }
    if (sender.id===api.runtime.id && sender.tab && pages.includes(sender.url?.split(/[?#]/)[0]) && typeof message.document==='string' && typeof message.frame==='string') {
      const tab=await api.tabs.get(sender.tab.id);
      if(tab.incognito)return {accepted:false};
      const site=core.origin(tab.url);
      const pressed={'fill-field':'field','notice-save':'notice','notice-open':'notice'}[message.type];
      if(pressed && active)return {accepted:false};
      const match=await tell(tab.id,{type:pressed?'pressed':'owns',document:message.document,page:pressed,frame:message.frame});
      if(!match?.valid)return {accepted:false};
      if(message.type==='fill-field')return {accepted:await fill(tab,site,message.document,false,match)};
      if(message.type==='notice-open'){
        if(message.frame!=='no-match' || !tab.active || !(await settings(site)).paired)return {accepted:false};
        const result=await run({type:'open_desktop'});
        return {accepted:result.status==='done'};
      }
      if(message.type==='notice-status'){
        const same=statusScope?.tab===tab.id && statusScope?.origin===site;
        return {status:same?status:'idle',active:same && active?.tab===tab.id,focused:match.focused};
      }
      if(message.type==='notice-pending'){
        const {paired,paused,detection}=await settings(site);
        return {pending:paired && detection && !paused && !!pendingSave(tab.id,site)};
      }
      if(message.type==='notice-close'){
        if(message.frame==='save')clearPendingSave(tab.id);
        await tell(tab.id,{type:'close-notice',frame:message.frame});
        return {accepted:true};
      }
      if(message.type==='notice-save'){
        const {paired,paused,detection}=await settings(site);
        if(message.frame!=='save')return {accepted:false};
        const save=pendingSave(tab.id,site);
        if(!save || active || !paired || paused || !detection)return {accepted:false};
        clearPendingSave(tab.id);
        await start({type:'save',origin:save.origin,document:message.document,username:save.username,password:save.password},{tab:tab.id,window:tab.windowId,origin:site,document:message.document});
        return {accepted:true};
      }
      throw new Error('unknown_action');
    }
    if (sender.id!==api.runtime.id || sender.frameId!==0 || !sender.tab || !['field','pending','invalidated','save'].includes(message.type) || typeof message.document!=='string' || message.document.length>128) throw new Error('invalid_sender');
    if (message.type==='invalidated') {
      if(active?.kind!=='save' && active?.tab===sender.tab.id && active.document===message.document)await cancel();
      return {accepted:true};
    }
    const tab=await api.tabs.get(sender.tab.id);
    if(tab.incognito)return {accepted:false};
    const site=core.origin(sender.url);if(core.origin(tab.url)!==site)return {accepted:false};
    const {paired,paused,detection}=await settings(site);
    const automatic=paired && detection && !paused;
    if(message.type==='field')return {show:automatic};
    if(message.type==='pending')return {save:automatic && !!pendingSave(tab.id,site)};
    if(!automatic || !tab.active)return {accepted:false};
    const win=await api.windows.get(tab.windowId);
    const values=saveValues(message);
    if(!win.focused || !values)return {accepted:false};
    clearPendingSave(tab.id);
    // Navigation can leave no content script to poll for expiration.
    const timer=setTimeout(()=>clearPendingSave(tab.id),120000);
    pendingSaves.set(tab.id,{origin:site,...values,until:Date.now()+120000,timer});
    return {accepted:true,ask:true};
  })().then(reply,()=>reply({status:'Request unavailable',accepted:false}));
  return true;
});
