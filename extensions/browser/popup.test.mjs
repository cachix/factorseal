import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import vm from 'node:vm';
const core=await readFile(new URL('./core.js',import.meta.url),'utf8');
const labels=await readFile(new URL('./labels.js',import.meta.url),'utf8');
const source=await readFile(new URL('./popup.js',import.meta.url),'utf8');
function popup(state,{allowed=true,reply}={}){
  const calls=[];let closed=false;
  const nodes=new Map();
  const node=()=>({hidden:false,disabled:false,textContent:'',children:[],
    setAttribute(name,value){this[name]=value;},removeAttribute(name){delete this[name];},
    append(...children){this.children.push(...children);}
  });
  const element=id=>{if(!nodes.has(id))nodes.set(id,{...node(),id});return nodes.get(id);};
  element('fill-icon').parentElement={cloneNode:()=>({firstElementChild:node()})};
  const buttons=['pair','enable','fill','manual-save','save-page','generate','open','card','identity','pause','cancel','revoke'].map(element);
  element('card').textContent='Allow card fills';
  element('identity').textContent='Allow identity fills';
  const context=vm.createContext({URL,document:{createElement:node,getElementById:element,querySelectorAll:()=>buttons},browser:{runtime:{sendMessage:async message=>{calls.push(message.type);return reply?.[message.type]??state;}},permissions:{request:async options=>{calls.push(...(options.origins||options.data_collection));return allowed;}}},setTimeout:()=>{},close:()=>{closed=true;}});
  vm.runInContext(core,context);vm.runInContext(labels,context);vm.runInContext(source,context);context.render(state);
  return {element,render:context.render,calls,get closed(){return closed;}};
}
test('pairing does not request website access',async()=>{
  const {element,calls}=popup({paired:false,status:'idle'});
  calls.length=0;
  await element('pair').onclick();
  assert.deepEqual(calls.slice(0,2),['pair','status']);
});
test('detection requests access only to the current host',async()=>{
  const {element,calls}=popup({paired:true,site:'https://example.com:443',status:'idle'});
  calls.length=0;
  await element('enable').onclick();
  assert.deepEqual(calls.slice(0,2),['https://example.com/*','status']);
});
test('unpaired popup offers pairing without login or profile controls',()=>{
  const {element}=popup({paired:false,pending:null,status:'Disconnected'});
  assert.equal(element('onboarding').hidden,false);
  assert.equal(element('pair').hidden,false);
  for(const id of ['controls','profile','cancel','pairing-key'])assert.equal(element(id).hidden,true);
});
test('pairing progress shows Desktop guidance and cancellation',()=>{
  const {element}=popup({paired:false,pending:'pair',status:'awaiting_unseal',profile:'abc'});
  assert.equal(element('pair').hidden,true);
  assert.equal(element('controls').hidden,true);
  assert.equal(element('cancel').hidden,false);
  assert.equal(element('pairing-key').hidden,false);
  assert.match(element('heading').textContent,/Desktop/);
});
test('pairing waits for Desktop to respond before directing the user there',()=>{
  const {element,render}=popup({paired:false,pending:'pair',status:'connecting'});
  assert.equal(element('heading').textContent,'Connecting to Desktop…');
  assert.equal(element('pair').hidden,true);
  assert.equal(element('cancel').hidden,false);
  render({paired:false,pending:'pair',status:'awaiting_unseal'});
  assert.equal(element('heading').textContent,'Continue in Desktop');
  render({paired:false,pending:null,status:'desktop_unavailable'});
  assert.equal(element('pair').hidden,false);
  assert.match(element('status').textContent,/Open FactorSeal Desktop/);
});
for(const [platform,label] of [['win','Windows'],['mac','macOS'],['linux','Linux'],['cros','Desktop']])test(`installation guidance for ${platform}`,()=>{
  const {element,render}=popup({paired:false,status:'desktop_missing',platform});
  assert.equal(element('install').hidden,false);
  assert.ok(element('install').textContent.endsWith(label));
  assert.equal(element('pair').textContent,'Try again');
  assert.match(element('status').textContent,/Install FactorSeal Desktop/);
  render({paired:false,pending:'pair',status:'connecting',platform});
  assert.equal(element('install').hidden,true);
  render({paired:true,status:'done',platform});
  assert.equal(element('install').hidden,true);
});
test('installation guidance stays hidden for ordinary connection failures and normal states',()=>{
  const {element,render}=popup({paired:false,status:'desktop_missing'});
  for(const status of ['desktop_unavailable','native_disconnected','native_timeout','Disconnected','done','awaiting_unseal','awaiting_approval']){
    render({paired:false,status});
    assert.equal(element('install').hidden,true,status);
  }
});
test('approved pairing reveals permission onboarding, then page controls; revocation resets it',()=>{
  const {element,render}=popup({paired:true,pending:null,detection:false,site:'https://example.com',status:'done'});
  assert.equal(element('onboarding').hidden,true);
  assert.equal(element('detection').hidden,false);
  assert.equal(element('pause').hidden,true);
  assert.equal(element('fill').disabled,false);
  assert.equal(element('save-page').hidden,true);
  assert.equal(element('manual-save').hidden,false);
  render({paired:true,detection:true,paused:true,site:'https://example.com',status:'idle'});
  assert.equal(element('detection').hidden,true);
  assert.equal(element('pause').hidden,false);
  assert.equal(element('pause')['aria-checked'],'false');
  assert.equal(element('fill-label').textContent,'Fill manually');
  assert.equal(element('generate').hidden,true);
  render({paired:false,status:'revoked'});
  assert.equal(element('controls').hidden,true);
  assert.equal(element('pair').hidden,false);
});
for(const offered of [true,false])test(`Save login from this page closes the popup only when the page offers a login (offered: ${offered})`,async()=>{
  const state={paired:true,detection:true,site:'https://example.com',status:'idle'};
  const p=popup(state,{reply:{'save-page':{offered,status:offered?'idle':'No complete login form found on this page.'},status:offered?state:{...state,status:'No complete login form found on this page.'}}});
  await p.element('save-page').onclick();
  assert.equal(p.closed,offered);
  if(!offered)assert.equal(p.element('status').textContent,'No complete login form found on this page.');
});
for(const found of [true,false])test(`Fill this page closes the popup only when the page has a login form (found: ${found})`,async()=>{
  const state={paired:true,detection:true,site:'https://example.com',status:'idle'};
  const p=popup(state,{reply:{fill:{found,status:found?'connecting':'No complete login form found on this page.'},status:found?state:{...state,status:'No complete login form found on this page.'}}});
  await p.element('fill').onclick();
  assert.equal(p.closed,found);
  if(!found)assert.equal(p.element('status').textContent,'No complete login form found on this page.');
});
test('show the complete destination and only actions for the detected form',()=>{
  const p=popup({site:'https://accounts.example.com:8443',paired:true,detection:true,kinds:['code']});
  assert.equal(p.element('site').textContent,'https://accounts.example.com:8443');
  assert.equal(p.element('fill-label').textContent,'Fill verification code');
  assert.equal(p.element('save-page').hidden,true);
  assert.equal(p.element('generate').hidden,true);
  p.render({paired:true,site:'https://example.com',kinds:['generate']});
  assert.equal(p.element('fill').hidden,true);
  assert.equal(p.element('generate').hidden,false);
  p.render({paired:true,site:'https://example.com',kinds:[]});
  assert.equal(p.element('fill').hidden,true);
  assert.equal(p.element('open').hidden,false);
});
test('mixed forms have separate, stable actions and pausing collapses them',()=>{
  const state={site:'https://example.com',paired:true,detection:true,kinds:['identity','card','identity']};
  const {element,render}=popup(state);
  const buttons=element('alternatives').children;
  assert.deepEqual(buttons.map(b=>b.children[1].textContent),['Fill identity','Fill card']);
  assert.equal(element('fill').hidden,true);
  const first=buttons[0];
  render(state);
  assert.equal(buttons[0],first);
  assert.equal(buttons.length,2);
  render({...state,paused:true});
  assert.equal(element('alternatives').hidden,true);
  assert.equal(element('fill-label').textContent,'Fill manually');
  assert.equal(element('fill').hidden,false);
});
test('a filled form is not reported as unsupported and does not offer an empty save',()=>{
  const state={site:'https://example.com',paired:true,kinds:[],detected:true};
  const {element,render}=popup(state);
  for(const id of ['empty','save-page','fill','generate','manual-save'])assert.equal(element(id).hidden,true);
  render({...state,canSave:true});
  assert.equal(element('save-page').hidden,false);
});
test('the profile key is visible before handing focus to Desktop',()=>{
  const state={profile:'abc',paired:false,status:'idle'};
  const {element,render}=popup(state);
  assert.equal(element('pairing-key').hidden,false);
  assert.match(element('pairing-key').textContent,/abc/);
  render({...state,pending:'pair',status:'awaiting_approval'});
  assert.equal(element('status').textContent,'');
  assert.equal(element('pairing-key').hidden,false);
});
for(const [kind,permission] of [['card','financialAndPaymentInfo'],['identity','personallyIdentifyingInfo']]){
  test('granting Firefox permission is not a fill: '+kind,async()=>{
    const state={paired:true,site:'https://example.com',detection:true,kinds:[kind],missing:[permission]};
    const {element,render,calls}=popup(state);
    assert.match(element('fill-label').textContent,/Allow/);
    assert.equal(element(kind).hidden,true);
    calls.length=0;
    await element('fill').onclick();
    assert.ok(calls.includes(permission));
    assert.ok(!calls.includes('fill'));
    render({...state,missing:[]});
    assert.equal(element('fill-label').textContent,'Fill '+kind);
    render({...state,paused:true,kinds:undefined,status:'allow_'+kind});
    assert.match(element('fill-label').textContent,/Allow/);
  });
}
