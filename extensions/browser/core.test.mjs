import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import vm from 'node:vm';
import {webcrypto} from 'node:crypto';
await import('./core.js');
const {origin,validateResponse,decode}=globalThis.FactorSealCore;
test('identifies supported browser labels without claiming an unknown client is Chrome',()=>{
  const kind=globalThis.FactorSealCore.browserKind;
  assert.equal(kind({},true),'firefox');
  assert.equal(kind({userAgentData:{brands:[{brand:'Chromium'},{brand:'Google Chrome'}]}}),'chrome');
  assert.equal(kind({userAgentData:{brands:[{brand:'Chromium'},{brand:'Microsoft Edge'}]}}),'edge');
  assert.equal(kind({userAgent:'Chromium/137.0'}),'chromium');
  assert.equal(kind({}),undefined);
});
test('origin boundaries include scheme, subdomain, credentials, and port',()=>{
  assert.equal(origin('https://EXAMPLE.com:443/login?q=x'),'https://example.com');
  assert.notEqual(origin('https://example.com:444'),origin('https://example.com'));
  assert.notEqual(origin('https://evil.example.com'),origin('https://example.com'));
  for(const url of ['http://example.com','https://u:p@example.com','data:text/html,hi'])assert.throws(()=>origin(url));
});
test('passkey prefilter keeps HTTPS host and parent label boundaries',()=>{
  const request={rp_id:'example.com',challenge:'A'.repeat(43),ceremony:{type:'get',allow:null}};
  const accepts=site=>globalThis.FactorSealCore.passkeyRequest(request,site);
  assert.equal(accepts('https://example.com'),true);
  assert.equal(accepts('https://login.example.com:8443'),true);
  for(const site of ['https://badexample.com','https://example.com.test','http://login.example.com']) {
    assert.equal(accepts(site),false);
  }
});
test('strict responses and UTF-8 field decoding',()=>{
  assert.equal(decode(Buffer.from('秘密').toString('base64')),'秘密');
  assert.throws(()=>validateResponse({type:'fill',username:'a',password:'b',export:'all'}));
  assert.throws(()=>validateResponse({type:'hello',version:2,session:'a'.repeat(64)}));
  assert.throws(()=>validateResponse({type:'context',nonce:'short'}));
});
const script=await readFile(new URL('./content.js',import.meta.url),'utf8');
function page({hidden=false,crossOrigin=false,newPassword=false,confirmation=false,show=true,pending=false,ask=true}={}) {
  let listener,observer,overlay,scans=0;
  const events={},messages=[],frames=[];
  class Input {
    constructor(type){this.type=type;this.disabled=false;this.readOnly=false;this.autocomplete='';this._value='';
      this.style={
        getPropertyValue:()=>this.padding??'',getPropertyPriority:()=>this.priority??'',
        setProperty:(key,value,priority)=>{assert.equal(key,'padding-inline-end');this.padding=value;this.priority=priority;},
        removeProperty:()=>{delete this.padding;delete this.priority;}
      };
    }
    get value(){return this._value;} set value(v){this._value=v;}
    matches(selector){return selector===':placeholder-shown' && this.value==='';}
    contains(e){return e===this;}
    getClientRects(){return this.hidden?[]:[{}];}
    getBoundingClientRect(){const top=this.top??(this.type==='password'?50:10);return {left:10,top,right:210,bottom:top+30,width:200,height:30};}
    dispatchEvent(event){
      if(event.type==='input'){
        events.input({target:this,isTrusted:event.isTrusted});
        this.onInput?.();
      }
    }
  }
  const username=new Input('text'),password=new Input('password');
  const confirm=confirmation?new Input('password'):null;
  if(confirm){confirm.top=90;confirm.autocomplete='new-password';}
  password.hidden=hidden;password.autocomplete=newPassword?'new-password':'';
  class Element {
    getAttribute(name){return this.attributes?.[name]??this[name]??null;}
    querySelectorAll(){return [username,password,...(confirm?[confirm]:[])];}
  }
  class Form extends Element {}
  const owner=new Form();
  owner.action=crossOrigin?'https://other.test/post':'https://example.com/post';
  const submitter=new Element();
  submitter.form=owner;
  submitter.type='submit';
  username.form=password.form=owner;
  if(confirm)confirm.form=owner;
  const node=()=>({style:{setProperty(name,value,priority){if(priority==='important')this[name.replace(/-(\w)/g,(_,c)=>c.toUpperCase())]=value;}},children:[],append(...children){this.children.push(...children);},remove(){this.removed=true;},attachShadow(options){this.shadow={options,...node()};return this.shadow;},
    getBoundingClientRect(){const width=parseFloat(this.style.width)||0,height=parseFloat(this.style.height)||0,left=this.style.left?parseFloat(this.style.left):1000-16-width,top=parseFloat(this.style.top)||0;return {left,top,width,height,right:left+width,bottom:top+height};}});
  const inside=(host,x,y)=>{const r=host.getBoundingClientRect();return x>=r.left && x<=r.right && y>=r.top && y<=r.bottom;};
  const doc={baseURI:'https://example.com/login',visibilityState:'visible',documentElement:{append(host){frames.push(host);}},createElement:node,querySelectorAll:selector=>{if(selector.includes('formaction'))return submitter.formaction===undefined?[]:[submitter];scans++;return [...(selector.includes("autocomplete")?[username]:[]),password,...(confirm?[confirm]:[])];},addEventListener:(name,fn)=>{events[name]=fn;},elementsFromPoint:(x,y)=>[...(overlay?[overlay]:[]),...frames.filter(host=>!host.removed && host.style.pointerEvents!=='none' && (host.covers?.(y)??inside(host,x,y))).reverse(),y>85?confirm:y>45?password:username]};
  const window={addEventListener:()=>{}};window.top=window;
  const replies={field:{show},pending:{save:pending},save:{accepted:true,ask}};
  const context={crypto:webcrypto,URL,Event,TextEncoder,Element,HTMLFormElement:Form,HTMLInputElement:Input,navigator:{userActivation:{isActive:true}},document:doc,innerWidth:1000,innerHeight:800,location:{protocol:'https:',origin:'https://example.com',href:'https://example.com/login'},window,
    getComputedStyle:element=>({writingMode:'horizontal-tb',transform:'none',boxSizing:'border-box',
      paddingInlineEnd:element.padding??'10px',visibility:'visible',display:element.style?.display==='none'?'none':'block',opacity:'1',filter:'none',clipPath:'none',pointerEvents:element.style?.pointerEvents||'auto',...element.computed}),setTimeout:fn=>{queueMicrotask(fn);},requestAnimationFrame:fn=>{queueMicrotask(fn);},addEventListener:()=>{},MutationObserver:class{constructor(fn){observer=fn;}observe(){}},
    browser:{runtime:{id:'test',getURL:path=>`extension://factorseal/${path}`,sendMessage:async message=>{messages.push(message);return replies[message.type]??{accepted:true};},onMessage:{addListener:f=>{listener=f;}}}}};
  vm.runInNewContext(script,context);
  const message=payload=>{let result;listener(payload,{id:'test'},r=>result=r);return result;};
  const token=()=>messages.find(m=>m.document)?.document;
  const views=()=>frames.filter(host=>!host.removed).map(host=>host.shadow.children[0].src);
  return {username,password,confirm,owner,submitter,context,message,messages,frames,views,token,doc,events,mutate:records=>observer(records),cover:element=>{overlay=element;},get scans(){return scans;},edit:()=>events.input({isTrusted:true}),submit:(trusted=true)=>events.submit({isTrusted:trusted,target:owner,submitter})};
}
const settle=()=>new Promise(resolve=>setImmediate(resolve));
for(const registration of [false,true])test(`offers submitted ${registration?'registration':'login'} credentials once`,async()=>{
  const p=page({newPassword:registration,confirmation:registration});
  p.username.value='alice';p.password.value='secret';if(p.confirm)p.confirm.value='secret';
  await settle();
  assert.equal(p.messages.filter(m=>m.type==='save').length,0);
  p.submit();p.submit();
  const saves=p.messages.filter(m=>m.type==='save');
  assert.equal(saves.length,1);
  assert.equal(saves[0].username,'alice');assert.equal(saves[0].password,'secret');
});
test('save ignores forged submits, hidden fields, cross-origin actions, and mismatched confirmation',async()=>{
  for(const options of [{},{hidden:true},{crossOrigin:true},{newPassword:true,confirmation:true}]){
    const p=page(options);p.username.value='alice';p.password.value='secret';
    if(p.confirm)p.confirm.value='different';
    await settle();
    p.submit(Object.keys(options).length>0);
    assert.equal(p.messages.filter(m=>m.type==='save').length,0);
  }
});
test('explicit save and corrected submissions use the current fields',async()=>{
  const p=page({newPassword:true});p.username.value='alice';p.password.value='first';
  assert.equal(p.message({type:'save-current',origin:'https://example.com'}).password,'first');
  assert.equal(p.message({type:'save-current',origin:'https://other.test'}),null);
  await settle();
  p.password.value='corrected';p.edit();p.submit();
  const saves=p.messages.filter(m=>m.type==='save');
  assert.equal(saves.length,1);assert.equal(saves[0].password,'corrected');
});
test('paused or ungranted pages skip capturing submitted credentials',async()=>{
  const p=page({show:false});
  p.username.value='alice';p.password.value='secret';
  await settle();
  p.submit();
  assert.equal(p.messages.some(m=>m.type==='save'),false);
  assert.equal(p.message({type:'save-current',origin:'https://example.com'}).password,'secret');
});
test('automatic saves require user activation and use the actual submit action',async()=>{
  const p=page();
  p.username.value='alice';p.password.value='secret';
  p.submitter.formaction='https://other.test/post';
  await settle();
  assert.equal(p.message({type:'find'}).document,null);
  assert.equal(p.message({type:'save-current',origin:'https://example.com'}),null);
  p.submit();
  p.submitter.formaction='/same-origin';
  p.context.navigator.userActivation.isActive=false;
  p.submit();
  assert.equal(p.messages.some(m=>m.type==='save'),false);
  p.context.navigator.userActivation.isActive=true;
  p.submit();
  assert.equal(p.messages.filter(m=>m.type==='save').length,1);
});
test('finding the page form reports its document only when it has a login form',async()=>{
  const p=page();await settle();
  assert.equal(p.message({type:'find'}).document,p.token());
  for(const options of [{hidden:true},{crossOrigin:true},{newPassword:true}])assert.equal(page(options).message({type:'find'}).document,null);
});
test('a login has a single FactorSeal button in a closed frame the page cannot reach',async()=>{
  const p=page();await settle();
  assert.equal(p.views().length,1);
  const first=new URL(p.views()[0]);
  assert.equal(first.href,`extension://factorseal/field.html${first.search}#${p.token()}`);
  assert.match(first.search,/^\?login-/);
  assert.ok(p.frames.every(host=>host.shadow.options.mode==='closed' && host.style.display==='block'));
  assert.deepEqual([p.frames[0].style.left,p.frames[0].style.top],['182px','14px']);
  assert.equal(p.messages.filter(m=>m.type!=='pending').map(m=>m.type).join(),'field');
});
test('hidden or cross-origin forms, paused sites and unpaired profiles get no button',async()=>{
  for(const options of [{hidden:true},{crossOrigin:true},{show:false}]){const p=page(options);await settle();assert.deepEqual(p.views(),[]);}
});
test('a site change asks again whether to show buttons',async()=>{
  const p=page({show:false});await settle();
  p.context.browser.runtime.sendMessage=async message=>{p.messages.push(message);return {show:true};};
  p.message({type:'site-changed'});await settle();await settle();
  assert.equal(p.views().length,1);
});
test('the save question shows when Desktop should ask, and again on the next page while pending',async()=>{
  const p=page();await settle();
  p.username.value='alice';p.password.value='secret';p.submit();await settle();
  assert.deepEqual(p.views().filter(view=>view.includes('notice')),[`extension://factorseal/notice.html?save#${p.token()}`]);
  assert.equal(p.frames.at(-1).style.pointerEvents,'auto');
  p.message({type:'notice'});
  assert.deepEqual(p.views().filter(view=>view.includes('notice')),[`extension://factorseal/notice.html?status#${p.token()}`]);
  assert.equal(p.frames.at(-1).style.pointerEvents,'none');
  p.message({type:'close-notice'});await settle();
  assert.deepEqual(p.views().filter(view=>view.includes('notice')),[]);
  const next=page({pending:true});await settle();
  assert.equal(next.views().filter(view=>view.includes('notice.html?save')).length,1);
  next.message({type:'notice'});
  next.message({type:'close-notice'});await settle();
  assert.equal(next.views().filter(view=>view.includes('notice.html?save')).length,1);
  const explicit=page({ask:false});await settle();
  explicit.username.value='alice';explicit.password.value='secret';explicit.submit();await settle();
  assert.equal(explicit.views().filter(view=>view.includes('notice')).length,0);
});
test('a login FactorSeal just filled is not offered for saving again',async()=>{
  const p=page();await settle();
  assert.equal(p.message({type:'fill',target:p.message({type:'find'}).target,document:p.token(),username:'alice',password:'secret'}).filled,true);
  p.submit();
  assert.equal(p.messages.filter(m=>m.type==='save').length,0);
  assert.equal(p.message({type:'save-current',origin:'https://example.com'}).password,'secret');
});
for(const method of ['typed','filled'])test('a '+method+' verification code keeps the login reviewed',async()=>{
  const p=page({confirmation:true});
  p.username.autocomplete='username';
  p.password.autocomplete='current-password';
  p.confirm.type=method==='typed'?'text':'password';
  p.confirm.autocomplete='one-time-code';
  await settle();
  const login=p.message({type:'find',kind:'login'});
  assert.ok(p.message({type:'fill',...login,username:'alice',password:'example'}).filled);
  if(method==='typed'){
    p.confirm.value='123456';
    p.events.input({target:p.confirm,isTrusted:true});
  }else{
    const code=p.message({type:'find',kind:'code'});
    assert.ok(p.message({type:'fields',...code,values:[['one-time-code','123456']]}).filled);
  }
  assert.equal(p.message({type:'inspect',origin:'https://example.com'}).canSave,false);
  p.submit();
  assert.equal(p.messages.some(m=>m.type==='save'),false);
  p.password.value='changed';
  p.events.input({target:p.password,isTrusted:true});
  p.submit();
  assert.equal(p.messages.find(m=>m.type==='save')?.password,'changed');
});
test('its own frames neither hide the login fields nor count as page changes',async()=>{
  const p=page();await settle();
  p.message({type:'notice'});
  const notice=p.frames.at(-1);notice.covers=()=>true;
  const scans=p.scans;
  p.mutate([{type:'attributes',target:p.frames[0],addedNodes:[],removedNodes:[]},{type:'childList',target:p.doc.documentElement,addedNodes:[notice],removedNodes:[p.frames[1]]}]);
  await settle();
  assert.equal(p.scans,scans);
  p.mutate([{type:'childList',target:p.doc.documentElement,addedNodes:[{}],removedNodes:[]}]);
  await settle();
  assert.equal(p.scans,scans+1);
  assert.equal(p.views().filter(view=>view.includes('field')).length,1);
  assert.ok(p.frames.slice(0,2).every(host=>host.style.display==='block'));
  assert.ok(!p.messages.some(m=>m.type==='invalidated'));
});
test('a press counts only while the pressed frame looks the way FactorSeal drew it',async()=>{
  const p=page({pending:true});await settle();
  const name=host=>new URL(host.shadow.children[0].src).search.slice(1);
  const notice=p.frames.find(host=>name(host)==='save');
  const [username]=p.frames.filter(host=>host!==notice);
  const pressed=(host,document=p.token())=>p.message({type:'pressed',document,page:host===notice?'notice':'field',frame:name(host)}).valid;
  assert.equal(pressed(username),true);
  assert.equal(pressed(notice),true);
  assert.equal(pressed(username,'forged'),false);
  username.style.left='218px';
  assert.equal(pressed(username),false);
  await settle();
  assert.equal(pressed(username),true);
  assert.equal(p.message({type:'pressed',document:p.token(),page:'notice',frame:name(username)}).valid,false);
  for(const computed of [{opacity:'0.01'},{filter:'opacity(0)'},{visibility:'hidden'},{clipPath:'inset(50%)'}]){
    username.computed=computed;
    assert.equal(pressed(username),false,JSON.stringify(computed));
    assert.equal(pressed(notice),true,JSON.stringify(computed));
  }
  delete username.computed;
  const drawn=username.getBoundingClientRect;
  username.getBoundingClientRect=()=>({left:0,top:0,width:1000,height:800,right:1000,bottom:800});
  assert.equal(pressed(username),false);
  assert.equal(pressed(notice),true);
  username.getBoundingClientRect=drawn;
  p.cover({});
  assert.equal(pressed(notice),false);
  p.cover(null);
  assert.equal(pressed(notice),true);
});
test('only the content script document owns its frames',async()=>{
  const p=page();await settle();
  assert.equal(p.message({type:'owns',document:p.token()}).valid,true);
  assert.equal(p.message({type:'owns',document:'forged'}).valid,false);
});
test('wrong document and changed form cannot fill',async()=>{
  const p=page();await settle();
  assert.equal(p.message({type:'fill',document:'stale',username:'u',password:'secret'}).filled,false);
  assert.equal(p.password.value,'');
  const {target}=p.message({type:'find'});
  assert.equal(p.message({type:'check',document:p.token(),target}).valid,true);
  p.owner.action='https://evil.test/post';
  assert.equal(p.message({type:'fill',target:p.message({type:'find'}).target,document:p.token(),username:'u',password:'secret'}).filled,false);
  assert.equal(p.password.value,'');
});
test('approved fill revalidates after username event handlers run',async()=>{
  const p=page();await settle();
  p.username.onInput=()=>{p.owner.action='https://evil.test/post';};
  assert.equal(p.message({type:'fill',target:p.message({type:'find'}).target,document:p.token(),username:'u',password:'secret'}).filled,false);
  assert.equal(p.password.value,'');
});
test('approved stable form receives selected fields',async()=>{
  const p=page();await settle();
  assert.equal(p.message({type:'fill',target:p.message({type:'find'}).target,document:p.token(),username:'alice',password:'secret'}).filled,true);
  assert.equal(p.username.value,'alice');assert.equal(p.password.value,'secret');
});
test('a form that clears the filled password reports a failed fill',async()=>{
  const p=page();await settle();
  p.password.onInput=()=>{p.password.value='';};
  assert.equal(p.message({type:'fill',target:p.message({type:'find'}).target,document:p.token(),username:'alice',password:'secret'}).filled,false);
});
test('shared signed fixture verifies in Web Crypto',async()=>{
  const fixture=JSON.parse(await readFile(new URL('./fixtures/signed-request.json',import.meta.url),'utf8'));
  const key=await webcrypto.subtle.importKey('raw',Buffer.from(fixture.key,'hex'),'Ed25519',false,['verify']);
  assert.equal(await webcrypto.subtle.verify('Ed25519',key,Buffer.from(fixture.signature,'hex'),new TextEncoder().encode(fixture.payload)),true);
  assert.equal(await webcrypto.subtle.verify('Ed25519',key,Buffer.from(fixture.signature,'hex'),new TextEncoder().encode(fixture.payload+' ')),false);
});

test('Chromium manifest identity matches the startup native-host allowlist', async () => {
  const {readFile} = await import('node:fs/promises');
  const {createHash} = await import('node:crypto');
  const manifest = JSON.parse(await readFile(new URL('./manifest.chromium.json', import.meta.url), 'utf8'));
  const id = [...createHash('sha256').update(Buffer.from(manifest.key, 'base64')).digest().subarray(0, 16)]
    .flatMap(byte => [byte >> 4, byte & 15]).map(n => String.fromCharCode(97 + n)).join('');
  const registration = await readFile(new URL('../../src/browser/registration.rs', import.meta.url), 'utf8');
  assert.equal(id, /CHROMIUM_ID: &str = "([a-p]{32})"/.exec(registration)[1]);
});

function scoped(kind,modify,options){
  const p=page(options);
  modify(p);
  const match=p.message({type:'find',kind});
  assert.equal(match.document,p.token());
  const apply=(values,saved)=>p.message({type:'fields',document:match.document,target:match.target,values,saved}).filled;
  return {p,match,apply};
}
test('split sign-in sends just one field, with no carry across pages',()=>{
  const first=scoped('username',p=>{p.username.autocomplete='username';p.password.hidden=true;});
  assert.equal(first.apply([['current-password','wrong']]),false);
  assert.equal(first.p.username.value,'');
  const second=scoped('password',p=>{p.password.autocomplete='current-password';p.username.hidden=true;});
  assert.equal(second.apply([['current-password','demo']]),true);
  assert.equal(second.p.password.value,'demo');
  assert.equal(second.p.username.value,'');
  assert.equal(second.apply([['current-password','replay']]),false);
});
test('a trailing webauthn hint preserves the login roles for filling and saving',()=>{
  const p=page();
  p.username.autocomplete='section-login username webauthn';
  p.password.autocomplete='current-password WebAuthn';
  const login=p.message({type:'find',kind:'login'});
  assert.ok(p.message({type:'fill',...login,username:'alice',password:'example'}).filled);
  const saved=p.message({type:'save-current',origin:'https://example.com'});
  assert.equal(saved.username,'alice');
  assert.equal(saved.password,'example');
  const first=scoped('username',p=>{
    p.username.autocomplete='username webauthn';
    p.password.hidden=true;
  });
  assert.deepEqual([...first.match.fields],['username']);
  first.p.username.autocomplete='username';
  assert.ok(!first.apply([['username','alice']]));
});
for(const kind of ['login','card'])test('scrolling cannot split a '+kind+' into a new fill',async()=>{
  const p=page();
  p.username.autocomplete=kind==='login'?'username':'cc-number';
  p.password.autocomplete=kind==='login'?'current-password':'cc-csc';
  await settle();
  const find=()=>p.message({type:'find',kind:'auto'});
  const initial=find();
  assert.ok(initial.target);
  p.username.top=-35;
  assert.equal(p.message({type:'check',...initial}).valid,false);
  p.username.value=kind==='login'?'alice':'4111111111111111';
  assert.equal(find().document,null);
  assert.deepEqual([...p.message({type:'inspect',origin:'https://example.com'}).kinds],[]);
  p.username.top=10;
  assert.equal(find().document,p.token());
  p.password.top=810;
  p.username.value='';
  p.password.value='123';
  assert.equal(find().document,null);
});
test('a code target cannot turn into a username during approval',()=>{
  const {p,apply}=scoped('code',p=>{p.username.autocomplete='one-time-code';p.password.hidden=true;});
  p.username.autocomplete='username';
  assert.equal(apply([['one-time-code','123456']]),false);
  assert.equal(p.username.value,'');
});
test('generation fills confirmation but never the username or a current password',()=>{
  const {p,apply}=scoped('generate',()=>{},{newPassword:true,confirmation:true});
  assert.equal(apply([['new-password','new value']]),true);
  assert.equal(p.password.value,'new value');
  assert.equal(p.confirm.value,'new value');
  assert.equal(p.username.value,'');
});
test('typing into a target invalidates an outstanding approval without waiting for a rescan',()=>{
  const p=page();
  const {target,document}=p.message({type:'find'});
  p.username.value='different';
  p.events.input({isTrusted:true,target:p.username});
  assert.ok(p.messages.some(m=>m.type==='invalidated'));
  assert.equal(p.message({type:'fill',target,document,username:'alex',password:'demo'}).filled,false);
  assert.equal(p.username.value,'different');
  assert.equal(p.password.value,'');
});
test('generation never replaces a new password entered before or during approval',()=>{
  const {p,apply}=scoped('generate',()=>{},{newPassword:true,confirmation:true});
  p.confirm.value='typed';
  assert.equal(apply([['new-password','demo']]),false);
  assert.equal(p.password.value,'');
  assert.equal(p.confirm.value,'typed');
  assert.equal(p.message({type:'find',kind:'generate'}).occupied,true);
});
for(const change of ['username','role','hidden','current'])test('generation rechecks the proposed account: '+change,()=>{
  const {p,match,apply}=scoped('generate',p=>{
    p.username.autocomplete='username';
    p.username.value='alex';
    p.confirm.autocomplete='new-password';
  },{newPassword:true,confirmation:true});
  assert.equal(match.registration,'alex');
  if(change==='role')p.username.autocomplete='email';
  if(change==='username')p.username.value='different';
  if(change==='hidden')p.username.hidden=true;
  if(change==='current')p.confirm.autocomplete='current-password';
  assert.equal(p.message({type:'check',...match}).valid,false);
  assert.ok(!apply([['new-password','demo']],true));
  assert.equal(p.password.value,'');
});
test('checkout releases only the requested fields and stops after a form change',()=>{
  const {p,apply}=scoped('card',p=>{p.username.autocomplete='cc-number';p.password.autocomplete='cc-csc';});
  p.username.onInput=()=>{p.password.autocomplete='current-password';};
  assert.equal(apply([['cc-number','4111111111111111'],['cc-csc','123']]),false);
  assert.equal(p.password.value,'');
});
test('identity plans bind every input to its exact autocomplete role',()=>{
  const {p,apply}=scoped('identity',p=>{
    p.username.autocomplete='given-name';
    p.password.type='text';p.password.top=50;p.password.autocomplete='family-name';
  });
  assert.equal(apply([['given-name','Alex'],['family-name','Silva']]),true);
  assert.equal(p.username.value,'Alex');assert.equal(p.password.value,'Silva');
});
test('strict native responses reject duplicate and malformed scoped values',()=>{
  for(const values of [[],[['username','YQ=='],['username','Yg==']],[['username',true]],['password']]){
    assert.throws(()=>validateResponse({type:'fields',values}));
  }
});

test('generate only sends an explicit visible sign-up account with a user request',async()=>{
  for(const kind of ['email','username','unlabelled','empty','long','hidden','card','current']){
    const {p,match,apply}=scoped('generate',p=>{
      p.username.value=kind==='empty'?'':kind==='long'?'é'.repeat(257):'alex';
      p.username.autocomplete=kind==='unlabelled'?'':kind==='card'?'cc-name':'username';
      if(kind==='email'){p.username.autocomplete='';p.username.type='email';}
      if(kind==='hidden')p.username.hidden=true;
      if(kind==='current')p.confirm.autocomplete='current-password';
    },{newPassword:true,confirmation:true});
    await settle();
    assert.equal(match.registration,['email','username'].includes(kind)?'alex':undefined,kind);
    assert.ok(!JSON.stringify(p.messages).includes('alex'));
    assert.ok(apply([['new-password','demo']]));
    assert.ok(!p.views().some(view=>view.includes('notice.html')));
    assert.equal(p.messages.some(m=>m.type==='save'),false);
  }
});
test('Desktop gets the intersection of both password limits and must restart if they change',()=>{
  const {p,match,apply}=scoped('generate',p=>{
    p.password.minLength=8;
    p.password.maxLength=24;
    p.confirm.minLength=12;
    p.confirm.maxLength=16;
  },{newPassword:true,confirmation:true});
  assert.deepEqual([...match.limits],[12,16]);
  assert.ok(!apply([['new-password','too short']]));
  const selected=p.message({type:'find',kind:'generate'});
  p.password.maxLength=9;
  assert.equal(p.message({type:'check',...selected}).valid,false);
  assert.equal(p.message({type:'find',kind:'generate'}).document,null);
});
test('save decisions are scoped to one generated password',()=>{
  const message={type:'fields',values:[['new-password','encoded']],saved:false};
  assert.equal(validateResponse(message),message);
  for(const patch of [{saved:'yes'},{extra:1},{values:[['username','encoded']]},{values:[...message.values,['email','encoded']]}]){
    assert.throws(()=>validateResponse({...message,...patch}));
  }
});
test('a payment security code or an OTP is never offered as a password',async()=>{
  for(const role of ['one-time-code','cc-csc']){
    const p=page();
    p.username.value='alex';p.password.value='123';p.password.autocomplete=role;
    await settle();
    p.submit();
    assert.equal(p.message({type:'save-current',origin:'https://example.com'}),null);
    assert.ok(!p.messages.some(m=>m.type==='save'));
  }
});
test('a multi-line address fills a single-line input without joining its lines',()=>{
  const {p,apply}=scoped('identity',p=>{p.username.autocomplete='street-address';p.password.hidden=true;});
  assert.equal(apply([['street-address','1 Main Street,\r\n  Flat 4\nLisbon\n']]),true);
  assert.equal(p.username.value,'1 Main Street, Flat 4, Lisbon');
});
test('a value the browser would change is refused before anything is written',()=>{
  for(const [type,value] of [['number','+351 912 345 678'],['tel','912\n345']]){
    const {p,match}=scoped('identity',p=>{
      p.username.autocomplete='name';
      p.password.type=type;p.password.top=50;p.password.autocomplete='tel';
    });
    const answer=p.message({type:'fields',document:match.document,target:match.target,values:[['name','Alex Silva'],['tel',value]]});
    assert.equal(answer.result,'incompatible');
    assert.equal(p.username.value,'');
    assert.equal(p.password.value,'');
  }
});
test('a partially completed contact form requests only blank fields',()=>{
  const {p,match,apply}=scoped('identity',p=>{
    p.username.autocomplete='name';
    p.password.type='email';p.password.top=50;p.password.autocomplete='email';
    p.password.value='typed@example.com';
  });
  assert.deepEqual([...match.fields],['name']);
  assert.equal(apply([['name','Alex Silva']]),true);
  assert.equal(p.password.value,'typed@example.com');
});
test('a contact field outside the viewport stays out of the request',()=>{
  const {p,match,apply}=scoped('identity',p=>{
    p.username.autocomplete='name';
    p.password.type='email';p.password.top=810;p.password.autocomplete='email';
  });
  assert.deepEqual([...match.fields],['name']);
  assert.ok(apply([['name','Alex Silva']]));
  assert.equal(p.password.value,'');
});
test('a username typed before approval must match the chosen account',async()=>{
  const p=page();await settle();
  p.username.value='other';
  const request=p.message({type:'find',kind:'login'});
  const answer=p.message({type:'fill',document:p.token(),target:request.target,username:'alex',password:'example'});
  assert.equal(answer.result,'account_mismatch');
  assert.equal(p.username.value,'other');
  assert.equal(p.password.value,'');
});
for(const changed of [false,true])test('card formatting preserves every digit (changed: '+changed+')',()=>{
  const {p,apply}=scoped('card',p=>{
    p.username.autocomplete='cc-number';p.password.autocomplete='cc-csc';
    p.username.onInput=()=>{p.username.value=changed?'4111 1111 1111 1112':'4111 1111 1111 1111';};
  });
  assert.equal(apply([['cc-number','4111111111111111'],['cc-csc','123']]),!changed);
  assert.equal(p.password.value,changed?'':'123');
});
test('the field button disappears on fill and returns on an edit',async()=>{
  const p=page();await settle();
  const target=p.message({type:'find'}).target;
  assert.ok(p.message({type:'fill',target,document:p.token(),username:'alex',password:'example'}).filled);
  await settle();
  assert.equal(p.views().length,0);
  p.password.value='';
  p.events.input({isTrusted:true,target:p.password});
  await settle();
  assert.equal(p.views().length,1);
});
test('buttons and offers leave open pages once the extension is updated or removed',async()=>{
  const p=page({pending:true});
  p.username.padding='5px';
  await settle();
  assert.equal(p.views().length,2);
  const sent=p.messages.length;
  p.context.browser.runtime.id=undefined;
  p.context.browser.runtime.sendMessage=()=>{throw new Error('Extension context invalidated.');};
  p.mutate([{type:'attributes',target:p.username}]);
  await settle();
  assert.equal(p.views().length,0);
  assert.equal(p.username.padding,'5px');
  p.edit();
  p.username.value='alice';p.password.value='secret';
  p.submit();
  assert.equal(p.messages.length,sent);
});
test('the popup receives availability but not field values, and only on enabled sites',async()=>{
  for(const show of [false,true]){
    const p=page({show});await settle();
    const inspect=()=>p.message({type:'inspect',origin:'https://example.com'});
    if(!show){assert.equal(inspect(),null);continue;}
    assert.equal(inspect().canSave,false);
    p.username.value='alex';p.password.value='example';
    assert.deepEqual({...inspect(),kinds:[...inspect().kinds]},{kinds:[],detected:true,canSave:true});
    assert.equal(p.message({type:'inspect',origin:'https://other.test'}),null);
  }
});
for(const edit of ['none','before','after','wrong review'])test('only the reviewed login skips another save on submit: '+edit,async()=>{
  const p=page();await settle();
  p.username.value='alex';p.password.value='first';
  const origin='https://example.com';
  const {review}=p.message({type:'save-current',origin});
  assert.ok(review);
  const correct=()=>{p.password.value='changed';p.events.input({isTrusted:true,target:p.password});};
  if(edit==='before')correct();
  p.message({type:'reviewed',document:p.token(),review:edit==='wrong review'?'other':review});
  if(edit==='after')correct();
  // Accepting terms or changing “remember me” is not a password edit.
  p.events.input({isTrusted:true,target:{form:p.owner,type:'checkbox'}});
  assert.equal(p.message({type:'inspect',origin}).canSave,edit!=='none');
  p.submit();
  assert.equal(p.messages.some(m=>m.type==='save'),edit!=='none');
});
for(const saved of [true,false,undefined])test('one Desktop decision for generation: '+saved,async()=>{
  const {p,apply}=scoped('generate',p=>{p.username.autocomplete='username';p.username.value='alex';},{newPassword:true,confirmation:true});
  await settle();
  assert.ok(apply([['new-password','example']],saved));
  assert.equal(p.password.value,'example');
  assert.equal(p.confirm.value,'example');
  assert.ok(!p.views().some(view=>view.includes('notice.html')));
  assert.equal(p.message({type:'inspect',origin:'https://example.com'}).canSave,!saved);
  p.submit();
  assert.equal(p.messages.some(m=>m.type==='save'),saved===undefined);
  p.username.value='changed';
  p.events.input({target:p.username,isTrusted:true});
  p.submit();
  assert.equal(p.messages.filter(m=>m.type==='save').at(-1).username,'changed');
});
test('the button stays inside the field, follows RTL, and releases its space after a fill',async()=>{
  const p=page();
  p.username.computed={direction:'rtl'};
  p.username.padding='5px';
  await settle();
  assert.equal(p.frames[0].style.left,'16px');
  assert.equal(p.username.padding,'34px');
  const selection=p.message({type:'find'});
  p.message({type:'fill',...selection,username:'alex',password:'test'});
  await settle();
  assert.equal(p.username.padding,'5px');
  assert.ok(p.frames[0].removed);
});
test('no gutter fallback when an existing reveal action, layout or edge prevents a safe button',async()=>{
  for(const kind of ['reveal','box','edge']){
    const p=page();
    const at=p.doc.elementsFromPoint;
    if(kind==='reveal')p.doc.elementsFromPoint=(x,y)=>x>185?[{contains:()=>true},...at(x,y)]:at(x,y);
    if(kind==='box')p.username.computed={boxSizing:'content-box'};
    if(kind==='edge')p.context.innerWidth=198;
    await settle();
    assert.equal(p.frames[0].style.display,'none',kind);
    assert.equal(p.username.padding,undefined);
  }
});
test('a page style update survives the button going away',async()=>{
  const p=page();
  await settle();
  assert.equal(p.username.padding,'34px');
  p.username.padding='44px';
  p.username.hidden=true;
  p.mutate([{type:'attributes',target:p.username}]);
  await settle();
  assert.ok(p.frames[0].removed);
  assert.equal(p.username.padding,'44px');
});
test('a code that Firefox reports as an empty autocomplete property still has its declared role',()=>{
  const {p,match,apply}=scoped('code',p=>{
    p.password.attributes={autocomplete:'one-time-code'};
  });
  assert.deepEqual([...match.fields],['one-time-code']);
  p.password.attributes.autocomplete='cc-csc';
  assert.equal(apply([['one-time-code','123456']]),false);
  assert.equal(p.password.value,'');
});
test('a masked cc-csc with an empty DOM property is part of card review, never a login password',async()=>{
  const {p,match,apply}=scoped('card',p=>{
    p.username.autocomplete='cc-number';
    p.password.attributes={autocomplete:'cc-csc'};
  });
  await settle();
  assert.deepEqual([...match.fields],['cc-number','cc-csc']);
  assert.equal(apply([['cc-number','4111111111111111'],['cc-csc','123']]),true);
  p.submit();
  assert.equal(p.messages.some(m=>m.type==='save'),false);
  assert.equal(p.message({type:'save-current',origin:'https://example.com'}),null);
});
