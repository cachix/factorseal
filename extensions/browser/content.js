(() => {
  if (globalThis.__factorsealContent) return;
  globalThis.__factorsealContent=true;
  const api=globalThis.browser||globalThis.chrome;
  const documentId=crypto.randomUUID();
  const buttons=new Map(), hosts=new WeakMap(), completed=new WeakSet();
  let selected, enabled=false, policy, scheduled, placing, notice, review;
  // An updated or removed extension leaves this script in open pages, where
  // its buttons can no longer do anything. Take them away.
  const alive=()=>{
    if(api.runtime?.id)return true;
    enabled=false;selected=null;review=null;
    notice?.remove();notice=null;
    place();
    return false;
  };
  const rendered=input=>{
    if(!(input instanceof HTMLInputElement) || !input.getClientRects().length)return false;
    for(let parent=input;parent;parent=parent.parentElement){
      const style=getComputedStyle(parent);
      if(style.visibility!=='visible' || style.display==='none' || style.opacity==='0')return false;
    }
    return true;
  };
  const inView=input=>{
    if(input.disabled || input.readOnly)return false;
    const r=input.getBoundingClientRect();
    if(r.width<8 || r.height<8 || r.right<=0 || r.bottom<=0 || r.left>=innerWidth || r.top>=innerHeight)return false;
    const x=(Math.max(0,r.left)+Math.min(innerWidth,r.right))/2;
    const y=(Math.max(0,r.top)+Math.min(innerHeight,r.bottom))/2;
    return document.elementsFromPoint(x,y).find(element=>!hosts.has(element))===input;
  };
  const visible=input=>rendered(input) && inView(input);
  function sameOriginAction(value) {
    try {return new URL(value||location.href,document.baseURI).origin===location.origin;}
    catch {return false;}
  }
  const attribute=(element,name)=>Element.prototype.getAttribute.call(element,name);
  function safeAction(owner,submitter) {
    const action=attribute(owner,'action');
    if(submitter)return sameOriginAction(attribute(submitter,'formaction')??action);
    return sameOriginAction(action) &&
      ![...document.querySelectorAll('button[formaction],input[formaction]')].some(control=>
        control.form===owner && ['submit','image'].includes(control.type) &&
        !sameOriginAction(attribute(control,'formaction')));
  }
  const inputs=owner=>[...Element.prototype.querySelectorAll.call(owner,'input')].filter(i=>i.form===owner);
  // One plan maps exactly one reviewed field group to one live form. Keep
  // element references in this isolated world, never selectors from the page.
  const cardFields = new Set(['cc-name','cc-number','cc-exp','cc-exp-month','cc-exp-year','cc-csc']);
  const identityFields = new Set(['name','given-name','family-name','organization','email','tel','street-address']);
  // Firefox can return "" for one-time-code and cc-csc on the DOM
  // property. Use the declared role for both discovery and revalidation.
  const autocomplete=input=>attribute(input,'autocomplete')??'';
  const token = input => {
    const tokens=autocomplete(input).trim().toLowerCase().split(/\s+/);
    // A trailing webauthn hint supplements the preceding autofill role.
    return tokens.length>1 && tokens.at(-1)==='webauthn'?tokens.at(-2):tokens.at(-1);
  };
  const textInput = input => ['text','email'].includes(input.type);
  const supported = input => textInput(input) || input.type==='tel' || input.type==='number';
  // Editing or filling a separate code must not invalidate a reviewed login.
  const credentialInput = input => {
    if(!textInput(input) && input.type!=='password')return false;
    const role=token(input);
    return role!=='one-time-code' && !cardFields.has(role);
  };

  function plans() {
    if(location.protocol!=='https:' || window.top!==window || document.visibilityState==='hidden')return [];
    const result=[];
    const forms=new Set([...document.querySelectorAll('input[type="password"],input[autocomplete]')]
      .map(input=>input.form).filter(Boolean));
    for(const owner of forms){
      if(!safeAction(owner))continue;
      // Group the whole rendered form before checking the viewport. Scrolling
      // past a username or card number must not turn the rest into a new step.
      const fields=inputs(owner).filter(rendered);
      const available=fields.filter(inView);
      const add=(kind,targets,names=targets.map(token),limits)=>{
        if(names.includes('cc-exp') && (names.includes('cc-exp-month') || names.includes('cc-exp-year')))return;
        if(!targets.length || new Set(names).size!==names.length || !targets.every(i=>available.includes(i)))return;
        result.push({kind,owner,targets,names,limits,origin:location.origin,action:attribute(owner,'action'),
          roles:targets.map(input=>[input.type, autocomplete(input)])});
      };
      const credentials=fields.filter(credentialInput);
      const passwords=credentials.filter(i=>i.type==='password');
      const fresh=passwords.filter(i=>token(i)==='new-password');
      const codes=available.filter(i=>token(i)==='one-time-code'&&(supported(i)||i.type==='password'));
      if(codes.length===1)add('code',codes);
      if(fresh.length){
        // Never generate into a current-password field or an unlabelled confirmation.
        if(fresh.length<=2 && passwords.every(i=>fresh.includes(i)||token(i)==='current-password')){
          const min=Math.max(1,...fresh.map(i=>i.minLength??-1));
          const max=Math.min(4096,...fresh.map(i=>i.maxLength>=0?i.maxLength:4096));
          if(min<=max)add('generate',fresh,['new-password'],min>1||max<4096?[min,max]:undefined);
        }
        continue;
      }
      const cards=fields.filter(i=>cardFields.has(token(i)) && (supported(i)||(i.type==='password'&&token(i)==='cc-csc')));
      const identity=available.filter(i=>identityFields.has(token(i)) && supported(i));
      if(cards.length)add('card',cards);
      if(identity.some(i=>token(i)!=='email') && !passwords.length)add('identity',identity);
      if(cards.length)continue;
      const names=credentials.filter(textInput);
      const preferred=names.filter(i=>token(i)==='username');
      const username=preferred.length===1?preferred[0]:names.length===1?names[0]:null;
      if(passwords.length===1 && ['', 'on','off','current-password'].includes(token(passwords[0]))){
        if(username)add('login',[username,passwords[0]],[]);
        else if(!names.length && token(passwords[0])==='current-password')add('password',passwords);
      }else if(!passwords.length && preferred.length===1){
        add('username',preferred);
      }
    }
    return result;
  }
  const same=(before,after)=>before && after && before.owner===after.owner && before.origin===after.origin
    && before.kind===after.kind && before.action===after.action
    && before.limits?.[0]===after.limits?.[0] && before.limits?.[1]===after.limits?.[1]
    && before.targets.length===after.targets.length && before.targets.every((input,i)=>input===after.targets[i] &&
      before.roles[i][0]===input.type && before.roles[i][1]===autocomplete(input))
    && before.names.length===after.names.length && before.names.every((name,i)=>name===after.names[i]);
  // A generator click can propose creating a login, never updating one.
  // Do not collect an account while placing buttons or inspecting the page.
  function registrationField(plan) {
    const all=inputs(plan.owner);
    if(all.some(i=>token(i)==='current-password' || token(i)==='one-time-code' || cardFields.has(token(i)) ||
        (i.type==='password' && !plan.targets.includes(i))))return null;
    const fields=all.filter(visible);
    const users=fields.filter(input=>textInput(input) && token(input)==='username');
    if(users.length)return users.length===1?users[0]:null;
    const emails=fields.filter(i=>textInput(i) && (token(i)==='email' ||
      (i.type==='email' && ['','on','off'].includes(token(i)))));
    return emails.length===1?emails[0]:null;
  }
  function valid(){
    if(!selected || !plans().some(plan=>same(selected.source,plan)))return false;
    const account=selected.account;
    return !account || (registrationField(selected)===account.input && account.input.type===account.type &&
      autocomplete(account.input)===account.role && account.input.value===account.value);
  }
  // A contact form may already contain the email used at checkout. Exclude
  // occupied fields from the request itself, not just the final DOM write.
  // Never mix two payment cards or two credentials by doing the same there.
  function writable(plan) {
    if(plan.kind!=='identity')return plan;
    const targets=plan.targets.filter(input=>!input.value);
    return {...plan,targets,names:targets.map(token)};
  }
  const occupied=plan=>!plan.targets.length || plan.targets.some((input,i)=>
    !(plan.kind==='login' && i===0) && input.value!=='');
  const choose=plan=>{
    if(!plan)return {};
    const scope=writable(plan);
    if(occupied(scope))return {occupied:true,kind:plan.kind};
    selected={...scope,source:plan,target:crypto.randomUUID()};
    const result={target:selected.target,fields:selected.names};
    if(plan.kind==='generate'){
      if(plan.limits)result.limits=plan.limits;
      const input=registrationField(plan);
      const value=input?.value;
      if(value?.trim() && !/[\x00-\x1f\x7f-\x9f]/.test(value) && new TextEncoder().encode(value).length<=512){
        selected.account={input,value,type:input.type,role:autocomplete(input)};
        result.registration=value;
      }
    }
    return result;
  };
  function find(kind){
    const options=plans().filter(plan=>kind==='auto' || (kind?plan.kind===kind:plan.kind!=='generate'));
    let plan=options.length===1?options[0]:options.find(p=>p.targets.includes(document.activeElement));
    if(!plan && options.length===2 && options[0].owner===options[1].owner && options[0].kind==='code' && options[1].kind==='login'){
      plan=options[1];
    }
    return plan?{document:documentId,...choose(plan)}:{document:null,ambiguous:options.length>1};
  }
  function accepts(name,actual,expected){
    if(actual===expected)return true;
    // Checkout forms often insert separators after each input event.
    if(name==='cc-number')return /^[0-9]+$/.test(expected) && actual.replace(/[ -]/g,'')===expected;
    if(name==='cc-exp')return actual.replace(/ *\/ */g,'/')===expected;
    return false;
  }
  function assign(plan,values) {
    if(!valid() || values.length!==plan.targets.length)return 'discarded';
    const targets=plan.targets;
    const formatted=values.map((value,i)=>{
      if(typeof value!=='string' || !value || value.length>4096)return null;
      if(plan.names[i]==='cc-exp-year' && targets[i].maxLength===2)return value.slice(-2);
      // An input drops line breaks, which would join the lines of an address.
      if(plan.names[i]==='street-address')value=value.trim().replace(/[ \t,]*[\r\n]+[ \t]*/g,', ');
      // The browser would silently change or empty these.
      if(/[\r\n]/.test(value) || (targets[i].type==='number' && !/^[0-9]+$/.test(value)))return null;
      return value;
    });
    if(formatted.some((value,i)=>!value || (targets[i].maxLength>=0 && value.length>targets[i].maxLength)))return 'incompatible';
    if(plan.limits && (formatted[0].length<plan.limits[0] || formatted[0].length>plan.limits[1]))return 'incompatible';
    if(plan.kind==='login' && targets[0].value && targets[0].value!==formatted[0])return 'account_mismatch';
    const set=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set;
    const intact=through=>valid() && targets.every((input,i)=>i<=through
      ? accepts(plan.names[i],input.value,formatted[i]) : !input.value);
    for(const [i,input] of targets.entries()){
      // Each event can synchronously change the form, even between two fields.
      if(input.value===formatted[i])continue;
      if(input.value)return i?'partial':'discarded';
      set.call(input,formatted[i]);
      input.dispatchEvent(new Event('input',{bubbles:true}));
      if(!intact(i))return 'partial';
      input.dispatchEvent(new Event('change',{bubbles:true}));
      if(!intact(i))return 'partial';
    }
    for(const input of plan.source.targets)completed.add(input);
    if(enabled && plan.kind==='login')review={owner:plan.owner,approved:true};
    return 'filled';
  }
  const important=(host,values)=>{for(const [name,value] of Object.entries(values))host.style.setProperty(name,value,'important');};
  function frame(page,name) {
    const host=document.createElement('div');
    important(host,{all:'initial',position:'fixed','z-index':'2147483647',display:'block'});
    const view=document.createElement('iframe');
    view.title=page==='field'?'FactorSeal actions':'FactorSeal';
    view.src=`${api.runtime.getURL(page)}?${name}#${documentId}`;
    view.style.cssText='all:initial;display:block;width:100%;height:100%;border:0;color-scheme:normal;pointer-events:inherit';
    host.attachShadow({mode:'closed'}).append(view);
    hosts.set(host,{name,size:[0,0]});
    document.documentElement.append(host);
    return host;
  }
  function place() {
    placing=false;
    const anchors=new Map();
    if(enabled)for(const plan of plans()){
      // Hide a used button until the user edits this group. No passive
      // reading of form values is needed to place or remove buttons.
      if(plan.targets.every(input=>completed.has(input)))continue;
      const anchor=plan.targets[0];
      if(anchor.getBoundingClientRect().width>=110 && anchor.getBoundingClientRect().height>=26)anchors.set(anchor,plan);
    }
    for(const [input,host] of buttons){
      if(!same(hosts.get(host).plan,anchors.get(input))){
        resize?.unobserve(input);
        restoreSpace(input);
        host.remove();
        buttons.delete(input);
      }
    }
    for(const [input,plan] of anchors){
      if(!buttons.has(input)){
        const host=frame('field.html',plan.kind+'-'+crypto.randomUUID());
        hosts.get(host).plan=plan;
        buttons.set(input,host);
        resize?.observe(input);
      }
      const host=buttons.get(input), r=input.getBoundingClientRect(), side=Math.max(16,Math.min(28,r.height-8));
      const left=buttonPosition(input,r,side);
      important(host,{left:`${left??0}px`,top:`${r.top+(r.height-side)/2}px`,width:`${side}px`,height:`${side}px`,display:left==null?'none':'block'});
      hosts.get(host).size=[side,side];
    }
  }
  // Only borrow space inside a fixed border box. Keep the site's own
  // padding if it changes while the button is present.
  const spacing=new WeakMap(), end='padding-inline-end';
  function restoreSpace(input){
    const original=spacing.get(input);
    if(!original)return;
    spacing.delete(input);
    if(input.style.getPropertyValue(end)!==original.applied || input.style.getPropertyPriority(end)!=='important')return;
    if(original.value)input.style.setProperty(end,original.value,original.priority);
    else input.style.removeProperty(end);
  }
  function buttonPosition(input,r,side) {
    const style=getComputedStyle(input);
    const left=style.direction==='rtl'?r.left+6:r.right-side-6;
    const top=r.top+(r.height-side)/2;
    // A site's reveal button, a neighbouring field or the viewport edge
    // must never be covered. There is no fallback outside the input.
    const clear=left>=0 && left+side<=innerWidth && top>=0 && top+side<=innerHeight &&
      [1,side/2,side-1].every(dx=>[1,side/2,side-1].every(dy=>
        document.elementsFromPoint(left+dx,top+dy).find(e=>!hosts.has(e))===input));
    if(!clear || style.writingMode!=='horizontal-tb' || style.transform!=='none' ||
       (spacing.has(input) && style.boxSizing!=='border-box')){
      restoreSpace(input);
      return null;
    }
    const needed=side+12;
    if(parseFloat(style.paddingInlineEnd)>=needed)return left;
    if(style.boxSizing!=='border-box')return null;
    const applied=needed+'px';
    const value=input.style.getPropertyValue(end), priority=input.style.getPropertyPriority(end);
    if(!spacing.has(input)){
      spacing.set(input,{value,priority,applied});
    }else{
      const previous=spacing.get(input);
      if(value!==previous.applied || priority!=='important')return null;
      previous.applied=applied;
    }
    if(value!==applied || priority!=='important')input.style.setProperty(end,applied,'important');
    return parseFloat(getComputedStyle(input).paddingInlineEnd)>=needed?left:null;
  }
  const reposition=()=>{
    if(!placing && enabled){placing=true;requestAnimationFrame(place);}
  };
  const resize=typeof ResizeObserver==='function'?new ResizeObserver(reposition):null;
  function showNotice(mode) {
    notice?.remove();
    notice=frame('notice.html',mode);
    const height=mode==='status'?62:112;
    important(notice,{top:'16px',right:'16px',width:'360px','max-width':'calc(100% - 32px)',height:`${height}px`,'pointer-events':mode!=='status'?'auto':'none'});
    hosts.get(notice).size=[360,height];
  }
  function untouched(host) {
    const {plan,size:[width,height]}=hosts.get(host);
    const look=getComputedStyle(host), r=host.getBoundingClientRect();
    if(plan){
      // Layout can move between animation frames. A stale or displaced
      // button must not act on a field that is no longer under it.
      const input=plan.targets[0], box=input.getBoundingClientRect();
      const left=buttonPosition(input,box,width);
      if(left==null || Math.abs(r.left-left)>1 || Math.abs(r.top-box.top-(box.height-height)/2)>1 ||
        Math.abs(r.width-width)>1 || Math.abs(r.height-height)>1){
        reposition();
        return false;
      }
    }
    const top=document.elementsFromPoint(r.left+r.width/2,r.top+r.height/2).find(element=>element===host || !hosts.has(element));
    return look.opacity==='1' && look.visibility==='visible' && look.filter==='none' && look.clipPath==='none'
      && r.width>0 && r.width<=width+1 && r.height<=height+1 && top===host;
  }
  function invalidate(){
    selected=null;
    void api.runtime.sendMessage({type:'invalidated',document:documentId}).catch(()=>{});
  }
  function detect() {
    scheduled=false;
    if(!alive())return;
    if(selected && !valid())invalidate();
    place();
  }
  const schedule=()=>{if(!scheduled){scheduled=true;setTimeout(()=>void detect(),300);}};
  let submitted=false;
  function loginForm(){
    const forms=new Set([...document.querySelectorAll('input[type="password"]')].filter(visible).map(i=>i.form).filter(Boolean));
    return forms.size===1?forms.values().next().value:null;
  }
  // Keep only a form reference and a request ID. An edit invalidates both
  // pending and completed reviews, including a late Desktop response.
  function beginReview(owner,values){
    if(!values)return null;
    review={owner,id:crypto.randomUUID(),approved:false};
    return {...values,review:review.id};
  }
  const reviewed=owner=>review?.approved && review.owner===owner;
  document.addEventListener('reset',event=>{
    if(review?.owner===event.target)review=null;
    if(event.target instanceof HTMLFormElement)for(const input of inputs(event.target))completed.delete(input);
    reposition();
    submitted=false;
  },true);
  function captureSave(owner,submitter){
    if(location.protocol!=='https:' || window.top!==window || !(owner instanceof HTMLFormElement) || !safeAction(owner,submitter))return null;
    const fields=inputs(owner).filter(visible).filter(credentialInput);
    // A masked payment or verification field is not a login password.
    const passwords=fields.filter(i=>i.type==='password' &&
      ['', 'on','off','current-password','new-password'].includes(token(i)));
    const fresh=passwords.filter(i=>token(i)==='new-password');
    const chosen=fresh.length?fresh:passwords;
    if(chosen.length<1 || chosen.length>2 || chosen.some(i=>!i.value || i.value!==chosen[0].value))return null;
    const names=fields.filter(textInput);
    const preferred=names.filter(i=>token(i)==='username');
    const username=preferred.length===1?preferred[0]:names.length===1?names[0]:null;
    if(!username?.value || new TextEncoder().encode(username.value).length>512 || new TextEncoder().encode(chosen[0].value).length>4096)return null;
    return {document:documentId,username:username.value,password:chosen[0].value};
  }
  document.addEventListener('submit',event=>{
    if(!enabled || !alive() || submitted || !event.isTrusted || !navigator.userActivation.isActive)return;
    if(reviewed(event.target) || (review?.skipOffer && review.owner===event.target))return;
    const values=captureSave(event.target,event.submitter);
    if(!values)return;
    submitted=true;
    void api.runtime.sendMessage({type:'save',...values})
      .then(result=>{if(enabled && result?.ask)showNotice('save');}).catch(()=>{});
  },true);
  document.addEventListener('input',event=>{
    const input=event.target;
    if(review && input?.form===review.owner && credentialInput(input))review=null;
    if(completed.delete(event.target))reposition();
    if(!event.isTrusted || !alive())return;
    submitted=false;
    if(selected && (selected.source.targets.includes(input) || selected.account?.input===input))invalidate();
    reposition();
  },true);
  const foreign=record=>!hosts.has(record.target) && (record.type!=='childList' || [...record.addedNodes,...record.removedNodes].some(node=>!hosts.has(node)));
  new MutationObserver(records=>{if(records.some(foreign))schedule();}).observe(document.documentElement,{subtree:true,childList:true,attributes:true,attributeFilter:['type','style','class','disabled','readonly','action','formaction','form','id','autocomplete','minlength','maxlength','dir']});
  document.addEventListener('visibilitychange',schedule);window.addEventListener('focus',schedule);schedule();
  addEventListener('scroll',reposition,{capture:true,passive:true});addEventListener('resize',reposition,{passive:true});
  const askPending=()=>{
    if(enabled)void api.runtime.sendMessage({type:'pending',document:documentId}).then(result=>{if(enabled && result?.save && !notice)showNotice('save');}).catch(()=>{});
  };
  function refreshPolicy() {
    enabled=false;
    place();
    if(notice && hosts.get(notice).name!=='status'){notice.remove();notice=null;}
    const request=api.runtime.sendMessage({type:'field',document:documentId});
    policy=request;
    void request.then(result=>{
      if(policy!==request)return;
      enabled=result?.show===true;
      if(!enabled)review=null;
      schedule();
      askPending();
    }).catch(()=>{});
  }
  refreshPolicy();
  api.runtime.onMessage.addListener((message,sender,reply)=>{
    if(sender.id!==api.runtime.id)return;
    if(message.type==='save-current'){
      if(message.origin!==location.origin){reply(null);return;}
      const form=loginForm();
      reply(beginReview(form,captureSave(form)));return;
    }
    if(message.type==='reviewed'){
      if(message.document===documentId && message.review && message.review===review?.id)review.approved=true;
      reply({});return;
    }
    if(message.type==='owns'){
      reply({valid:message.document===documentId,focused:document.hasFocus?.()!==false});
      return;
    }
    if(message.type==='pressed'){
      const host=message.page==='notice'?notice:[...buttons.values()].find(host=>hosts.get(host).name===message.frame);
      const plan=hosts.get(host)?.plan;
      const ok=message.document===documentId && !!host && hosts.get(host).name===message.frame
        && (message.page!=='field'||(enabled && plans().some(current=>same(plan,current)))) && untouched(host);
      reply({valid:ok,...(ok && plan?choose(plan):{})});return;
    }
    if(message.type==='inspect'){
      if(!enabled || message.origin!==location.origin){reply(null);return;}
      // Only the open popup needs availability. No field values leave the page.
      const options=plans();
      const kinds=options.filter(plan=>!occupied(writable(plan))).map(plan=>plan.kind);
      const form=loginForm();
      const canSave=!reviewed(form) && !!captureSave(form);
      reply({kinds,canSave,detected:options.length>0});
      return;
    }
    if(message.type==='find'){reply(message.origin && message.origin!==location.origin?null:find(message.kind));return;}
    if(message.type==='site-changed'){refreshPolicy();reply({});return;}
    if(message.type==='notice'){
      if(!message.document || message.document===documentId)showNotice(message.noMatch?'no-match':'status');
      reply({});return;
    }
    if(message.type==='close-notice'){
      if(!message.frame || hosts.get(notice)?.name===message.frame){
        notice?.remove();notice=null;askPending();
      }
      reply({});return;
    }
    const ok=!!selected && message.document===documentId && message.target===selected.target && valid() && !occupied(selected);
    if(message.type==='check'){reply({valid:ok,document:documentId});return;}
    if(message.type==='fill' || message.type==='fields'){
      let result='discarded';
      if(ok && message.type==='fill' && selected.kind==='login'){
        result=assign(selected,[message.username,message.password]);
      }else if(ok && message.type==='fields' && selected.kind!=='login'){
        const pairs=message.values;
        if(Array.isArray(pairs) && pairs.length===selected.names.length && pairs.every(([name],i)=>name===selected.names[i])){
          const values=pairs.map(([,value])=>value);
          result=assign(selected,selected.kind==='generate'?selected.targets.map(()=>values[0]):values);
        }
      }
      // Both choices settle the automatic offer for this form. Fill only
      // still permits an explicit save from the toolbar. Keep no password.
      if(result==='filled' && selected.account && typeof message.saved==='boolean'){
        review={owner:selected.owner,approved:message.saved,skipOffer:true};
      }
      if(ok){selected=null;reposition();}
      reply({filled:result==='filled',result});
    }
  });
})();
