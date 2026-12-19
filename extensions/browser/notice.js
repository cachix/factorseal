const api=globalThis.browser||globalThis.chrome;
const element=id=>document.getElementById(id);
const sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms));
const send=message=>api.runtime.sendMessage({...message,document:location.hash.slice(1),frame:location.search.slice(1)}).catch(()=>null);
async function watch(){
  // Give Desktop time to open. Only prompt if the browser kept focus,
  // or the user came back without resolving the request.
  document.body.hidden=true;
  let hintAt=Date.now()+850;
  for(;;){
    const state=await send({type:'notice-status'});
    const text=globalThis.FactorSealLabels[state?.status]??state?.status??'';
    element('status').textContent=text;
    if(state?.focused===false)hintAt=Date.now()+850;
    document.body.hidden=!text || (state.active && Date.now()<hintAt);
    if(!state?.active){
      if(text)await sleep(4000);
      await send({type:'notice-close'});
      return;
    }
    await sleep(400);
  }
}
async function ask(){
  while((await send({type:'notice-pending'}))?.pending)await sleep(10000);
  await send({type:'notice-close'});
}
if(location.search==='?no-match'){
  void send({type:'notice-status'}).then(state=>{
    element('status').textContent=globalThis.FactorSealLabels[state?.status]??state?.status??'No match found.';
  });
  element('choices').hidden=false;
  element('save').textContent='Open Desktop';
  element('save').onclick=async()=>{
    await send({type:'notice-open'});
    await send({type:'notice-close'});
  };
  element('later').onclick=()=>void send({type:'notice-close'});
  setTimeout(()=>void send({type:'notice-close'}),15000);
} else if(location.search==='?save'){
  element('status').textContent='Save this login in FactorSeal?';
  element('choices').hidden=false;
  element('save').onclick=async()=>{if(!(await send({type:'notice-save'}))?.accepted)await send({type:'notice-close'});};
  element('later').onclick=()=>void send({type:'notice-close'});
  void ask();
} else void watch();
