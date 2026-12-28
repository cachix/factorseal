const api=globalThis.browser||globalThis.chrome;
document.getElementById('fill').onclick=()=>void api.runtime.sendMessage({type:'fill-field',document:location.hash.slice(1),frame:location.search.slice(1)}).catch(()=>{});
const hint={
  username:'Fill username',password:'Fill password',login:'Fill login',generate:'Generate password',
  code:'Fill verification code',card:'Fill card',identity:'Fill identity'
}[location.search.slice(1).split('-')[0]];
if(hint){
  const button=document.getElementById('fill');
  button.title=hint+' with FactorSeal';
  button.setAttribute('aria-label',button.title);
}
