/* Shared, dependency-free protocol primitives for Firefox and Chromium. */
(() => {
  const hex = bytes => Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2, '0')).join('');
  const origin = value => {
    const u = new URL(value);
    if (u.protocol !== 'https:' || u.username || u.password) throw new Error('unsupported_origin');
    return u.origin;
  };
  const decode = value => new TextDecoder('utf-8', {fatal:true}).decode(Uint8Array.from(atob(value), c => c.charCodeAt(0)));
  const sitePattern = site => `https://${new URL(site).hostname}/*`;
  const base64url = (value,min,max) => {
    if(typeof value!=='string' || value.length>Math.ceil(max*4/3) || !/^[a-zA-Z0-9_-]+$/.test(value))return false;
    try {
      const bytes=atob(value.replaceAll('-','+').replaceAll('_','/'));
      return bytes.length>=min && bytes.length<=max
        && btoa(bytes).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')===value;
    }catch{return false;}
  };
  const only = (value,keys) => value && typeof value==='object'
    && Object.keys(value).length===keys.length && keys.every(key=>Object.hasOwn(value,key));
  const credentialIds = values => Array.isArray(values) && values.length<=64
    && values.every(id=>base64url(id,32,32));
  function passkeyRequest(value,site) {
    const {hostname,protocol}=new URL(site);
    if(protocol!=='https:' || !only(value,['rp_id','challenge','ceremony']) || typeof value.rp_id!=='string'
        || (hostname!==value.rp_id && !hostname.endsWith('.'+value.rp_id))
        || !/^[a-z0-9.-]{1,253}$/.test(value.rp_id) || value.rp_id.endsWith('.') || !base64url(value.challenge,16,1024))return false;
    const request=value.ceremony;
    if(request?.type==='get')return only(request,['type','allow']) && (request.allow===null || credentialIds(request.allow));
    return request?.type==='create' && only(request,['type','user_handle','account','algorithms','exclude'])
      && base64url(request.user_handle,1,64)
      && typeof request.account==='string' && request.account.length>0 && new TextEncoder().encode(request.account).length<=256
      && !/[\p{Cc}\u202a-\u202e\u2066-\u2069]/u.test(request.account)
      && Array.isArray(request.algorithms) && request.algorithms.length<=64
      && request.algorithms.every(algorithm=>Number.isInteger(algorithm) && algorithm>=-2147483648 && algorithm<=2147483647)
      && request.algorithms.some(algorithm=>[-48,-49,-35,-51].includes(algorithm)) && credentialIds(request.exclude);
  }
  function passkeyResponse(value) {
    if (!base64url(value?.id,32,32) || !base64url(value.client_data_json,1,4096)
      || !base64url(value.authenticator_data,37,4096)) return false;
    if(value.type==='get')return only(value,['type','id','client_data_json','authenticator_data','signature','user_handle'])
      && base64url(value.authenticator_data,37,37) && base64url(value.signature,1,4096) && base64url(value.user_handle,1,64);
    return value.type==='create' && only(value,['type','id','client_data_json','authenticator_data','attestation_object','algorithm','public_key'])
      && [-48,-49,-35,-51].includes(value.algorithm) && base64url(value.attestation_object,1,4096) && base64url(value.public_key,1,4096);
  }
  function validateResponse(value) {
    if (!value || typeof value !== 'object' || JSON.stringify(value).length > 65536) throw new Error('invalid_response');
    if(value.type==='fields'){
      const pairs=value.values;
      const decision=Object.hasOwn(value,'saved');
      if(Object.keys(value).length!==(decision?3:2) || !Array.isArray(pairs) || !pairs.length || pairs.length>8 ||
         !pairs.every(entry=>Array.isArray(entry) && entry.length===2 && entry.every(v=>typeof v==='string' && v.length>0)) ||
         (decision && (typeof value.saved!=='boolean' || pairs.length!==1 || pairs[0][0]!=='new-password')) ||
         new Set(pairs.map(([name])=>name)).size!==pairs.length)throw new Error('invalid_response');
      return value;
    }
    if (value.type === 'passkey') {
      if (!only(value,['type','credential']) || !passkeyResponse(value.credential)) throw new Error('invalid_response');
      return value;
    }
    const fields = {hello:['type','version','session'],state:['type','state'],context:['type','nonce'],fill:['type','username','password'],finished:['type','reason']}[value.type];
    if (!fields || Object.keys(value).some(k => !fields.includes(k)) || fields.some(k => !(k in value))) throw new Error('invalid_response');
    for (const k of fields.filter(k => !['type','version'].includes(k))) if (typeof value[k] !== 'string') throw new Error('invalid_response');
    if (value.type === 'hello' && (value.version !== 1 || !/^[a-f0-9]{64}$/.test(value.session))) throw new Error('incompatible_version');
    if (value.type === 'context' && !/^[a-f0-9]{64}$/.test(value.nonce)) throw new Error('invalid_response');
    return value;
  }
  function browserKind(navigator,firefox=false) {
    if(firefox)return 'firefox';
    const brands=navigator?.userAgentData?.brands?.map(b=>b.brand)||[];
    const agent=navigator?.userAgent||'';
    if(brands.includes('Microsoft Edge')||/Edg\//.test(agent))return 'edge';
    if(brands.includes('Google Chrome'))return 'chrome';
    if(/Firefox\//.test(agent))return 'firefox';
    if(brands.includes('Chromium')||/Chrom(?:e|ium)\//.test(agent))return 'chromium';
    return undefined;
  }
  globalThis.FactorSealCore = {hex,origin,decode,sitePattern,validateResponse,browserKind,passkeyRequest};
})();
