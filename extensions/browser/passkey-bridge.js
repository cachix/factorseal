// Only this isolated world can send page requests to the extension background.
(() => {
  if (window !== window.top || location.protocol !== 'https:') return;
  const namespace = 'factorseal:webauthn:v1';
  const pending = new Set();
  const origin = location.origin;
  const send = (id, type, value) => window.postMessage({namespace, id, type, value}, origin);
  const cancel = id => {
    if (pending.delete(id)) void chrome.runtime.sendMessage({type: 'passkey-cancel', id}).catch(() => {});
  };
  window.addEventListener('pagehide', () => { for (const id of pending) cancel(id); });
  window.addEventListener('message', event => {
    const message = event.data;
    if (event.source !== window || event.origin !== origin || message?.namespace !== namespace
        || typeof message.id !== 'string' || !/^[a-f0-9-]{36}$/.test(message.id)) return;
    const {id, request} = message;
    if (message.type === 'cancel') { cancel(id); return; }
    if (message.type === 'probe') { send(id, 'ready'); return; }
    if (message.type !== 'request' || pending.has(id)) return;
    const policy = document.permissionsPolicy ?? document.featurePolicy;
    if (pending.size || document.visibilityState !== 'visible'
        || !globalThis.FactorSealCore.passkeyRequest(request, origin)
        || (policy && !policy.allowsFeature(`publickey-credentials-${request.ceremony.type}`))) {
      send(id, 'result', {type: 'denied'});
      return;
    }
    pending.add(id);
    let result;
    try {
      result = chrome.runtime.sendMessage({type: 'passkey-request', id, request});
    } catch { result = Promise.resolve({type: 'native'}); }
    result.then(value => {
      if (pending.delete(id)) send(id, 'result', value);
    }, () => {
      if (pending.delete(id)) send(id, 'result', {type: 'denied'});
    });
  });
  chrome.runtime.onMessage.addListener((message, sender, reply) => {
    if (sender.id !== chrome.runtime.id || message.type !== 'passkey-check') return;
    reply({valid: pending.has(message.id) && document.visibilityState === 'visible'});
  });
})();
