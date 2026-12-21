// The page sees only the WebAuthn options it supplied and the public response.
(() => {
  if (window !== window.top || location.protocol !== 'https:' || !navigator.credentials || !window.PublicKeyCredential) return;
  const credentials = navigator.credentials;
  const namespace = 'factorseal:webauthn:v1';
  const algorithms = new Set([-48, -49, -35, -51]);
  const send = window.postMessage.bind(window);
  const origin = location.origin;
  const rp = location.hostname;
  const encode = bytes => btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
  const decode = value => Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/')), character => character.charCodeAt(0)).buffer;

  function bytes(value, min, max) {
    const view = ArrayBuffer.isView(value)
      ? new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
      : value instanceof ArrayBuffer ? new Uint8Array(value) : null;
    if (!view || view.byteLength < min || view.byteLength > max) throw new RangeError();
    return view;
  }

  function descriptors(value) {
    if (value === undefined) return [];
    if (!Array.isArray(value) || value.length > 64) throw new RangeError();
    const ids = [];
    for (const descriptor of value) {
      if (descriptor.type !== 'public-key') throw new TypeError();
      const id = bytes(descriptor.id, 1, 1024);
      if (id.length === 32) ids.push(encode(id));
    }
    return ids;
  }

  function options(method, options) {
    const key = options?.publicKey;
    // Chromium's JSON parsers add this default even when the RP omitted it.
    const unsupportedExtension = name => name !== 'credProps'
      && !(name === 'enforceCredentialProtectionPolicy' && key.extensions[name] === false);
    if (!key || options.password || options.federated || options.identity || options.otp || options.digital
        || (options.mediation !== undefined && !['optional', 'required'].includes(options.mediation))
        || (key.extensions && Object.keys(key.extensions).some(unsupportedExtension))
        || (key.hints !== undefined && (!Array.isArray(key.hints) || key.hints.some(hint => hint !== 'client-device')))) return;
    const creating = method === 'create';
    const policy = document.permissionsPolicy ?? document.featurePolicy;
    if (policy && !policy.allowsFeature(`publickey-credentials-${method}`)) return;
    const requestedRp = creating ? key.rp?.id : key.rpId;
    const rp_id = requestedRp === undefined ? rp : requestedRp;
    // The vault checks the public suffix list before offering any accounts.
    if (typeof rp_id !== 'string' || !/^[a-z0-9.-]{1,253}$/.test(rp_id)
        || (rp_id !== rp && !rp.endsWith('.' + rp_id))
        || rp.endsWith('.') || !/^[a-z0-9.-]+$/.test(rp) || /^\d+\.\d+\.\d+\.\d+$/.test(rp)) return;
    const challenge = encode(bytes(key.challenge, 16, 1024));
    if (!creating) {
      if (key.userVerification !== undefined && !['required', 'preferred', 'discouraged'].includes(key.userVerification)) return;
      const allow = descriptors(key.allowCredentials);
      if (key.allowCredentials?.length && !allow.length) return;
      return {rp_id, challenge, ceremony: {type: 'get', allow: key.allowCredentials?.length ? allow : null}};
    }
    const selection = key.authenticatorSelection ?? {};
    if ((selection.authenticatorAttachment !== undefined && selection.authenticatorAttachment !== 'platform')
        || (selection.residentKey !== undefined && !['preferred', 'required'].includes(selection.residentKey))
        || (selection.userVerification !== undefined && !['required', 'preferred', 'discouraged'].includes(selection.userVerification))
        || (key.attestation !== undefined && key.attestation !== 'none')
        || (key.attestationFormats !== undefined && (!Array.isArray(key.attestationFormats) || key.attestationFormats.some(format => format !== 'none')))
        || typeof key.rp?.name !== 'string' || typeof key.user?.displayName !== 'string'
        || !Array.isArray(key.pubKeyCredParams) || key.pubKeyCredParams.length > 64) return;
    if (key.pubKeyCredParams.some(parameter => parameter.type !== 'public-key'
        || !Number.isInteger(parameter.alg) || parameter.alg < -2147483648 || parameter.alg > 2147483647)) return;
    const offered = key.pubKeyCredParams.map(parameter => parameter.alg);
    if (!offered.some(algorithm => algorithms.has(algorithm))) return;
    const account = key.user?.name;
    if (typeof account !== 'string' || !account.length || new TextEncoder().encode(account).length > 256
        || /[\p{Cc}\u202a-\u202e\u2066-\u2069]/u.test(account)) return;
    return {rp_id, challenge, ceremony: {
      type: 'create', algorithms: offered, account, user_handle: encode(bytes(key.user.id, 1, 64)),
      exclude: descriptors(key.excludeCredentials),
    }};
  }

  function withPrototype(prototype, fields) {
    const value = Object.create(prototype);
    for (const [key, property] of Object.entries(fields)) {
      Object.defineProperty(value, key, {value: property, enumerable: typeof property !== 'function'});
    }
    return value;
  }

  function credential(data, credProps) {
    const creating = data.type === 'create';
    const extensionResults = () => creating && credProps ? {credProps: {rk: true}} : {};
    const clientDataJSON = decode(data.client_data_json);
    const authenticatorData = decode(data.authenticator_data);
    const json = {clientDataJSON: data.client_data_json, authenticatorData: data.authenticator_data};
    let response;
    if (creating) {
      const publicKey = decode(data.public_key);
      Object.assign(json, {
        attestationObject: data.attestation_object, publicKey: data.public_key,
        publicKeyAlgorithm: data.algorithm, transports: ['internal'],
      });
      response = withPrototype(AuthenticatorAttestationResponse.prototype, {
        clientDataJSON, attestationObject: decode(data.attestation_object),
        getAuthenticatorData: () => authenticatorData, getPublicKey: () => publicKey,
        getPublicKeyAlgorithm: () => data.algorithm, getTransports: () => ['internal'],
      });
    } else {
      Object.assign(json, {signature: data.signature, userHandle: data.user_handle});
      response = withPrototype(AuthenticatorAssertionResponse.prototype, {
        clientDataJSON, authenticatorData, signature: decode(data.signature), userHandle: decode(data.user_handle),
      });
    }
    return withPrototype(PublicKeyCredential.prototype, {
      id: data.id, rawId: decode(data.id), type: 'public-key', authenticatorAttachment: 'platform', response,
      getClientExtensionResults: extensionResults,
      toJSON: () => ({
        id: data.id, rawId: data.id, type: 'public-key', authenticatorAttachment: 'platform',
        response: structuredClone(json), clientExtensionResults: extensionResults(),
      }),
    });
  }

  function route(request, signal, timeout) {
    return new Promise((resolve, reject) => {
      if (signal?.aborted) { reject(signal.reason); return; }
      const id = crypto.randomUUID();
      let timer;
      let claimed = false;
      const clear = () => {
        clearTimeout(timer);
        window.removeEventListener('message', receive);
        signal?.removeEventListener('abort', abort);
      };
      const stop = reason => {
        clear();
        send({namespace, id, type: 'cancel'}, origin);
        reject(reason);
      };
      const abort = () => stop(signal.reason);
      const receive = event => {
        const result = event.data;
        if (event.source !== window || event.origin !== origin || result?.namespace !== namespace || result.id !== id) return;
        if (result.type === 'ready' && !claimed) {
          claimed = true;
          clearTimeout(timer);
          timer = setTimeout(() => stop(new DOMException('Passkey request timed out.', 'NotAllowedError')), timeout);
          send({namespace, id, type: 'request', request}, origin);
        } else if (result.type === 'result') {
          clear();
          resolve(result.value);
        }
      };
      window.addEventListener('message', receive);
      signal?.addEventListener('abort', abort, {once: true});
      timer = setTimeout(() => {
        clear();
        resolve({type: 'native'});
      }, 500);
      send({namespace, id, type: 'probe'}, origin);
    });
  }

  for (const method of ['create', 'get']) {
    const original = credentials[method];
    if (typeof original !== 'function') continue;
    Object.defineProperty(credentials, method, {
      configurable: true, writable: true,
      value: async function(...args) {
        const input = args[0];
        let request;
        try { request = options(method, input); } catch {}
        if (this !== credentials || !request) return Reflect.apply(original, this, args);
        const signal = input.signal;
        if (signal != null && !(signal instanceof AbortSignal)) return Reflect.apply(original, this, args);
        const offered = input.publicKey.timeout;
        if (offered !== undefined && (typeof offered !== 'number' || !Number.isFinite(offered) || offered <= 0)) {
          return Reflect.apply(original, this, args);
        }
        const timeout = Math.min(offered ?? 120000, 295000);
        const result = await route(request, signal, timeout);
        if (signal?.aborted) throw signal.reason;
        if (result?.type === 'native') return Reflect.apply(original, this, args);
        if (result?.type === 'passkey' && result.credential?.type === method) {
          return credential(result.credential, input.publicKey.extensions?.credProps === true);
        }
        if (result?.type === 'excluded') throw new DOMException('A passkey is already registered.', 'InvalidStateError');
        throw new DOMException('The FactorSeal passkey request was not approved.', 'NotAllowedError');
      },
    });
  }
})();
