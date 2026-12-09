export const quantum = [
  { use: 'Vault encryption', algorithm: 'AES-256-GCM' },
  { use: 'Change signatures', algorithm: 'ML-DSA-65, FIPS 204' },
  { use: 'Sync keys', algorithm: 'ML-KEM-768, FIPS 203' },
  { use: 'Encrypted backups', algorithm: 'Argon2id, AES-256-GCM' },
  { use: 'Chip key on Linux, Windows and Android', algorithm: 'AES-256 in TPM 2.0 or Keystore' },
];

export const checks = [
  { title: 'Same user account', body: 'Kernel peer credentials, or the caller SID on Windows' },
  { title: 'Same program file', body: 'SHA-256 hash matches your grant' },
  { title: 'No tracer or preload on Linux', body: 'Traced, LD_PRELOAD and LD_AUDIT callers are refused' },
  { title: 'One secret', body: 'DATABASE_URL, nothing else' },
];

export const record = [
  { label: 'Website', value: 'github.com' },
  { label: 'Username', value: 'you@example.com' },
  { label: 'Password', value: '••••••••••••' },
];

export const cipher = [
  '9f2c 41a7 0be3 d61f',
  '77b2 e08c 3a95 c4d0',
  'e1d4 5c7a 08f3 b92e',
  '6a10 fd38 c7e5 2b94',
  '3c8f a2d6 71e0 59cb',
];

export const specs = [
  { purpose: 'Password stretching', algorithm: 'Argon2id', parameters: '128 MiB memory, 3 passes, 1 lane' },
  { purpose: 'FIPS profile stretching', algorithm: 'PBKDF2-HMAC-SHA-256', parameters: '600,000 iterations' },
  { purpose: 'Root wrapping', algorithm: 'TPM 2.0, Keychain, Android Keystore', parameters: 'One hardware key per unseal method' },
  { purpose: 'Document encryption', algorithm: 'AES-256-GCM', parameters: 'Fresh 256-bit key per save, 96-bit nonce' },
  { purpose: 'Hidden names', algorithm: 'HMAC-SHA-256', parameters: 'Index key derived from the root' },
  { purpose: 'Signatures', algorithm: 'ML-DSA-65 (FIPS 204)', parameters: 'Every commit and every sync packet' },
  { purpose: 'Sync key exchange', algorithm: 'ML-KEM-768 with HPKE', parameters: 'One wrapped key per paired device and packet' },
  { purpose: 'Program identity', algorithm: 'SHA-256', parameters: 'Hash of the calling program file' },
  { purpose: 'Backups', algorithm: 'Argon2id and AES-256-GCM', parameters: '128 MiB, 3 passes, 16-byte salt' },
  { purpose: 'Device connections', algorithm: 'iroh over QUIC', parameters: 'n0 discovery and relays' },
];

export const faq = [
  { question: 'Can FactorSeal see my passwords?', answer: 'No. There is no FactorSeal account and no FactorSeal server. Your vault stays on your own devices.' },
  { question: 'What if someone steals my laptop?', answer: 'The vault seals when the laptop locks, sleeps or shuts down. To open it, the thief still needs your password or biometrics. FactorSeal only accepts strong passwords, and Argon2id makes every guess slow.' },
  { question: 'What if I lose my only device?', answer: 'Pair a second device under Devices, or keep an encrypted backup. Without one of them, nobody can recover the vault.' },
  { question: 'Is FactorSeal post-quantum?', answer: 'Your data is encrypted with AES-256-GCM, which resists quantum attacks. Every change is signed with ML-DSA-65, and sync keys are wrapped with ML-KEM-768. These are NIST’s post-quantum standards. Browser pairing, Windows Hello and the Apple Keychain still use classical cryptography.' },
  { question: 'What does the sync relay see?', answer: 'Encrypted packets and the addresses of your devices. It cannot read your logins and it does not store them.' },
  { question: 'Can the browser extension read my vault?', answer: 'No. It asks for a login for the site you are on. FactorSeal sends only the login you pick.' },
  { question: 'How do I report a vulnerability?', answer: 'Email security@cachix.org. Please do not open a public issue before a fix is ready.' },
];

export const more = [
  { title: 'How it works', text: 'Processes, keys, files and sync in detail.', href: '/architecture/' },
  { title: 'Privacy', text: 'What each app sends, and to whom.', href: '/privacy/' },
];

export const parts = {
  password: { title: 'Your password', text: 'Stretched with Argon2id, it adds a second layer on top of the security chip.' },
  chip: { title: 'Security chip', text: 'On Windows and Linux, a TPM 2.0 wraps your 256-bit vault key. On a Mac, the key is a Keychain item that only this Mac can read.' },
  phoneChip: { title: 'Security chip', text: 'On Android, the Android Keystore wraps your 256-bit vault key. On iPhone, the key is a Keychain item that only this iPhone can read.' },
  processor: { title: 'Processor', text: 'Holds the vault key in memory only while unsealed. Sealing wipes every key.' },
  disk: { title: 'Disk', text: 'Each save encrypts its document again with a fresh AES-256-GCM key, signed with ML-DSA-65. Even names and websites stay hidden.' },
  storage: { title: 'Storage', text: 'Each save encrypts its document again with a fresh AES-256-GCM key, signed with ML-DSA-65. Even names and websites stay hidden.' },
};
