const crypto = require('crypto');
const ct = crypto.publicEncrypt(pub, dek);
https.createServer({ key, cert, ecdhCurve: 'P-256' }, app);
https.createServer({ key, cert, ecdhCurve: 'X25519MLKEM768:X25519' }, app);
const etag = crypto.createHash('sha1').update(body).digest('hex');
const tok = jwt.sign(payload, key, { algorithm: 'RS256' });
if (header.alg === 'none') return claims;
const ecdh = crypto.createECDH('prime256v1'); ecdh.generateKeys();
const c2 = crypto.createCipheriv('aes-256-cbc', k, iv);
