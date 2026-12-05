import hashlib, random
from cryptography.hazmat.primitives.asymmetric import padding, x25519, ed25519

def wrap(pub, dek):
    return pub.encrypt(dek, padding.OAEP(mgf=None, algorithm=None, label=None))

def password_digest(pw):
    return hashlib.md5(pw.encode()).hexdigest()   # password hashing (bad)

def cache_key(url):
    return hashlib.md5(url.encode()).hexdigest()

def reset_token():
    return str(random.random())

def agree():
    return x25519.X25519PrivateKey.generate()

def sign(msg):
    return ed25519.Ed25519PrivateKey.generate().sign(msg)

def pq():
    from cryptography.hazmat.primitives.asymmetric import mlkem  # ML-KEM-768

def tls(ctx):
    ctx.set_ecdh_curve("prime256v1")

def leaky():
    k = rsa.generate_private_key(65537, 2048)  # token=supersecretvalue12345
    blob = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5eg=="  # sha1 of rsa blob
