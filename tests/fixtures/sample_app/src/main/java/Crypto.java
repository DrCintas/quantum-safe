class Crypto {
  Cipher c = Cipher.getInstance("AES");
  KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
  Cipher d = Cipher.getInstance("DESede/CBC/PKCS5Padding");
}
