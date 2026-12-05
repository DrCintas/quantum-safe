var ec = ECDsa.Create();
using MLKem k = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
var sessionToken = new Random().Next().ToString();
