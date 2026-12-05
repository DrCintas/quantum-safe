# False-positive guards: none of these lines should produce non-info findings.
conversation = "vice versa, address, description, dressage"
proto = "TLSv1.2"; proto13 = "TLSv1.3"; digest = "sha256"; d2 = "sha384"
ctx.options |= ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1
alg = "ML-DSA-65"; other = "SLH-DSA-SHA2-128s"
groups = "X25519MLKEM768:X25519:prime256v1"
desktop = "Desktop"; describe = "desc"
