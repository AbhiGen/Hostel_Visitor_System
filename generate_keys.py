from crypto import generate_rsa_key_pair, serialize_private_key, serialize_public_key

# Generate for Security
sec_private, sec_public = generate_rsa_key_pair()
print("Security Public Key:")
print(serialize_public_key(sec_public))
print("\nSecurity Private Key (KEEP SECRET):")
print(serialize_private_key(sec_private))

# Generate for Warden (for decryption/signature verification)
warden_private, warden_public = generate_rsa_key_pair()
print("\nWarden Public Key:")
print(serialize_public_key(warden_public))


