from pathlib import Path
import subprocess

selector = "default"
key_dir = Path("keys")
key_dir.mkdir(exist_ok=True)

private_key = key_dir / f"{selector}.private"
public_key = key_dir / f"{selector}.public"

subprocess.run([
    "openssl", "genrsa", "-out", str(private_key), "2048"
], check=True)
subprocess.run([
    "openssl", "rsa", "-in", str(private_key), "-pubout",
    "-out", str(public_key)
], check=True)

print("Private key:", private_key)
print("Public key:", public_key)
print("Keep the private key secret. Publish only the public key in DNS.")
print("Copy the public key value (without BEGIN/END lines) into the DKIM p= field.")
