# Example keys — synthetic use only

The files in this directory are **published example keys** used only to sign the
synthetic `samples/mini-pack` and its negative fixtures. They are not secrets and
must never be used for real evidence packs, production signing, or any key
management purpose.

- `ed25519.private.pem` / `ed25519.public.pem` — Ed25519 demo key pair.
- `key.json` — metadata pointing at the demo pair.
- `hmac.example.json` — HMAC-SHA-256 demo key for trying the HMAC code path.

Everyone can read these files. A signature made with them proves only that the
published demo key was used. For a real deployment, generate a fresh key locally
with `hae init` and protect it, or use an external key with `--key`.

The mini-pack and negative fixtures are synthetic test data. Do not add customer
data to this repository.
