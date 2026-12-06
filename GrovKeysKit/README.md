# GrovKeysKit

The core of Grov Keys as a Swift package, shared by the Grov Keys app (`Grov Keys.xcodeproj`) and Workspace for Mac, which depends on it at a pinned version.

- `GrovKey.swift`, `SLHDSA.swift`: the keys grov signs in with (on a Mac, only the Secure Enclave's), by algorithm (`slh-dsa-sha2-128s`, `p256`, `ed25519`) and fingerprint (`sha256:<hex of SHA-256 over the raw public key>`). SLH-DSA-SHA2-128s is FIPS 205 in Swift over SHA-256 and HMAC-SHA-256, checked byte for byte against the `slh-dsa =0.2.0` crate grov's host uses (`scripts/key-vectors` makes the fixtures).
- `GrovKeysService.swift`, `GrovAuth.swift`: Grov Keys' own socket, `~/Library/GrovKeys/keys.sock`, with no SSH on the way. Each message is a 4-byte big-endian length and JSON: `{"op":"list"}` answers `{"keys":[{"algorithm","publicKey","fingerprint"}]}` (post-quantum first, public keys in base64); `{"op":"sign","fingerprint","payload"}` answers `{"signature"}` (base64) or `{"error"}` (`no_such_key`, `not_grov_auth`, `refused`, `unknown_op`, `malformed`). Only a `grov-auth-v1` payload is signed: UTF-8, LF line endings, no trailing newline, first line `grov-auth-v1`.
- `SSHMode.swift`: whether SSH is on (off on a new setup, on where git already signs through Grov Keys, the person's choice in `ssh.json` winning).
- `DeviceKey.swift`: the one thing a device key does, sign a 32-byte digest. `SecureEnclaveKey.swift` (macOS) finds Keeta Agent's key by its tag `com.keeta.agent.key` in the keychain group `2BG69HN56W.com.keeta.agent`, or makes one.
- `SSHAgent.swift`, `GrovKeysSocket.swift`, `GrovKeysPaths.swift`: while SSH is on, the SSH agent on `~/Library/GrovKeys/agent.sock`, served by whichever app runs; another app stands by and takes over when the first quits. Keeta Agent's old path `~/Library/KeetaAgent/Data/socket.ssh` leads to it.
- `SSHSignature.swift`: signatures in SSH's format, as `ssh-keygen -Y sign` writes them (Workspace's device registration signs its challenge in the namespace `workspace-device`).
- `GitSigning.swift`: git signs in SSH's format through Grov Keys, leaving a signing setup the person already has alone unless they replace it.
- `KeetaAccount.swift`: the key's `secp256r1` Keeta account address, and statements signed as that account (P1363 over SHA3-256).
- `WorkspaceConnect.swift`: Connect Workspace, which makes the key the person's device in Workspace through Workspace's page in their browser (Workspace spec 143): the page's address, the links back to `grov-keys://`, and the signed answer to Workspace's challenge.
- `GPGIdentity.swift`: the GPG identity's public half, kept in the app's folder.

```bash
swift test   # Linux or macOS; needs ssh-keygen, ssh-add and git on PATH
```

The tests talk to the agent with OpenSSH's own tools, check signatures with `ssh-keygen`, and commit with real git. The Secure Enclave key isn't covered by them, since no CI machine has one: check it on a Mac.
