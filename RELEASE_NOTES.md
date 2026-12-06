# Grov Keys release notes

## 2.2: Grov Keys, connected to Workspace Code

- **Grov Keys.** The app has a new name and icon. It keeps this Mac's Secure Enclave key, its GPG and SSH public keys and your Workspace connection. If git signs with this key, it now does so through `~/Library/GrovKeys`, which Grov Keys sets up by itself when it starts. Remove the earlier app from Applications after you install this one.
- **Post-quantum sign-in to Grov, with no SSH.** Grov Keys makes an SLH-DSA key (FIPS 205, hash-based) kept in the keychain for this Mac only, behind Touch ID, and signs Grov sign-ins with it over HTTPS. The Secure Enclave's P-256 key stays as a fallback. `grov` reaches Grov Keys on `~/Library/GrovKeys/keys.sock`, which signs only Grov sign-in payloads.
- **SSH is now a switch, for git repositories hosted elsewhere.** It is off on a new setup. If git on this Mac already signs through Grov Keys, SSH stays on until you turn it off; turning it off also stops git signing through Grov Keys, so commits keep working.
- **The menu bar key turns orange while a request waits on Touch ID**, so you can tell what is asking you to sign. It goes back to the plain key once you approve or deny.
- **Connect Workspace.** It opens Workspace, where you say yes while signed in. Grov Keys signs Workspace's one-time challenge after Touch ID, and Workspace keeps your Secure Enclave key as this Mac's signing key, so your commits from this Mac show as signed with Keeta. Grov Keys never holds a Workspace token.
- **Workspace Code only.** Grov Keys doesn't sign in to GitHub or add keys there. Keys an earlier version added to your GitHub account stay there until you remove them. Your keys and git's settings on this Mac stay as they are.
- **Only the connection this Mac started signs anything**, and only Workspace's registration challenge, in its own namespace. A link someone else sends you gets no signature.
- **Works beside Workspace for Mac.** When Workspace for Mac serves your key, Grov Keys stands by and takes over if Workspace quits.
- Needs macOS 13 or later.
