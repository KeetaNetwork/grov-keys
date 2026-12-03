# Grov Keys release notes

Grov Keys was called Signet before 3.0, and Keeta Agent before 2.0.

## 3.0: Signet is now Grov Keys, and works with Workspace Code, not GitHub

- **The new name.** Signet is now Grov Keys, with a new icon in the menu bar and in Applications. It keeps the same app identity, the same Secure Enclave key, the same socket and your Workspace connection. After you install Grov Keys, quit Signet and move it to the Trash.
- **Connect Workspace replaces Sync with GitHub.** It opens Workspace, where you say yes while signed in. Grov Keys signs Workspace's one-time challenge after Touch ID, and Workspace keeps your Secure Enclave key as this Mac's signing key, so your commits from this Mac show as signed with Keeta. Grov Keys never holds a Workspace token.
- **Grov Keys no longer signs in to GitHub or adds keys there.** Keys and approvals an earlier Signet added to your GitHub account stay there until you remove them. Your keys and git's settings on this Mac stay as they are.
- **Only the connection this Mac started signs anything**, and only Workspace's registration challenge, in its own namespace. A link someone else sends you gets no signature.

## 2.1: GitHub sign-in through Workspace

- **Signing in to GitHub goes through Workspace** at app.keeta.ai, because agent.keeta.com has been retired. Signet now has its own GitHub App, which can reach only your email addresses and your SSH, GPG and SSH signing keys, so GitHub asks you to approve Signet once more. Copies of Signet older than 2.1 can no longer connect GitHub. Keys you already added stay on your GitHub account.
- **A refused sign-in says why.** For example, it tells you when you didn't allow Signet on GitHub, or when GitHub couldn't finish the sign-in.
- **Only the sign-in this Mac started connects GitHub**, so a link someone else sends you can't add your keys to their account.

## 2.0: Keeta Agent is now Signet

- **The new name.** Keeta Agent is now Signet. It updates in place: the same app identity, the same Secure Enclave key, the same GPG and SSH public keys.
- **Signs in SSH's format.** A new setup points git at your Secure Enclave key in SSH's format, through a small helper that reaches Signet even from apps that don't pass `SSH_AUTH_SOCK` on, such as Xcode and Tower. A GPG setup you already have is left as it is.
- **GitHub verifies SSH-signed commits.** Connecting GitHub adds your SSH key as a signing key as well as for SSH. If you connected GitHub with Keeta Agent, connect again once to add it.
- **One socket, `~/Library/Signet/agent.sock`.** Keeta Agent's old path leads to it, so earlier setups keep working.
- **Works beside Workspace for Mac.** When Workspace for Mac serves your key, Signet stands by and takes over if Workspace quits. You can keep both installed.
- **Your GPG identity is kept** in `~/Library/Signet` (its public key, fingerprint and creation time), ready for signing without GnuPG.
- Needs macOS 13 or later.
