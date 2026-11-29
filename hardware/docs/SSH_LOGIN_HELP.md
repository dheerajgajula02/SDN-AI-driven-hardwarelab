# Controller password-only SSH

Verified 2026-11-15: NetBird `10.9.8.126` is the controller, and password-only login succeeds. The server permits password authentication and has `MaxAuthTries 6`. Recent logs show connections reaching that attempt limit. An SSH agent offering several keys before password is the likely cause; server logs at the current verbosity do not identify every offered key.

```sh
ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password -o IdentityAgent=none sdn@10.9.8.126
```

For a persistent shortcut on the **connecting client**, add this host-specific entry to its SSH configuration:

```sshconfig
Host sdn-controller
    HostName 10.9.8.126
    User sdn
    PubkeyAuthentication no
    PreferredAuthentications password
    IdentityAgent none
```

Then use `ssh sdn-controller`. No server authentication settings were changed. No password is stored in this document. Private verification records are in `setup-evidence/controller-netbird-password-only-verification.json` and the matching recurring-authentication log checks.
