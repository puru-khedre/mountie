# Mountie: Outline (draft v0.1)

Ek terminal app jo multiple SFTP servers ko manage karta hai aur unhe Finder mein mount karta hai.
Engine: macFUSE + SSHFS. Manual steps ka reference `docs/` mein rakhenge.

---

## A. Aapke points (as given)

1. **Multiple connections banana**: guided form. Required aur optional fields alag.
2. **Connection edit karna.**
3. **Secure connect**: connect karne se pehle authentication (aapne sudo + fingerprint kaha).
4. **List + status**: sab connections, active/inactive, aur ek key se connect/disconnect.
5. **Interactive TUI**: Claude CLI jaisa intuitive (arrow keys, prompts, colors).
6. **Credentials bahut secure.**
7. **App ki apni home directory**: setup ke time banegi. Har connection ka folder usme hoga aur work directory wahin mount hogi.
8. **Mode choice**: read-only ya read/write. Default read-only.

---

## B. Connection ke fields

| Field | Required? | Note |
|---|---|---|
| name | required | unique, folder ka naam bhi yahi (`prod-hotwax`) |
| host | required | |
| username | required | |
| port | optional | default 22 |
| auth | required | password **ya** SSH key (key path + optional passphrase) |
| work directory (remote path) | optional | default `/` ya user ka home |
| default mode | optional | `ro` (default) / `rw` |
| group/tag | optional | prod / staging / uat / dev |
| note | optional | |

Secrets (password, passphrase) config file mein kabhi nahi jayenge (section D).

---

## C. Home directory layout (setup/`init` ke time banega)

```
~/Mountie/               <- Finder mein visible (sidebar mein add kar sakte hain)
├── prod-hotwax/             <- mount point, connect hone par remote files yahan dikhengi
├── uat-hotwax/
└── .mountie/                  <- hidden: connections.json (sirf non-secret metadata), logs/, state/
```

- Mount point folder pehle se ho to reuse hoga, warna banega.
- Disconnect ke baad folder khali rehta hai, delete nahi hota.
- Connection delete karne par folder tabhi hatega jab wo khali ho.

---

## D. Security design

- **Passwords sirf macOS Keychain mein.** Config file ya shell history mein nahi.
- SSHFS ko password `password_stdin` se dete hain, command-line argument se nahi. Isse `ps` mein password nahi dikhega.
- **Host key verification strict.** Pehli baar fingerprint dikhakar confirm karwayenge, phir `known_hosts` mein pin hoga. Fingerprint badla to connect block.
- SSH key auth ko encourage karenge. Password sirf fallback hai.
- Config aur logs ki permissions `0700/0600`. Logs mein secrets redact honge.
- **Auth gate (point 3)**: neeche "Open decisions" mein hai.

---

## E. Commands aur TUI

`mountie` (bina arguments) TUI kholta hai:

```
 SFTP Manager
 ● prod-hotwax   sftp.prod.example.com    RO   mounted     [d]isconnect
 ○ uat-hotwax    sftp.uat.example.com     --   idle        [c]onnect
 ○ dev-box       10.0.0.5                 --   idle
 [n]ew  [e]dit  [o]pen in Finder  [t]est  [x]delete  [q]uit
```

Scriptable commands (same logic, bina TUI):

```
mountie add | edit <name> | rm <name>
mountie ls                      # list + status
mountie connect <name> [--rw]   # default --ro
mountie disconnect <name|--all>
mountie open <name>             # Finder mein kholta hai
mountie test <name>             # connection check, mount nahi
mountie doctor                  # macFUSE / sshfs / permissions check
mountie import                  # FileZilla / ~/.ssh/config se connections
```

Status ka source: `mount` output + stale mount detection (server gaya, mount hang). Stale mount ko clean unmount offer karenge.

---

## F. Mere suggestions (aapne nahi kaha, lekin kaam ke honge)

1. **`doctor` + guided setup**: macFUSE/sshfs install aur macFUSE approval ke steps check karke batata hai.
2. **FileZilla import**: aap FileZilla se migrate kar rahe hain, to `sitemanager.xml` se connections ek baar mein aa jayein. Passwords Keychain mein jayenge.
3. **Production safety**: `prod` tag wale connection par lal color, aur `--rw` ke liye extra confirm.
4. **Reconnect/keepalive**: sleep/network drop ke baad hang na ho. `ServerAliveInterval` aur `reconnect` options lagenge.
5. **Finder mein sahi naam**: `volname` set karenge, taaki Finder sidebar mein "prod-hotwax" dikhe.
6. **`disconnect --all`**: ek command se sab band. Optionally Mac sleep par auto.
7. **Idle auto-disconnect** (optional): X minute inactivity ke baad unmount.
8. **Activity log**: kab, kisne, kis mode mein connect kiya.
9. **Jump host / bastion support** (optional): kai servers bastion ke peeche hote hain.

---

## F2. Background / lifecycle (new)

- **App ko khula rakhna zaruri nahi.** Har connection ek alag `sshfs` process hai jo mount banate hi background mein chalta hai. TUI ya CLI band karne se mount par koi asar nahi padta.
- Flow: `mountie` kholo -> connect karo -> app band. Baad mein naye terminal mein `mountie` kholo to status mount table se sach-much ka state dikhata hai.
- v1 mein koi daemon nahi, isliye koi hidden process ya extra attack surface nahi. Sirf sshfs processes.
- Optional v2: chhota `launchd` agent. Ye idle auto-disconnect, sleep/wake ke baad auto-reconnect aur login par auto-mount handle karega.
- Mac restart par mounts khatam ho jate hain (OS limitation). `mountie up` se "last active" set wapas mount ho sakta hai.

---

## G. Open decisions (aapka input chahiye)

1. **Point 3, sudo + fingerprint.**
   SSHFS mount karne ke liye normally sudo ki zarurat **nahi** hoti. Mere paas do options hain:
   - **(Recommended)** Password Keychain mein **Touch ID access control** ke saath rakhein. Touch ID ke bina password nikal hi nahi sakta. Sudo ki zarurat nahi, aur ye sudo se zyada strong hai.
   - Sudo + Touch ID (`pam_tid`) ek extra gate ki tarah. Iske liye ek baar system config badalni padegi.
   Dono saath bhi ho sakte hain.
2. **Language/stack: Rust + ratatui (recommended, product target ke wajah se).**
   Single static binary, Node runtime ki zarurat nahi, `brew install` se distribute hoga, aur Keychain/Touch ID native crates se direct hota hai (alag Swift helper nahi). Trade-off: development thodi slow aur code signing zaruri hai.
   Alternatives: TypeScript + Ink, Go + Bubble Tea.
3. **macFUSE approval** ek baar manually karni padegi, app ye automate nahi kar sakta. Is par aap theek hain?
4. **Auth types v1**: password + SSH key dono (decided).
5. **Naam/folder**: **Mountie** (decided). Command `mountie`, folder `~/Mountie/`. Trademark/crates.io/brew availability check baaki hai.
