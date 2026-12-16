# Design log

A running record of how this project's design came together and why. It covers the planning so far and the first piece of code: the identity and device-key work (roadmap step 0). It explains decisions, not code. The implementation lives in the repository itself.

---

## 1. What this is and why it exists

The goal is a Discord-style app (communities, channels, voice rooms, private 1:1 chats) where clients talk **directly to each other**, with no central server run by the developer.

It is a **learning project first**. The point is to understand peer-to-peer networking and the security it needs at a low level, so sockets, framing, NAT traversal, the DHT client and the encryption protocols are written by hand. It may grow into something bigger later, but every early decision is judged by "what will I learn from building this?" as well as "is this a good design?"

### Principles, in priority order

0. **Build it yourself where that's reasonable.** The exceptions are crypto primitives, audio codecs and probably the GUI.
1. **Privacy first.** Everything is end-to-end encrypted, there are no accounts tied to an email or phone number, and metadata is kept to a minimum. When a feature conflicts with privacy, privacy wins.
2. **Serverless except as a last resort.** Any third-party infrastructure must be unable to read content, and must be optional or replaceable.
3. **Hands-off for the developer.** No hosting costs, and the network keeps working if nobody maintains it.
4. **Open source,** so anyone can audit the client and protocol.

### The one hard rule

Write the **protocols** yourself (Noise handshake, X3DH, Double Ratchet, group keys), but **never the primitives** (ciphers, curves, hashes, MACs, randomness). Hand-written primitives fail silently, through timing leaks, bad nonces or edge cases, while looking like they work. Primitives come from the Go standard library and `golang.org/x/crypto`. Protocol code is tested against published test vectors and treated as "learning grade" until someone else reviews it.

---

## 2. Why Go

Go, Rust and C were considered.

- **C** is the most low-level, but adds memory-safety bugs on top of networking bugs.
- **Rust** needs third-party crates for all crypto and an async runtime for networking.
- **Go** has sockets (`net`) and almost every crypto primitive needed (`crypto/ed25519`, `crypto/ecdh`, `crypto/sha256`, `crypto/hkdf`, `crypto/pbkdf2`, `crypto/rand`) in the standard library. It's memory safe, goroutines make juggling many peer connections easy, and `gomobile` offers a path to mobile later.

Go gets closest to "zero third-party dependencies", which suits the build-it-yourself goal.

---

## 3. Architecture at a glance

### Identity without accounts

There is no sign-up server. An identity is an **Ed25519 keypair** made on the user's device, and the public key *is* the user ID.

- **Display names are claims, not handles.** Without a server nobody can guarantee a name is unique, so the UI shows a name plus a tag derived from the key: a short tag for display (`alice#a3f9`), a longer ~10-character tag for search, and the full key or a QR code in friend codes. Short tags can be faked by grinding keys, so they're never used to add someone.
- **Verification** works like Signal: scan a QR code in person or compare a safety number.
- **Uniqueness inside a community** comes from the owner's signed member list. There are no global usernames.
- **Recovery** uses a seed phrase (BIP39 format). Lose both the device and the phrase and the identity is gone, because there is nobody to reset it.
- **Each device has its own key**, signed by the identity key in a device certificate. Losing a device means publishing a signed revocation, not changing identity.

### Discovery: the BitTorrent Mainline DHT

Rather than build a private DHT that nobody else runs, the client implements the Mainline protocol (BEP5: KRPC, bencode, Kademlia routing) and BEP44 signed mutable records **by hand**, then talks to the real network of millions of nodes. BEP44 records are signed with Ed25519, the same key type as the identity key, so a user's record can sit under their identity key. Records hold a signed device list, current addresses and preferred relays. They're capped at 1000 bytes and expire after about two hours, so devices republish regularly. Lookups use a **date-salted key** so strangers can't track who looks up whom over time.

### Message delivery

Tried in order until one works:

1. Direct peer-to-peer when both sides are online.
2. Online friends or community peers hold the encrypted message.
3. The recipient's own optional mailbox node (an old PC running the app headless).
4. Public Nostr relays, on by default, so a brand-new user with no friends online still gets offline messages. Relays only ever see encrypted blobs.

### Communities

Every member keeps a replica of the community state. Authority comes from **signatures, not a server**: the owner's key signs admin actions, mods get signed capabilities, and every client verifies every action itself. This means a community keeps working while its owner is offline.

### Accepted exceptions

A few third parties are unavoidable or worth it, and each is tracked in a dependency register: a reachable bootstrap/rendezvous node for NAT traversal, the public Mainline DHT, Nostr relays, and later mobile push and app stores. Update checks against GitHub Releases are allowed because they only *pull* public, signed builds and send nothing about the user. They can be turned off.

---

## 4. The roadmap

Each stage ends with something that works.

| Stage | What gets built |
|---|---|
| 0. Account ID | Seed phrase, identity key, per-device key and signed certificate, key file. Start menu with *Create* and *Restore* |
| 1. Peer-to-peer | TCP and length-prefixed framing, Noise `XX` handshake with the device key, LAN discovery, reliable UDP, NAT traversal (rendezvous, hole punching, relay fallback) |
| 2. Friending and messaging | Friend codes (text and QR), signed friend requests, 1:1 chat while both are online |
| 3. Local storage | Encrypted message history and friends list |
| 4. Voice | 1:1 calls, then small groups |
| 5. DHT and devices | Mainline DHT client, *Link a device by QR*, syncing the signed device list to friends |
| 6. Offline messages | X3DH and Double Ratchet, then the delivery chain from §3 |
| 7. Communities | Group chats with text and voice channels |
| 8. GUI | Replace the terminal UI |
| 9. Releases | Signed builds and an in-app updater |

A few ordering choices are worth explaining:

- **The device key comes in stage 0**, not stage 5. The Noise handshake in stage 1 needs a per-device static key from the very first launch. Only *linking more* devices waits.
- **Connect and encrypt before friending.** A friend request needs a connection to travel over and a handshake proving who is on the other end.
- **Framing before message types.** Decide how bytes are delimited on the socket before inventing anything to send.
- **NAT traversal lives in stage 1.** Without it, friends on different home networks can't connect and voice only works on a LAN.

**Future idea: peer-assisted restore.** Restoring from a seed phrase gives back the identity, but not the friends, history or community memberships stored on the old device. The idea is that a restored client sends a signed request to its friends, who send back what they hold, and the client then republishes its device list. Open questions: how a friend tells a real restore from a replay or a stolen phrase, and how much each friend should hand back.

---

## 5. Step 0 in practice: identity and device keys

This is the first code written. What follows is the design as it settled, including the mistakes that shaped it.

### 5.1 The identity file

The identity is saved as JSON in `keys/identity.json`. It holds a format version, the display name, the identity public key, the 32-byte Ed25519 seed, and this device's X25519 private key. The directory is created with permissions `0700` and the file with `0600`, so only the owning user can read it.

**Why store the seed and not the expanded private key?** The seed is the canonical secret: `ed25519.NewKeyFromSeed` rebuilds the full key from it. Storing both would be redundant and could get out of sync.

**Loading is defensive.** On load the code checks:

- the format version is one it understands,
- every key has the right length,
- the seed actually rebuilds the stored public key (catches corruption or a hand-edited file),
- the device private key bytes are accepted by `ecdh.X25519().NewPrivateKey`, which rejects bad input rather than silently using it.

**Versioning.** The file is on format version 2. Version 1 didn't have a device key. Rather than write a migration for a format only test identities ever used, v1 files are rejected and test identities are regenerated. Migrations can wait until real users exist.

Passphrase encryption of this file (Argon2id plus an AEAD) is still on the plan for this stage.

### 5.2 One X25519 key per device

Each device gets its own **X25519** key from `crypto/ecdh`, created by a small `NewDeviceKey()` function. X25519 is for key agreement, which is what the Noise handshake needs. Signing stays with the Ed25519 identity key.

Giving every device its own key means a single device can be revoked without touching the identity, and a device's key never has to leave it.

### 5.3 Where the device code lives

The question came up: should device certificates get their own package?

Not yet. Device code stays in the `identity` package, in its own file (`devices.go`). Certificates are signed by the identity key and verified against it, so the two are tightly coupled, and splitting them now would invite Go **import cycles** (identity needs certificates, certificates need identity). A separate package (something like `devicesync`) makes sense later, when syncing device lists *over the network* arrives, because that's a genuinely different job.

The rule taken from this: **split packages by job, not by file length.** A long file is fine; a package boundary should mean a different responsibility.

### 5.4 The device certificate

A certificate says "this identity vouches for this device". Its fields:

| Field | Type | Notes |
|---|---|---|
| Version | small integer | Certificate format version |
| Identity public key | 32 bytes | Who signed it |
| Device public key | 32 bytes | The X25519 key it vouches for |
| Device name | string | e.g. `alice-laptop`, 1 to 64 bytes |
| Created at | `int64` Unix seconds | From `time.Now().Unix()` |
| Signature | 64 bytes, plain `[]byte` | Ed25519 over the signing bytes below |

**Certificates are immutable.** Renaming a device or changing anything else means issuing a new certificate, not editing an old one. That keeps "what was signed" and "what is stored" from ever drifting apart.

### 5.5 Deterministic signing bytes

You can't sign a Go struct, only bytes, and the verifier must rebuild **exactly the same bytes** from the same fields. JSON is a poor fit for this, because field order, whitespace and escaping can vary between encoders. So the bytes are built by hand with `append` and `encoding/binary` (`BigEndian.AppendUint16`, `BigEndian.AppendUint64`), in a fixed order:

| # | Field | Encoding |
|---|---|---|
| 1 | Domain label | the ASCII bytes `devicecert-v1` |
| 2 | Version | fixed-width integer |
| 3 | Identity public key | 32 raw bytes |
| 4 | Name length | `uint16`, big-endian |
| 5 | Name | raw bytes |
| 6 | Device public key | 32 raw bytes |
| 7 | Created at | `uint64`, big-endian |

This logic lives in a single function, `signBytes`, which both signing and verification call. Signing is a separate function, so verification can reuse `signBytes` without signing anything.

**Lessons learned building this:**

- **`Append*` returns a new slice.** `binary.BigEndian.AppendUint16(b, x)` doesn't modify `b` in place; the result must be assigned back (`b = ...`). Forgetting this silently drops the field, and the signature still "works" because signing and verifying make the same mistake.
- **Pick integer widths that fit the data.** A Unix timestamp doesn't fit in a `uint16`; truncating it means two different times can sign identically. Timestamps get a `uint64`.
- **Length prefixes go *before* variable-length fields.** Without one, the name `"ab"` followed by `"c"` and the name `"a"` followed by `"bc"` produce the same bytes, so one signature would cover two different meanings. With the length first, a reader always knows where the field ends.
- **Domain separation.** The leading `devicecert-v1` label means a signature over a certificate can never be passed off as a signature over some other message type that happens to share a byte layout. Every signed type gets its own label, and the `-v1` lets the layout change later without ambiguity.

### 5.6 Validation

- Device names must be 1 to 64 bytes.
- `VerifyCertificate` checks **every field's size with `len()` first**. This matters because `ed25519.Verify` can panic when given a public key of the wrong size, and a peer controls what they send.
- Then it rebuilds the signing bytes and checks the signature.
- It must also check that the certificate's identity key **equals the identity you expected**. A certificate signed by the key inside it is only self-consistent: anyone can make one of those. The check only means something when it's tied to an identity you already trust, such as one from a friend code.

### 5.7 The device list

Friends need to know *all* of a user's devices, and which have been revoked. That's the signed device list:

| Field | Notes |
|---|---|
| Format version | Its own constant, separate from the certificate's format version |
| Identity public key | Owner of the list |
| List version | `uint64` counter. Every change bumps it, and the higher number wins |
| Certificates | One per active device |
| Revoked device keys | Public keys of removed devices |
| Updated at (optional) | For display only |
| Signature | By the identity key |

**Why a counter and not a timestamp?** Clocks on personal devices are unreliable, and an attacker who saved an old list could replay it. A strictly increasing counter means a client simply refuses any list with a lower version than one it has already seen (rollback protection). The optional timestamp is for showing "last changed" in the UI and is never used to decide which list wins.

The list has its own signing bytes, built the same way, with a few additions:

| # | Field | Encoding |
|---|---|---|
| 1 | Domain label | `devicelist-v1` |
| 2 | Format version | fixed-width integer |
| 3 | Identity public key | 32 bytes |
| 4 | List version | `uint64` |
| 5 | Certificate count | integer, before the certificates |
| 6 | Each certificate | length prefix, then that certificate's signing bytes plus its signature |
| 7 | Revoked count | integer, before the revoked keys |
| 8 | Each revoked key | 32 bytes |

Counts go before each list, and each certificate chunk is length-prefixed, for the same reason as the name length: so no two different lists can ever produce the same bytes.

### 5.8 Code layout and flow

Responsibilities are split by file:

- **`devices.go`** holds the logic: `GenerateCertificate`, `NewDeviceList` (creates version 1 with one certificate, verifying it first, and uses empty non-nil slices so the JSON shows `[]` rather than `null`), the verify functions, and later `AddDevice` / `RevokeDevice`, which bump the version and re-sign.
- **`manage.go`** holds file I/O only: `Save` / `Load` for the secret `identity.json`, and separate `SaveDeviceList` / `LoadDeviceList` for the public `devices/devicelist.json`, possibly sharing a private `writeJSON` helper. Secret and public data live in different files because they have different rules about who may see them.

**Save functions only write; the setup flow decides what to write.** That keeps file I/O dumb and testable:

- *Create* or *Restore*: `GenerateCertificate` → `NewDeviceList` → `SaveDeviceList`.
- Later changes: load → modify → save.

*Restore* currently creates a fresh version 1 list. That's knowingly incomplete: the real list may already be at a higher version on the user's other devices, so there's a TODO to fetch the existing list from peers once networking exists.

### 5.9 Status and next steps

**Done:** certificate generation and verification.

**In progress:** device list signing bytes and signing.

**Next:**

1. `VerifyDeviceList`.
2. Save and load for the device list.
3. Tests in `devices_test.go`: a valid certificate passes; a tampered name fails; a tampered signature fails; a certificate checked against the wrong identity fails.

After that comes stage 1: sockets, framing, and the Noise handshake that will carry these certificates between peers.
