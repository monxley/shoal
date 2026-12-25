<div align="center">

<p align="center"><b>English</b> · <a href="README.ru.md">Русский</a></p>

<img src="docs/brand/lockup.png" alt="SHOAL — post-quantum private messenger" width="560">

**An anonymous, end-to-end-encrypted, post-quantum messenger built on the
[Ciphra](https://github.com/monxley/Ciphra) cryptographic core.**

*A message you cannot intercept, and if you do, cannot read —<br>and cannot tell who it was between.*

<sub>No phone numbers · no central account · Monero-style stealth addressing · a blind, replicated relay</sub>

[![Release](https://img.shields.io/github/v/release/monxley/shoal?label=release&color=f0972a)](https://github.com/monxley/shoal/releases/latest)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Website](https://img.shields.io/badge/website-monxley.github.io%2Fshoal-f0972a)](https://monxley.github.io/shoal/)
[![CI](https://github.com/monxley/shoal/actions/workflows/ci.yml/badge.svg)](https://github.com/monxley/shoal/actions/workflows/ci.yml)

</div>

![Shoal — your message among many: anonymous, post-quantum, private by design](docs/brand/keyvisual.png)

Shoal is a Session-class messenger — no phone numbers, no central account — that
borrows Monero / CryptoNote *stealth addressing* for recipient unlinkability and
reuses Ciphra's blind, replicated server as a store-and-forward relay.

## Install

**[v1.1.0](https://github.com/monxley/shoal/releases/latest)** — Android, signed,
sideloaded. Not on Google Play. Website: **[English](https://monxley.github.io/shoal/)**
· **[Русский](https://monxley.github.io/shoal/ru/)**

### F-Droid (recommended)

Add the project's own repository and Shoal updates like any other app — no Google
account, no Play Services, no re-sideloading each time:

```
https://monxley.github.io/shoal/fdroid/repo?fingerprint=ad4a315c9f6f92e7684d38d999e07594d287b312d06239bf5015809fa00a7b66
```

F-Droid pins that fingerprint when you add the repository. If it ever differs,
the repository is not this one. Builds there are signed with the same key as the
APKs below, so you can move between the two without reinstalling.

*(This is a repository we host and sign ourselves, not f-droid.org. f-droid.org
builds from source and signs with **its** key, which would mean a different
signature and no upgrade path from these APKs.)*

### Direct APK

Download `app-release.apk` from the
[latest release](https://github.com/monxley/shoal/releases/latest), then check it
before you trust it:

```sh
# 1. The file is the one we published.
sha256sum -c app-release.apk.sha256

# 2. The signature is ours. Every release carries the same certificate.
apksigner verify --print-certs app-release.apk
#    SHA-256: ad4a315c9f6f92e7684d38d999e07594d287b312d06239bf5015809fa00a7b66
```

A different fingerprint means the APK did not come from this project, whatever
the page it came from claims. Android will refuse to install it over a genuine
one anyway — that refusal is the protection working, not a bug.

> [!IMPORTANT]
> **Upgrading from v1.0.0?** That build was published as `io.github.monxley.aegis`.
> The rename to Shoal changed the package id to `io.github.monxley.shoal`, and
> Android treats a different package id as a different app: v1.1.0 installs
> alongside v1.0.0 and starts empty. **Back up your 24-word recovery phrase
> first** — Settings → Recovery phrase — restore it in the new app, check that
> your share code matches, and only then uninstall the old one. History stays
> in the old app. The phrase restores the identity, so people can still reach
> you at the same code.
>
> **Upgrading from v0.1–v0.3?** Those builds were signed with a different
> (development) key. Back up the recovery phrase, uninstall, then install the
> current release. Every release from v1.1.0 on installs over its predecessor.

> [!WARNING]
> **Alpha software, with no external security audit.** The protocol and its
> implementation may contain flaws. Don't rely on it where being wrong would put
> someone in danger.

### Build it yourself

Everything below `Build & run it yourself` builds the same app from source. The
console-only path, for a plain Linux box with no GUI:

```sh
curl -fsSL https://raw.githubusercontent.com/monxley/shoal/main/deploy/build-apk.sh | bash
```

## Status

**v1.1.0 is released** — a signed Android build, published on GitHub Releases and
through the project's own F-Droid repository, with an emulator install-and-launch
check standing between every build and a release.

**All five protocol layers are implemented, and folded into one client.** Under
the hood: identity & stealth addressing, the post-quantum session core (PQXDH
handshake + Double Ratchet), ML-DSA-65 prekey-bundle signing (authenticity), an
ongoing post-quantum ratchet, blind store-and-forward delivery with sealed-sender
envelopes, **Sphinx onion routing** with a non-malleable **LIONESS** payload, and
**Loopix** mixing + cover traffic. A standalone **`shoal-core`** upgrade adds
**PQ-Sphinx** (hybrid X25519 + ML-KEM-768, BLAKE3, uniform 2 KiB cells),
Loopix shaping on the client and the blind relay, and unlinkable
**Ristretto255 VOPRF** anti-spam tokens. `ShoalClient` ties them into one messenger API,
and it runs over a **live Ciphra blind server** (`shoal-relay`). `shoal-api`
wraps it into a UI-facing engine (identity, contacts, chat history), and a
**Flutter app** (`app/`) drives that engine over `flutter_rust_bridge` —
Android-first, with an iOS alpha and a Linux run path. The protocol is specified
first, so the code is an implementation of a *reviewed spec*.

- 📄 **[SHOAL_PROTOCOL.md](SHOAL_PROTOCOL.md)** — the full protocol design:
  identity & stealth addressing, PQXDH handshake, post-quantum Double Ratchet,
  blind store-and-forward delivery, and the onion-routing / mixnet layer.
- 🧮 **[docs/CRYPTO_MATH.md](docs/CRYPTO_MATH.md)** — the exact mathematics of
  every process: group operations, byte-precise KDF inputs, correctness proofs,
  and the security assumption each step rests on.
- 🗺️ **[ROADMAP.md](ROADMAP.md)** — where the project is going: near-term UX,
  the pre-release foundation work, message content, platforms (incl. iOS), and
  deeper network anonymity.
- 🔍 **[SECURITY_AUDIT.md](SECURITY_AUDIT.md)** — an internal security review of
  the protocol and implementation (findings + fix order). Not a substitute for
  the external audit, which remains a release blocker.

```console
$ cargo test --all
shoal-crypto  : 42 ok   # RFC 7748/8439/5869/4231, FIPS 180-4/202/203/204, ML-KEM + ML-DSA
shoal-identity: 18 ok   # stealth addressing, identity signing, Shoal ID key binding
shoal-session : 23 ok   # PQXDH, Double Ratchet, PQ ratchet, signed bundles, e2e authenticity
shoal-mailbox : 10 ok   # sealed-sender envelopes, blind relay, full-stack message delivery
shoal-net     : 22 ok   # Sphinx (LIONESS payload) + Loopix Poisson mixing & cover traffic
shoal-relay   :  3 ok   # a full conversation over a live in-process Ciphra blind server
shoal-mix     : 13 ok   # networked mix nodes, gossiped directory, MixnetStore, SURB receive
shoal-client  : 10 ok   # one-identity messenger: conversations, multi-peer, MITM rejection
shoal-api     : 39 ok   # UI engine, replies, forwards, attachments, reactions, mixnet
```

The **Flutter app** (`app/`) is the interface on top of `shoal-api`; see
[app/README.md](app/README.md) for the build.

## Screenshots

The Android app — Android-first, anonymous by default, private under pressure.

<table>
  <tr>
    <td width="33%"><img src="docs/screenshots/chats.jpg" alt="Chats — Mixnet, anonymous send"/><br/><sub><b>Chats.</b> Anonymous send over the mixnet.</sub></td>
    <td width="33%"><img src="docs/screenshots/contacts.jpg" alt="Contacts — each entry shows its Shoal ID"/><br/><sub><b>Contacts.</b> Every entry carries the Shoal ID it belongs to.</sub></td>
    <td width="33%"><img src="docs/screenshots/lock.jpg" alt="Lock screen — password, biometrics, hold to wipe"/><br/><sub><b>Lock screen.</b> Password or biometrics; hold to wipe everything.</sub></td>
  </tr>
  <tr>
    <td width="33%"><img src="docs/screenshots/settings.jpg" alt="Settings — share code, security, privacy, network"/><br/><sub><b>Settings.</b> Share code up top; the rest by section.</sub></td>
    <td width="33%"><img src="docs/screenshots/add-contact.jpg" alt="Add contact — paste their share code"/><br/><sub><b>Add contact.</b> Swap codes both ways, then check the safety number.</sub></td>
    <td width="33%"><img src="docs/screenshots/nodes.jpg" alt="Network nodes — add your own, route only through them"/><br/><sub><b>Nodes.</b> Add your own by host:port; route only through them.</sub></td>
  </tr>
</table>

## The core, from Rust

`ShoalClient` is the whole messenger behind one type — one identity backs the
shareable Shoal ID, the view key, the handshake key, and the signing key; PQXDH
sessions and the Double Ratchet are established and reused automatically; every
message goes out as a sealed-sender envelope over a blind relay.

```rust
use shoal_client::ShoalClient;
use shoal_mailbox::InMemoryStore;

let mut alice = ShoalClient::generate();
let mut bob   = ShoalClient::generate();
let mut relay = InMemoryStore::new();          // a blind store-and-forward relay

// Alice starts a conversation from Bob's published Shoal ID + prekey bundle.
alice.start_conversation(&mut relay, &bob.shoal_id(), &bob.bundle(), b"hi bob").unwrap();

// Bob scans the relay (which learns neither who it is for nor from) and reads it.
let inbox = bob.receive(&relay);
assert_eq!(inbox[0].message, b"hi bob");

// Bob replies on the now-established session; Alice reads it.
bob.send(&mut relay, &inbox[0].from, b"hi alice").unwrap();
assert_eq!(alice.receive(&relay)[0].message, b"hi alice");
```

### Project map

```
Shoal/
├── SHOAL_PROTOCOL.md        # protocol design (all 5 layers)
├── docs/CRYPTO_MATH.md      # exact mathematics + security assumptions
└── crates/
    ├── shoal-crypto/        # zero-dep primitives, RFC/FIPS test-vector verified
    │   └── src/             #   x25519 · ml_kem · ml_dsa · aead(chacha20+poly1305)
    │                        #   keccak · sha256 · sha512 · blake3 · ristretto255
    │                        #   voprf (RFC 9497) · hmac/hkdf · rand
    ├── shoal-core/          # PQ-Sphinx 2 KiB cells, Loopix shaping, VOPRF relay
    │   └── src/             #   pq_sphinx · loopix · relay · config (UniFFI/WASM)
    ├── shoal-identity/      # Phase 0 — Layer 1
    │   └── src/             #   identity.rs (keys, signing, Shoal ID) · stealth.rs
    ├── shoal-session/       # Phases 1–1.6 — Layers 2–3
    │   └── src/             #   bundle.rs (signed prekeys) · pqxdh.rs · ratchet.rs (PQ)
    ├── shoal-mailbox/       # Phase 2 — Layer 4a
    │   └── src/             #   sealed-sender envelopes over a blind store-and-forward relay
    ├── shoal-net/           # Phases 3–3.5 — Layer 4b
    │   └── src/             #   lib.rs (Sphinx + LIONESS) · loopix.rs (mix + cover) · rng.rs
    ├── shoal-relay/         # CiphraStore: MailboxStore over a live Ciphra blind server
    │   └── src/             #   lib.rs (CiphraStore) · tests/ (live in-process server)
    ├── shoal-relay-server/  # `shoal-relay-server` binary: run your own blind relay
    │   └── src/             #   main.rs (persistent, pinnable Ciphra blind server)
    ├── shoal-mix/           # the mixnet: networked Sphinx mix nodes + MixnetStore
    │   └── src/             #   MixService (forward/deliver) · MixnetStore (onion send)
    ├── shoal-client/        # the messenger: one identity, one API over all layers
    │   └── src/             #   lib.rs (ShoalClient) · wire.rs (envelope inner format)
    └── shoal-api/           # UI-facing engine (ShoalApp): identity, contacts, chat, poll
        └── src/             #   lib.rs (ShoalApp) · wire.rs (prekey-bundle byte format)

app/                         # Flutter interface (Android-first, iOS alpha, Linux run path)
├── rust/                    #   flutter_rust_bridge crate wrapping shoal-api
└── lib/                     #   Dart UI: theme, engine wrapper, screens
```

Dependency flow: every `shoal-*` crate builds on `shoal-crypto`; `shoal-client`
sits on identity + session + mailbox. The only outside dependency is
`shoal-relay` → Ciphra's `ciphra-net` (the companion project, reached as a git
dependency) for the live blind-server client — still nothing from crates.io.

### Roadmap

| Phase | Scope | Status |
|---|---|---|
| 0 | Identity, Shoal IDs, stealth addressing | ✅ implemented |
| 1 | PQXDH handshake + post-quantum Double Ratchet | ✅ implemented |
| 1.5 | ML-DSA-65 prekey-bundle signing, Shoal ID key binding (authenticity, G8) | ✅ implemented |
| 1.6 | Ongoing PQ ratchet — ML-KEM re-encapsulation into the root KDF (§4) | ✅ implemented |
| 2 | Blind store-and-forward delivery, sealed sender | ✅ implemented |
| 3 | Sphinx onion routing (fixed-size layered packets) | ✅ implemented |
| 3.5 | Loopix mixing — Poisson delays + cover traffic (§6.2) | ✅ implemented |
| — | Hardening: non-malleable LIONESS onion payload (anti-tagging) | ✅ implemented |
| — | `shoal-relay`: `MailboxStore` over a live Ciphra blind server | ✅ implemented |
| — | `ShoalClient`: one-identity messenger API over all layers | ✅ implemented |
| — | `shoal-api` + Flutter app: UI engine and Android/Linux interface | ✅ implemented |
| — | `shoal-relay-server`: run your own blind relay (persistent, pinnable) | ✅ implemented |
| — | Session persistence: sessions, contacts & history survive a restart | ✅ implemented |
| — | `shoal-mix`: networked Sphinx mixnet + onion-routed send path (`MixnetStore`) | ✅ implemented |
| — | Node auto-discovery: gossiped directory, clients bootstrap onto the net | ✅ implemented |
| — | `ShoalApp::create_on_network`: zero-setup, auto-discover + route over mixnet | ✅ implemented |
| — | Opt-in node: any client can also be a mix forwarder (in-app toggle) | ✅ implemented |
| — | Loopix mix delays + client cover traffic | ✅ implemented |
| — | Cross-provider mail sharding (recipient's provider from its view key) | ✅ implemented |
| — | Turnkey full node (`--mix`) + Docker/systemd deploy + Flutter CI | ✅ implemented |
| — | Sphinx reply blocks (SURBs): create / wrap / recover primitive | ✅ implemented |
| — | Receive-path anonymity: SURB poll-through-mixnet protocol | ✅ implemented |
| — | Anonymous receive in the app (`create_on_network_with_receive`, node mode) | ✅ implemented |
| — | Proof-of-work node admission (Sybil resistance, no stake/money) | ✅ implemented |
| — | Message-length padding to buckets (hide length from traffic analysis) | ✅ implemented |
| — | Safety numbers (SAS) — human-verifiable MITM detection | ✅ implemented |
| — | Poisson cover traffic from the app on the mixnet | ✅ implemented |
| — | Console VPS deploy (`deploy/install.sh`): zero-config headless node | ✅ implemented |
| — | Console APK build (`deploy/build-apk.sh`): rootless, from a phone + VPS | ✅ implemented |
| — | Delivery & read receipts (sent · delivered · read), inside the ratchet | ✅ implemented |
| — | Self-healing mailbox connection (survives dropped / half-open mobile links) | ✅ implemented |
| — | In-app profile & identity reset; connection status, message times in the UI | ✅ implemented |
| — | App-lock password: master seed encrypted at rest (PBKDF2 + ChaCha20-Poly1305) | ✅ implemented |
| — | Network nodes view: browse the gossiped directory, star preferred nodes | ✅ implemented |
| — | Opt-in new-message notifications (content-free, privacy-preserving) | ✅ implemented |
| — | Self-cleaning mailbox: node TTL sweep so it can't fill the disk | ✅ implemented |
| — | Node mode gate: reject local IPs, 20-min verify, online/offline node list | ✅ implemented |
| — | 24-word recovery phrase: back up & restore the identity | ✅ implemented |
| — | Disappearing messages: per-chat timer, synced, auto-pruned both sides | ✅ implemented |
| — | Screenshot / screen-recording block (Android `FLAG_SECURE`, on by default, toggleable) | ✅ implemented |
| — | Resilient send: local copy is kept and auto-retried if delivery fails (never lost) | ✅ implemented |
| — | Duress / decoy password: a second password opens an empty decoy account | ✅ implemented |
| — | Panic wipe: hold-to-confirm instant erase, from the lock screen or Settings | ✅ implemented |
| — | Biometric unlock: fingerprint / face over the app password (keystore-held key) | ✅ implemented |
| — | Chat management: pin to top, manual reorder, delete for me / for everyone | ✅ implemented |
| — | 24/7 background operation: foreground service keeps receiving (on by default) | ✅ implemented |
| — | Auto-update check against GitHub releases, with a prominent "update or it may break" prompt | ✅ implemented |
| — | Own nodes: add host:port and route exclusively through your own infrastructure | ✅ implemented |
| — | SOCKS5 / Tor proxy (chainable): route all traffic through a proxy, Tor, or app→SOCKS5→Tor | ✅ implemented |
| — | App disguise: swap the launcher icon + name to a decoy (calculator / notes / weather) | ✅ implemented |
| — | Notes: a local-only self-chat, never networked, encrypted at rest with a seed-derived key | ✅ implemented |
| — | Notes password: optional second layer (PBKDF2 ~314k), needs seed **and** password; panic-wipe | ✅ implemented |
| — | Encrypted at rest by default: state & notes sealed with seed-derived keys; seed in the Keystore | ✅ implemented |
| — | Auto-lock (inactivity / on background) + wipe after N failed unlock attempts; block a contact | ✅ implemented |
| — | Images, voice notes, file attachments, reactions | ✅ implemented |
| — | Edit / delete a single message; per-chat password; local search | ✅ implemented |
| — | Reply / quote, forward, multi-select and copy | ✅ implemented |
| — | Root / emulator warning; anonymity levels (hops + cover cadence) | ✅ implemented |
| — | PQ-Sphinx 2 KiB cells (X25519 + ML-KEM-768 + BLAKE3) | ✅ implemented |
| — | Loopix cover traffic + mix delay on client and blind relay | ✅ implemented |
| — | Ristretto255 VOPRF anti-spam tokens (mint / spend / double-spend) | ✅ implemented |
| — | `shoal-core` crate boundary + RAM-only relay config and failover | ✅ implemented |
| — | Own F-Droid repository, signed with the same key as the GitHub APKs | ✅ implemented |

All five protocol layers have a working, tested implementation with a
non-malleable **LIONESS** onion payload; `ShoalClient` unifies them into one
messenger, and `shoal-relay` runs a full conversation over a **live Ciphra blind
server** (an in-process `ciphra-server` in the test). On top, `shoal-api` exposes
a UI-facing engine and a **Flutter app** (`app/`) provides the interface.
Conversations **survive a restart**: `ShoalApp` serializes its sessions (the
Double Ratchet, including skipped-message keys), contacts, and history, and the
app restores them on launch. The **mixnet** (`shoal-mix`) turns `shoal-net`'s
Sphinx routing into a networked layer: `MixnetStore` onion-routes each send
through a random path of mix nodes to a provider, so no single node links the
sender to the deposited message. Messages carry **delivery & read receipts**
(sent · delivered · read), riding inside the Double Ratchet so the network sees
only sealed envelopes, and the mailbox connection is **self-healing** — it
reconnects through a dropped or half-open mobile link, so receiving survives a
network change. Sending is resilient too: the local copy is stored **first,
unconditionally**, so a message never vanishes on a transient relay failure —
it is marked *failed* and **auto-retried** on the next poll (and can be tapped
to retry). The app also hardens against physical coercion: the screen is
**FLAG_SECURE** by default (no screenshots or screen recording, blank in the app
switcher; toggleable in Settings), a **duress password** opens an empty decoy account instead of the
real one — which stays encrypted and hidden — and a **panic wipe** (hold to
confirm) erases everything from the lock screen or Settings. It can also
**disguise** itself — the launcher icon and name become an ordinary calculator,
notes, or weather app (Android `activity-alias` swapped at runtime), while Shoal
opens as normal behind the decoy. The app keeps
receiving **24/7**: an Android foreground service (on by default, opt-out in
Settings) holds the process alive so the poll loop drains the mailbox even in
the background — no push infrastructure, and the node stays uncluttered. For
network-level privacy you can add **your own nodes** (host:port) and route
*exclusively* through them, and/or send **all** traffic through a **SOCKS5
proxy or Tor** (Orbot) so the entry node sees the proxy/Tor exit, not your IP.
What remains is hardening, not new layers: an external security
audit (a release blocker, as for Ciphra), the SPQR KEM-chunking size
optimization, and group messaging. Note: a scannable QR is **not** on the list — a
post-quantum share code (ML-KEM + ML-DSA bundle) is ~8 KB, far past a QR's
~3 KB ceiling, so identities are shared by copyable code.

**Who runs the nodes.** End users run nothing — a fresh install calls
`create_on_network`, **auto-discovers** the node set from a bootstrap address
(the directory gossips between nodes, so it stays current without a new build),
and routes over the mixnet. The node layer is **opt-in**: any client *can* also
be a mix forwarder (a Settings toggle, on by default on always-on desktop/Linux,
off + constrained on battery-powered Android), so the network is powered by
volunteers, not forced onto every phone. This keeps a stable, less Sybil-prone
node set — the same reason Session, Tor, and Nym use vetted/staked nodes rather
than "every phone is a relay".

Mail is **sharded across providers**: a message is onion-routed to the provider
its recipient polls, chosen deterministically from the recipient's view key, so
no node learns the pairing. A full node (blind mailbox + mix + directory) is one
command — `shoal-relay-server --mix` (see [`deploy/`](deploy/) for Docker /
systemd) — and CI compiles both the Rust workspace and the Flutter app on every
push.

**Receive-path anonymity** is implemented on the Sphinx **reply-block (SURB)**
primitive (`Surb::create` / `SurbHeader::wrap` / `Surb::recover`, with a distinct
`SURB_MARKER` exit that returns the reply still onion-wrapped for the creator to
peel). A recipient issues SURBs routed back to its own node and onion-routes a
fetch request to its provider; the provider answers each with an envelope routed
back through a SURB, so it **never learns who is asking** (`shoal-mix` proves the
whole flow end to end in a test: the recipient recovers and opens its mail with
its view key). `ShoalApp::create_on_network_with_receive` wires it into the app:
on a reachable device with node mode on, the app runs its own node and polls
through the mixnet, so the provider never learns who is polling (an integration
test drives two apps end to end). This needs the recipient reachable, so it pairs
with node mode; NATed phones keep the direct poll until a bidirectional
poll-through-mixnet circuit lands.

## Build & run it yourself

Shoal is two things: a **Rust core** (the crypto + protocol, buildable anywhere
Rust runs) and a **Flutter app** on top of it. You can exercise the core from a
terminal in seconds; the app needs the Flutter toolchain.

### 1. The core, in a terminal

Only [Rust](https://rustup.rs) (stable) is required — nothing from crates.io; the
one external dependency (Ciphra) is fetched as a git dependency.

```sh
git clone https://github.com/monxley/shoal
cd Shoal

cargo test --all        # run every layer's test vectors + end-to-end tests
cargo build --release    # build all crates
```

That builds and verifies the whole protocol (identity, PQXDH, ratchet, mailbox,
Sphinx/Loopix, the live-relay integration). The `## Quick start` snippet above is
a runnable program: drop it into `fn main()` of a crate that depends on
`shoal-client` + `shoal-mailbox`.

### 2. Run your own relay

To message someone on another network you need a **relay both of you can
reach** — a Ciphra blind server that stores sealed envelopes it can neither read
nor attribute. `shoal-relay-server` is that, turnkey:

```sh
# On a host with a public IP / forwarded port (a VPS, a home server):
cargo run -p shoal-relay-server --release -- --listen 0.0.0.0:5077 --data /var/lib/shoal-relay
```

On first run it creates a persistent transport identity in `<data>/relay_key`
and prints its **public key** — clients can pin that to defeat a
first-connection MITM. Restarting keeps the same key and all stored envelopes.
The process holds no data keys; everything it stores or serves is ciphertext.

Then both participants point their client at it:

```rust
let mut me = shoal_api::ShoalApp::create_with_relay(seed, "relay.example:5077".into())?;
```

In the app, put `relay.example:5077` in the **relay** field on first launch.
Both sides must use the **same** relay; a message is stored there until the
recipient polls for it.

### 3. The app, on your phone (Android)

**One-command build, no desktop.** If all you have is a phone and a VPS, build
the APK on the VPS entirely from the console — it installs a JDK, Flutter, the
Android SDK/NDK, and Rust **under `$HOME` with no root**, generates the bindings,
cross-compiles the engine, and emits an installable APK:

```sh
curl -fsSL https://raw.githubusercontent.com/monxley/shoal/main/deploy/build-apk.sh | bash
```

and stand up a node just as headlessly (`deploy/install.sh`, see step 2). The
manual toolchain path below is for a desktop with Flutter already set up.

**Prerequisites**, once:

- [Flutter SDK](https://docs.flutter.dev/get-started/install) (3.3+) and the
  Android SDK + NDK (installed via Android Studio, or `sdkmanager`).
- Rust with the Android targets and the bridge tooling:

  ```sh
  rustup target add aarch64-linux-android armv7-linux-androideabi \
                    x86_64-linux-android i686-linux-android
  cargo install flutter_rust_bridge_codegen cargo-ndk
  ```

**Build & run** (from the repo root):

```sh
cd app

# 1. Scaffold the platform folders the first time (android/, linux/ …).
flutter create --platforms=android,linux .

# 2. Generate the Dart↔Rust bindings from shoal-api (writes lib/src/rust/).
flutter_rust_bridge_codegen generate

# 3. Compile the Rust engine for Android into the app's jniLibs.
cd rust
cargo ndk -o ../android/app/src/main/jniLibs build --release
cd ..

# 4. Plug in a phone (USB debugging on) or start an emulator, then:
flutter devices        # confirm your phone is listed
flutter run --release  # builds the APK, installs it, and launches Shoal
```

To leave an installed APK you can sideload later:

```sh
flutter build apk --release
# → build/app/outputs/flutter-apk/app-release.apk
```

**Signing — do this once, before sharing a build with anyone.**

Android identifies an app by its signing key: two APKs with the same package
name but different keys are, to Android, different apps that refuse to replace
one another. On the phone that appears as a bare **"App not installed"** with no
reason given.

Without a key of its own, Gradle falls back to `~/.android/debug.keystore` — and
a fresh CI runner has no such file, so Gradle **generates a new random one every
run**. Every CI build is therefore signed by a different key than the last, and
none can be installed over its predecessor. That is permanent until the project
has a stable key; rebuilding will not help.

```sh
deploy/make-release-key.sh
```

It writes `shoal-release.jks`, prints its SHA-256 fingerprint and a random
passphrase, and gives you the four `gh secret set` commands to run. **Back the
keystore up** — losing it strands every installed user on the version they have,
with no way to update.

`.gitignore` already refuses `*.jks` and `key.properties`, and the CI step writes
`key.properties` without echoing it, so neither the key nor its passphrase can
reach the repository or the public build log.

Until those secrets exist, CI still builds — but it names the artifact
`shoal-apk-DEBUG-SIGNED-cannot-update-in-place` rather than `shoal-release-apk`,
and the last step of the job prints the certificate that actually signed it. A
debug-signed APK installs on a clean device and runs; it just cannot update, and
it is evidence of nothing about who built it, since the debug key is public.

To build locally with the same key:

```sh
KEYSTORE=/path/to/shoal-release.jks KEYSTORE_PASSWORD=… \
KEY_ALIAS=shoal KEY_PASSWORD=… \
  deploy/build-apk.sh
```

**Package name.** The app installs as `io.github.monxley.shoal`. Override with
`SHOAL_APPLICATION_ID` if you publish under your own domain — but note that
changing it makes a *different* app as far as Android is concerned, so existing
installs stay put rather than updating.

**Releases & auto-update.** Tagging `v*` runs `.github/workflows/release.yml`,
which builds a signed APK and attaches it — with its SHA-256 — to a GitHub
Release. The app checks those releases on launch and prompts when a newer one
exists, comparing its own `versionName` against the tag, so bump `version:` in
`app/pubspec.yaml` to match before tagging:

```sh
# after bumping version: in app/pubspec.yaml
git tag v1.1.1 && git push origin v1.1.1
```

The release workflow stamps `versionName` from the tag. A local
`flutter build` reads `pubspec.yaml`, so keep that version equal to the
latest release.

The release workflow **refuses to publish a debug-signed APK**, before building
rather than after. CI may fall back to the debug key — a broken build is worth
looking at either way — but a release signed with Android's public debug key
cannot be installed over the previous version and would strand everyone who
took it. Set the four signing secrets first.

Tags may include a leading `v` and are compared numerically (`1.10.0` > `1.9.0`);
pre-release/build suffixes are ignored.

**Linux desktop** (same engine, no Android tooling needed):

```sh
cd app
flutter create --platforms=linux .     # first time only
flutter_rust_bridge_codegen generate
flutter run -d linux
```

> **Note on `record`.** `record_linux` 0.7.2 — the Linux voice backend the
> `record` plugin endorses — does not compile against the interface it resolves
> against: it is missing `startStream`, and its `hasPermission` lost a named
> argument. `record` imports it *unconditionally*, so the broken file is
> compiled on every platform, Android included, and the release APK could not be
> built at all.
>
> `app/third_party/record_linux` is a local stand-in, wired in through
> `dependency_overrides`. It satisfies the interface via `noSuchMethod` — so it
> cannot break again when that interface gains a member — and **throws** on use
> rather than pretending to record. Voice notes therefore do not work on Linux
> desktop; everything else, playback included, does. Delete the package and the
> override once `record` ships a Linux implementation matching its own
> interface.

On first launch the app mints an identity locally (no phone number, no email)
and joins the anonymous mixnet with zero setup (an **Advanced** sheet offers a
specific relay or an offline mode). Share your code from **Settings → Your
profile** (or the identity screen) and add a contact by pasting theirs; sent
messages show **sent · delivered · read** ticks. See
[app/README.md](app/README.md) for the architecture.

## Design in brief

| Layer | Protocol (published, not invented) | Property |
|---|---|---|
| Identity | CryptoNote-style stealth addressing (DH-only) | recipient anonymity |
| Handshake | PQXDH (X25519 + ML-KEM-768) | post-quantum key agreement |
| Conversation | Post-quantum Double Ratchet | forward & post-compromise secrecy |
| Delivery | Ciphra blind server + sealed sender | sender anonymity, no plaintext |
| Network | Sphinx onion routing → Loopix mixnet | traffic-analysis resistance |
| PQ-Sphinx | Hybrid X25519 + ML-KEM-768, BLAKE3, 2 KiB cells | post-quantum onion layers, uniform packets |
| Anti-spam | Ristretto255 VOPRF (RFC 9497) + spent nullifiers | rate-limit without accounts or IP tracking |

Every cryptographic *primitive* Shoal needs (ChaCha20-Poly1305, X25519,
ML-KEM-768, ML-DSA-65, HKDF/HMAC/SHA-3, BLAKE3, ristretto255, SHA-512) is
implemented from the primary specifications and test-vector-verified in
`shoal-crypto`. Shoal is protocol-assembly on top of that core.

### PQ-Sphinx, Loopix shaping, and VOPRF anti-spam

`shoal-core` is the binding-ready boundary for the post-quantum mixnet upgrade:

- **PQ-Sphinx.** Each hop derives a hybrid key from X25519 and ML-KEM-768.
  BLAKE3 is the KDF, stream cipher, and MAC. The payload is a uniform
  **2048-byte cell**; dummy cover cells use the same wire size. A multi-hop
  ML-KEM-768 ciphertext is 1088 bytes, so the fixed packet is the hybrid
  header plus that 2 KiB cell — every hop still sees one identical length,
  and peels exactly one layer.
- **Loopix.** Clients emit Poisson drop-cover cells. Relays hold each packet
  for an independent exponential delay (default mean 2 s, inside 1..3 s).
  Deterministic unit tests set the mean delay to 0 ms.
- **VOPRF anti-spam.** A client mints a single-use token with a blind
  Ristretto255 VOPRF (RFC 9497) and a batch DLEQ proof. The relay stores
  spent nullifiers in a RAM-only set per epoch. There are no accounts, no
  IP tracking, and mint is unlinkable from spend.
- **RAM-only relay config.** Secrets are zeroized on drop, disk logs are
  refused, and clients fail over across an ordered relay list.

```rust
use shoal_core::{unwrap_path, PqMix, PqPacket};

let mixes: Vec<_> = (0..3).map(|i| PqMix::from_seed(&[i + 1; 32])).collect();
let path: Vec<_> = mixes.iter().map(|m| m.public_hop()).collect();
let packet = PqPacket::seal(&path, b"2 KiB cell").unwrap();
assert_eq!(unwrap_path(&mixes, packet).unwrap(), b"2 KiB cell");
```

## Guiding rule

**Implement, don't invent.** Shoal writes well-studied protocols from scratch on
Ciphra's primitives. It does not design new cryptography. See
[SHOAL_PROTOCOL.md §1](SHOAL_PROTOCOL.md).

## Real-World Usage Examples

`shoal-core` has no separate CLI. Save the program below as `crates/shoal-core/examples/readme_demo.rs` in a checkout and run it. The mix seeds are synthetic test seeds, and `203.0.113.10` / `203.0.113.11` are RFC 5737 documentation addresses.

```sh
cargo run --release -p shoal-core --example readme_demo
```

```rust
use shoal_core::config::{failover, RelayConfig, RelayEndpoint};
use shoal_core::loopix::{drop_cover, CellMix, CoverClient, LoopixConfig};
use shoal_core::pq_sphinx::{unwrap_path, PqMix, PqPacket, CELL_LEN, PACKET_LEN};
use shoal_core::relay::{mint_token, BlindRelay};
use shoal_net::rng::ChaChaRng;

fn main() {
    // 1. PQ-Sphinx: seal a message into a fixed-size packet over 3 hops.
    let mixes: Vec<_> = (0..3).map(|i| PqMix::from_seed(&[10 + i as u8; 32])).collect();
    let path: Vec<_> = mixes.iter().map(|m| m.public_hop()).collect();
    let packet = PqPacket::seal(&path, b"hello over 3 hops").unwrap();
    println!("cell_len={CELL_LEN} packet_len={PACKET_LEN} wire_len={}", packet.to_bytes().len());
    let mut pkt = packet;
    for (i, mix) in mixes.iter().enumerate() {
        match mix.process(&pkt).unwrap() {
            shoal_core::PqProcessed::Forward { packet, .. } => {
                println!("hop {i}: forward, wire_len={}", packet.to_bytes().len());
                pkt = *packet;
            }
            shoal_core::PqProcessed::Deliver { payload } => {
                println!("hop {i}: deliver {:?}", String::from_utf8_lossy(&payload));
            }
            shoal_core::PqProcessed::Drop => println!("hop {i}: drop"),
        }
    }

    // 2. Loopix: cover cells share the wire size; mix delays are exponential.
    let dummy = drop_cover(&path).unwrap().to_bytes();
    let real = PqPacket::seal(&path, b"real cell").unwrap().to_bytes();
    println!("real_len={} dummy_len={}", real.len(), dummy.len());
    println!(
        "dummy payload empty: {}",
        unwrap_path(&mixes, PqPacket::from_bytes(&dummy).unwrap()).unwrap().is_empty()
    );
    let cfg = LoopixConfig::default();
    let cover = CoverClient::new(cfg.clone());
    let mut rng = ChaChaRng::from_seed([4u8; 32]);
    let gaps: Vec<String> = (0..5).map(|_| format!("{:.2}", cover.next_gap_secs(&mut rng))).collect();
    println!("cover gaps, s: {}", gaps.join(", "));
    let mut mix = CellMix::new(cfg);
    mix.enqueue(real, 0.0, &mut rng);
    mix.enqueue(dummy, 0.0, &mut rng);
    println!("released at t=0: {}, still queued: {}", mix.pop_due(0.0).len(), mix.len());
    println!("released by t=60s: {}", mix.pop_due(60.0).len());

    // 3. VOPRF anti-spam: mint, spend once, reject the replay.
    let relay = BlindRelay::new(&[3u8; 32], RelayConfig::deterministic());
    let public = relay.voprf_public();
    let (token, _) = mint_token(|blinded| relay.evaluate_one(blinded), &public).unwrap();
    let packet = PqPacket::seal(&[relay.public_hop()], b"spam-checked").unwrap();
    println!("first submit: {:?}", relay.submit(&packet.to_bytes(), &token));
    let delivered: Vec<String> = relay
        .take_delivered()
        .iter()
        .map(|m| String::from_utf8_lossy(m).into_owned())
        .collect();
    println!("delivered: {delivered:?}");
    println!("replay submit: {:?}", relay.submit(&packet.to_bytes(), &token));
    println!("spent nullifiers: {}", relay.spent_count());

    // 4. Multi-relay failover (RFC 5737 documentation addresses first).
    let cfg = RelayConfig::default()
        .with_failover(&["203.0.113.10:5077", "203.0.113.11:5077", "127.0.0.1:5077"]);
    println!(
        "ram_only={} disk_logs={} mean_delay_ms={}",
        cfg.ram_only, cfg.disk_logs, cfg.mean_delay_ms
    );
    let live = BlindRelay::new(&[8u8; 32], RelayConfig::deterministic());
    let public = live.voprf_public();
    let mut tried = Vec::new();
    let token = failover(&cfg.failover, |ep: &RelayEndpoint| {
        tried.push(ep.addr.clone());
        if ep.addr != "127.0.0.1:5077" {
            Err("unreachable")
        } else {
            mint_token(|b| live.evaluate_one(b), &public)
                .map(|(t, _)| t)
                .ok_or("mint failed")
        }
    })
    .unwrap();
    println!("tried: {}", tried.join(" -> "));
    let packet = PqPacket::seal(&[live.public_hop()], b"via failover").unwrap();
    live.submit(&packet.to_bytes(), &token).unwrap();
    println!("delivered: {:?}", String::from_utf8_lossy(&live.take_delivered()[0]));
}
```

Output of that run:

```text
cell_len=2048 packet_len=5456 wire_len=5456
hop 0: forward, wire_len=5456
hop 1: forward, wire_len=5456
hop 2: deliver "hello over 3 hops"
real_len=5456 dummy_len=5456
dummy payload empty: true
cover gaps, s: 5.80, 5.62, 1.71, 5.65, 27.77
released at t=0: 0, still queued: 2
released by t=60s: 2
first submit: Ok(())
delivered: ["spam-checked"]
replay submit: Err(DoubleSpend)
spent nullifiers: 1
ram_only=true disk_logs=false mean_delay_ms=2000
tried: 203.0.113.10:5077 -> 203.0.113.11:5077 -> 127.0.0.1:5077
delivered: "via failover"
```

What the four parts show:

1. **PQ-Sphinx 2 KiB cell.** The payload rides in a 2048-byte cell; the full packet is 5456 bytes at every hop, and the last hop delivers the original bytes.
2. **Loopix cover shaping.** A drop-cover dummy has the same wire length as a real cell and is discarded at the exit (empty payload). Cover gaps are Poisson with the default mean of 5 s, and the mix holds packets for an exponential delay (default mean 2 s), so nothing is released at the instant it arrives.
3. **VOPRF anti-spam.** The client mints a single-use token blindly; the first `submit` is accepted, and replaying the same token returns `Err(DoubleSpend)`. The relay keeps one spent nullifier.
4. **Multi-relay failover.** `RelayConfig::with_failover` keeps an ordered list. `failover` tries each endpoint in order and uses the first one that answers. The configuration stays RAM-only with disk logs refused.


## License

[Apache-2.0](LICENSE)

## Support Shoal

Shoal is free, open, and built to keep private conversations private. If it's
worth something to you, a donation funds the work — especially the external
security audit that stands between the code and a real release.

- **BTC** — `bc1qlakzxqgaahuqf7newzfc4dfnhk4knnm4pht6q3`
- **ETH** — `0x6be4c971f7c7e765ab92a9f1eed4098ffdf77805`

Thank you. 🛡️
