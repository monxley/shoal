# Shoal — Development Roadmap

This is the forward-looking plan. For **what already ships**, see the status
table in the [README](README.md) and the protocol design in
[SHOAL_PROTOCOL.md](SHOAL_PROTOCOL.md). For known security gaps and their
priority, see [SECURITY_AUDIT.md](SECURITY_AUDIT.md).

**Where the project stands:** all five protocol layers are implemented and
tested (10 Rust crates, 179 tests), with a Flutter app (Android-first), a
signed v1.1.0 release, a self-hosted F-Droid repository, and turnkey
node/APK deploy scripts. CI runs the Rust suite, the Flutter APK build, and
an emulator install-and-launch check on every push. The remaining gaps are
**infrastructure** (a single seed node) and **verification** (no external
audit). Reply, quote, forward, and multi-select are in the conversation
screen. The roadmap is ordered to close the remaining gaps by leverage.

Status legend: 🔜 next · 📋 planned · 🔬 research / hard · ⏳ future

---

## Horizon 1 — near-term UX

| # | Item | Notes |
|---|---|---|
| 1.1 | ✅ **Reply / quote, forward, multi-select + copy** | Done — quote frame inside the ratchet; older peers still see the message text |
| 1.2 | ✅ **Root / emulator detection** with a warning | Done — `device_integrity.dart`, banner on the chat list |
| 1.3 | ✅ Per-chat password (lock an individual conversation) | Done — sealed history, messages buffer while locked |
| 1.4 | ✅ Edit / delete a **single** message for both sides | Done — `MSG_EDIT` and `MSG_DELETE_ONE` |
| 1.5 | ✅ Local chat search | Done — on-device search across contacts and history |

## Horizon 2 — foundation before a public release (**critical**)

| # | Item | Why it blocks a real release |
|---|---|---|
| 2.1 | 📋 **2–3 independent relay/mix nodes** (not one seed IP) | Today a single node is a SPOF; mixing needs ≥2 nodes to give any anonymity |
| 2.2 | ✅ **CI** | Done — GitHub Actions runs `cargo test`, clippy, the APK build, and an emulator smoke test |
| 2.3 | ✅ **Release-signed APK** with a fixed, held signing key | Done — every release since v1.0.0 is signed with the held key `ad4a315c…a7b66` |
| 2.4 | ✅ **Constant-time ML-KEM decapsulation** (audit F-1) | Done — masked compare + byte-wise select on the FO reject path |
| 2.5 | ⚠️ **Stronger password KDF** (audit F-2) | PBKDF2 raised to 600k (done); memory-hard **Argon2id** still to do |
| 2.6 | ✅ `getrandom(2)`-based RNG (audit F-3) | Done — getrandom(2) with a cached `/dev/urandom` fallback |
| 2.7 | 📋 SPQR KEM-chunking | Shrinks the ~2.3 KB per-message ratchet header (Signal's optimization) |
| 2.8 | 📋 Real BIP-39 wordlist | Replace the generated syllable list before it locks in old phrases |
| 2.9 | ⏳ **External security audit** | Listed in the protocol as a release blocker. Until then: honestly "alpha" |

## Horizon 3 — message content

| # | Item | Difficulty |
|---|---|---|
| 3.1 | ✅ **Images** (downscale + encrypt + chunk across fixed 4 KB Sphinx packets) | Done — chunked transfer sub-protocol, reassembled by index |
| 3.2 | ✅ Voice messages | Done — hold-to-record, waveform, chunked over the same channel |
| 3.3 | ✅ File attachments | Done — any file, sealed at rest, opens via the OS |
| 3.4 | 📋 Typing / presence (opt-in, inside the ratchet) | Low — but a metadata trade-off, off by default |
| 3.5 | ✅ Message reactions | Done — one emoji per side, synced both ways |
| 3.6 | ✅ Reply-to / quoted messages | Done — `MSG_QUOTE` carries the target id and a short preview |

**On the attachment sub-protocol (3.1–3.3).** The mixnet carries fixed-size
Sphinx payloads, so anything larger than one packet is split into chunks that
each ride in their own end-to-end-encrypted message and are reassembled by
index (duplicates and out-of-order arrival both handled). Attachment bytes are
kept **out of the app-state blob** — that blob is rewritten on every change —
and stored as individual files sealed under the state key, so nothing is ever
written in the clear. A guard test keeps the chunk size inside the onion packet
budget, since exceeding it would silently stop attachments routing.

## Horizon 4 — distribution & platforms

| # | Item | Notes |
|---|---|---|
| 4.1 | ✅ **Own F-Droid repository** | Done — signed with the same key as the GitHub APKs. A listing on f-droid.org is a separate submission and is still open |
| 4.2 | 📋 **Linux desktop** | The engine and UI can be run with `flutter run -d linux`; there is no packaged desktop release, and the UI is still a single column |
| 4.3 | 🧪 **iOS** (alpha) | Buildable now via `deploy/build-ios.sh` (macOS + Xcode). Core + UI + Face ID work; background receive is degraded and screenshots can't be blocked — see the section below |
| 4.4 | 📋 In-app APK update (no browser hop) | `REQUEST_INSTALL_PACKAGES` + FileProvider + downloader (noted in the updater) |

## Horizon 5 — network & anonymity (deepening)

| # | Item | Why |
|---|---|---|
| 5.1 | 🔬 Anonymous receive for **NAT'd phones** | SURB receive currently needs node mode + a public IP; phones poll the provider directly |
| 5.2 | 🔬 Signed node directory / eclipse-attack resistance | A malicious bootstrap can currently serve a fake "network" |
| 5.3 | 📋 Prekey / one-time-prekey rotation & replenishment | One-time prekeys should be a replenished pool, not a static bundle |
| 5.4 | 🔬 **Group messaging** (sender keys) | Sealed sender + groups is a separate protocol; deferred (§4.4) |
| 5.5 | 🔬 Multi-device | Conflicts with the "one seed = one identity" model; needs a linking design |

---

## iOS support (alpha)

iOS is now **buildable** — `deploy/build-ios.sh` (on a Mac with Xcode) cross-
compiles the Rust engine into a static library, scaffolds the `ios/` folder,
wires in the native glue, and produces a runnable app. It remains **alpha**
because a few things that are trivial on Android need a different design on iOS
and are still partial. What the build gives you today vs. what is still open:

**What ports for free**
- The **entire Rust core** (all 10 crates) compiles for `aarch64-apple-ios` and
  the simulator targets with no logic changes — it is dependency-light Rust with
  no platform assumptions beyond the RNG.
- The **Flutter UI** runs on iOS as-is; `flutter_rust_bridge` supports iOS, so
  the `ShoalEngine` handle works the same way.

**Done in the alpha build**
- ✅ **RNG.** The `/dev/urandom` file read (see audit F-3 / M-001) is replaced on
  Apple platforms by a dependency-free `getentropy(3)` path in
  `shoal-crypto::rand` — no fd, kernel CSPRNG, the recommended source on iOS.
- ✅ **Face ID / Touch ID.** `local_auth` + `flutter_secure_storage` map to the
  iOS Keychain (Secure Enclave where available); the build adds the required
  `NSFaceIDUsageDescription` so the unlock flow works.
- ✅ **App-switcher privacy.** `AppDelegate` blurs the app snapshot when it
  resigns active, so the multitasking preview doesn't leak a conversation.

**Still open on iOS**
- **Background delivery.** Android's foreground `dataSync` service (24/7 receive)
  has no iOS equivalent. iOS forbids long-running background sockets; the design
  there is **push-triggered wake** — either silent push (needs a push service the
  user's provider can reach without deanonymizing them, which is a research
  problem) or `BGProcessingTask` best-effort background fetch. The build declares
  the `fetch` background mode, but expect **degraded, not continuous**, background
  receive on iOS. This is the single biggest gap.
- **Screenshot blocking.** Android `FLAG_SECURE` has **no iOS equivalent** — iOS
  can only *detect* a screenshot after the fact (`userDidTakeScreenshot`), which
  the app wires up, and blur on app-switch (done), but it **cannot prevent**
  capture while the app is open. The disguise feature (launcher `activity-alias`)
  also has no iOS analogue (no icon/alias swapping) and stays Android-only. These
  device-hardening features (§1.4) are **partial on iOS**, and the UI says so
  rather than silently dropping them.
- **Distribution.** No sideloading: iOS ships only via the **App Store** (or
  TestFlight / enterprise / AltStore-style sideload). `build-ios.sh` stops at an
  unsigned build; signing is a Xcode/Apple-ID step. App Store review of an
  anonymous E2EE messenger with disguise/duress features is a real risk and needs
  its own plan (the auto-update flow in Horizon 4.4 is Android-only and won't
  apply), as does the encryption export self-classification.

---

## Guiding constraints (unchanged)

- **Implement, don't invent.** Only published cryptographic designs; no homemade
  crypto. (The self-rolled *implementations* of those designs are exactly why the
  external audit in 2.9 is a hard release blocker.)
- **The relay stays blind.** No feature may make a node able to link sender and
  recipient.
- **Honest scope.** Ship scoped, stated guarantees (§1.1) with their limits
  (§1.3); never claim "unbreakable" or "secure" before an external audit.
