# Changelog

Semantic versioning. While the LUD-25 draft is unmerged, `0.x` minor bumps may
carry breaking changes; pin an exact version.

## 0.4.0 - 2026-12-06

**Breaking wire update.** Use a mint that supports form POST swaps and timed
certificates. Re-fetch a current certificate for a previously issued note
before treating it as certified.

- Track LUD-25 and LUD-26 at `b071263` and pin conformance 0.19.0.
- Send form POST swaps and public note lookups. Read timed certificates and
  keep historical certificate and spend readers for migration.
- Use structured fees and mint credit, add melt polling and sign tagged
  LUD-26 registration proofs.

## 0.3.0 - 2026-11-05

**Breaking**, for wallets as much as for code. Follows LUD-26 as split out of
LUD-25 (lnurl/luds `b62b8bf` and `a6c4652`, both marked BREAKING, through
`92e430f`), matching `lnurlcash-core` 0.3.0 and 0.3.1, and grades against
`lnurlcash-conformance` 0.16.2. CI's conformance checkout moves to `v0.16.2`.

### What breaks for people's wallets

- **Every seed-derived key-path note gets a new key.** A wallet on this
  version that only scans the LUD-26 tree finds none of the notes it minted
  under 0.2.x. Before or while upgrading, scan the old tree with the
  `Legacy*` functions below and rotate every note found into a LUD-26 key.
  Until then the notes are safe, just invisible to the new scan.
- **Every registered Lightning Address stops working.** Its `cx1` is the old
  64-byte shape, which LUD-26 mints no longer decode, and the old proof key
  (purpose 0, index 0) is no share's key. Register a share's `cx1` again;
  how a mint carries over the usernames it held is the mint's call.
- **Certificates issued before luds `92abbb3`** sign no domain. They still
  verify, reported `CertifiedOverLegacyQ`; a mint should re-issue `c` on the
  next informational GET.
- **Hosts with a port** (`localhost:3338`) now derive from the bare hostname,
  so a development wallet against one sees a different tree again.
- **LUD-25's exact `already in use` is now a spent note**, as luds `92abbb3`
  words it for a burned note at the informational GET and the callback alike.
  `classifyNoteError` used to read it as an output refusal, so a caller
  matching `errors.Is(err, ErrOutputInUse)` for it no longer matches. It
  reads as `IsSpent`, so a refused mutation carries its fresh secrets as any
  spent refusal does. lnurl-mint's older `Output already in use.` stays
  `ErrOutputInUse`. The same reason also refuses an output that is already
  somebody's note, and the wording alone cannot tell the two apart: this
  package's rotate, split and merge mint to fresh secrets, so for them it is
  the spent input; a caller that named its own outputs looks its inputs up.
  `IsAlreadyInUse(err)` matches the reason in either reading.

### Derivation is plain BIP-32 (LUD-26)

- `DeriveServiceRoot(root, domain)`: `S = m/139'/d1/d2/d3/d4`, the domain
  reduced to its lowercase hostname without port first, the string every
  signature at that mint commits to.
- `NotePath` (`WalletNotePath`, `ChangeNotePath`, `ShareNotePath`) and
  `DeriveNoteKey(S, path)` returning `NoteKey{SecretKey, Pubkey, OutputKey}`:
  wallet notes `S/a'/0/i`, change `S/a'/1/i`, share notes `S/a'/2/n'/i`.
  Accounts and shares are hardened, a note index must be below 2^31.
  `ChainWallet`, `ChainChange`, `ChainShare`.
- `DeriveShareNode(S, account, share)`, and `CashNodeToCx1` of it.
- `Cx1` is now `{ChainCode, Pubkey}` with a 33-byte compressed key, BIP-32's
  order, encoded as 65 bytes (113 characters). `EncodeCx1` takes a `Cx1`
  rather than two keys, and `DecodeCx1` refuses a key that is not a
  compressed point and the old 64-byte shape. `Cx1.PubkeyXOnly()` is what
  proofs verify against.
- `DeriveNotePubkey(cx1, index)` returns `Q` by BIP-32 CKDpub, what a mint
  credits a registered share with. `DeriveCashChildPub` and
  `CashNodePublicKey` are the primitives, checked against BIP-32's own
  vector 1.
- `DeriveNostrServiceRoot(secretKey, domain)` replaces
  `DeriveNostrAddressNode`: the same LUD-26 tree from the Nostr seed.
- Removed: `NotePurposeWallet`, `NotePurposeChange`,
  `NotePurposeLightningAddress`, `DeriveNoteSecretKey`, the four-argument
  `DeriveNotePubkey`, `DeriveCashAddressNode` and `DeriveNostrAddressNode`.

### The old tweak, read only

`LegacyBranchNode(root, host)` (the host as stored, port included),
`LegacyCx1Of`, `LegacyCx1`, `EncodeLegacyCx1`/`DecodeLegacyCx1`,
`LegacyDeriveNotePubkey(cx1, purpose, index)` and
`LegacyDeriveNoteSecretKey(node, purpose, index)`, with `purpose` one of
`LegacyPurposeWallet`, `LegacyPurposeChange`, `LegacyPurposeLightningAddress`,
or `LegacyPurposeNone` for the scheme before purposes (luds `6e865b1`), which
0.2.0 could no longer derive. For finding and sweeping notes only.

### Registration proofs

Signed by the share's own key and bound to the `cx1`:
`AddressProofMessage`, `AddressProofDigest` and `SignAddressProof` take a
`cx1` (empty for `unregister`) and an `update` action:

- `register`: `LNURLcash:register:<domain>:<username>:<cx1>`
- `update`: `LNURLcash:update:<domain>:<username>:<new cx1>`, by the key on
  file; a PUT also carries a `register` proof by the new share
- `unregister`: `LNURLcash:unregister:<domain>:<username>`, no `cx1`

The username is lowercased. New `VerifyAddressProof(signer, signature, ...)`
is the SERVICE's check, against `x(P)` of the signer's `cx1`.

### Certificates bind the domain

- `NoteSignatureMessage(k1, domain, amount)`,
  `NoteSignatureMessageForHash(id, domain, amount)` and their digests sign
  `LNURLcash:<domain>:<amount_msat>:<hex(Q)>`, and return an error for a domain
  that names none. `LegacyNoteSignatureMessageForHash` and
  `LegacyNoteSignatureDigestForHash` build the old message.
- New `VerifyNoteCertificate(id, domain, amount, cs1, mintPubkey)` checks a
  current certificate only: an amount-bearing `cs1` stating the amount it
  signs, recovery id last. New `VerifyLegacyNoteSignatureHash` checks the old
  message, in either recovery-id layout and from raw hex too.
- `VerifyNoteSignatureHash` and `VerifyNoteSignatureForKey` take the domain.
  They and `VerifyNoteSignature` fall back to the old messages:
  `CertifiedOverLegacyQ` is new, beside `CertifiedOverHash`.
- `DecodeCs1WithAmount` refuses a recovery id above 3.

### Fees and internal transfers

- `MintFee.AddressFeeMsat` (with `HasAddressFee`): LUD-26's third `Mint fees`
  value. The token is now found anywhere in the `text/plain` entry and its
  values end at whitespace: `Mint fees: 1000 , 2000` no longer parses, and
  `Mint fees: 0,0,21000` is an address fee alone. Values above 2^53 are not
  read.
- `InternalTransferRequest(payRequest, noteDomain, k1, amountMsat)` and
  `ParseInternalTransfer`: a whole note sent to a Lightning Address's callback
  at the note's own mint. Refused before anything is sent unless the
  address's `withdrawLink` is on the note's domain.

### Tests

The conformance vectors are graded in new `lud26_vectors_test.go`: part2.json
and nostr-seed.json (every account's wallet, change and share notes, `cx1`s,
`ck1`s, registration proofs and certificates), the legacy tweak cases, and
spec-vectors.json's `lud25` and `lud26` (both BIP-32 test seeds), whose shape
changed: `vector1` to `vector5` became `lud25` and `lud26`.

## 0.2.0 - 2026-09-29

**Breaking.** All four changes below alter public signatures or derived
values, and a `ck1`/`cx1` produced by 0.1.0 is not what this version produces.

### Derivation purposes, `c`/`c2` and `text/cpub` (LUD-25 `50d740a`)

**Breaking.** Note keys derived by earlier builds are not what this version
derives, and the derivation functions take a purpose. Graded against the
`lnurlcash-conformance` 0.15.0 vectors, which also carry the superseded
scheme as a negative.

- The note tweak is `t = tagged_hash("LNURLcash/derive", P || chaincode ||
  ser32(purpose) || ser32(i)) mod n`. `DeriveNotePubkey` and
  `DeriveNoteSecretKey` take `purpose` before `i`, with the constants
  `NotePurposeWallet` (0: wallet notes, a split's `p1`, the address proof key
  at index 0), `NotePurposeChange` (1: a split's `p2`) and
  `NotePurposeLightningAddress` (2: auto-mint and internal transfer).
- Certificates are `c` (and `c2` for a split's change) in withdraw responses
  and on the informational GET, and a certified note URL carries `&c=`. New
  URLs and rewrites emit `c`; the legacy `sig`, `sig2` and `&sig=` are still
  read. The registration-proof request parameter stays `sig`.
- The internal-transfer hint is `text/cpub` (formerly `text/xpub`). This module
  does not parse payRequest metadata, so there is no code change; callers
  should accept both.

### Every note is a taproot output key (LUD-25 `6e865b1`)

LUD-25's unified taproot model (luds `6e865b1`, "unified taproot
verification"): every note is a BIP-341 output key `Q`, named `cp1<Q>` and
filed by the mint under `hex(Q)`, and a `k1` is a spend of it. A bearer note
is the one-leaf hashlock `OP_SHA256 <h> OP_EQUAL` under BIP-341's NUMS key, so
its 64-hex preimage and hex `h` keep working as short forms. Graded against
`lnurlcash-conformance` 0.14.0: LUD-25's own vectors 1 to 5, the new
`spends.json`, and the regenerated `part2.json` and `nostr-seed.json`, plus
the mock mint's new model. No dependency was added: the canonical spend
transaction never changes shape, so its sighash is built by hand.

- New `spend.go`: `SpendDomainOf`, `SpendPrevout`, `SpendSigMsg`,
  `KeyPathSighash`, `ScriptPathSighash`, `TapLeafHash`, `TaprootTweak`,
  `OutputKeyOf` (merkle fold, tweak and parity check), `IsXOnlyPoint`,
  `NumsKey`, `BearerLeaf`, `BearerNoteOf`, `BearerNoteID`, `BearerCw1`, the
  `Cw1` codec (`EncodeCw1`, `DecodeCw1`, `IsCw1`, `OutputKeyOfCw1`),
  `CheckLeafPolicy`, `CheckTimeClaim`, and `DecodeSpend` and `VerifySpend`,
  which checks a spend the way a mint would, time claims aside. There is no
  script interpreter: a `cw1` whose leaf is not a bearer hashlock is checked
  for structure, `Q` and the leaf rules and reported `Unevaluated`.
- `SignNoteOwnership(sk, domain)` signs the key-path sighash for the mint's
  domain, with all-zero `aux_rand`, so a key has one `ck1` per mint and it
  fails at every other. `RecoverNoteOwnershipPubkey(payload, domain)` returns
  `NoteOwnership{PubkeyXOnly, Legacy}`, still reading `ck1`s signed over
  `sha256("LNURLcash")`, over the raw string, and the 65-byte recoverable
  shape, reported `Legacy`. `NoteOwnershipMessage` is removed.
- `NoteIDOf` returns `hex(Q)` for every spend, a bearer preimage included
  (it was `sha256(k1)`), and names the note without verifying the spend.
  `NoteLookupOf` gives a bearer preimage's `h`, or a `cp1` for anything else.
- Certificates are over `hex(Q)` for every note. `VerifyNoteSignature(k1,
  domain, amountMsat, sig, mintPubkey)` checks the spend opens its note at
  the domain, then the certificate, and returns a `Certification`:
  `CertifiedOverQ`, `CertifiedOverHash` for a bearer note certified over its
  `h` by a mint from before taproot, or `NotCertified`.
  `VerifyNoteSignatureHash` now takes a bearer note's `h` (over `Q`, then
  `h`); the new `VerifyNoteSignatureForKey` takes `hex(Q)`, for a watcher.
  New `VerifyNoteURL` makes the whole offline check from a note URL.
- `AddressProofMessage`, `AddressProofDigest` and `SignAddressProof` take the
  mint's domain: `LNURLcash:<action>:<domain>:<username>`.
- Outputs go as `p1`/`p2` and lookups as `p` whatever they are, a `cp1` or a
  bearer `h`, as LUD-25 spells them (a hex `h` went as `h`/`h2` and `?h=`).
  Every current mint reads both spellings. A persisted request using the old
  names is still read correctly by `ParseMutation`.
- A `cp1` whose key is not a curve point no longer decodes, so a mint invoice
  to one is refused before anything is paid.
- `ResolveNoteInput` and the informational GET's echo check verify the spend
  at the note URL's own domain, so a `ck1` for another mint, or the right key
  under a broken signature, is not taken for the note.
- `WithdrawInfo.Signature` carries the certificate the informational GET now
  hands out. `ErrOutputInUse` (and `ServiceError.OutputInUse`) is LUD-25's
  `already in use`: an output is taken, nothing was burned. Matched as a
  phrase, so lnurl-mint's `Output already in use.` counts too.
- An output named by a `cp1` still owes its `cs1` whatever the `Policy`,
  although LUD-25 now makes certification a SHOULD for every note: offline
  verification is the reason to name a note that way.
- A note tweak `t >= n` is reduced mod n, as LUD-25 requires and
  lnurl-wallet does, instead of refusing the index. A ~2^-128 event.
- CI pins `lnurlcash-conformance` `v0.14.0`.

### Ownership and address proofs sign a sha256 digest, not the raw message

BIP-340's own reference implementation, and most conforming Schnorr signers
(`libsecp256k1`'s `schnorrsig` module and btcec's `schnorr.Sign` included),
only accept a 32-byte message. Matches `lnurl-wallet#167`/`#168` and
`luds#6de59b2`.

- `SignNoteOwnership` signs `sha256("LNURLcash")` instead of the raw string.
  `RecoverNoteOwnershipPubkey` verifies against that digest first, then falls
  back to the pre-2026-09-16 raw-message scheme so a note minted under it
  stays redeemable until it is rotated - `SignNoteOwnership` never produces
  that shape, only `RecoverNoteOwnershipPubkey` reads it back.
- `SignAddressProof` signs `AddressProofDigest`, now `sha256` of the new
  `AddressProofMessage`, for the same reason: `username` is variable-length,
  so the raw message would otherwise only rarely land on 32 bytes. No
  fallback here - a register/unregister proof is a fresh action a wallet
  initiates itself, never a stored bearer secret read back later.
- Grade against `lnurlcash-conformance` 0.13.0's regenerated Part 2, Nostr-
  seed and spec vectors, including LUD-25's own published Test Vectors
  (`spec-vectors.json`).

### BIP-340 wallet ownership proofs

- Follow the revised LUD-25 `ck1` format: a 96-byte payload containing the
  32-byte x-only note key and a 64-byte BIP-340 signature, with all-zero
  auxiliary input so seed recovery reproduces it byte for byte. `cs1` remains
  recoverable ECDSA and is unchanged.
- `SignNoteOwnership` now returns that complete `[96]byte` payload and
  `EncodeCk1` takes it; `RecoverNoteOwnershipPubkey` takes a `[]byte` and
  verifies the embedded signature before returning its key.
- `DecodeCk1` returns `DecodedCk1`, and it, `IsCk1`, `NoteIDOf`,
  `NoteLookupOf` and verification continue accepting the old 65-byte
  recoverable-ECDSA form so existing bearer notes can be rotated;
  `DecodedCk1.IsLegacy` marks which shape was read. New signing and encoding
  only emit the Schnorr form.
- Add `NoteOwnershipMessage`. `SignAddressProof` now returns a raw
  `[64]byte` BIP-340 signature.
- A mint echoing a different `ck1` for the same verified note key is still the
  same note; one naming another key is still refused.

### The address branch has no separate purpose, and the Part 1 ladder is gone

- `DeriveCashAddressNode` is now the literal `m/139'/d1/d2/d3/d4` path LUD-25's
  text specifies, the same node `DeriveCashDomainNode` returns, not a separate
  `m/139'/1'` sub-purpose. `DeriveNostrAddressNode` inherits it. The earlier
  hop only existed to dodge a collision with a now-removed Part 1
  seed-derivation extension that was never part of the spec.
- `DeriveCashSecret`, `CashSecretAt` and `CashSecretSource` are removed along
  with that extension (`lnurl-wallet#166`); Part 1 notes are plain randomness,
  as LUD-25's own text always specified. `SecretSource` and the legacy
  `DeriveNoteRoot`/`DeriveNoteSecret` scheme are unchanged.
- Checked against an independent `lnurl-wallet` value on the literal path as
  well as the conformance vectors.

## 0.1.0 — 2026-09-15

### Reference address proofs and compact note URLs

- Add `AddressProofDigest` and `SignAddressProof` for the reference mint's
  signed register/update/unregister flow, using the address branch's index-0
  key and binding the proof to both action and normalised username.
- Read the declared amount from an amount-bearing `cs1` when no separate
  `amount` exists, and omit that duplicate parameter when rebuilding a URL
  carrying a current certificate.
- Grade both behaviours against `lnurlcash-conformance` 0.11.0 vectors.

### Amount-bearing mint certificates

- Add `EncodeCs1WithAmount`, `DecodeCs1WithAmount` and `IsCs1WithAmount` for
  the current wire format, whose human-readable prefix carries the amount with
  BOLT 11 amount rules. `DecodeCs1WithAmount` returns `Cs1` with both amount
  and signature.
- Keep `EncodeCs1`, `DecodeCs1` and `IsCs1` unchanged for legacy fixed-prefix
  certificates. Add `DecodeAnyCs1` and `IsAnyCs1` for migrations accepting
  both forms.
- Signature verification accepts both formats, matching the reference kit;
  callers can decode and compare the carried amount separately when needed.
  Current encoding rejects negative amounts.
- Grade the current format against `lnurlcash-conformance` 0.11.0 vectors.

### Amounts are read exactly

- An informational GET whose `maxWithdrawable` or `minWithdrawable` is not a
  JSON integer that fits an `int64` is now a `*ProtocolError`. `21000.5` used
  to read as 21000, and a value past 2^63 as `MaxInt64` on arm64. Integer
  spelling only, so `21000.0` and `2.1e4` are refused too. Responses are
  decoded with numbers kept as text, so no amount passes through a float64,
  and an optional amount elsewhere (a payRequest, a mint address) that fails
  the same read is treated as absent.
- Graded against `lnurlcash-conformance` 0.10.0's `withdraw-info.json`, every
  case, through the `Client` against a local server, including the request it
  sends: `sig` stays behind and `k1` goes out unchanged.

### No-signer legacy compatibility

The reference mint signs a legacy hash output with a raw Part 1 signature when
a signer is available and may omit it in no-signer mode. The committed
TypeScript reference wallet requires it; this package keeps a tolerant default
and exposes the strict behaviour as policy.

- `Policy.RequireSignatures` is now a field, and false by default. In
  no-signer mode `Signature` (and `ChangeSignature`) is empty and no
  `*UnverifiableError` is raised. Set it true to match the strict reference
  wallet. A signature that is present is passed through for verification.
- A `cp1` output is owed its `cs1` certificate whatever the `Policy` says. A
  rotate, split or merge naming one (`p1`, or `p2` for a split's change) that
  comes back without `sig` (or `sig2`) returns `*UnverifiableError`, carrying
  the fresh secrets as before. From the `*WithHash` calls that is none: the
  caller supplied the output, and this package never saw what spends it.
- `Policy.AllowMissingMintPubkey` is new, with `Policy.RequireMintPubkey()`
  saying it the other way round. It takes over the `withdrawRequest`
  `mintPubkey` check the signature requirement used to carry. Still required
  by default; set it to admit a Part 1-only mint that publishes none.
- `Policy.AllowUnsignedNotes` is gone, and so is the `RequireSignatures()`
  method, whose name the field now has. The old field switched off both checks
  at once; `AllowMissingMintPubkey: true` is what is left of it.
- `ParseMutation` takes the `Request` in place of its `NewSecrets`, and reads
  which outputs are `cp1` off its URL. From the wire rather than a field of
  its own, so a `Request` rebuilt from a persisted URL for LUD-25's
  byte-identical retry is held to the same rule.
- Graded against `lnurlcash-conformance` 0.10.0's `responses.json`, every
  case, which this suite had never driven. Each goes through the `Client`
  against a local server. `output` and `change` pick a `cp1` where a case
  mints one, and the hash cases run again through the calls that draw their
  own secrets, to grade which outcomes carry them out. CI's conformance
  checkout moves to v0.10.0.

If you relied on the default to refuse unsigned legacy outputs, set
`RequireSignatures: true`. For an amount-bearing certificate, hold `cp1`
notes.

### LUD-25 Part 2: notes keyed by a public key

`recoverable.go`, mirroring lnurlcash-kit's `recoverable.ts`.

- The four encodings: `cp1` (a note's x-only key), `ck1` (the recoverable
  ownership signature that spends it), `cs1` (the mint's certificate) and `cx1`
  (a watch-only branch). Strict bech32m with no length limit. The decoders
  refuse mixed case, a bech32 checksum, a wrong prefix or length and non-zero
  padding, with an error and never a panic.
- `DeriveCashAddressNode`, `CashNodeToCx1`, `DeriveNotePubkey`,
  `DeriveNoteSecretKey`, `SignNoteOwnership` and `RecoverNoteOwnershipPubkey`.
  The branch is the reference wallet's `m/139'/1'/d1..d4`, not the spec text's
  `m/139'/d1..d4`, which is the Part 1 ladder's own node.
- `NoteIDOf` and `NoteLookupOf`: the id a mint files either kind of note under,
  and what to look it up by without disclosing it. One note has many valid
  `ck1` strings, so notes compare by id.
- A `ck1` goes anywhere a `k1` does, and a `cp1` anywhere an output does: `p1`
  and `p2` in the `*WithHash` requests (a hash keeps `h` and `h2`), `p` on the
  hash lookup, and the comment alone when minting. `ResolveNoteInput` takes a
  note URL carrying a `ck1`.
- `VerifyNoteSignature` takes a `ck1` as the k1 and a `cs1` as the signature.
  `VerifyNoteSignatureHash`, `NoteSignatureMessageForHash` and
  `NoteSignatureDigestForHash` do the same from the note's id, for a watcher
  that has only the key. All of them now refuse a hex k1 that is not 32 bytes,
  which they used to hash regardless, as the TypeScript kit does. A note secret
  is 32 bytes, so no real note was ever signed over one.
- `Client` gains `RotateNoteWithHash`, `SplitNoteWithHash`,
  `MergeNotesWithHash`, `RequestMintInvoiceWithHash` and `FetchNoteInfoByHash`.
  Minting to a key means naming your own outputs, and a caller doing that
  should not lose the retry and the safe transport for it.
- `ParseNoteInfo` compares an echoed `ck1` by the note it names, so a service
  echoing another valid spelling of the same note is not mistaken for one that
  saw it rotated away.
- `DeriveNostrCashSeed` and `DeriveNostrAddressNode`: a branch rooted in a
  Nostr identity key, for a holder with no seed phrase. An extension, not
  LUD-25.
- `DeriveCashMaster`, for walking a path this package does not name.
- Fixed: `BuildNoteInfoURLByHash` added `amount=0` to a lookup that promises to
  carry no amount, which a strict mint may refuse rather than ignore.
- Graded against `lnurlcash-conformance` 0.9.0's `part2.json` and
  `nostr-seed.json`, every field, decoded strictly so a new field fails until
  it is graded. CI now pins the conformance checkout to that tag.

### The import path is `github.com/lnurlcash/lnurlcash-go`

The repository moved into the `lnurlcash` org. GitHub redirects the old path
and `go get` follows it, so nothing was broken — but a module path is the one
thing that cannot be corrected quietly once a version is tagged, because every
importer has it written down. Fixed here, before the first tag, rather than
becoming a rename nobody can undo.


### Three more fields off a mint address

`ParseMintAddress` reads `nodeUris`, `sunsetDate` and `outstandingNotesMsat`,
which the reference mint publishes and this dropped.

- `NodeURIs` — every address the service's node announces. `NodeURI` is the
  first of them; a node behind Tor as well as clearnet has more. Nil rather
  than an empty slice when there are none.
- `SunsetDate` — the day the service plans to close, ISO-8601. Validated as a
  real calendar day and left empty otherwise: the one thing a wallet does with
  this is show it to a holder, and a wrong date is worse than no date.
- `OutstandingNotesMsat` — what the service says it owes. A `*int64`, unlike
  every other number on this struct, because zero is a real answer and the
  zero value cannot tell "owes nothing" from "will not say".

### Seed-recoverable note secrets, and the private lookup a restore needs

- `cash.go`: LUD-25's `m/139'` scheme. `DeriveCashRoot`,
  `DeriveCashDomainNode`, `DeriveCashSecret`, `CashSecretAt`,
  `CashDomainIndices`, `CashNodeToHex`/`FromHex`, `DeriveCashChild` and
  `CashSecretSource`. `d1..d4` are raw uint32 used exactly as they fall,
  hardened only where they land at or above 2^31; masking the top bit or
  hardening all four derives a different tree from every conforming wallet.
- `DeriveNoteRoot` / `DeriveNoteSecret`: the pre-spec HMAC scheme, so notes
  minted under it stay findable. Not what to mint under.
- `BuildNoteInfoURLByHash` and `ParseNoteInfoByHash`: LUD-25's `?h=`
  informational GET. A restore walk queries a whole gap window of indices the
  wallet has not minted into yet, so asking by secret publishes exactly the
  secrets it is about to mint under.
- Graded against `lnurlcash-conformance` 0.7.0's `cash-derivation.json` and
  `derivation.json`, including BIP-32's own published test vector 1.
- `btcec` and `decred/secp256k1` move from indirect to direct requirements;
  both were already compiled in for signature verification.

First release. A Go implementation of LNURLcash, following the protocol layer
of dni's [lnurl-wallet](https://github.com/dni/lnurl-wallet) and checked against
the shared
[conformance vectors](https://github.com/lnurlcash/lnurlcash-conformance)
and the adversarial mock mint.

### Design notes

**A cp1 note is certified, and this package insists on it.** LUD-25 Part 2
certifies `cp1` notes only: a service MUST return a `cs1` for every `cp1`
output a rotate, split or merge mints, and `ParseMutation` returns
`*UnverifiableError` when one comes back without it, whatever the `Policy`
says. A legacy hash output may be unsigned in no-signer mode and passes under
the tolerant default, unless `Policy{RequireSignatures: true}` asks for the
raw Part 1 signature.
`ParseNoteInfo` refuses a `withdrawRequest` publishing no `mintPubkey`, or one
that is not a 33-byte compressed secp256k1 key, unless
`Policy{AllowMissingMintPubkey: true}`; that field is named for what it
permits, so the zero value is the strict one.

That error carries the fresh secrets, and the reason matters: `status` was OK,
so the mutation LANDED. The note exists at the key or hash the wallet
disclosed, and whatever is behind it is the only key to it, so enforcing the
spec must never be the thing that strands the money.

**A spent-or-unknown refusal from a mutation carries its secrets too.** At a
service that has not implemented the replay rule below, a retried mutation is
answered as an already-spent input - so that refusal is also what a mutation
the service ALREADY applied looks like. `ServiceError` gained `NewSecrets`, and
`NewSecrets(err)` reads them off all three families that can carry them. A
refusal on policy grounds burned nothing and still carries nothing.

**A mutation whose answer was lost is re-sent, and usually completes.** LUD-25
gained a "Retrying a mutation" section: a service MUST answer a byte-identical
rotate, split or merge with the success it already returned. That closes the
hazard this package's `DisableKeepAlives` was working around, so `Client`
re-sends deliberately - `MutationRetries`, default one extra attempt.

Never a melt, which carries `pr`, is paid asynchronously and has no replay
guarantee; never a definitive refusal, which is the service's considered
answer; and the same `Request` goes out each time rather than a rebuilt one,
because the replay is matched on the k1 set, `h`, `h2` and `amount` - a
regenerated secret would make the retry a different mutation, and a second real
burn. Keep-alives stay disabled regardless: a deliberate retry this package
counts is a different thing from an invisible one it does not.

**Minting is comment-bound, and the payment preimage is only settlement proof.**
The draft keyed a fresh note by the invoice's payment preimage until 31 August
2026, when that fallback was removed outright: a preimage propagates to every
node that forwarded the payment, routinely before the payer has finished
processing it, so a note keyed by one is a note all of them can spend. A WALLET
now chooses the secret itself, before any invoice exists, and hands the SERVICE
only `sha256(secret)` in a mandatory LUD-12 `comment`; a minting `payRequest`
must advertise `commentAllowed >= 64` or it cannot mint at all. `MintInvoiceRequest` returns the secret on
`Request.NewSecrets` - persist it before paying, because the service holds
nothing that could reconstruct it.

**The mint address carries the node stats under their wire names.** lnurl-mint
advertises `nodeCapacity` in msat, so `NodeCapacityMsat` is a rename and is
mapped explicitly — the TypeScript sibling shipped that rename unmapped and
read undefined for every mint.



**`NewClient` disables keep-alives.** `net/http` retries an idempotent request
that was sent on a reused connection, and every LNURLcash mutation is a GET
that is not idempotent — so a retry gets "already spent" for its second attempt
and reports a definitive rejection, discarding the fresh secret of a note the
service just minted. Worse, a client with no `Transport` uses the
process-wide default pool, so the behaviour depends on what unrelated code did
first. Found by the mock mint's `dropAfterMutation` mode, which failed two
tests until the transport changed.

**The protocol layer has no I/O.** Each operation is a `Request` — a URL, and
the fresh secrets that must survive a lost answer — paired with a `Parse*`
function. `Client` is a thin loop over exactly those.

**The proportional fee term is computed split**, as
`(g/1e6)*ppm + ((g%1e6)*ppm)/1e6`. A direct multiply overflows `int64` at
realistic amounts: 21M BTC is 2.1e15 msat, and at 999_999 ppm the product is
about 2.1e21.

**`GrossUpForMintFee` is a binary search**, not an estimate-then-walk. At a
99.9999% fee a one-msat walk is around a million steps, so any guard on it
returns a non-minimal answer — and the fee is chosen by the service.

**A service's reason is carried through exactly as sent**, empty string
included. Substituting a friendly default before classification would be read
back as though the service had said it: "unknown service error" matches the
rule for an unknown note.

**Note URLs keep their parameter order.** `url.Values` is a map and cannot, but
a note URL's shape is user-visible — quoted in bug reports and compared by eye.
