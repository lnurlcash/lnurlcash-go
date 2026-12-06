package lnurlcash_test

// Runs against the conformance repo's mock mint - a real HTTP server that can
// be told to misbehave. The happy paths matter, but the adversarial modes are
// the reason this suite exists: a package that only works against a
// well-behaved service has not been tested at all.

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	lnurlcash "github.com/lnurlcash/lnurlcash-go"
)

type mockMint struct {
	url     string
	pubkey  string
	command *exec.Cmd
}

func conformanceDir() string {
	if configured := os.Getenv("LNURLCASH_CONFORMANCE"); configured != "" {
		return configured
	}
	return filepath.Join("..", "lnurlcash-conformance")
}

var (
	listeningRe = regexp.MustCompile(`listening on (\S+)`)
	pubkeyRe    = regexp.MustCompile(`mint pubkey:\s+(\S+)`)
)

func startMint(t *testing.T, flags ...string) *mockMint {
	t.Helper()
	script := filepath.Join(conformanceDir(), "mock-mint", "index.mjs")
	if _, err := os.Stat(script); err != nil {
		t.Skipf("mock mint not found at %s", script)
	}
	args := append([]string{script, "--port=0", "--testHooks=true"}, flags...)
	command := exec.Command("node", args...)
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatalf("could not pipe the mock mint's output: %v", err)
	}
	command.Stderr = command.Stdout
	if err := command.Start(); err != nil {
		t.Skipf("could not start node: %v", err)
	}

	mint := &mockMint{command: command}
	scanner := bufio.NewScanner(stdout)
	deadline := time.Now().Add(20 * time.Second)
	for scanner.Scan() && time.Now().Before(deadline) {
		line := scanner.Text()
		if match := listeningRe.FindStringSubmatch(line); match != nil {
			mint.url = match[1]
		}
		if match := pubkeyRe.FindStringSubmatch(line); match != nil {
			mint.pubkey = match[1]
		}
		if mint.url != "" && mint.pubkey != "" {
			break
		}
	}
	if mint.url == "" {
		_ = command.Process.Kill()
		t.Fatal("the mock mint did not start")
	}
	// keep draining, or the mint blocks once its pipe buffer fills
	go func() { _, _ = io.Copy(io.Discard, stdout) }()
	t.Cleanup(func() {
		_ = command.Process.Kill()
		_ = command.Wait()
	})
	return mint
}

func (m *mockMint) hook(t *testing.T, path string) map[string]any {
	t.Helper()
	response, err := http.Get(m.url + path)
	if err != nil {
		t.Fatalf("test hook %s: %v", path, err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	var parsed map[string]any
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatalf("test hook %s returned %q", path, body)
	}
	return parsed
}

// credit brings a note into existence and returns the signature the mint
// issued for it.
func (m *mockMint) credit(t *testing.T, k1 string, amountMsat int64) string {
	t.Helper()
	body := m.hook(t, fmt.Sprintf("/_test/credit?k1=%s&amount=%d", k1, amountMsat))
	if body["status"] != "OK" {
		t.Fatalf("credit failed: %v", body)
	}
	signature, _ := body["c"].(string)
	return signature
}

// noteState is what the SERVICE thinks of a note - the difference between what
// a mint says and what it did.
func (m *mockMint) noteState(t *testing.T, k1 string) string {
	t.Helper()
	body := m.hook(t, "/_test/state?k1="+k1)
	state, _ := body["state"].(string)
	return state
}

func (m *mockMint) settle(t *testing.T, paymentHash string) {
	t.Helper()
	body := m.hook(t, "/_test/settle?payment_hash="+paymentHash)
	if body["status"] != "OK" {
		t.Fatalf("settle failed: %v", body)
	}
}

func (m *mockMint) noteURL(k1 string) string { return m.url + "/w?k1=" + k1 }
func (m *mockMint) callback() string         { return m.url + "/w/cb" }
func (m *mockMint) payURL() string           { return m.url + "/.well-known/lnurlp/mint" }

func secret(seed byte) string {
	buf := make([]byte, 32)
	for i := range buf {
		buf[i] = seed
	}
	return hex.EncodeToString(buf)
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return c
}

// ---- the informational GET ----

func TestReportsValueAndNeverBurns(t *testing.T) {
	mint := startMint(t)
	client := lnurlcash.NewClient()
	k1 := secret(1)
	mint.credit(t, k1, 21000)

	info, err := client.FetchNoteInfo(ctx(t), mint.noteURL(k1))
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if info.MaxWithdrawableMsat != 21000 || info.K1 != k1 {
		t.Fatalf("got %+v", info)
	}
	if state := mint.noteState(t, k1); state != "outstanding" {
		t.Fatalf("the informational GET burned the note: %s", state)
	}
	if _, err := client.FetchNoteInfo(ctx(t), mint.noteURL(k1)); err != nil {
		t.Fatalf("second fetch: %v", err)
	}
}

func TestMaxWithdrawableBeatsTheURLsOwnClaim(t *testing.T) {
	mint := startMint(t)
	client := lnurlcash.NewClient()
	k1 := secret(2)
	mint.credit(t, k1, 21000)

	info, err := client.FetchNoteInfo(ctx(t), mint.noteURL(k1)+"&amount=2100000")
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if info.MaxWithdrawableMsat != 21000 {
		t.Fatalf("the URL's own claim won: %d", info.MaxWithdrawableMsat)
	}
}

func TestNoteLookupDoesNotNeedAnEchoedSpend(t *testing.T) {
	mint := startMint(t, "--echoWrongK1=true")
	client := lnurlcash.NewClient()
	k1 := secret(3)
	mint.credit(t, k1, 21000)

	info, err := client.FetchNoteInfo(ctx(t), mint.noteURL(k1))
	if err != nil || info.K1 != k1 {
		t.Fatalf("lookup = %v (%v)", info, err)
	}
}

func TestUnknownAndSpentAreDifferentAnswers(t *testing.T) {
	mint := startMint(t)
	client := lnurlcash.NewClient()
	known := secret(4)
	mint.credit(t, known, 21000)

	if _, err := client.FetchNoteInfo(ctx(t), mint.noteURL(secret(5))); !lnurlcash.IsUnknownNote(err) {
		t.Fatalf("want unknown, got %v", err)
	}
	if _, err := client.RotateNote(ctx(t), mint.callback(), known); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if info, err := client.FetchNoteInfo(ctx(t), mint.noteURL(known)); err != nil || info.MaxWithdrawableMsat != 0 {
		t.Fatalf("want zero value, got %v (%v)", info, err)
	}
}

// ---- rotate, split, merge ----

func TestRotateBurnsTheOldSecretAndMintsOneTheServiceNeverSaw(t *testing.T) {
	mint := startMint(t)
	client := lnurlcash.NewClient()
	k1 := secret(6)
	mint.credit(t, k1, 21000)

	rotated, err := client.RotateNote(ctx(t), mint.callback(), k1)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if rotated.K1 == k1 {
		t.Fatal("the secret did not change")
	}
	if state := mint.noteState(t, k1); state != "burned" {
		t.Fatalf("input state = %s", state)
	}
	if state := mint.noteState(t, rotated.K1); state != "outstanding" {
		t.Fatalf("output state = %s", state)
	}
	// the mint certifies the bearer note it minted over hex(Q)
	if got := lnurlcash.VerifyNoteSignature(rotated.K1, mint.url, 21000, rotated.Signature, mint.pubkey); got != lnurlcash.CertifiedOverQ {
		t.Fatalf("the certificate = %v", got)
	}
	if got := lnurlcash.VerifyNoteSignature(rotated.K1, mint.url, 21001, rotated.Signature, mint.pubkey); got != lnurlcash.NotCertified {
		t.Fatalf("a certificate verified for an amount the mint never signed: %v", got)
	}
}

func TestIgnoresASecretTheServiceTriesToHandBack(t *testing.T) {
	mint := startMint(t, "--serverGeneratedSecrets=true")
	client := lnurlcash.NewClient()
	k1 := secret(8)
	mint.credit(t, k1, 21000)

	rotated, err := client.RotateNote(ctx(t), mint.callback(), k1)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	// taking the mint's offered secret would hand it a permanent copy of the
	// note it just issued
	if rotated.K1 == strings.Repeat("a", 64) {
		t.Fatal("adopted the service's own secret")
	}
	if state := mint.noteState(t, rotated.K1); state != "outstanding" {
		t.Fatalf("output state = %s", state)
	}
}

func TestSplitProducesAnAmountAndItsChange(t *testing.T) {
	mint := startMint(t)
	client := lnurlcash.NewClient()
	k1 := secret(9)
	mint.credit(t, k1, 21000)

	split, err := client.SplitNote(ctx(t), mint.callback(), []string{k1}, 5000)
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	if state := mint.noteState(t, k1); state != "burned" {
		t.Fatalf("input state = %s", state)
	}
	for k1, want := range map[string]int64{split.K1: 5000, split.Change: 16000} {
		info, err := client.FetchNoteInfo(ctx(t), mint.noteURL(k1))
		if err != nil || info.MaxWithdrawableMsat != want {
			t.Fatalf("output %s = %d (%v), want %d", k1[:8], info.MaxWithdrawableMsat, err, want)
		}
	}
	if got := lnurlcash.VerifyNoteSignature(split.K1, mint.url, 5000, split.Signature, mint.pubkey); got != lnurlcash.CertifiedOverQ {
		t.Fatalf("the split note's certificate = %v", got)
	}
	if got := lnurlcash.VerifyNoteSignature(split.Change, mint.url, 16000, split.ChangeSignature, mint.pubkey); got != lnurlcash.CertifiedOverQ {
		t.Fatalf("the change's certificate = %v", got)
	}
}

func TestMergeSums(t *testing.T) {
	mint := startMint(t)
	client := lnurlcash.NewClient()
	parts := []string{secret(10), secret(11), secret(12)}
	for index, k1 := range parts {
		mint.credit(t, k1, int64(1000*(index+1)))
	}

	merged, err := client.MergeNotes(ctx(t), mint.callback(), parts)
	if err != nil {
		t.Fatalf("merge: %v", err)
	}
	for _, part := range parts {
		if state := mint.noteState(t, part); state != "burned" {
			t.Fatalf("input %s state = %s", part[:8], state)
		}
	}
	info, err := client.FetchNoteInfo(ctx(t), mint.noteURL(merged.K1))
	if err != nil || info.MaxWithdrawableMsat != 6000 {
		t.Fatalf("merged = %d (%v), want 6000", info.MaxWithdrawableMsat, err)
	}
}

func TestRefusesAMutationNamingNoNote(t *testing.T) {
	mint := startMint(t)
	client := lnurlcash.NewClient()
	if _, err := client.MergeNotes(ctx(t), mint.callback(), nil); err == nil {
		t.Fatal("a mutation with no k1 was sent")
	} else if lnurlcash.IsAmbiguous(err) {
		t.Fatalf("refusing to send is definitive, not ambiguous: %v", err)
	}
}

func TestSettleResolvesWhatAnOutputIsReallyWorth(t *testing.T) {
	mint := startMint(t)
	client := lnurlcash.NewClient()
	k1 := secret(13)
	mint.credit(t, k1, 21000)

	split, err := client.SplitNote(ctx(t), mint.callback(), []string{k1}, 5000)
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	// the caller does not know the change is 16000 - only the service does
	settled, err := client.SettleNote(ctx(t), mint.noteURL(k1), split.Change, 0, split.ChangeSignature)
	if err != nil {
		t.Fatalf("settle: %v", err)
	}
	if settled.AmountMsat != 16000 {
		t.Fatalf("settled amount = %d, want 16000", settled.AmountMsat)
	}
	if settled.K1 == split.Change {
		t.Fatal("the GET-exposed secret was not rotated away")
	}
}

// ---- melt ----

func TestMeltOKMeansInFlightNotSpent(t *testing.T) {
	mint := startMint(t, "--meltNeverSettles=true")
	client := lnurlcash.NewClient()
	k1 := secret(14)
	mint.credit(t, k1, 21000)

	if _, err := client.MeltNote(ctx(t), mint.callback(), k1, "lnbc210n1pjqrstuvwxyz"); err != nil {
		t.Fatalf("melt: %v", err)
	}
	if state := mint.noteState(t, k1); state != "pending" {
		t.Fatalf("state after melt = %s, want pending", state)
	}
	// and every other operation is locked out until it resolves
	if _, err := client.RotateNote(ctx(t), mint.callback(), k1); err != lnurlcash.ErrNotePending {
		t.Fatalf("want ErrNotePending, got %v", err)
	}
}

func TestAFailedMeltRestoresTheNote(t *testing.T) {
	mint := startMint(t, "--meltAlwaysFails=true")
	client := lnurlcash.NewClient()
	k1 := secret(15)
	mint.credit(t, k1, 21000)

	if _, err := client.MeltNote(ctx(t), mint.callback(), k1, "lnbc210n1pjqrstuvwxyz"); err != nil {
		t.Fatalf("melt: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	// a failed melt is never reported through the callback - it is only
	// observable as the note becoming spendable again
	if state := mint.noteState(t, k1); state != "outstanding" {
		t.Fatalf("state after a failed melt = %s", state)
	}
}

// ---- minting ----

func TestMintsANoteTheServiceNeverSawTheSecretOf(t *testing.T) {
	mint := startMint(t)
	client := lnurlcash.NewClient()

	pay, err := client.FetchPayRequest(ctx(t), mint.payURL())
	if err != nil {
		t.Fatalf("payRequest: %v", err)
	}
	if pay.WithdrawLink == "" {
		t.Fatal("not a minting payRequest")
	}
	// LUD-25 minting is comment-bound, so a mint must leave room for the
	// 64-character commitment. Without it there is nowhere to name the note.
	if !pay.NamesMintOutput() || pay.CommentAllowed != 64 {
		t.Fatalf("commentAllowed = %d (present %v)", pay.CommentAllowed, pay.HasCommentAllowed)
	}

	// The wallet chooses the secret, before any invoice exists, and persists it
	// before paying. The service is told sha256 of it and nothing more.
	mintSecret := secret(42)
	invoice, err := client.RequestMintInvoice(ctx(t), pay, 21000, mintSecret)
	if err != nil {
		t.Fatalf("invoice: %v", err)
	}
	if !invoice.HasCredit || invoice.CreditMsat != 21000 {
		t.Fatalf("unexpected credit: %+v", invoice)
	}
	paymentHash := invoice.VerifyURL[strings.LastIndex(invoice.VerifyURL, "/")+1:]
	mint.settle(t, paymentHash)

	status, err := client.FetchInvoiceStatus(ctx(t), invoice.VerifyURL)
	if err != nil || !status.Settled {
		t.Fatalf("verify: %+v (%v)", status, err)
	}
	// The preimage is settlement proof and nothing else. Every node that
	// forwarded the payment learned it; under the earlier draft that made all of
	// them holders of the note. Here it redeems nothing.
	preimage := status.Preimage
	if id, _ := lnurlcash.HashK1(preimage); strings.Contains(invoice.VerifyURL, id) {
		t.Fatal("verify URL must be opaque")
	}
	if preimage == mintSecret {
		t.Fatal("the mint must not know the note secret")
	}
	preimageURL := lnurlcash.BuildNoteURL(pay.WithdrawLink, preimage, -1)
	if _, err := client.FetchNoteInfo(ctx(t), preimageURL); err == nil {
		t.Fatal("the payment preimage must not redeem the note")
	}

	// The wallet's own secret is the note.
	noteURL := lnurlcash.BuildNoteURL(pay.WithdrawLink, mintSecret, -1)
	info, err := client.FetchNoteInfo(ctx(t), noteURL)
	if err != nil || info.MaxWithdrawableMsat != 21000 {
		t.Fatalf("minted note = %d (%v)", info.MaxWithdrawableMsat, err)
	}
	rotated, err := client.RotateNote(ctx(t), info.Callback, mintSecret)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if state := mint.noteState(t, mintSecret); state != "burned" {
		t.Fatalf("the spent secret is still live: %s", state)
	}
	if state := mint.noteState(t, rotated.K1); state != "outstanding" {
		t.Fatalf("rotated note state = %s", state)
	}
}

func TestRefusesToPayForANoteItCannotName(t *testing.T) {
	mint := startMint(t)
	client := lnurlcash.NewClient()

	pay, err := client.FetchPayRequest(ctx(t), mint.payURL())
	if err != nil {
		t.Fatalf("payRequest: %v", err)
	}

	// A malformed commitment is refused before the request leaves, so a wallet
	// never pays for a quote the service was always going to reject.
	if _, err := client.RequestMintInvoice(ctx(t), pay, 21000, "not-a-32-byte-secret"); !errors.Is(err, lnurlcash.ErrRequestRefused) {
		t.Fatalf("malformed secret = %v, want ErrRequestRefused", err)
	}

	// And an unnamed mint quote is refused by the service itself, before any
	// invoice exists to pay.
	if _, err := client.RequestInvoice(ctx(t), pay.Callback, 21000); err == nil {
		t.Fatal("an unnamed mint quote must be refused")
	}
}

func TestReadsAnAdvertisedFee(t *testing.T) {
	mint := startMint(t, "--baseFeeMsat=1000", "--feePpm=2000")
	client := lnurlcash.NewClient()
	pay, err := client.FetchPayRequest(ctx(t), mint.payURL())
	if err != nil {
		t.Fatalf("payRequest: %v", err)
	}
	if !pay.HasMintFee || pay.MintFee.BaseFeeMsat != 1000 || pay.MintFee.FeePpm != 2000 {
		t.Fatalf("fee = %+v (%v)", pay.MintFee, pay.HasMintFee)
	}
}

func TestAFreeMintAdvertisesZeroFees(t *testing.T) {
	mint := startMint(t)
	client := lnurlcash.NewClient()
	pay, err := client.FetchPayRequest(ctx(t), mint.payURL())
	if err != nil {
		t.Fatalf("payRequest: %v", err)
	}
	if !pay.HasMintFee || pay.MintFee.BaseFeeMsat != 0 || pay.MintFee.FeePpm != 0 {
		t.Fatalf("fee-free quote = %+v", pay.MintFee)
	}
}

func TestFindsTheExperimentalMintAddress(t *testing.T) {
	mint := startMint(t)
	client := lnurlcash.NewClient()
	address, err := client.FetchMintAddress(ctx(t), mint.url+"/.well-known/lnurlw/mint")
	if err != nil {
		t.Fatalf("mint address: %v", err)
	}
	if address.NodePubkey != mint.pubkey {
		t.Fatalf("node pubkey = %s", address.NodePubkey)
	}
	// the wire field is nodeCapacity - renamed here, so it only arrives if it
	// is mapped rather than read under its own name
	if address.NodeCapacityMsat != 500_000_000 {
		t.Fatalf("node capacity = %d msat", address.NodeCapacityMsat)
	}
	if address.NodeNumChannels != 4 || address.NodeNumPeers != 6 {
		t.Fatalf("channels = %d, peers = %d", address.NodeNumChannels, address.NodeNumPeers)
	}
}

// ---- what a mutation is owed ----

// The tolerant default preserves outputs from a reference mint running with
// no signer. Strict reference-wallet parity is tested below.
func TestExplicitPolicyAdmitsUnsignedBearerOutputs(t *testing.T) {
	mint := startMint(t, "--signatures=false")
	client := lnurlcash.NewClient()
	client.Policy = lnurlcash.Policy{AllowMissingMintPubkey: true}
	k1 := secret(30)
	mint.credit(t, k1, 21000)

	info, err := client.FetchNoteInfo(ctx(t), mint.noteURL(k1))
	if err != nil {
		t.Fatalf("info: %v", err)
	}
	rotated, err := client.RotateNote(ctx(t), info.Callback, k1)
	if err != nil {
		t.Fatalf("an unsigned plain rotate was refused: %v", err)
	}
	if rotated.Signature != "" {
		t.Fatalf("an unsigned service returned a signature: %q", rotated.Signature)
	}
	if state := mint.noteState(t, rotated.K1); state != "outstanding" {
		t.Fatalf("rotated note is %s", state)
	}
	// and a split whose two legacy outputs likewise have no available proof
	split, err := client.SplitNote(ctx(t), info.Callback, []string{rotated.K1}, 5000)
	if err != nil {
		t.Fatalf("an unsigned plain split was refused: %v", err)
	}
	if split.Signature != "" || split.ChangeSignature != "" {
		t.Fatalf("an unsigned service returned signatures: %q, %q", split.Signature, split.ChangeSignature)
	}
}

// A caller matching the committed reference wallet asks for the raw Part 1
// signature over the hash. The refusal has to be the loud kind - but the rotate LANDED, and the
// fresh secret is the only key to the note it minted, so the error carries it
// out. Refusing without it would be this package destroying real money to make
// a point about a signature.
func TestRequireSignaturesStillRefusesAnUnsignedPlainNote(t *testing.T) {
	mint := startMint(t, "--signatures=false")
	client := lnurlcash.NewClient()
	client.Policy = lnurlcash.Policy{RequireSignatures: true}
	k1 := secret(31)
	mint.credit(t, k1, 21000)

	_, err := client.RotateNote(ctx(t), mint.callback(), k1)
	if !lnurlcash.IsUnverifiable(err) {
		t.Fatalf("want an unverifiable outcome, got %v", err)
	}
	kept := lnurlcash.NewSecrets(err)
	if len(kept) != 1 {
		t.Fatalf("carried %d secrets, want 1", len(kept))
	}
	// the note the caller was refused is real, outstanding, and reachable with
	// nothing but the secret the error handed back
	if state := mint.noteState(t, kept[0]); state != "outstanding" {
		t.Fatalf("the refused note is %s, want outstanding", state)
	}
}

// The withdrawRequest check that used to ride on the signature requirement
// stands on its own now. A mintPubkey is what a cs1 verifies against, so it is
// still required by default, and a caller dealing with a Part 1-only mint that
// publishes none has to say so. Parsed straight from a body: the mock mint
// always publishes one.
func TestAMintPubkeyIsRequiredUnlessTheCallerAllowsItsAbsence(t *testing.T) {
	const key = "034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa"
	k1 := secret(40)
	queried := "https://mint.example/w?k1=" + k1
	answer := func(mintPubkey any) []byte {
		body := map[string]any{
			"tag": "withdrawRequest", "callback": "https://mint.example/w/cb",
			"k1": k1, "maxWithdrawable": 21000,
		}
		body["payLink"] = "https://mint.example/p"
		body["lnurlcash"] = map[string]any{"mintPubkey": mintPubkey,
			"fees": map[string]any{"base_msat": 0, "ppm": 0}}

		encoded, _ := json.Marshal(body)
		return encoded
	}
	// absent, empty, x-only, and not a string at all
	unusable := []any{nil, "", key[2:], 42}

	// Asking for the old hash signatures does not relax it either: the two
	// fields are independent.
	for name, policy := range map[string]lnurlcash.Policy{"the zero Policy": {}, "RequireSignatures": {RequireSignatures: true}} {
		if !policy.RequireMintPubkey() {
			t.Fatalf("%s does not require a mintPubkey", name)
		}
		for _, mintPubkey := range unusable {
			var byK1, byHash *lnurlcash.ProtocolError
			if _, err := lnurlcash.ParseNoteInfo(answer(mintPubkey), queried, policy); !asProtocol(err, &byK1) {
				t.Errorf("%s: mintPubkey %v = %v, want a protocol error", name, mintPubkey, err)
			}
			if _, err := lnurlcash.ParseNoteInfoByHash(answer(mintPubkey), policy); !asProtocol(err, &byHash) {
				t.Errorf("%s: by hash, mintPubkey %v = %v, want a protocol error", name, mintPubkey, err)
			}
		}
	}

	allow := lnurlcash.Policy{AllowMissingMintPubkey: true}
	if allow.RequireMintPubkey() {
		t.Fatal("AllowMissingMintPubkey still requires one")
	}
	for _, mintPubkey := range unusable {
		if info, err := lnurlcash.ParseNoteInfo(answer(mintPubkey), queried, allow); err != nil || info.MaxWithdrawableMsat != 21000 {
			t.Errorf("mintPubkey %v was refused with the check off: %v", mintPubkey, err)
		}
		if info, err := lnurlcash.ParseNoteInfoByHash(answer(mintPubkey), allow); err != nil || info.MaxWithdrawableMsat != 21000 {
			t.Errorf("by hash, mintPubkey %v was refused with the check off: %v", mintPubkey, err)
		}
	}
	if info, _ := lnurlcash.ParseNoteInfo(answer(nil), queried, allow); info.MintPubkey != "" {
		t.Errorf("mintPubkey = %q from a mint that published none", info.MintPubkey)
	}
	// and one that is there is read the same way, whichever the policy
	for _, policy := range []lnurlcash.Policy{{}, allow} {
		if info, err := lnurlcash.ParseNoteInfo(answer(strings.ToUpper(key)), queried, policy); err != nil || info.MintPubkey != key {
			t.Errorf("mintPubkey = %q (%v), want %s", info.MintPubkey, err, key)
		}
	}
}

// ---- a mutation the transport retried ----

// The mutation landed and the answer was lost on the way back. LUD-25 now
// requires the service to answer the identical request with the success it
// already gave, so asking a second time turns this from an unresolved maybe
// into a completed rotate - the caller never sees an error at all.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestALostRotateCompletesByAskingAgain(t *testing.T) {
	mint := startMint(t)
	client := lnurlcash.NewClient()
	transport := client.HTTP.Transport
	dropped := false
	client.HTTP.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		response, err := transport.RoundTrip(req)
		if err == nil && req.Method == http.MethodPost && !dropped {
			dropped = true
			response.Body.Close()
			return nil, io.ErrUnexpectedEOF
		}
		return response, err
	})
	k1 := secret(32)
	mint.credit(t, k1, 21000)

	rotated, err := client.RotateNote(ctx(t), mint.callback(), k1)
	if err != nil {
		t.Fatalf("the retry did not resolve the rotate: %v", err)
	}
	if state := mint.noteState(t, k1); state != "burned" {
		t.Fatalf("input state = %s", state)
	}
	// the replay repeats the signature, so a note recovered this way is as
	// verifiable as one whose first answer arrived
	if rotated.Signature == "" {
		t.Fatal("the replayed success carried no signature")
	}
	info, err := client.FetchNoteInfo(ctx(t), mint.noteURL(rotated.K1))
	if err != nil || info.MaxWithdrawableMsat != 21000 {
		t.Fatalf("the rotated note is not there: %d (%v)", info.MaxWithdrawableMsat, err)
	}
}

// A service that has not implemented the replay rule answers the second attempt
// as an already-spent input, exactly as before. The package cannot tell that
// from a genuine double spend - at the wire they are the same answer - so it
// hands the secrets back rather than a verdict.
func TestAMintThatWillNotReplayStillHandsTheSecretsBack(t *testing.T) {
	mint := startMint(t, "--dropAfterMutation=true", "--retriedMutation=refuse")
	client := lnurlcash.NewClient()
	client.Timeout = 750 * time.Millisecond
	k1 := secret(33)
	mint.credit(t, k1, 21000)

	_, err := client.RotateNote(ctx(t), mint.callback(), k1)
	rescued := lnurlcash.NewSecrets(err)
	if len(rescued) != 1 {
		t.Fatalf("carried %d secrets, want 1 (err %v)", len(rescued), err)
	}
	if state := mint.noteState(t, rescued[0]); state != "outstanding" {
		t.Fatalf("the rescued note is %s, want outstanding", state)
	}
}

// ---- ambiguous outcomes ----

// A client that gives up on the first ambiguous answer, as every client did
// before LUD-25 required a service to replay a retried mutation. The tests that
// assert what an unresolved mutation carries need it: with retries on, a
// conforming mint simply answers again and there is nothing left to carry.
func noRetryClient() *lnurlcash.Client {
	client := lnurlcash.NewClient()
	client.MutationRetries = -1
	return client
}

func TestALostRotatePreservesItsFreshSecret(t *testing.T) {
	mint := startMint(t, "--dropAfterMutation=true")
	client := noRetryClient()
	k1 := secret(16)
	mint.credit(t, k1, 21000)

	_, err := client.RotateNote(ctx(t), mint.callback(), k1)
	if !lnurlcash.IsAmbiguous(err) {
		t.Fatalf("want an ambiguous outcome, got %v", err)
	}
	rescued := lnurlcash.NewSecrets(err)
	if len(rescued) != 1 {
		t.Fatalf("carried %d secrets, want 1", len(rescued))
	}
	// the mutation did land: the input is burned and the output exists, keyed by
	// the hash of a secret only the caller holds
	if state := mint.noteState(t, k1); state != "burned" {
		t.Fatalf("input state = %s", state)
	}
	info, err := client.FetchNoteInfo(ctx(t), mint.noteURL(rescued[0]))
	if err != nil || info.MaxWithdrawableMsat != 21000 {
		t.Fatalf("the rescued secret is not the note: %d (%v)", info.MaxWithdrawableMsat, err)
	}
}

func TestALostSplitPreservesBothSecretsInOutputOrder(t *testing.T) {
	mint := startMint(t, "--dropAfterMutation=true")
	client := noRetryClient()
	k1 := secret(17)
	mint.credit(t, k1, 21000)

	_, err := client.SplitNote(ctx(t), mint.callback(), []string{k1}, 5000)
	rescued := lnurlcash.NewSecrets(err)
	if len(rescued) != 2 {
		t.Fatalf("carried %d secrets, want 2", len(rescued))
	}
	for index, want := range []int64{5000, 16000} {
		info, err := client.FetchNoteInfo(ctx(t), mint.noteURL(rescued[index]))
		if err != nil || info.MaxWithdrawableMsat != want {
			t.Fatalf("output %d = %d (%v), want %d", index, info.MaxWithdrawableMsat, err, want)
		}
	}
}

func TestProbingResolvesTheAmbiguity(t *testing.T) {
	mint := startMint(t, "--dropAfterMutation=true")
	client := lnurlcash.NewClient()
	client.Timeout = 750 * time.Millisecond
	k1 := secret(18)
	mint.credit(t, k1, 21000)
	_, _ = client.RotateNote(ctx(t), mint.callback(), k1)

	if fate := client.ProbeBurnedNote(ctx(t), mint.noteURL(k1)); fate != lnurlcash.NoteGone {
		t.Fatalf("fate = %s, want gone", fate)
	}
}

func TestALiveNoteProbesAsLiveAndAnOfflineProbeKnowsNothing(t *testing.T) {
	mint := startMint(t)
	client := lnurlcash.NewClient()
	k1 := secret(19)
	mint.credit(t, k1, 21000)

	if fate := client.ProbeBurnedNote(ctx(t), mint.noteURL(k1)); fate != lnurlcash.NoteLive {
		t.Fatalf("fate = %s, want live", fate)
	}
	offline := lnurlcash.NewClient()
	offline.Offline = true
	if fate := offline.ProbeBurnedNote(ctx(t), mint.noteURL(k1)); fate != lnurlcash.NoteFateUnknown {
		t.Fatalf("offline fate = %s, want unknown", fate)
	}
}

func TestA200ThatConfirmsNothingIsAmbiguous(t *testing.T) {
	mint := startMint(t, "--unconfirmedMutation=true")
	client := noRetryClient()
	k1 := secret(20)
	mint.credit(t, k1, 21000)

	_, err := client.RotateNote(ctx(t), mint.callback(), k1)
	if !lnurlcash.IsAmbiguous(err) {
		t.Fatalf("want ambiguous, got %v", err)
	}
	if len(lnurlcash.NewSecrets(err)) != 1 {
		t.Fatal("the fresh secret did not survive")
	}
	if state := mint.noteState(t, k1); state != "burned" {
		t.Fatalf("the mutation did land, but the input state is %s", state)
	}
}

func TestAnUnreadableResponseIsAmbiguous(t *testing.T) {
	mint := startMint(t, "--malformedJson=true")
	client := lnurlcash.NewClient()
	k1 := secret(21)
	mint.credit(t, k1, 21000)

	_, err := client.RotateNote(ctx(t), mint.callback(), k1)
	if !lnurlcash.IsAmbiguous(err) {
		t.Fatalf("want ambiguous, got %v", err)
	}
	if len(lnurlcash.NewSecrets(err)) != 1 {
		t.Fatal("the fresh secret did not survive")
	}
}

func TestATimeoutIsAmbiguousNotFailure(t *testing.T) {
	mint := startMint(t, "--slowMs=800")
	client := lnurlcash.NewClient()
	client.Timeout = 80 * time.Millisecond
	k1 := secret(22)
	mint.credit(t, k1, 21000)

	_, err := client.RotateNote(ctx(t), mint.callback(), k1)
	if !lnurlcash.IsAmbiguous(err) {
		t.Fatalf("want ambiguous, got %v", err)
	}
	if len(lnurlcash.NewSecrets(err)) != 1 {
		t.Fatal("the fresh secret did not survive a timeout")
	}
}

func TestARefusedRequestIsDefinitelyNotSent(t *testing.T) {
	mint := startMint(t)
	client := lnurlcash.NewClient()
	client.Offline = true
	k1 := secret(23)
	mint.credit(t, k1, 21000)

	_, err := client.RotateNote(ctx(t), mint.callback(), k1)
	if err == nil || lnurlcash.IsAmbiguous(err) {
		t.Fatalf("offline is definitive, not ambiguous: %v", err)
	}
	if state := mint.noteState(t, k1); state != "outstanding" {
		t.Fatalf("state = %s - something was sent", state)
	}
}

func TestRefusesACallbackURLItWouldNotFetch(t *testing.T) {
	client := lnurlcash.NewClient()
	_, err := client.RotateNote(ctx(t), "http://evil.example/cb", secret(24))
	if err == nil || lnurlcash.IsAmbiguous(err) {
		t.Fatalf("want a definitive refusal, got %v", err)
	}
}

// ---- a service that lies ----

func TestALyingServiceCannotInflatePastWhatItSigned(t *testing.T) {
	mint := startMint(t, "--lieAboutValue=1000000")
	client := lnurlcash.NewClient()
	k1 := secret(25)
	signature := mint.credit(t, k1, 21000)

	info, err := client.FetchNoteInfo(ctx(t), mint.noteURL(k1))
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if info.MaxWithdrawableMsat != 1021000 {
		t.Fatalf("the mint did not lie: %d", info.MaxWithdrawableMsat)
	}
	// the signature was issued over the true amount, so an offline holder catches
	// the inflation without asking anyone
	if got := lnurlcash.VerifyNoteSignature(k1, mint.url, info.MaxWithdrawableMsat, signature, mint.pubkey); got != lnurlcash.NotCertified {
		t.Fatalf("an inflated amount verified: %v", got)
	}
	if got := lnurlcash.VerifyNoteSignature(k1, mint.url, 21000, signature, mint.pubkey); !got.Verified() {
		t.Fatalf("the true amount = %v", got)
	}
	// and the certificate the lookup hands out says the same
	if got := lnurlcash.VerifyNoteSignature(k1, mint.url, info.MaxWithdrawableMsat, info.Signature, mint.pubkey); got != lnurlcash.NotCertified {
		t.Fatalf("the lookup's own certificate vouched for the inflated amount: %v", got)
	}
}

// A rotate whose answer never arrives must not be reported as a settled
// note. If the request landed, the service burned that k1 and minted the
// rotated note under h, and the fresh secret carried on the error is the
// only copy of it. This used to discard the error and return the burned k1
// with a nil error, so a caller could not even ask.
func TestSettleSurfacesARotateThatMayHaveApplied(t *testing.T) {
	mint := startMint(t, "--dropAfterMutation=true")
	// Retrying off, so the ambiguity survives to the caller. With the default
	// one retry the service replays the original success per LUD-25's
	// "Retrying a mutation" and this resolves cleanly - which is the point of
	// that rule, and is covered by the settle test above.
	client := lnurlcash.NewClient()
	client.Timeout = 750 * time.Millisecond
	client.MutationRetries = -1
	k1 := secret(31)
	mint.credit(t, k1, 21000)

	settled, err := client.SettleNote(ctx(t), mint.noteURL(k1), k1, 0, "")
	if err == nil {
		t.Fatalf("an unconfirmable rotate was reported as settled: %+v", settled)
	}
	if !lnurlcash.IsAmbiguous(err) {
		t.Fatalf("want an ambiguous outcome, got %T: %v", err, err)
	}
	fresh := lnurlcash.NewSecrets(err)
	if len(fresh) != 1 {
		t.Fatalf("the fresh secret did not survive the error: %v", fresh)
	}
	if fresh[0] == k1 {
		t.Fatal("the secret carried out is the one that was burned")
	}
}

// The three fields the reference mint publishes on its discovery document.
// Parsed straight from a body rather than through the mock mint: the mock
// does not emit them, and what needs grading here is the mapping and what it
// refuses, not another round trip.

func mintAddressBody(t *testing.T, extra map[string]any) lnurlcash.MintAddress {
	t.Helper()
	body := map[string]any{
		"tag":             "withdrawRequest",
		"callback":        "https://mint.example/w/cb",
		"payLink":         "https://mint.example/.well-known/lnurlp/mint",
		"minWithdrawable": 1000,
		"maxWithdrawable": 100_000_000,
	}
	for key, value := range extra {
		body[key] = value
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	address, err := lnurlcash.ParseMintAddress(encoded)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return address
}

func TestReadsEveryAddressTheNodeAnnounces(t *testing.T) {
	clearnet := "02aa@2.29.14.244:9735"
	onion := "02aa@abcdefghijklmnop.onion:9735"
	address := mintAddressBody(t, map[string]any{
		"nodeUri":  clearnet,
		"nodeUris": []any{clearnet, onion},
	})
	if len(address.NodeURIs) != 2 || address.NodeURIs[0] != clearnet || address.NodeURIs[1] != onion {
		t.Fatalf("node uris = %v", address.NodeURIs)
	}
	// the singular field is unchanged and still the first address
	if address.NodeURI != clearnet {
		t.Fatalf("node uri = %s", address.NodeURI)
	}
}

func TestAnAnnouncedNothingIsNilNotEmpty(t *testing.T) {
	for name, extra := range map[string]map[string]any{
		"absent":      {},
		"empty":       {"nodeUris": []any{}},
		"not a list":  {"nodeUris": "not a list"},
		"all dropped": {"nodeUris": []any{1, "", nil}},
	} {
		if uris := mintAddressBody(t, extra).NodeURIs; uris != nil {
			t.Fatalf("%s: node uris = %v, want nil", name, uris)
		}
	}
	if uris := mintAddressBody(t, map[string]any{"nodeUris": []any{1, "a", "", nil}}).NodeURIs; len(uris) != 1 || uris[0] != "a" {
		t.Fatalf("node uris = %v", uris)
	}
}

func TestAClosingDateIsACalendarDayOrNothing(t *testing.T) {
	for _, good := range []string{"2026-12-31", "2028-02-29"} {
		if got := mintAddressBody(t, map[string]any{"sunsetDate": good}).SunsetDate; got != good {
			t.Fatalf("sunset date = %q, want %q", got, good)
		}
	}
	// A wallet showing a holder a closing date off an unchecked string is
	// worse than showing nothing, so anything that is not a real day goes.
	for _, bad := range []any{
		"31/12/2026", "2026-12-31T09:00:00Z", "2026-02-31", "2026-02-29",
		"2026-13-01", "2026-00-10", "2026-12-00", 20261231, nil,
	} {
		if got := mintAddressBody(t, map[string]any{"sunsetDate": bad}).SunsetDate; got != "" {
			t.Fatalf("sunset date from %v = %q, want empty", bad, got)
		}
	}
	if got := mintAddressBody(t, map[string]any{}).SunsetDate; got != "" {
		t.Fatalf("sunset date = %q, want empty", got)
	}
}

func TestWhatAMintSaysItOwesKeepsZeroDistinctFromSilence(t *testing.T) {
	owed := mintAddressBody(t, map[string]any{"outstandingNotesMsat": 48_000}).OutstandingNotesMsat
	if owed == nil || *owed != 48_000 {
		t.Fatalf("outstanding = %v", owed)
	}
	// The whole reason this one is a pointer: zero is an answer.
	zero := mintAddressBody(t, map[string]any{"outstandingNotesMsat": 0}).OutstandingNotesMsat
	if zero == nil || *zero != 0 {
		t.Fatalf("outstanding = %v, want a pointer to 0", zero)
	}
	if silent := mintAddressBody(t, map[string]any{}).OutstandingNotesMsat; silent != nil {
		t.Fatalf("outstanding = %v, want nil", silent)
	}
	if text := mintAddressBody(t, map[string]any{"outstandingNotesMsat": "48000"}).OutstandingNotesMsat; text != nil {
		t.Fatalf("outstanding = %v, want nil", text)
	}
}

// ---- notes keyed by Q, at the mock mint ----
//
// The mock mint keys every note by hex(Q), verifies every spend in full (a ck1
// against the hostname it was reached at, 127.0.0.1 here), and certifies every
// note with a cs1 over hex(Q).

// testKey is a note key made for these tests alone, with its cp1 and the ck1
// that spends it at mint.
func testKey(t *testing.T, label string, mint *mockMint) (secretKey [32]byte, cp1, ck1 string) {
	t.Helper()
	secretKey = sha256.Sum256([]byte("lnurlcash-go test key " + label))
	var q [32]byte
	copy(q[:], publicKeyOf(t, secretKey)[1:])
	payload, err := lnurlcash.SignNoteOwnership(secretKey, mint.url)
	if err != nil {
		t.Fatal(err)
	}
	return secretKey, lnurlcash.EncodeCp1(q), lnurlcash.EncodeCk1(payload)
}

func TestAKeyPathNoteRoundTripsAtTheMint(t *testing.T) {
	mint := startMint(t)
	client := lnurlcash.NewClient()
	_, cp1, ck1 := testKey(t, "a", mint)
	mint.credit(t, ck1, 21000)

	// the lookup verifies the spend, echoes it, and hands out the certificate
	info, err := client.FetchNoteInfo(ctx(t), mint.noteURL(ck1))
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if info.K1 != ck1 || info.MaxWithdrawableMsat != 21000 {
		t.Fatalf("info = %+v", info)
	}
	if got := lnurlcash.VerifyNoteSignature(ck1, mint.url, 21000, info.Signature, mint.pubkey); got != lnurlcash.CertifiedOverQ {
		t.Fatalf("the lookup's certificate = %v", got)
	}
	// looked up by its cp1, the spend never leaves this process
	byKey, err := client.FetchNoteInfoByHash(ctx(t), mint.url+"/w", cp1)
	if err != nil || byKey.MaxWithdrawableMsat != 21000 || byKey.Signature != info.Signature {
		t.Fatalf("lookup by cp1 = %+v (%v)", byKey, err)
	}

	// rotate into another key; the output comes back certified
	_, cp1B, ck1B := testKey(t, "b", mint)
	mutation, err := client.RotateNoteWithHash(ctx(t), mint.callback(), ck1, cp1B)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if state := mint.noteState(t, ck1); state != "burned" {
		t.Fatalf("input state = %s", state)
	}
	if got := lnurlcash.VerifyNoteSignature(ck1B, mint.url, 21000, mutation.Signature, mint.pubkey); got != lnurlcash.CertifiedOverQ {
		t.Fatalf("the rotated note's certificate = %v", got)
	}

	// and back out to a bearer note this client draws
	rotated, err := client.RotateNote(ctx(t), mint.callback(), ck1B)
	if err != nil {
		t.Fatalf("rotate to a bearer note: %v", err)
	}
	if got := lnurlcash.VerifyNoteSignature(rotated.K1, mint.url, 21000, rotated.Signature, mint.pubkey); got != lnurlcash.CertifiedOverQ {
		t.Fatalf("the bearer note's certificate = %v", got)
	}
}

func TestACk1ForAnotherMintOpensNothing(t *testing.T) {
	mint := startMint(t)
	client := lnurlcash.NewClient()
	key, _, ck1 := testKey(t, "c", mint)
	mint.credit(t, ck1, 21000)

	payload, err := lnurlcash.SignNoteOwnership(key, "elsewhere.example")
	if err != nil {
		t.Fatal(err)
	}
	foreign := lnurlcash.EncodeCk1(payload)
	if _, err := client.FetchNoteInfo(ctx(t), mint.noteURL(foreign)); !errors.Is(err, lnurlcash.ErrRequestRefused) {
		t.Fatalf("the lookup = %v, want local refusal", err)
	}
	if _, err := client.RotateNote(ctx(t), mint.callback(), foreign); err == nil || lnurlcash.IsAmbiguous(err) {
		t.Fatalf("the rotate = %v, want refused", err)
	}
	if state := mint.noteState(t, ck1); state != "outstanding" {
		t.Fatalf("the note is %s after a foreign spend was refused", state)
	}
	// and this package would not have let it through the door either
	if lnurlcash.ResolveNoteInput(mint.noteURL(foreign)) != "" {
		t.Error("a note URL carrying another mint's ck1 resolved")
	}
}

func TestABearerNoteSpendsByItsFullCw1(t *testing.T) {
	mint := startMint(t)
	client := lnurlcash.NewClient()
	preimage := secret(31)
	mint.credit(t, preimage, 21000)
	cw1, err := lnurlcash.BearerCw1(preimage)
	if err != nil {
		t.Fatal(err)
	}
	info, err := client.FetchNoteInfo(ctx(t), mint.noteURL(cw1))
	if err != nil || info.MaxWithdrawableMsat != 21000 {
		t.Fatalf("fetch by cw1 = %+v (%v)", info, err)
	}
	// the certificate names the note, not the spelling of its spend
	for _, spend := range []string{preimage, cw1} {
		if got := lnurlcash.VerifyNoteSignature(spend, mint.url, 21000, info.Signature, mint.pubkey); got != lnurlcash.CertifiedOverQ {
			t.Fatalf("%.12s...'s certificate = %v", spend, got)
		}
	}
	// looked up by its h, the short form of its cp1
	h, _ := lnurlcash.HashK1(preimage)
	if byHash, err := client.FetchNoteInfoByHash(ctx(t), mint.url+"/w", h); err != nil || byHash.MaxWithdrawableMsat != 21000 {
		t.Fatalf("lookup by h = %+v (%v)", byHash, err)
	}
	rotated, err := client.RotateNote(ctx(t), mint.callback(), cw1)
	if err != nil {
		t.Fatalf("rotate by cw1: %v", err)
	}
	if state := mint.noteState(t, preimage); state != "burned" {
		t.Fatalf("the note is %s after its cw1 spent it", state)
	}
	if state := mint.noteState(t, rotated.K1); state != "outstanding" {
		t.Fatalf("output state = %s", state)
	}
}

func TestAnOutputAlreadyInUseIsRefusedAndBurnsNothing(t *testing.T) {
	mint := startMint(t)
	client := lnurlcash.NewClient()
	input, taken := secret(32), secret(33)
	mint.credit(t, input, 21000)
	mint.credit(t, taken, 1000)
	takenH, _ := lnurlcash.HashK1(taken)

	// LUD-25 answers a taken output and a burned input alike, exactly "already
	// in use", and from the wording alone the two are one: it is read as a
	// spent input, so the fresh secrets of a mutation that may have applied stay
	// attached. A caller that named its own output tells them apart by its
	// inputs, which is the check below.
	_, err := client.RotateNoteWithHash(ctx(t), mint.callback(), input, takenH)
	if !lnurlcash.IsAlreadyInUse(err) || lnurlcash.IsAmbiguous(err) {
		t.Fatalf("rotating into a live note = %v, want already in use", err)
	}
	if !lnurlcash.IsSpent(err) || errors.Is(err, lnurlcash.ErrOutputInUse) {
		t.Errorf("the exact LUD-25 reason is not read as a spent note: %v", err)
	}
	if state := mint.noteState(t, input); state != "outstanding" {
		t.Fatalf("the input is %s after a refused rotate", state)
	}
	// the same output named by its cp1 is the same note, and just as taken
	takenQ, _ := lnurlcash.BearerNoteID(takenH)
	if _, err := client.RotateNoteWithHash(ctx(t), mint.callback(), input, lnurlcash.EncodeCp1(hex32(t, takenQ))); !lnurlcash.IsAlreadyInUse(err) {
		t.Fatalf("rotating into a live note's cp1 = %v, want already in use", err)
	}
}

// lnurl-mint words the refusal "Output already in use." rather than the
// spec's exact "already in use". That wording names the output, so it stays
// an output refusal, and IsAlreadyInUse recognises it beside the exact reason.
func TestLnurlMintsWordingOfAlreadyInUse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"ERROR","reason":"Output already in use."}`)
	}))
	t.Cleanup(server.Close)
	takenH, _ := lnurlcash.HashK1(secret(33))
	_, err := lnurlcash.NewClient().RotateNoteWithHash(ctx(t), server.URL+"/w/cb", secret(32), takenH)
	if !errors.Is(err, lnurlcash.ErrOutputInUse) || !lnurlcash.IsAlreadyInUse(err) || lnurlcash.IsSpent(err) {
		t.Fatalf("lnurl-mint's refusal = %v, want an output already in use", err)
	}
}
