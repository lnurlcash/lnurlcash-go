package lnurlcash

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// The protocol itself, with no I/O in it.
//
// Every operation is a Request - a URL to GET, plus the fresh secrets that must
// survive if the answer is lost - paired with a Parse* function for what comes
// back. A caller with its own HTTP stack needs nothing else; Client is a thin
// loop over exactly these.

// Request describes the exact HTTP request. An empty Method means GET.
// Keep Body and the fresh output secrets together when persisting a swap.
type Request struct {
	URL        string
	Method     string
	Body       string
	NewSecrets []string
}

// Policy is what this package insists a service does, rather than merely hopes
// it does. The zero value is the default, and the right one against a mint
// that follows the current draft.
//
// LUD-25 has a service certify every note it issues (a SHOULD), a bearer note
// included, since every note now has a public Q. This package goes further for
// an output the caller named by cp1: a rotate, split or merge to one owes it
// its cs1, always, because offline verification is the reason to name a note
// that way, and nothing here waives it. An output named by a bearer note's hex
// h may come back uncertified, as it does from a mint with no signer.
type Policy struct {
	// RequireSignatures demands a certificate for an output named by a bearer
	// note's hex h too. Off by default to admit a mint with no signer.
	RequireSignatures bool

	// AllowMissingMintPubkey admits a withdrawRequest that publishes no
	// mintPubkey, or one that is not a compressed secp256k1 key: a mint that
	// certifies nothing, say. Named for what it permits rather than what it
	// demands, so the zero-value Policy is the strict one and a caller has to
	// say the dangerous thing out loud. Without that key a cs1 verifies
	// against nothing, so nothing such a mint issues can be checked offline.
	AllowMissingMintPubkey bool
}

// RequireMintPubkey reports whether a withdrawRequest must publish a usable
// mintPubkey: lnurlcash-kit's requireMintPubkey, true unless the caller set
// AllowMissingMintPubkey.
func (p Policy) RequireMintPubkey() bool { return !p.AllowMissingMintPubkey }

// MutationKind says which mutation a response is being read as, which decides
// what it must carry. A melt mints nothing, so it has no signature to return
// and none is required; a split mints two notes and owes one over each.
type MutationKind int

const (
	MutationMelt MutationKind = iota
	MutationRotate
	MutationSplit
	MutationMerge
)

// IsCompressedPubkey reports whether value is a compressed secp256k1 point: 33
// bytes hex, the leading byte naming which of the two y values the x
// coordinate stands for.
//
// Checked at the response rather than at the first signature check, because a
// mintPubkey that is not one verifies nothing - and the same fault found later
// looks like a forged note instead of a broken mint.
func IsCompressedPubkey(value string) bool {
	key := strings.ToLower(strings.TrimSpace(value))
	if len(key) != 66 || (!strings.HasPrefix(key, "02") && !strings.HasPrefix(key, "03")) {
		return false
	}
	for _, r := range key {
		if !strings.ContainsRune("0123456789abcdef", r) {
			return false
		}
	}
	return true
}

// WithdrawInfo is the informational GET's answer.
type WithdrawInfo struct {
	Callback string
	K1       string
	// MaxWithdrawableMsat is the ONLY authoritative statement of what a note is
	// worth. The amount in a note URL is an unverified claim.
	MaxWithdrawableMsat int64
	MinWithdrawableMsat int64
	DefaultDescription  string
	// MintPubkey is the key this service's certificates verify against.
	//
	// A conforming service always publishes it here. Only ever empty, or not
	// a compressed key, when the caller's Policy set AllowMissingMintPubkey.
	MintPubkey string
	// Signature is the service's certificate for the queried note, its c: a
	// cs1 over hex(Q) and the note's value, or empty when it gave none. Passed
	// through as sent; VerifyNoteSignature is the check.
	Signature string
	Fees      MintFee
	PayLink   string
}

// MintAddress is the experimental withdraw-side discovery response.
type MintAddress struct {
	Callback            string
	PayLink             string
	MaxWithdrawableMsat int64
	MinWithdrawableMsat int64
	// The wire field is mintPubkey, but at this endpoint it is never a note's
	// signing key - always the service's own node identity.
	NodePubkey string
	NodeAlias  string
	NodeURI    string
	NodeColor  string
	// The wire field is nodeCapacity, msat like every other amount here -
	// suffixed so a caller cannot read it as sats. Zero on all three means
	// the service advertised nothing, the same as an empty NodeAlias.
	NodeCapacityMsat int64
	NodeNumChannels  int64
	NodeNumPeers     int64
	// Every address the service's node announces, each already
	// "node_key@host:port". NodeURI is the first of them; a node behind Tor
	// as well as clearnet has more, and a caller that can only reach the
	// other one needs the whole list. Nil, never an empty slice, when the
	// service announces nothing.
	NodeURIs []string
	// The day the service plans to close, ISO-8601 ("2026-12-31"). Advance
	// warning while there is still time to spend, deliberately not the same
	// thing as a mint that has already stopped minting. Nothing enforces it
	// and nothing verifies it, so it is a prompt to move notes, never a
	// deadline to compute against. Empty when the service published none, or
	// published something that is not a real calendar day.
	SunsetDate string
	// What the service says it owes, msat: every note it has issued and not
	// burned. A pointer, unlike every other number here, because zero is a
	// real answer - "owes nothing" and "will not say" are different things to
	// know about a custodian, and the zero value cannot tell them apart.
	OutstandingNotesMsat *int64
}

// PayRequest is a LUD-06 payRequest, extended per LUD-25.
type PayRequest struct {
	Callback        string
	MinSendableMsat int64
	MaxSendableMsat int64
	Metadata        string
	// WithdrawLink is present when paying this mints a bearer note. It is the
	// raw LUD-17 withdraw endpoint, in either the plain or the lnurlw://
	// spelling: the draft says "as described in LUD-17", and LUD-17 describes
	// both, so a wallet accepts either unchanged.
	WithdrawLink string
	MintPubkey   string
	// MintFee is valid only when HasMintFee is true. Absent means the service
	// advertised none, which the spec reads as fee-free rather than unknown.
	MintFee    MintFee
	HasMintFee bool
	// CommentAllowed is LUD-12's field and LUD-25's minting capability, valid
	// only when HasCommentAllowed is true. A mint must allow the 64 characters
	// a bearer note's hex h needs; a cp1 is 61.
	CommentAllowed    int64
	HasCommentAllowed bool
	// MintToHash is an additive ForgeSworn extension: the service also accepts
	// the same commitment as an h parameter. Never a substitute for the
	// mandatory comment, and anything that is not exactly true reads as false.
	MintToHash bool
}

// MintCommentLength is the comment capacity minting needs: a bearer note's h,
// 32 bytes as lowercase hex. A cp1 is 61 characters, so it fits the same.
const MintCommentLength = 64

// NamesMintOutput reports whether this service can mint a current-draft LUD-25
// note.
//
// MintToHash alone cannot stand in for it: that extension is additive and
// predates the comment spelling, and a service without the comment capacity has
// nowhere to put the commitment.
func (p PayRequest) NamesMintOutput() bool {
	return p.WithdrawLink != "" && p.HasCommentAllowed && p.CommentAllowed >= MintCommentLength
}

// IsLightningAddress reports whether the payRequest advertises a registered address.
func (p PayRequest) IsLightningAddress() bool {
	return p.WithdrawLink != "" && !p.HasCommentAllowed
}

// Invoice is a payRequest callback's answer.
type Invoice struct {
	PR        string
	VerifyURL string
	// Disposable follows LUD-11: absent on the wire MUST be read as true.
	Disposable bool
	CreditMsat int64
	HasCredit  bool
}

// InvoiceStatus is a LUD-21 verify answer.
type InvoiceStatus struct {
	Settled bool
	// Preimage proves payment of the Lightning invoice.
	Preimage string
	PR       string
}

// Mutation is a mutating callback's answer.
type Mutation struct {
	Certificates []string
	// Signature is c, the cs1 certificate over the output's hex(Q). For an
	// output named by cp1 it is never empty: ParseMutation refuses the answer
	// without it. For one named by a bearer note's hex h it is empty only when
	// the Policy admits a mint with no signer.
	Signature string
	// ChangeSignature is c2, the same for a split's change.
	ChangeSignature string
	// PR and VerifyURL form the optional LUD-25 melt proof.
	PR        string
	VerifyURL string
}

func withParams(rawURL string, params [][2]string) (string, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	// append, never replace: a merge repeats the k1 parameter, and a callback may
	// already carry parameters of its own
	pairs := parseOrdered(parsed.RawQuery)
	pairs = append(pairs, params...)
	parsed.RawQuery = encodePairs(pairs)
	return parsed.String(), nil
}

// decode keeps every number as the text it arrived as. Unmarshalled into a
// float64, an amount is rounded before anything can check it: 21000.5 becomes
// 21000, and a value past 2^63 becomes whatever the platform's conversion makes
// of it. As a json.Number it reaches msat intact, which reads it exactly or not
// at all.
func decode(body []byte) (map[string]any, error) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	var parsed map[string]any
	err := decoder.Decode(&parsed)
	if err == nil {
		// one JSON value and nothing after it, as json.Unmarshal insists
		if _, trailing := decoder.Token(); !errors.Is(trailing, io.EOF) {
			err = errors.New("unexpected data after the JSON value")
		}
	}
	if err != nil {
		return nil, &AmbiguousError{Detail: "the service returned an unreadable response", Cause: err}
	}
	return parsed, nil
}

// rejectError turns a service's ERROR into a definitive failure. The reason is
// carried through exactly as sent, empty included.
func rejectError(body map[string]any) error {
	if status, _ := body["status"].(string); status == "ERROR" {
		reason, _ := body["reason"].(string)
		return &ServiceError{Reason: reason}
	}
	return nil
}

// certificate reads a certificate under its current name, falling back to the
// legacy one a service from before LUD-25 50d740a still sends (sig, sig2).
func certificate(body map[string]any, key, legacy string) string {
	if value := str(body, key); value != "" {
		return value
	}
	return str(body, legacy)
}

func str(body map[string]any, key string) string {
	value, _ := body[key].(string)
	return value
}

// Non-empty strings only, and nil rather than an empty slice for a list that
// had none: a caller testing len() and one testing != nil have to reach the
// same conclusion about a service that announced nothing.
func strList(body map[string]any, key string) []string {
	raw, ok := body[key].([]any)
	if !ok {
		return nil
	}
	var entries []string
	for _, item := range raw {
		if text, ok := item.(string); ok && text != "" {
			entries = append(entries, text)
		}
	}
	return entries
}

// A calendar day, YYYY-MM-DD, and nothing else. A timestamp, a
// locale-formatted date or a typo is dropped rather than passed on, because
// the one thing a wallet does with this is put it in front of a holder and a
// wrong date there is worse than no date. time.Parse with a strict layout
// rejects 2026-02-31 rather than rolling it forward to March, which is what
// makes it the right tool here.
func isoDate(body map[string]any, key string) string {
	raw, ok := body[key].(string)
	if !ok {
		return ""
	}
	parsed, err := time.Parse(time.DateOnly, raw)
	if err != nil || parsed.Format(time.DateOnly) != raw {
		return ""
	}
	return raw
}

// msat reads an amount exactly: a JSON integer, spelt as one, that fits an
// int64. msat are integers, so 21000.5 is refused rather than truncated, and a
// value an int64 cannot hold is refused rather than clamped. Whether a negative
// is acceptable is the caller's to say.
func msat(body map[string]any, key string) (int64, bool) {
	number, ok := body[key].(json.Number)
	if !ok {
		return 0, false
	}
	// strconv.ParseInt underneath: base 10 digits only, and a range error
	// rather than a saturated value
	parsed, err := number.Int64()
	return parsed, err == nil
}

// ---- the informational GET ----

// NoteInfoRequest builds a private informational GET from a note URL.
func NoteInfoRequest(noteURL string) (Request, error) {
	k1 := NoteK1(noteURL)
	if _, err := VerifySpend(k1, noteURL); err != nil {
		return Request{}, fmt.Errorf("%w: the note does not open at this mint", ErrRequestRefused)
	}
	lookup, err := NoteLookupOf(k1)
	if err != nil {
		return Request{}, err
	}
	rawURL := BuildNoteInfoURLByHash(noteURL, lookup)
	if rawURL == "" {
		return Request{}, fmt.Errorf("%w: that note URL does not parse", ErrRequestRefused)
	}
	return Request{URL: rawURL}, nil
}

// ParseNoteInfo reads a private lookup and returns the original caller-held spend.
func ParseNoteInfo(body []byte, queriedURL string, policy Policy) (WithdrawInfo, error) {
	info, err := ParseNoteInfoByHash(body, policy)
	if err == nil {
		info.K1 = NoteK1(queriedURL)
	}
	return info, err
}

// ParseNoteInfoByHash reads a withdrawRequest requested with a public p.
func ParseNoteInfoByHash(body []byte, policy Policy) (WithdrawInfo, error) {
	parsed, err := decode(body)
	if err != nil {
		return WithdrawInfo{}, err
	}
	if err := rejectError(parsed); err != nil {
		var service *ServiceError
		_ = asService(err, &service)
		return WithdrawInfo{}, classifyNoteError(service.Reason)
	}
	invalid := &ProtocolError{Detail: "not a withdrawRequest (unexpected response)"}
	callback := str(parsed, "callback")
	maximum, ok := msat(parsed, "maxWithdrawable")
	if str(parsed, "tag") != "withdrawRequest" || callback == "" || !ok || maximum < 0 || maximum > maxSafeInteger {
		return WithdrawInfo{}, invalid
	}
	minimum := int64(0)
	if parsed["minWithdrawable"] != nil {
		minimum, ok = msat(parsed, "minWithdrawable")
		if !ok || minimum < 0 || minimum > maximum {
			return WithdrawInfo{}, invalid
		}
	}
	cash, ok := parsed["lnurlcash"].(map[string]any)
	if !ok {
		return WithdrawInfo{}, &ProtocolError{Detail: "the withdrawRequest has no lnurlcash object"}
	}
	mintPubkey := str(cash, "mintPubkey")
	if policy.RequireMintPubkey() && !IsCompressedPubkey(mintPubkey) {
		return WithdrawInfo{}, &ProtocolError{Detail: "the note has no valid lnurlcash.mintPubkey"}
	}
	fees, ok := ParseFees(cash)
	if !ok {
		return WithdrawInfo{}, &ProtocolError{Detail: "the note has no valid lnurlcash.fees"}
	}
	payLink := str(parsed, "payLink")
	if !IsAllowedServiceURL(payLink) {
		return WithdrawInfo{}, &ProtocolError{Detail: "the note has no valid payLink"}
	}
	return WithdrawInfo{
		Callback:            callback,
		MaxWithdrawableMsat: maximum,
		MinWithdrawableMsat: minimum,
		DefaultDescription:  str(parsed, "defaultDescription"),
		MintPubkey:          strings.ToLower(strings.TrimSpace(mintPubkey)),
		Signature:           str(cash, "c"),
		Fees:                fees,
		PayLink:             payLink,
	}, nil
}

// MintAddressRequest builds the experimental mint-address GET. Best-effort
// discovery: most services will not have it, and a rejection means "no extra
// information", not a failure.
func MintAddressRequest(rawURL string) (Request, error) {
	return Request{URL: rawURL}, nil
}

// ParseMintAddress reads a mint-address answer.
func ParseMintAddress(body []byte) (MintAddress, error) {
	parsed, err := decode(body)
	if err != nil {
		return MintAddress{}, err
	}
	if err := rejectError(parsed); err != nil {
		return MintAddress{}, err
	}
	invalid := &ProtocolError{Detail: "not a mint address response (unexpected shape)"}
	if str(parsed, "tag") != "withdrawRequest" {
		return MintAddress{}, invalid
	}
	maximum, ok := msat(parsed, "maxWithdrawable")
	if str(parsed, "callback") == "" || str(parsed, "payLink") == "" || !ok {
		return MintAddress{}, invalid
	}
	minimum, _ := msat(parsed, "minWithdrawable")
	capacity, _ := msat(parsed, "nodeCapacity")
	channels, _ := msat(parsed, "nodeNumChannels")
	peers, _ := msat(parsed, "nodeNumPeers")
	var outstanding *int64
	if owed, ok := msat(parsed, "outstandingNotesMsat"); ok {
		outstanding = &owed
	}
	return MintAddress{
		Callback:             str(parsed, "callback"),
		PayLink:              str(parsed, "payLink"),
		MaxWithdrawableMsat:  maximum,
		MinWithdrawableMsat:  minimum,
		NodePubkey:           str(parsed, "mintPubkey"),
		NodeAlias:            str(parsed, "nodeAlias"),
		NodeURI:              str(parsed, "nodeUri"),
		NodeColor:            str(parsed, "nodeColor"),
		NodeCapacityMsat:     capacity,
		NodeNumChannels:      channels,
		NodeNumPeers:         peers,
		NodeURIs:             strList(parsed, "nodeUris"),
		SunsetDate:           isoDate(parsed, "sunsetDate"),
		OutstandingNotesMsat: outstanding,
	}, nil
}

// ---- LUD-26's internal transfer ----

// InternalTransferRequest pays a Lightning Address at the note's own mint with
// the note itself, by sending its spend to the address's payRequest callback
// instead of asking for an invoice. The service burns the note and credits its
// full value, free of fees, to the payee's next share key, which the payer
// never learns.
//
// amountMsat MUST be the note's full value (maxWithdrawable from its
// informational GET), within the payRequest's sendable range: to pay part of a
// note, split off the exact amount first.
//
// Refused, before anything is sent, unless the payRequest's WithdrawLink is on
// noteDomain (the note URL, or the mint it lives at). Anywhere else this hands
// a bearer secret to a service that does not hold the note.
func InternalTransferRequest(payRequest PayRequest, noteDomain, k1 string, amountMsat int64) (Request, error) {
	payee, payeeErr := SpendDomainOf(payRequest.WithdrawLink)
	note, noteErr := SpendDomainOf(noteDomain)
	recipient, callbackErr := SpendDomainOf(payRequest.Callback)
	if !payRequest.IsLightningAddress() || payeeErr != nil || noteErr != nil || callbackErr != nil || payee != note || recipient != note {
		return Request{}, fmt.Errorf("%w: that Lightning Address is not at the note's mint, so the note cannot be sent to it - pay it over Lightning instead", ErrRequestRefused)
	}
	if amountMsat < payRequest.MinSendableMsat || amountMsat > payRequest.MaxSendableMsat {
		return Request{}, fmt.Errorf("%w: %d msat is outside what that address accepts - split the note first", ErrRequestRefused, amountMsat)
	}
	k1 = strings.TrimSpace(k1)
	if _, err := DecodeSpend(strings.ToLower(k1)); err != nil {
		return Request{}, fmt.Errorf("%w: that k1 is no spend", ErrRequestRefused)
	}
	return formRequest(payRequest.Callback, [][2]string{{"amount", strconv.FormatInt(amountMsat, 10)}, {"k1", k1}})
}

// ParseInternalTransfer reads the answer to an InternalTransferRequest. Anything
// but a clear OK or a clear refusal is ambiguous: the note may already be
// burned.
func ParseInternalTransfer(body []byte) error {
	parsed, err := decode(body)
	if err != nil {
		return err
	}
	if err := rejectError(parsed); err != nil {
		var service *ServiceError
		_ = asService(err, &service)
		return classifyNoteError(service.Reason)
	}
	if str(parsed, "status") != "OK" {
		return &AmbiguousError{Detail: "the service did not confirm the transfer - the note may already be spent"}
	}
	return nil
}

// ---- the mutating callback ----

func callbackURL(callback string, params [][2]string) (string, error) {
	if !IsAllowedServiceURL(callback) {
		return "", fmt.Errorf("%w: the service provided an invalid callback URL", ErrRequestRefused)
	}
	hasK1 := false
	for _, pair := range params {
		if pair[0] == "k1" {
			hasK1 = true
			break
		}
	}
	if !hasK1 {
		// Nothing to operate on. Worth refusing here rather than letting it become
		// a callback with no k1, whose meaning is entirely up to the service -
		// and which, read generously, could burn something the caller never named.
		return "", fmt.Errorf("%w: at least one k1 is required - there is no note to operate on", ErrRequestRefused)
	}
	return withParams(callback, params)
}

// MeltRequest asks the service to spend a single note over Lightning.
func MeltRequest(callback, k1, pr string) (Request, error) {
	if _, err := DecodeSpend(k1); err != nil {
		return Request{}, fmt.Errorf("%w: a melt requires one valid spend", ErrRequestRefused)
	}
	built, err := callbackURL(callback, [][2]string{{"k1", strings.TrimSpace(k1)}, {"pr", strings.TrimSpace(pr)}})
	if err != nil {
		return Request{}, err
	}
	return Request{URL: built}, nil
}

func formRequest(callback string, params [][2]string) (Request, error) {
	if !IsAllowedServiceURL(callback) {
		return Request{}, fmt.Errorf("%w: the service provided an invalid callback URL", ErrRequestRefused)
	}
	return Request{URL: callback, Method: http.MethodPost, Body: encodePairs(params)}, nil
}

// SwapRequestWithOutputs builds a form-encoded swap. The last output receives the remainder.
func SwapRequestWithOutputs(callback string, k1s, outputs []string, amountsMsat []int64) (Request, error) {
	if len(k1s) == 0 || len(outputs) == 0 || len(amountsMsat) != len(outputs)-1 {
		return Request{}, fmt.Errorf("%w: a swap needs spends and exactly one fewer amount than output", ErrRequestRefused)
	}
	seen := make(map[string]bool, len(k1s))
	params := make([][2]string, 0, len(k1s)+len(outputs)+len(amountsMsat))
	for _, k1 := range k1s {
		k1 = strings.TrimSpace(k1)
		id, err := NoteIDOf(k1)
		if err != nil || seen[id] {
			return Request{}, fmt.Errorf("%w: every k1 must open a distinct note", ErrRequestRefused)
		}
		seen[id] = true
		params = append(params, [2]string{"k1", k1})
	}
	clear(seen)
	for index, output := range outputs {
		output = strings.TrimSpace(output)
		var id string
		if key, err := DecodeCp1(strings.ToLower(output)); err == nil {
			id = fmt.Sprintf("%x", key)
		} else if bearer, err := BearerNoteID(strings.ToLower(output)); err == nil {
			id = bearer
		}
		if id == "" || seen[id] {
			return Request{}, fmt.Errorf("%w: every p must name a distinct note as cp1 or a bearer hash", ErrRequestRefused)
		}
		seen[id] = true
		params = append(params, [2]string{"p", output})
		if index < len(amountsMsat) {
			amount := amountsMsat[index]
			if amount <= 0 || amount > maxSafeInteger {
				return Request{}, fmt.Errorf("%w: every swap amount must be positive whole millisatoshis", ErrRequestRefused)
			}
			params = append(params, [2]string{"amount", strconv.FormatInt(amount, 10)})
		}
	}
	return formRequest(callback, params)
}

// RotateRequestWithHash swaps one spend for a caller-named output.
func RotateRequestWithHash(callback, k1, h string) (Request, error) {
	return SwapRequestWithOutputs(callback, []string{k1}, []string{h}, nil)
}

// SplitRequestWithHash swaps spends for a caller-named output and its change.
func SplitRequestWithHash(callback string, k1s []string, amountMsat int64, h, h2 string) (Request, error) {
	return SwapRequestWithOutputs(callback, k1s, []string{h, h2}, []int64{amountMsat})
}

// MergeRequestWithHash swaps spends for one caller-named output.
func MergeRequestWithHash(callback string, k1s []string, h string) (Request, error) {
	return SwapRequestWithOutputs(callback, k1s, []string{h}, nil)
}

// The generating variants.
//
// Per LUD-25 the wallet generates every resulting note itself and discloses
// only its public name: here a bearer note, whose preimage is drawn fresh and
// whose h goes out as p1 or p2. The service never sees, generates or persists
// the preimage, which is what closes the prior-holder exposure a
// service-generated replacement would otherwise reopen on every single rotate.
//
// The secrets are passed in rather than drawn here, so a hardware wallet can
// supply them from its own RNG and a test can be deterministic.

// RotateRequest builds a rotate that mints newSecret.
func RotateRequest(callback, k1, newSecret string) (Request, error) {
	h, err := HashK1(newSecret)
	if err != nil {
		return Request{}, err
	}
	request, err := RotateRequestWithHash(callback, k1, h)
	if err != nil {
		return Request{}, err
	}
	request.NewSecrets = []string{newSecret}
	return request, nil
}

// SplitRequest builds a split that mints newSecret and changeSecret.
func SplitRequest(callback string, k1s []string, amountMsat int64, newSecret, changeSecret string) (Request, error) {
	h, err := HashK1(newSecret)
	if err != nil {
		return Request{}, err
	}
	h2, err := HashK1(changeSecret)
	if err != nil {
		return Request{}, err
	}
	request, err := SplitRequestWithHash(callback, k1s, amountMsat, h, h2)
	if err != nil {
		return Request{}, err
	}
	request.NewSecrets = []string{newSecret, changeSecret}
	return request, nil
}

// MergeRequest builds a merge that mints newSecret.
func MergeRequest(callback string, k1s []string, newSecret string) (Request, error) {
	h, err := HashK1(newSecret)
	if err != nil {
		return Request{}, err
	}
	request, err := MergeRequestWithHash(callback, k1s, h)
	if err != nil {
		return Request{}, err
	}
	request.NewSecrets = []string{newSecret}
	return request, nil
}

// ParseMutation classifies a mutating callback's response. request is the one
// the builder returned, including the form body for a swap.
//
// A 200 that does not confirm is an AmbiguousError, not a failure: the service
// may have applied the mutation and merely failed to say so. The request's
// NewSecrets are attached to any ambiguous outcome so nothing can lose them
// between the call and the check.
//
// A confirmed rotate, split or merge that owes a certificate and did not
// return one is an UnverifiableError. An output named by cp1 always owes its
// cs1; one named by a bearer note's hex h owes it when the Policy asks. Which
// outputs were cp1 is read from the ordered form body.
func ParseMutation(body []byte, request Request, kind MutationKind, policy Policy) (Mutation, error) {
	newSecrets := request.NewSecrets
	parsed, err := decode(body)
	if err != nil {
		var ambiguous *AmbiguousError
		if asAmbiguous(err, &ambiguous) {
			ambiguous.NewSecrets = newSecrets
		}
		return Mutation{}, err
	}
	if err := rejectError(parsed); err != nil {
		var service *ServiceError
		_ = asService(err, &service)
		refusal := classifyNoteError(service.Reason)
		// A spent-or-unknown refusal from a mutation is also what an
		// ALREADY-APPLIED mutation looks like at a service that will not replay
		// a retry, so the secrets go out with it rather than with the stack
		// frame. A policy refusal burned nothing and carries nothing.
		var classified *ServiceError
		if asService(refusal, &classified) && (classified.Spent || classified.Unknown) {
			classified.NewSecrets = newSecrets
		}
		return Mutation{}, refusal
	}
	if str(parsed, "status") != "OK" {
		return Mutation{}, &AmbiguousError{
			Detail:     "the service did not confirm the operation - it may still have been applied",
			NewSecrets: newSecrets,
		}
	}
	mutation := Mutation{PR: str(parsed, "pr"), VerifyURL: str(parsed, "verify")}
	if kind == MutationMelt {
		return mutation, nil
	}
	var outputs []string
	for _, pair := range parseOrdered(request.Body) {
		if pair[0] == "p" {
			outputs = append(outputs, pair[1])
		}
	}
	if len(outputs) == 0 {
		count := 1
		if kind == MutationSplit {
			count = 2
		}
		outputs = make([]string, count)
	}
	certificates, _ := parsed["c"].([]any)
	for index, output := range outputs {
		var cert string
		if index < len(certificates) {
			cert, _ = certificates[index].(string)
		}
		if cert == "" && (policy.RequireSignatures || IsCp1(strings.ToLower(output))) {
			return Mutation{}, &UnverifiableError{
				Detail:     fmt.Sprintf("the service confirmed the swap but provided no certificate for output %d", index+1),
				NewSecrets: request.NewSecrets,
			}
		}
		mutation.Certificates = append(mutation.Certificates, cert)
	}
	mutation.Signature = mutation.Certificates[0]
	if len(mutation.Certificates) > 1 {
		mutation.ChangeSignature = mutation.Certificates[1]
	}
	return mutation, nil
}

// ---- minting ----

// PayRequestRequest builds the payRequest GET.
func PayRequestRequest(rawURL string) (Request, error) {
	return Request{URL: rawURL}, nil
}

// ParsePayRequest reads a payRequest.
func ParsePayRequest(body []byte) (PayRequest, error) {
	parsed, err := decode(body)
	if err != nil {
		return PayRequest{}, err
	}
	if err := rejectError(parsed); err != nil {
		return PayRequest{}, err
	}
	if str(parsed, "tag") != "payRequest" || str(parsed, "callback") == "" {
		return PayRequest{}, &ProtocolError{Detail: "not a payRequest (unexpected response)"}
	}
	minSendable, _ := msat(parsed, "minSendable")
	maxSendable, _ := msat(parsed, "maxSendable")
	commentAllowed, hasCommentAllowed := msat(parsed, "commentAllowed")
	mintToHash, _ := parsed["mintToHash"].(bool)
	request := PayRequest{
		Callback: str(parsed, "callback"), Metadata: str(parsed, "metadata"),
		MinSendableMsat: minSendable, MaxSendableMsat: maxSendable,
		CommentAllowed: commentAllowed, HasCommentAllowed: hasCommentAllowed,
		MintToHash: mintToHash,
	}
	cash, ok := parsed["lnurlcash"].(map[string]any)
	if !ok {
		if _, legacy := parsed["withdrawLink"]; legacy {
			return PayRequest{}, &ProtocolError{Detail: "the payRequest uses the old top-level withdrawLink"}
		}
		return request, nil
	}
	request.WithdrawLink = str(cash, "withdrawLink")
	if request.WithdrawLink == "" {
		return PayRequest{}, &ProtocolError{Detail: "the payRequest has no valid lnurlcash.withdrawLink"}
	}
	if hasCommentAllowed && commentAllowed < MintCommentLength {
		return PayRequest{}, &ProtocolError{Detail: "the mint offers no room for the required output commitment"}
	}
	if key := str(cash, "mintPubkey"); IsCompressedPubkey(key) {
		request.MintPubkey = strings.ToLower(strings.TrimSpace(key))
	}
	request.MintFee, request.HasMintFee = ParseFees(cash)
	if request.NamesMintOutput() && (!request.HasMintFee || request.MintPubkey == "") {
		return PayRequest{}, &ProtocolError{Detail: "the mint must advertise a signing key and fees"}
	}
	return request, nil
}

// InvoiceRequest builds a plain LUD-06 callback GET for an amount.
//
// Correct for paying an ordinary Lightning address; it mints nothing, because
// it names no output. To mint, use MintInvoiceRequest.
func InvoiceRequest(payCallback string, amountMsat int64) (Request, error) {
	built, err := withParams(payCallback, [][2]string{{"amount", strconv.FormatInt(amountMsat, 10)}})
	if err != nil {
		return Request{}, fmt.Errorf("%w: that pay callback does not parse", ErrRequestRefused)
	}
	return Request{URL: built}, nil
}

// MintInvoiceRequestWithHash asks for a mint invoice using a LUD-12 comment.
func MintInvoiceRequestWithHash(payCallback string, amountMsat int64, h string) (Request, error) {
	h = strings.ToLower(strings.TrimSpace(h))
	if !IsCp1(h) && !IsPreimage(h) {
		return Request{}, fmt.Errorf("%w: an output must be a bearer hash or a valid cp1", ErrRequestRefused)
	}
	params := [][2]string{{"amount", strconv.FormatInt(amountMsat, 10)}, {"comment", h}}
	if IsPreimage(h) {
		params = append(params, [2]string{"h", h})
	}
	built, err := withParams(payCallback, params)
	if err != nil {
		return Request{}, fmt.Errorf("%w: that pay callback does not parse", ErrRequestRefused)
	}
	return Request{URL: built}, nil
}

// MintInvoiceRequest is MintInvoiceRequestWithHash, generating the commitment
// from the secret the caller will hold the note by.
//
// The secret comes back on Request.NewSecrets. Persist it BEFORE paying the
// invoice this returns. Paying for a note and then losing its secret is the one
// way the comment-bound scheme is worse than the preimage one it replaced, and
// persisting first removes it entirely.
func MintInvoiceRequest(payCallback string, amountMsat int64, mintSecret string) (Request, error) {
	// Checked before hashing, so a malformed secret is ErrRequestRefused - the
	// caller's own input, nothing sent - rather than the ProtocolError HashK1
	// would raise, which in this package's taxonomy accuses the service of a
	// broken response it never sent.
	if !IsPreimage(mintSecret) {
		return Request{}, fmt.Errorf("%w: a note secret must be 32 bytes of hex - no invoice was requested", ErrRequestRefused)
	}
	h, err := HashK1(mintSecret)
	if err != nil {
		return Request{}, err
	}
	request, err := MintInvoiceRequestWithHash(payCallback, amountMsat, h)
	if err != nil {
		return Request{}, err
	}
	request.NewSecrets = []string{mintSecret}
	return request, nil
}

// ParseInvoice reads an invoice, refusing one for the wrong amount.
func ParseInvoice(body []byte, requestedMsat int64) (Invoice, error) {
	parsed, err := decode(body)
	if err != nil {
		return Invoice{}, err
	}
	if err := rejectError(parsed); err != nil {
		return Invoice{}, err
	}
	pr := str(parsed, "pr")
	if pr == "" {
		return Invoice{}, &ProtocolError{Detail: "the service did not return an invoice"}
	}
	// A service answering an amount request with an invoice for a DIFFERENT
	// amount is broken or hostile. An amountless invoice passes through: there is
	// nothing to check it against here.
	if invoiced, ok := DecodeBolt11AmountMsat(pr); ok && invoiced != requestedMsat {
		return Invoice{}, &ProtocolError{
			Detail: fmt.Sprintf("the service returned an invoice for %d msat, not the %d requested", invoiced, requestedMsat),
		}
	}
	disposable := true
	if value, ok := parsed["disposable"].(bool); ok && !value {
		disposable = false
	}
	cash, _ := parsed["lnurlcash"].(map[string]any)
	credit, hasCredit := msat(cash, "credit")
	return Invoice{
		PR: pr, VerifyURL: str(parsed, "verify"), Disposable: disposable,
		CreditMsat: credit, HasCredit: hasCredit && credit >= 0 && credit <= maxSafeInteger,
	}, nil
}

// ParseMintInvoice validates the note credit against the advertised fees.
func ParseMintInvoice(body []byte, requestedMsat int64, fee MintFee) (Invoice, error) {
	invoice, err := ParseInvoice(body, requestedMsat)
	if err != nil {
		return Invoice{}, err
	}
	if !invoice.HasCredit || invoice.CreditMsat < max(1000, ApplyMintFee(requestedMsat, fee)) {
		return Invoice{}, &ProtocolError{Detail: "the mint invoice must quote at least the credit its advertised fees give"}
	}
	return invoice, nil
}

// VerifyRequest builds a LUD-21 verify GET, to learn whether a mint or melt has
// settled.
//
// Under current LUD-25 this is unconditionally safe to call and its answer
// unconditionally safe to disclose: minting is comment-bound, so the preimage a
// settled invoice reveals is settlement proof and never the note's credential.
// (It was not always so. An earlier draft keyed the note by the payment
// preimage, which made this endpoint hand out the money; that fallback is gone.)
func VerifyRequest(verifyURL string) (Request, error) {
	return Request{URL: verifyURL}, nil
}

// ParseVerify reads a LUD-21 verify answer.
func ParseVerify(body []byte) (InvoiceStatus, error) {
	parsed, err := decode(body)
	if err != nil {
		return InvoiceStatus{}, err
	}
	if err := rejectError(parsed); err != nil {
		return InvoiceStatus{}, err
	}
	settled, ok := parsed["settled"].(bool)
	pr := str(parsed, "pr")
	if !ok || pr == "" {
		return InvoiceStatus{}, &ProtocolError{Detail: "the service returned an unexpected verify response"}
	}
	return InvoiceStatus{Settled: settled, Preimage: str(parsed, "preimage"), PR: pr}, nil
}

// MeltState is the settlement state at a melt's verify URL.
type MeltState string

const (
	MeltInFlight MeltState = "in_flight"
	MeltSettled  MeltState = "settled"
	MeltFailed   MeltState = "failed"
)

// ParseMeltVerify reads whether a melt is still pending, settled or failed.
func ParseMeltVerify(body []byte) (MeltState, error) {
	parsed, err := decode(body)
	if err != nil {
		return "", err
	}
	if str(parsed, "status") == "ERROR" && !strings.EqualFold(strings.TrimSpace(str(parsed, "reason")), "rate limited") {
		return MeltFailed, nil
	}
	status, err := ParseVerify(body)
	if err != nil {
		return "", err
	}
	if status.Settled {
		return MeltSettled, nil
	}
	return MeltInFlight, nil
}
