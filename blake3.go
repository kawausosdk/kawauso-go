package kawauso

import (
	"encoding/binary"
	"errors"
	"math/bits"
	"strings"
)

// KawausoNetworkRealm is the canonical production Kawauso swarm network realm.
const KawausoNetworkRealm = "kawauso-mainnet-v1"

var (
	blake3IV = [8]uint32{
		0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
		0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
	}
	blake3MsgPerm     = [16]int{2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8}
	nodeAttestDomain  = []byte("kawauso.node_attest.v2\x00")
	realmDomainPrefix = []byte("kawauso.realm.v1\x00")
	teeBindDomain     = []byte("kawauso.tee_bind.v1\x00")
)

const (
	blake3ChunkStart uint32 = 1
	blake3ChunkEnd   uint32 = 2
	blake3Parent     uint32 = 4
	blake3Root       uint32 = 8
)

func blake3G(s *[16]uint32, a, b, c, d int, mx, my uint32) {
	s[a] = s[a] + s[b] + mx
	s[d] = bits.RotateLeft32(s[d]^s[a], -16)
	s[c] = s[c] + s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], -12)
	s[a] = s[a] + s[b] + my
	s[d] = bits.RotateLeft32(s[d]^s[a], -8)
	s[c] = s[c] + s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], -7)
}

func blake3Compress(cv [8]uint32, blockWords [16]uint32, counter uint64, blockLen, flags uint32) [16]uint32 {
	var s [16]uint32
	copy(s[:8], cv[:])
	s[8] = blake3IV[0]
	s[9] = blake3IV[1]
	s[10] = blake3IV[2]
	s[11] = blake3IV[3]
	s[12] = uint32(counter)
	s[13] = uint32(counter >> 32)
	s[14] = blockLen
	s[15] = flags

	m := blockWords
	var next [16]uint32
	for round := 0; round < 7; round++ {
		blake3G(&s, 0, 4, 8, 12, m[0], m[1])
		blake3G(&s, 1, 5, 9, 13, m[2], m[3])
		blake3G(&s, 2, 6, 10, 14, m[4], m[5])
		blake3G(&s, 3, 7, 11, 15, m[6], m[7])
		blake3G(&s, 0, 5, 10, 15, m[8], m[9])
		blake3G(&s, 1, 6, 11, 12, m[10], m[11])
		blake3G(&s, 2, 7, 8, 13, m[12], m[13])
		blake3G(&s, 3, 4, 9, 14, m[14], m[15])
		if round < 6 {
			for i := 0; i < 16; i++ {
				next[i] = m[blake3MsgPerm[i]]
			}
			m = next
		}
	}
	for i := 0; i < 8; i++ {
		s[i] ^= s[i+8]
		s[i+8] ^= cv[i]
	}
	return s
}

func blake3BlockWords(block []byte) [16]uint32 {
	var padded [64]byte
	copy(padded[:], block)
	var words [16]uint32
	for i := 0; i < 16; i++ {
		words[i] = binary.LittleEndian.Uint32(padded[i*4 : i*4+4])
	}
	return words
}

func blake3ParentWords(left, right [8]uint32) [16]uint32 {
	var words [16]uint32
	copy(words[:8], left[:])
	copy(words[8:], right[:])
	return words
}

func blake3WordsToBytes(cv [8]uint32) [32]byte {
	var out [32]byte
	for i := 0; i < 8; i++ {
		binary.LittleEndian.PutUint32(out[i*4:i*4+4], cv[i])
	}
	return out
}

func blake3HashChunk(chunk []byte, counter uint64, isSingleRoot bool) [8]uint32 {
	cv := blake3IV
	totalBlocks := (len(chunk) + 63) / 64
	if totalBlocks == 0 {
		totalBlocks = 1
	}
	for b := 0; b < totalBlocks; b++ {
		start := b * 64
		end := start + 64
		if end > len(chunk) {
			end = len(chunk)
		}
		var sub []byte
		if start < len(chunk) {
			sub = chunk[start:end]
		}
		var flags uint32
		if b == 0 {
			flags |= blake3ChunkStart
		}
		if b == totalBlocks-1 {
			flags |= blake3ChunkEnd
			if isSingleRoot {
				flags |= blake3Root
			}
		}
		state := blake3Compress(cv, blake3BlockWords(sub), counter, uint32(len(sub)), flags)
		copy(cv[:], state[:8])
	}
	return cv
}

// Blake3Sum256 computes the standard 32-byte BLAKE3-256 hash of input (stdlib-only).
func Blake3Sum256(input []byte) [32]byte {
	if len(input) <= 1024 {
		return blake3WordsToBytes(blake3HashChunk(input, 0, true))
	}
	var stack [][8]uint32
	totalChunks := (len(input) + 1023) / 1024
	for c := 0; c < totalChunks-1; c++ {
		cv := blake3HashChunk(input[c*1024:(c+1)*1024], uint64(c), false)
		completed := uint64(c + 1)
		for (completed & 1) == 0 {
			left := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			st := blake3Compress(blake3IV, blake3ParentWords(left, cv), 0, 64, blake3Parent)
			copy(cv[:], st[:8])
			completed >>= 1
		}
		stack = append(stack, cv)
	}
	lastStart := (totalChunks - 1) * 1024
	right := blake3HashChunk(input[lastStart:], uint64(totalChunks-1), false)
	for len(stack) > 1 {
		left := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		st := blake3Compress(blake3IV, blake3ParentWords(left, right), 0, 64, blake3Parent)
		copy(right[:], st[:8])
	}
	left := stack[0]
	root := blake3Compress(blake3IV, blake3ParentWords(left, right), 0, 64, blake3Parent|blake3Root)
	var rootCV [8]uint32
	copy(rootCV[:], root[:8])
	return blake3WordsToBytes(rootCV)
}

// RealmDomainTag matches Rust crates/p2p-discovery/src/realm.rs::realm_domain_tag.
func RealmDomainTag(scope, networkRealm string) []byte {
	cleanRealm := strings.TrimSpace(networkRealm)
	out := make([]byte, 0, len(realmDomainPrefix)+len(scope)+len(cleanRealm)+2)
	out = append(out, realmDomainPrefix...)
	out = append(out, scope...)
	out = append(out, 0)
	out = append(out, cleanRealm...)
	out = append(out, 0)
	return out
}

func appendLenPrefixed(dst, data []byte) []byte {
	var lenBuf [4]byte
	n := uint64(len(data))
	if n > 0xffffffff {
		n = 0xffffffff
	}
	binary.BigEndian.PutUint32(lenBuf[:], uint32(n))
	dst = append(dst, lenBuf[:]...)
	return append(dst, data...)
}

func teeKindByte(kind string) (byte, error) {
	switch kind {
	case "none":
		return 0, nil
	case "amd_sev_snp":
		return 1, nil
	case "intel_tdx":
		return 2, nil
	default:
		return 0, errors.New("unsupported TEE kind: " + kind)
	}
}

// AttestationSigningDigestForRealm matches crates/relay-node/src/attestation_digest.rs.
func AttestationSigningDigestForRealm(
	networkRealm string,
	nonce []byte,
	releaseVersion string,
	binarySHA256 []byte,
	landlockActive, seccompActive, ramOnly bool,
	tee *TeeAttestation,
) ([32]byte, error) {
	if len(binarySHA256) != 32 {
		return [32]byte{}, errors.New("binarySHA256 must be 32 bytes")
	}
	tag := RealmDomainTag("node_attest", networkRealm)
	buf := make([]byte, 0, len(nodeAttestDomain)+4+len(tag)+4+len(nonce)+4+len(releaseVersion)+32+3+1)
	buf = append(buf, nodeAttestDomain...)
	buf = appendLenPrefixed(buf, tag)
	buf = appendLenPrefixed(buf, nonce)
	buf = appendLenPrefixed(buf, []byte(releaseVersion))
	buf = append(buf, binarySHA256...)
	var bLL, bSC, bRAM byte
	if landlockActive {
		bLL = 1
	}
	if seccompActive {
		bSC = 1
	}
	if ramOnly {
		bRAM = 1
	}
	buf = append(buf, bLL, bSC, bRAM)
	if tee != nil {
		kindByte, err := teeKindByte(tee.Kind)
		if err != nil {
			return [32]byte{}, err
		}
		buf = append(buf, 1, kindByte)
		buf = appendLenPrefixed(buf, []byte(tee.MeasurementHex))
		buf = appendLenPrefixed(buf, []byte(tee.QuoteB64))
		buf = appendLenPrefixed(buf, []byte(tee.ReportDataHex))
	} else {
		buf = append(buf, 0)
	}
	return Blake3Sum256(buf), nil
}

// ExpectedTeeReportData matches crates/p2p-discovery/src/integrity.rs::expected_tee_report_data.
func ExpectedTeeReportData(edPK, mlPK, binarySHA256 []byte) [32]byte {
	buf := make([]byte, 0, len(teeBindDomain)+len(edPK)+len(mlPK)+len(binarySHA256))
	buf = append(buf, teeBindDomain...)
	buf = append(buf, edPK...)
	buf = append(buf, mlPK...)
	buf = append(buf, binarySHA256...)
	return Blake3Sum256(buf)
}
