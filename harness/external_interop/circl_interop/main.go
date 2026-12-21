package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/cloudflare/circl/oprf"
	"github.com/cloudflare/circl/zk/dleq"
)

func must(err error, msg string) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "[FAIL] %s: %v\n", msg, err)
		os.Exit(1)
	}
}

func assertTrue(cond bool, msg string) {
	if !cond {
		fmt.Fprintf(os.Stderr, "[FAIL] %s\n", msg)
		os.Exit(1)
	}
}

func runMoonCLI(cliPath string, args ...string) map[string]string {
	var cmd *exec.Cmd
	if cliPath != "" {
		cmd = exec.Command(cliPath, args...)
	} else {
		fullArgs := append([]string{"run", "--target", "native", "--release", "harness/interop_cli", "--"}, args...)
		cmd = exec.Command("moon", fullArgs...)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[FAIL] moonvoprf cli %v failed: %v\n%s\n", args, err, string(out))
		os.Exit(1)
	}
	kv := make(map[string]string)
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if idx := strings.IndexByte(line, '='); idx > 0 {
			kv[line[:idx]] = line[idx+1:]
		}
	}
	return kv
}

func hexOrDash(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return hex.EncodeToString(b)
}

func mustHex(s, label string) []byte {
	b, err := hex.DecodeString(s)
	must(err, "decode hex "+label)
	return b
}

func flipLastBit(b []byte) []byte {
	out := append([]byte(nil), b...)
	out[len(out)-1] ^= 0x01
	return out
}

func detBytes(tag byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte((int(tag)*37 + i*19 + 7) & 0xff)
	}
	return out
}

func encodeTokenChallenge(issuerName, redemptionCtx, originInfo []byte) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, uint16(0x0001))
	_ = binary.Write(&buf, binary.BigEndian, uint16(len(issuerName)))
	buf.Write(issuerName)
	buf.WriteByte(byte(len(redemptionCtx)))
	buf.Write(redemptionCtx)
	_ = binary.Write(&buf, binary.BigEndian, uint16(len(originInfo)))
	buf.Write(originInfo)
	return buf.Bytes()
}

func encodeTokenInput(nonce, challengeDigest, tokenKeyID []byte) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, uint16(0x0001))
	buf.Write(nonce)
	buf.Write(challengeDigest)
	buf.Write(tokenKeyID)
	return buf.Bytes()
}

type suiteCase struct {
	name  string
	suite oprf.Suite
}

type modeCase struct {
	name string
	mode oprf.Mode
}

func main() {
	cliPath := os.Getenv("MOONVOPRF_CLI")
	fmt.Println("====================================================================")
	fmt.Println("  MoonVOPRF <-> Cloudflare CIRCL (Go) Bidirectional Wire Interop")
	fmt.Println("  RFC 9497 (OPRF/VOPRF/POPRF x 3 Suites) + RFC 9578 Privacy Pass P-384")
	if cliPath != "" {
		fmt.Printf("  MoonVOPRF CLI: %s\n", cliPath)
	}
	fmt.Println("====================================================================")

	suites := []suiteCase{
		{"ristretto255", oprf.SuiteRistretto255},
		{"p256", oprf.SuiteP256},
		{"p384", oprf.SuiteP384},
	}
	modes := []modeCase{
		{"oprf", oprf.BaseMode},
		{"voprf", oprf.VerifiableMode},
		{"poprf", oprf.PartialObliviousMode},
	}

	passed := 0

	// =========================================================================
	// PART 1: RFC 9497 OPRF / VOPRF / POPRF x 3 Suites x 2 Directions (18 checks)
	// =========================================================================
	for sIdx, sc := range suites {
		for mIdx, mc := range modes {
			tag := byte(10 + sIdx*10 + mIdx*3)
			keySeed := detBytes(tag, 32)
			keyInfo := []byte("circl-moonvoprf-key-" + sc.name + "-" + mc.name)
			input := []byte("rfc9497-live-bidirectional-input-" + sc.name + "-" + mc.name)
			var poprfInfo []byte
			if mc.mode == oprf.PartialObliviousMode {
				poprfInfo = []byte("tier=pro;suite=" + sc.name)
			}

			// 0. DeriveKeyPair byte-for-byte parity between CIRCL and MoonVOPRF
			circlSK, err := oprf.DeriveKey(sc.suite, mc.mode, keySeed, keyInfo)
			must(err, "circl DeriveKey "+sc.name+"/"+mc.name)
			circlSKBytes, err := circlSK.MarshalBinary()
			must(err, "circl sk MarshalBinary")
			circlPKBytes, err := circlSK.Public().MarshalBinary()
			must(err, "circl pk MarshalBinary")

			moonKP := runMoonCLI(cliPath, "voprf-keypair", sc.name, mc.name, hex.EncodeToString(keySeed), hexOrDash(keyInfo))
			moonSKBytes := mustHex(moonKP["SK"], "moon SK")
			moonPKBytes := mustHex(moonKP["PK"], "moon PK")
			assertTrue(bytes.Equal(circlSKBytes, moonSKBytes), fmt.Sprintf("DeriveKeyPair SK mismatch (%s/%s)", sc.name, mc.name))
			assertTrue(bytes.Equal(circlPKBytes, moonPKBytes), fmt.Sprintf("DeriveKeyPair PK mismatch (%s/%s)", sc.name, mc.name))

			// -----------------------------------------------------------------
			// Direction A: MoonVOPRF Client <-> Cloudflare CIRCL Server
			// -----------------------------------------------------------------
			blindSeed := detBytes(tag+1, 32)
			moonBlind := runMoonCLI(cliPath, "voprf-blind", sc.name, mc.name, hexOrDash(input), hex.EncodeToString(blindSeed))
			blindBytes := mustHex(moonBlind["BLIND"], "moon BLIND")
			blindedBytes := mustHex(moonBlind["BLINDED"], "moon BLINDED")

			blindedElem := sc.suite.Group().NewElement()
			must(blindedElem.UnmarshalBinary(blindedBytes), "circl unmarshal moon blinded "+sc.name)
			evalReq := &oprf.EvaluationRequest{Elements: []oprf.Blinded{blindedElem}}

			var circlEval *oprf.Evaluation
			var circlFullOut []byte
			switch mc.mode {
			case oprf.BaseMode:
				srv := oprf.NewServer(sc.suite, circlSK)
				circlEval, err = srv.Evaluate(evalReq)
				must(err, "circl Base Evaluate")
				circlFullOut, err = srv.FullEvaluate(input)
				must(err, "circl Base FullEvaluate")
			case oprf.VerifiableMode:
				srv := oprf.NewVerifiableServer(sc.suite, circlSK)
				circlEval, err = srv.Evaluate(evalReq)
				must(err, "circl VOPRF Evaluate")
				circlFullOut, err = srv.FullEvaluate(input)
				must(err, "circl VOPRF FullEvaluate")
			case oprf.PartialObliviousMode:
				srv := oprf.NewPartialObliviousServer(sc.suite, circlSK)
				circlEval, err = srv.Evaluate(evalReq, poprfInfo)
				must(err, "circl POPRF Evaluate")
				circlFullOut, err = srv.FullEvaluate(input, poprfInfo)
				must(err, "circl POPRF FullEvaluate")
			}

			evBytes, err := circlEval.Elements[0].MarshalBinaryCompress()
			must(err, "circl evaluated marshal")
			var proofBytes []byte
			if circlEval.Proof != nil {
				proofBytes, err = circlEval.Proof.MarshalBinary()
				must(err, "circl proof marshal")
			}

			moonFin := runMoonCLI(
				cliPath,
				"voprf-finalize",
				sc.name,
				mc.name,
				hexOrDash(input),
				hex.EncodeToString(blindBytes),
				hex.EncodeToString(blindedBytes),
				hex.EncodeToString(circlPKBytes),
				hex.EncodeToString(evBytes),
				hexOrDash(poprfInfo),
				hexOrDash(proofBytes),
			)
			assertTrue(moonFin["OK"] == "true", fmt.Sprintf("MoonVOPRF client rejected CIRCL evaluation (%s/%s)", sc.name, mc.name))
			moonOut := mustHex(moonFin["OUTPUT"], "moon OUTPUT")
			assertTrue(bytes.Equal(moonOut, circlFullOut), fmt.Sprintf("Direction A PRF output mismatch (%s/%s)", sc.name, mc.name))

			if len(proofBytes) > 0 {
				badFin := runMoonCLI(
					cliPath,
					"voprf-finalize",
					sc.name,
					mc.name,
					hexOrDash(input),
					hex.EncodeToString(blindBytes),
					hex.EncodeToString(blindedBytes),
					hex.EncodeToString(circlPKBytes),
					hex.EncodeToString(evBytes),
					hexOrDash(poprfInfo),
					hex.EncodeToString(flipLastBit(proofBytes)),
				)
				assertTrue(badFin["OK"] == "false", fmt.Sprintf("MoonVOPRF accepted tampered CIRCL proof (%s/%s)", sc.name, mc.name))
			}

			passed++
			fmt.Printf("  [%02d] MoonVOPRF Client <-> CIRCL Server    (%-12s / %-5s) PASS (%dB out)\n", passed, sc.name, mc.name, len(moonOut))

			// -----------------------------------------------------------------
			// Direction B: Cloudflare CIRCL Client <-> MoonVOPRF Server
			// -----------------------------------------------------------------
			moonPK := new(oprf.PublicKey)
			must(moonPK.UnmarshalBinary(sc.suite, moonPKBytes), "circl unmarshal moon PK")

			var finData *oprf.FinalizeData
			var circlReq *oprf.EvaluationRequest
			switch mc.mode {
			case oprf.BaseMode:
				cli := oprf.NewClient(sc.suite)
				finData, circlReq, err = cli.Blind([][]byte{input})
			case oprf.VerifiableMode:
				cli := oprf.NewVerifiableClient(sc.suite, moonPK)
				finData, circlReq, err = cli.Blind([][]byte{input})
			case oprf.PartialObliviousMode:
				cli := oprf.NewPartialObliviousClient(sc.suite, moonPK)
				finData, circlReq, err = cli.Blind([][]byte{input})
			}
			must(err, "circl Blind "+sc.name+"/"+mc.name)

			circlBlindedBytes, err := circlReq.Elements[0].MarshalBinaryCompress()
			must(err, "circl blinded marshal")
			proofSeed := detBytes(tag+2, 32)
			moonEval := runMoonCLI(
				cliPath,
				"voprf-eval",
				sc.name,
				mc.name,
				hex.EncodeToString(moonSKBytes),
				hex.EncodeToString(moonPKBytes),
				hex.EncodeToString(circlBlindedBytes),
				hexOrDash(poprfInfo),
				hex.EncodeToString(proofSeed),
			)
			moonEvBytes := mustHex(moonEval["EVALUATED"], "moon EVALUATED")
			moonProofHex := moonEval["PROOF"]

			evElem := sc.suite.Group().NewElement()
			must(evElem.UnmarshalBinary(moonEvBytes), "circl unmarshal moon evaluated")
			var moonProof *dleq.Proof
			if moonProofHex != "" {
				moonProofBytes := mustHex(moonProofHex, "moon PROOF")
				moonProof = new(dleq.Proof)
				must(moonProof.UnmarshalBinary(sc.suite.Group(), moonProofBytes), "circl unmarshal moon DLEQ proof")
			}
			evalObj := &oprf.Evaluation{Elements: []oprf.Evaluated{evElem}, Proof: moonProof}

			var circlOuts [][]byte
			switch mc.mode {
			case oprf.BaseMode:
				cli := oprf.NewClient(sc.suite)
				circlOuts, err = cli.Finalize(finData, evalObj)
			case oprf.VerifiableMode:
				cli := oprf.NewVerifiableClient(sc.suite, moonPK)
				circlOuts, err = cli.Finalize(finData, evalObj)
			case oprf.PartialObliviousMode:
				cli := oprf.NewPartialObliviousClient(sc.suite, moonPK)
				circlOuts, err = cli.Finalize(finData, evalObj, poprfInfo)
			}
			must(err, fmt.Sprintf("CIRCL client rejected MoonVOPRF evaluation (%s/%s)", sc.name, mc.name))

			moonFull := runMoonCLI(cliPath, "voprf-full-eval", sc.name, mc.name, hex.EncodeToString(moonSKBytes), hexOrDash(input), hexOrDash(poprfInfo))
			moonFullOut := mustHex(moonFull["OUTPUT"], "moon FullEvaluate OUTPUT")
			assertTrue(bytes.Equal(circlOuts[0], moonFullOut), fmt.Sprintf("Direction B PRF output mismatch (%s/%s)", sc.name, mc.name))

			// Tamper check on Direction B DLEQ proof
			if moonProofHex != "" {
				badProofBytes := flipLastBit(mustHex(moonProofHex, "moon PROOF bad"))
				badProof := new(dleq.Proof)
				if uErr := badProof.UnmarshalBinary(sc.suite.Group(), badProofBytes); uErr == nil {
					badEval := &oprf.Evaluation{Elements: []oprf.Evaluated{evElem}, Proof: badProof}
					var tamperErr error
					if mc.mode == oprf.VerifiableMode {
						_, tamperErr = oprf.NewVerifiableClient(sc.suite, moonPK).Finalize(finData, badEval)
					} else {
						_, tamperErr = oprf.NewPartialObliviousClient(sc.suite, moonPK).Finalize(finData, badEval, poprfInfo)
					}
					assertTrue(tamperErr != nil, fmt.Sprintf("CIRCL accepted tampered MoonVOPRF proof (%s/%s)", sc.name, mc.name))
				}
			}

			passed++
			fmt.Printf("  [%02d] CIRCL Client     <-> MoonVOPRF Server (%-12s / %-5s) PASS (%dB out)\n", passed, sc.name, mc.name, len(circlOuts[0]))
		}
	}

	// =========================================================================
	// PART 2: RFC 9578 Privacy Pass Type 0x0001 (P384-SHA384) Bidirectional (2 checks)
	// =========================================================================
	issuerName := []byte("issuer.circl.moonvoprf.dev")
	redemptionCtx := detBytes(0x71, 32)
	originInfo := []byte("/v1/chat/completions")

	// 2A. MoonVOPRF Privacy Pass Client <-> CIRCL VOPRF(P-384, SHA-384) Issuer
	{
		ppSeed := detBytes(0x72, 32)
		ppKeyInfo := []byte("rfc9578-circl-issuer")
		circlSK, err := oprf.DeriveKey(oprf.SuiteP384, oprf.VerifiableMode, ppSeed, ppKeyInfo)
		must(err, "circl PP DeriveKey")
		pkBytes, err := circlSK.Public().MarshalBinary()
		must(err, "circl PP pk marshal")
		assertTrue(len(pkBytes) == 49, "P-384 PK must be 49 bytes")
		tokenKeyID := sha256.Sum256(pkBytes)

		nonce := detBytes(0x73, 32)
		blindSeed := detBytes(0x74, 32)
		reqKV := runMoonCLI(
			cliPath,
			"pp-client-req",
			hex.EncodeToString(pkBytes),
			hex.EncodeToString(issuerName),
			hex.EncodeToString(redemptionCtx),
			hex.EncodeToString(originInfo),
			hex.EncodeToString(nonce),
			hex.EncodeToString(blindSeed),
		)
		tokReq := mustHex(reqKV["TOKEN_REQUEST"], "TOKEN_REQUEST")
		chalDigest := mustHex(reqKV["CHALLENGE_DIGEST"], "CHALLENGE_DIGEST")
		assertTrue(len(tokReq) == 52, "RFC 9578 P-384 TokenRequest must be 52 bytes")
		assertTrue(tokReq[0] == 0x00 && tokReq[1] == 0x01, "TokenRequest type must be 0x0001")
		assertTrue(tokReq[2] == tokenKeyID[31], "truncated_token_key_id mismatch")

		blindedElem := oprf.SuiteP384.Group().NewElement()
		must(blindedElem.UnmarshalBinary(tokReq[3:]), "circl unmarshal PP blinded")
		circlSrv := oprf.NewVerifiableServer(oprf.SuiteP384, circlSK)
		circlEval, err := circlSrv.Evaluate(&oprf.EvaluationRequest{Elements: []oprf.Blinded{blindedElem}})
		must(err, "circl PP Evaluate")
		evBytes, err := circlEval.Elements[0].MarshalBinaryCompress()
		must(err, "circl PP ev marshal")
		proofBytes, err := circlEval.Proof.MarshalBinary()
		must(err, "circl PP proof marshal")
		tokResp := append(evBytes, proofBytes...)
		assertTrue(len(tokResp) == 145, "RFC 9578 P-384 TokenResponse must be 145 bytes")

		finKV := runMoonCLI(
			cliPath,
			"pp-client-fin",
			hex.EncodeToString(pkBytes),
			hex.EncodeToString(issuerName),
			hex.EncodeToString(redemptionCtx),
			hex.EncodeToString(originInfo),
			hex.EncodeToString(nonce),
			hex.EncodeToString(blindSeed),
			hex.EncodeToString(tokResp),
		)
		assertTrue(finKV["OK"] == "true", "MoonVOPRF PP client finalize failed")
		tokBytes := mustHex(finKV["TOKEN"], "TOKEN")
		assertTrue(len(tokBytes) == 146, "RFC 9578 P-384 Token must be 146 bytes")

		tokenInput := encodeTokenInput(nonce, chalDigest, tokenKeyID[:])
		assertTrue(circlSrv.VerifyFinalize(tokenInput, tokBytes[98:]), "CIRCL server rejected MoonVOPRF finalized RFC 9578 Token authenticator")

		// Negative tamper check
		badFin := runMoonCLI(
			cliPath,
			"pp-client-fin",
			hex.EncodeToString(pkBytes),
			hex.EncodeToString(issuerName),
			hex.EncodeToString(redemptionCtx),
			hex.EncodeToString(originInfo),
			hex.EncodeToString(nonce),
			hex.EncodeToString(blindSeed),
			hex.EncodeToString(flipLastBit(tokResp)),
		)
		assertTrue(badFin["OK"] == "false", "MoonVOPRF PP client accepted tampered CIRCL TokenResponse")

		passed++
		fmt.Printf("  [%02d] MoonVOPRF PP Client <-> CIRCL P-384 Issuer (52B/145B/146B) PASS\n", passed)
	}

	// 2B. CIRCL VOPRF(P-384, SHA-384) Client <-> MoonVOPRF Privacy Pass Issuer
	{
		ppSeed := detBytes(0x82, 32)
		ppKeyInfo := []byte("rfc9578-moon-issuer")
		kpKV := runMoonCLI(cliPath, "voprf-keypair", "p384", "voprf", hex.EncodeToString(ppSeed), hex.EncodeToString(ppKeyInfo))
		moonPKBytes := mustHex(kpKV["PK"], "moon PP PK")
		tokenKeyID := sha256.Sum256(moonPKBytes)

		moonPK := new(oprf.PublicKey)
		must(moonPK.UnmarshalBinary(oprf.SuiteP384, moonPKBytes), "circl unmarshal moon PP PK")

		chalBytes := encodeTokenChallenge(issuerName, redemptionCtx, originInfo)
		chalDigest := sha256.Sum256(chalBytes)
		nonce := detBytes(0x83, 32)
		tokenInput := encodeTokenInput(nonce, chalDigest[:], tokenKeyID[:])

		circlCli := oprf.NewVerifiableClient(oprf.SuiteP384, moonPK)
		finData, evalReq, err := circlCli.Blind([][]byte{tokenInput})
		must(err, "circl PP Blind")
		blindedBytes, err := evalReq.Elements[0].MarshalBinaryCompress()
		must(err, "circl PP blinded marshal")

		tokReq := make([]byte, 0, 52)
		tokReq = append(tokReq, 0x00, 0x01, tokenKeyID[31])
		tokReq = append(tokReq, blindedBytes...)
		assertTrue(len(tokReq) == 52, "CIRCL TokenRequest must be 52 bytes")

		proofSeed := detBytes(0x84, 32)
		issueKV := runMoonCLI(
			cliPath,
			"pp-issuer-issue",
			hex.EncodeToString(ppSeed),
			hex.EncodeToString(ppKeyInfo),
			hex.EncodeToString(tokReq),
			hex.EncodeToString(proofSeed),
		)
		tokResp := mustHex(issueKV["TOKEN_RESPONSE"], "moon TOKEN_RESPONSE")
		assertTrue(len(tokResp) == 145, "MoonVOPRF P-384 TokenResponse must be 145 bytes")

		evElem := oprf.SuiteP384.Group().NewElement()
		must(evElem.UnmarshalBinary(tokResp[:49]), "circl unmarshal moon PP eval")
		proof := new(dleq.Proof)
		must(proof.UnmarshalBinary(oprf.SuiteP384.Group(), tokResp[49:]), "circl unmarshal moon PP proof")
		outs, err := circlCli.Finalize(finData, &oprf.Evaluation{Elements: []oprf.Evaluated{evElem}, Proof: proof})
		must(err, "CIRCL PP client rejected MoonVOPRF DLEQ proof")
		assertTrue(len(outs[0]) == 48, "P-384 authenticator must be 48 bytes")

		tokBytes := append(append([]byte(nil), tokenInput...), outs[0]...)
		assertTrue(len(tokBytes) == 146, "CIRCL Token must be 146 bytes")

		verKV := runMoonCLI(
			cliPath,
			"pp-issuer-verify",
			hex.EncodeToString(ppSeed),
			hex.EncodeToString(ppKeyInfo),
			hex.EncodeToString(tokBytes),
			hex.EncodeToString(issuerName),
			hex.EncodeToString(redemptionCtx),
			hex.EncodeToString(originInfo),
		)
		assertTrue(verKV["VERIFIED"] == "true", "MoonVOPRF PP issuer rejected CIRCL-finalized Token")

		badVerKV := runMoonCLI(
			cliPath,
			"pp-issuer-verify",
			hex.EncodeToString(ppSeed),
			hex.EncodeToString(ppKeyInfo),
			hex.EncodeToString(flipLastBit(tokBytes)),
			hex.EncodeToString(issuerName),
			hex.EncodeToString(redemptionCtx),
			hex.EncodeToString(originInfo),
		)
		assertTrue(badVerKV["VERIFIED"] == "false", "MoonVOPRF PP issuer accepted tampered Token")

		passed++
		fmt.Printf("  [%02d] CIRCL P-384 Client <-> MoonVOPRF PP Issuer (52B/145B/146B) PASS\n", passed)
	}

	fmt.Println("====================================================================")
	fmt.Printf("  CLOUDFLARE CIRCL <-> MOONVOPRF INTEROP PASSED (%d/%d checks)\n", passed, passed)
	fmt.Println("====================================================================")
}
