package preset

import (
	"fmt"

	"github.com/snapd-cloud/snapd/pkg/canonical"
	snapcrypto "github.com/snapd-cloud/snapd/pkg/crypto"
)

// VerifyVectors validates the preset schema and executes every bundled positive and negative golden test vector.
//
// Purpose: Cryptographically proves that a preset's canonicalization rules and algorithms match real/reference vectors.
// Inputs: p (BankPreset containing WireRules, Legs, and BundledVectors).
// Outputs: nil if every vector matches its ExpectValid expectation, or wrapped ErrVectorVerificationFailed.
func VerifyVectors(p BankPreset) error {
	if err := Validate(p); err != nil {
		return err
	}

	for _, vec := range p.BundledVectors {
		if err := verifySingleVector(p, vec); err != nil {
			return err
		}
	}
	return nil
}

// verifySingleVector evaluates one GoldenVector against its referenced leg's canonicalizer and cryptographic verifier.
//
// Purpose: Executes either HMAC-SHA512 or RSA-SHA256 verification and asserts parity with vec.ExpectValid.
// Inputs: p (BankPreset), vec (GoldenVector to run).
// Outputs: nil on expected outcome, or wrapped ErrVectorVerificationFailed.
func verifySingleVector(p BankPreset, vec GoldenVector) error {
	leg, ok := p.LegByName(vec.Leg)
	if !ok {
		return fmt.Errorf("%w: %s (%s): leg %q not found", ErrVectorVerificationFailed, p.ID(), vec.Name, vec.Leg)
	}

	spec := p.CanonicalSpecForLeg(leg)
	in := canonical.Input{
		Method:      vec.Method,
		RelativeURL: vec.RelativeURL,
		AccessToken: vec.AccessToken,
		ClientKey:   vec.ClientKey,
		Timestamp:   vec.Timestamp,
		Body:        []byte(vec.Body),
		Headers:     vec.Headers,
	}

	var (
		sts []byte
		err error
	)
	if vec.PrecomputedBodyDigest != "" {
		sts, err = canonical.BuildStringToSignWithDigest(spec, in, vec.PrecomputedBodyDigest)
	} else {
		sts, _, err = canonical.BuildStringToSign(spec, in)
	}

	if err != nil {
		if !vec.ExpectValid {
			return nil
		}
		return fmt.Errorf("%w: %s (%s): canonicalize failed: %w", ErrVectorVerificationFailed, p.ID(), vec.Name, err)
	}

	if vec.ExpectValid && vec.ExpectedStringToSign != "" && string(sts) != vec.ExpectedStringToSign {
		return fmt.Errorf(
			"%w: %s (%s): StringToSign mismatch:\n got: %s\nwant: %s",
			ErrVectorVerificationFailed, p.ID(), vec.Name, string(sts), vec.ExpectedStringToSign,
		)
	}

	var valid bool
	switch leg.Algorithm {
	case AlgorithmHMACSHA512:
		valid, err = snapcrypto.VerifyHMACSHA512Base64([]byte(vec.ClientSecret), sts, vec.Signature)
	case AlgorithmRSASHA256PKCS1V15:
		pub, parseErr := snapcrypto.ParsePublicKeyPEM([]byte(vec.PublicKeyPEM))
		if parseErr != nil {
			return fmt.Errorf("%w: %s (%s): parse rsa public key: %w", ErrVectorVerificationFailed, p.ID(), vec.Name, parseErr)
		}
		valid, err = snapcrypto.VerifyRSASHA256Base64(pub, sts, vec.Signature)
	default:
		return fmt.Errorf("%w: %s (%s): unsupported algorithm %q", ErrVectorVerificationFailed, p.ID(), vec.Name, leg.Algorithm)
	}

	if err != nil {
		if !vec.ExpectValid {
			return nil
		}
		return fmt.Errorf("%w: %s (%s): crypto verify error: %w", ErrVectorVerificationFailed, p.ID(), vec.Name, err)
	}

	if valid != vec.ExpectValid {
		return fmt.Errorf(
			"%w: %s (%s): expected valid=%v, got valid=%v",
			ErrVectorVerificationFailed, p.ID(), vec.Name, vec.ExpectValid, valid,
		)
	}
	return nil
}
