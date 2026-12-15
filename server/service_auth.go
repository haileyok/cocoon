package server

import (
	"context"
	"fmt"
	"strings"

	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/identity"
	"github.com/jcalabro/atmos"
	atcrypto "github.com/jcalabro/atmos/crypto"
)

type ES256KSigningMethod struct {
	alg string
}

func (m *ES256KSigningMethod) Alg() string {
	return m.alg
}

func (m *ES256KSigningMethod) Verify(signingString string, signature string, key interface{}) error {
	signatureBytes, err := jwt.DecodeSegment(signature)
	if err != nil {
		return err
	}
	// Lenient: service-auth JWTs may carry high-S signatures.
	pub, ok := key.(atcrypto.PublicKey)
	if !ok {
		return fmt.Errorf("unsupported service-auth key type %T", key)
	}
	return pub.HashAndVerifyLenient([]byte(signingString), signatureBytes)
}

func (m *ES256KSigningMethod) Sign(signingString string, key interface{}) (string, error) {
	return "", fmt.Errorf("unimplemented")
}

func init() {
	ES256K := ES256KSigningMethod{alg: "ES256K"}
	jwt.RegisterSigningMethod(ES256K.Alg(), func() jwt.SigningMethod {
		return &ES256K
	})
}

func (s *Server) validateServiceAuth(ctx context.Context, rawToken string, nsid string) (string, error) {
	token := strings.TrimSpace(rawToken)

	parsedToken, err := jwt.ParseWithClaims(token, jwt.MapClaims{}, func(token *jwt.Token) (interface{}, error) {
		// Checked again with the other claims below; here it must not panic.
		iss, ok := token.Claims.(jwt.MapClaims)["iss"].(string)
		if !ok {
			return nil, fmt.Errorf("missing iss")
		}
		did := atmos.DID(iss)
		didDoc, err := s.passport.FetchDoc(ctx, did.String())
		if err != nil {
			return nil, fmt.Errorf("unable to resolve did %s: %s", did, err)
		}

		pub, err := identity.AtprotoSigningKey(did.String(), didDoc.VerificationMethods)
		if err != nil {
			return nil, fmt.Errorf("signing key not found for did %s: %s", did, err)
		}
		return pub, nil
	})
	if err != nil {
		return "", fmt.Errorf("invalid token: %s", err)
	}

	claims := parsedToken.Claims.(jwt.MapClaims)
	if err := validateServiceAuthClaims(claims, s.config.Did, nsid); err != nil {
		return "", err
	}
	return claims["iss"].(string), nil
}

// validateServiceAuthClaims enforces that a service-auth JWT expires, is
// addressed to this PDS (aud) and is scoped to the expected lexicon method
// (lxm). Without the
// aud check a token a user minted for another service could be replayed here.
func validateServiceAuthClaims(claims jwt.MapClaims, expectedAud, expectedLxm string) error {
	// As in the reference PDS, a service token must carry iss and exp: one
	// without exp would never expire. jwt.Parse has already refused an exp
	// in the past.
	if _, ok := claims["iss"].(string); !ok {
		return fmt.Errorf("poorly formatted jwt: missing iss")
	}
	if _, ok := claims["exp"].(float64); !ok {
		return fmt.Errorf("poorly formatted jwt: missing exp")
	}
	if lxm, _ := claims["lxm"].(string); lxm != expectedLxm {
		return fmt.Errorf("bad jwt lexicon method (\"lxm\"). must match: %s", expectedLxm)
	}
	if aud, _ := claims["aud"].(string); aud != expectedAud {
		return fmt.Errorf("bad jwt audience (\"aud\"). must match: %s", expectedAud)
	}
	return nil
}
